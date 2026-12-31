// Command vantage-simnet runs a simulated network of SNMP devices.
//
// It exists so the collector can be pointed at something that answers SNMP for real,
// without a lab full of switches. Every device listens on its own loopback address on
// the real SNMP port, so discovery, polling, topology and alerting run completely
// unmodified — nothing in the product knows or cares that the estate is simulated.
//
// On both Windows and Linux the whole of 127.0.0.0/8 is loopback and binds without
// privilege, which is what makes using port 161 possible here.
//
//	vantage-simnet                       # 11 devices from 127.0.0.2
//	vantage-simnet -dist 3 -access 8     # a larger estate
//	vantage-simnet -control :9900        # inject outages over HTTP
//	vantage-simnet -send-trap 127.0.0.1:162 -trap link-down -trap-ifindex 3
//	vantage-simnet -send-syslog 127.0.0.1:514 -syslog-source 127.0.0.2 \
//	  -syslog-message '<189>Jun 15 03:14:15 host: %LINK-3-UPDOWN: down'
//	vantage-simnet -send-flow 127.0.0.1:2055 -flow-source 127.0.0.2 \
//	  -flow-format ipfix -flow-file flows.json
//
// With -control, an outage can be injected while the collector is running:
//
//	curl -X POST 'localhost:9900/outage?host=core1.sim.local'
//	curl -X POST 'localhost:9900/restore?host=core1.sim.local'
//
// Taking a device down also takes down everything behind it, because that is what
// really happens: the devices below a failed core do not break, they stop being
// reachable. Reproducing that is the whole point — it is the input dependency
// suppression has to turn into a single alert.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/oidcsim"
	"github.com/pratapdalai/vantage-nms/internal/snmpsim"
	"github.com/pratapdalai/vantage-nms/internal/sshsim"
)

func main() {
	var (
		baseIP    = flag.String("base-ip", "127.0.0.2", "first management address")
		port      = flag.Int("port", 161, "UDP port every device listens on")
		community = flag.String("community", "public", "SNMPv2c community")
		dists     = flag.Int("dist", 2, "distribution switches")
		access    = flag.Int("access", 3, "access switches per distribution switch")
		control   = flag.String("control", "", "HTTP address for outage injection, e.g. :9900")

		// SSH, for the configuration-backup path. An estate that answers SNMP but
		// cannot be logged in to exercises only half the collector, and the half it
		// leaves out is the one holding a privileged credential.
		withSSH     = flag.Bool("ssh", false, "also serve a simulated CLI over SSH on each device")
		sshPort     = flag.Int("ssh-port", 22, "TCP port each simulated CLI listens on")
		sshUser     = flag.String("ssh-user", "svc-vantage", "username the simulated devices accept")
		sshPassword = flag.String("ssh-password", "simulated-device-password", "password the simulated devices accept")
		sshEnable   = flag.String("ssh-enable", "simulated-enable-password", "enable password; empty means no enable step")
		sshPager    = flag.Bool("ssh-pager", false, "leave the pager on, so output arrives interrupted by --More--")

		// Misbehaviour on the WRITE path, per device. Each of these reproduces a way
		// real equipment defeats a configuration push, and the point of naming one
		// device is that a harness can prove the product treats it differently from
		// the devices beside it rather than failing the whole estate.
		pushRefuse = flag.String("push-refuse", "",
			"host=text: this device rejects any configuration line containing text")
		pushIgnore = flag.String("push-ignore", "",
			"host=text: this device ACCEPTS such a line and does not apply it, silently")
		pushDrop = flag.String("push-drop", "",
			"comma-separated hosts that stop accepting new connections once changed")
		pushNoSave = flag.String("push-nosave", "",
			"comma-separated hosts whose save command fails")
		pushRevert = flag.Duration("push-revert", 0,
			"how long an unconfirmed change survives before the device puts its own configuration back")
		dumpDir = flag.String("dump-snmprec", "", "write each device's MIB as .snmprec here and exit")
		quiet   = flag.Bool("quiet", false, "only log errors")

		// Trap sending. A simulated estate that can answer a poll but cannot push a
		// notification only exercises half the collector, and the half it leaves out
		// is the one with no authentication on it.
		sendTrap    = flag.String("send-trap", "", "send one SNMP notification to this address and exit, e.g. 127.0.0.1:162")
		trapKind    = flag.String("trap", "link-down", "notification to send: link-down, link-up, cold-start, auth-failure, bgp-down, enterprise, v1-link-down")
		trapIfIndex = flag.Int("trap-ifindex", 1, "ifIndex for a link notification")
		trapSource  = flag.String("trap-source", "", "local address to send the trap from, e.g. 127.0.0.2")
		trapCount   = flag.Int("trap-count", 1, "how many copies to send, for exercising the rate limiter")

		// Syslog sending, for the same reason as traps: so verification exercises the
		// real socket rather than only the parser.
		sendSyslogTo  = flag.String("send-syslog", "", "send syslog to this address and exit, e.g. 127.0.0.1:514")
		syslogPayload = flag.String("syslog-message", "", "the exact bytes to send, priority header included")
		syslogSource  = flag.String("syslog-source", "", "local address to send from, e.g. 127.0.0.2")
		syslogCount   = flag.Int("syslog-count", 1, "how many copies to send")
		syslogTCP     = flag.Bool("syslog-tcp", false, "use TCP with RFC 6587 octet-counted framing")

		// Flow export. The simulated devices answer polls but meter no traffic, so
		// what they would have exported is stated in a file and sent from here.
		sendFlowTo      = flag.String("send-flow", "", "send flow export datagrams to this address and exit, e.g. 127.0.0.1:2055")
		flowFormat      = flag.String("flow-format", "netflow9", "netflow5, netflow9, ipfix or sflow")
		flowSource      = flag.String("flow-source", "", "local address to send from, e.g. 127.0.0.2, or 127.0.0.2:5000 to keep the same port between runs")
		flowFile        = flag.String("flow-file", "", "JSON array of flows to send, - for standard input")
		flowSampling    = flag.Uint("flow-sampling", 1, "state that one packet out of this many was sampled")
		flowDomain      = flag.Uint("flow-domain", 0, "source ID, observation domain or sub-agent, depending on the format")
		flowSeq         = flag.Uint("flow-seq", 0, "sequence number of the first datagram")
		flowClockOffset = flag.Duration("flow-clock-offset", 0, "make the exporter's clock wrong by this much")
		flowUptime      = flag.Duration("flow-uptime", 24*time.Hour, "how long the exporter has been up")
		flowTemplates   = flag.String("flow-templates", "with", "with: templates, sampling options, then data; none: data only; only: templates and options only")
		flowRepeat      = flag.Int("flow-repeat", 1, "how many times to send the data, advancing the sequence")
		flowExpanded    = flag.Bool("flow-expanded", false, "use the expanded sFlow sample formats, for an ifIndex of 2^24 and above")
		flowRaw         = flag.String("flow-raw", "", "send the bytes of this file as one datagram instead, for malformed input")

		// Notification sinks: receive what the product sends, so a harness can assert
		// on the request that actually left rather than on the product's own account
		// of having sent one.
		notifySink    = flag.String("notify-sink", "", "receive notifications on this address, e.g. :19201")
		sinkOut       = flag.String("sink-out", "sink.jsonl", "write each received item here, one JSON object per line")
		sinkStatus    = flag.Int("sink-status", 0, "HTTP status to answer with; 0 means 200, or 202 on an enqueue path")
		sinkFailTimes = flag.Int("sink-fail-times", 0, "answer with -sink-status this many times, then succeed")
		sinkDelay     = flag.Duration("sink-delay", 0, "hold each response back this long, for testing a timeout")
		smtpSink      = flag.String("smtp-sink", "", "receive mail on this address, e.g. :19202")
		idp           = flag.String("idp", "", "be an identity provider on this address, e.g. 127.0.0.1:19300; POST /sim/person and /sim/behave?as= drive it")
		idpClient     = flag.String("idp-client", "vantage", "the client ID the identity provider knows")
		idpSecret     = flag.String("idp-secret", "simulated-client-secret", "the secret of that client")
		idpRedirect   = flag.String("idp-redirect", "", "the one redirect address registered for it; empty accepts any")
		smtpSTARTTLS  = flag.Bool("smtp-starttls", false, "advertise STARTTLS; off by default so the refusal path can be tested")
	)
	flag.Parse()

	if *idp != "" {
		p, err := oidcsim.Start(*idp, *idpClient, *idpSecret)
		if err != nil {
			fatal("identity provider: %v", err)
		}
		if *idpRedirect != "" {
			p.Redirects = []string{*idpRedirect}
		}
		fmt.Println("identity provider:", p.Issuer())
		stop := make(chan os.Signal, 1)
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
		<-stop
		_ = p.Close()
		return
	}

	if *sendSyslogTo != "" {
		if *syslogPayload == "" {
			fatal("-send-syslog needs -syslog-message")
		}
		if err := sendSyslog(*sendSyslogTo, *syslogSource, *syslogPayload, *syslogCount, *syslogTCP); err != nil {
			fatal("send syslog: %v", err)
		}
		return
	}

	if *sendFlowTo != "" {
		if err := sendFlow(os.Stdout, *sendFlowTo, flowOptions{
			Format: *flowFormat, Source: *flowSource, File: *flowFile,
			Sampling: *flowSampling, Domain: *flowDomain, Seq: *flowSeq,
			ClockOffset: *flowClockOffset, Uptime: *flowUptime,
			Templates: *flowTemplates, Repeat: *flowRepeat,
			Expanded: *flowExpanded, Raw: *flowRaw,
		}); err != nil {
			fatal("send flow: %v", err)
		}
		return
	}

	if *notifySink != "" {
		if err := runNotifySink(*notifySink, *sinkOut, *sinkStatus, *sinkFailTimes, *sinkDelay); err != nil {
			fatal("notification sink: %v", err)
		}
		return
	}

	if *smtpSink != "" {
		if err := runSMTPSink(*smtpSink, *sinkOut, *smtpSTARTTLS); err != nil {
			fatal("smtp sink: %v", err)
		}
		return
	}

	if *sendTrap != "" {
		if err := sendNotification(*sendTrap, *trapKind, *community, *trapSource, *trapIfIndex, *trapCount); err != nil {
			fatal("send trap: %v", err)
		}
		return
	}

	ip := net.ParseIP(*baseIP)
	if ip == nil || ip.To4() == nil {
		fatal("base-ip %q is not an IPv4 address", *baseIP)
	}

	opts := snmpsim.CampusOptions{
		BaseIP:                ip,
		Port:                  *port,
		Community:             *community,
		Distributions:         *dists,
		AccessPerDistribution: *access,
	}
	campus := snmpsim.BuildCampus(opts)

	if *dumpDir != "" {
		if err := dump(campus, *dumpDir); err != nil {
			fatal("%v", err)
		}
		return
	}

	if err := campus.Start(opts); err != nil {
		// The most likely cause by far, and the message says what to do about it.
		fatal("%v\n\nIf this is an address-in-use error, something is already bound to "+
			"port %d on that address — on Linux a system snmpd often is. Re-run with "+
			"-port 11161 and set the collector's SNMP port to match, or stop the "+
			"conflicting service.", err, *port)
	}
	defer campus.Stop()

	if !*quiet {
		describe(campus, opts)
	}

	var clis *cliEstate
	if *withSSH {
		var err error
		refuseHost, refuseText := splitHostText(*pushRefuse)
		ignoreHost, ignoreText := splitHostText(*pushIgnore)
		clis, err = startCLIs(campus, cliOptions{
			Port: *sshPort, Username: *sshUser, Password: *sshPassword,
			EnablePassword: *sshEnable, Pager: *sshPager, Quiet: *quiet,
			RefuseHost: refuseHost, RefuseText: refuseText,
			IgnoreHost: ignoreHost, IgnoreText: ignoreText,
			DropHosts:   splitHosts(*pushDrop),
			NoSaveHosts: splitHosts(*pushNoSave),
			RevertAfter: *pushRevert,
		})
		if err != nil {
			fatal("%v\n\nIf this is an address-in-use error, something is already "+
				"bound to port %d — on Linux a system sshd usually is. Re-run with "+
				"-ssh-port 12022 and set backup.ssh.port to match.", err, *sshPort)
		}
		defer clis.Stop()
	}

	if *control != "" {
		go serveControl(campus, opts, *control, *quiet, clis)
		log.Printf("control api on http://%s (POST /outage?host=, /restore?host=, "+
			"/config-edit?host=&find=&replace=, /config-save?host=, GET /state)", *control)
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Print("shutting down")
}

func describe(c *snmpsim.Campus, opts snmpsim.CampusOptions) {
	log.Printf("%d simulated devices on port %d, community %q",
		len(c.Devices), opts.Port, opts.Community)
	for i, d := range c.Devices {
		parent := "-"
		if p := c.Parent[i]; p >= 0 {
			parent = c.Devices[p].Hostname
		}
		log.Printf("  %-22s %-15s %-18s %2d ifaces  %2d neighbours  upstream=%s",
			d.Hostname, d.MgmtIP, d.Platform, len(d.Interfaces), len(d.Neighbors), parent)
	}
	log.Printf("seeds: %s", strings.Join(c.Seeds(), " "))
}

func dump(c *snmpsim.Campus, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, d := range c.Devices {
		mib := snmpsim.NewMIB()
		d.Build(mib)
		name := strings.TrimSuffix(d.Hostname, ".sim.local") + ".snmprec"
		path := dir + string(os.PathSeparator) + name
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		err = snmpsim.WriteSnmprec(mib, f)
		cerr := f.Close()
		if err != nil {
			return err
		}
		if cerr != nil {
			return cerr
		}
		log.Printf("wrote %s (%d variables)", path, mib.Len())
	}
	return nil
}

// cliOptions configures the simulated CLIs.
type cliOptions struct {
	Port           int
	Username       string
	Password       string
	EnablePassword string
	Pager          bool
	Quiet          bool

	RefuseHost, RefuseText string
	IgnoreHost, IgnoreText string
	DropHosts              []string
	NoSaveHosts            []string
	RevertAfter            time.Duration
}

// splitHostText reads a "host=text" flag. A missing "=" is taken as a host with an
// empty text, which matches nothing -- a silent no-op is better here than a parse error
// that stops a simulator somebody is using to debug something else.
func splitHostText(v string) (string, string) {
	host, text, ok := strings.Cut(v, "=")
	if !ok {
		return strings.TrimSpace(v), ""
	}
	return strings.TrimSpace(host), text
}

func splitHosts(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hostIn(list []string, host string) bool {
	for _, h := range list {
		if strings.EqualFold(h, host) {
			return true
		}
	}
	return false
}

// cliEstate is one simulated CLI per simulated device.
type cliEstate struct {
	servers map[string]*sshsim.Server
	devices map[string]*sshsim.Device
}

// Stop closes every CLI.
func (e *cliEstate) Stop() {
	if e == nil {
		return
	}
	for _, s := range e.servers {
		s.Close()
	}
}

// Device returns one device's CLI by hostname.
// Device finds a simulated CLI by hostname, in either form.
//
// The map is keyed by the full name ("dist1.sim.local"), but every behaviour flag on
// the command line names the short one ("dist1"), so a harness that got the flag right
// would get the lookup wrong -- and the answer is a 400 that reads like a missing
// device rather than a naming mismatch. Both forms resolve.
func (e *cliEstate) Device(host string) *sshsim.Device {
	if e == nil {
		return nil
	}
	if d := e.devices[host]; d != nil {
		return d
	}
	return e.devices[host+".sim.local"]
}

// startCLIs serves a CLI on each device's own management address, so the collector
// reaches the same address for SNMP and for SSH -- which is what a real estate looks
// like, and what makes the backup path testable without any special configuration.
func startCLIs(c *snmpsim.Campus, o cliOptions) (*cliEstate, error) {
	e := &cliEstate{
		servers: make(map[string]*sshsim.Server, len(c.Devices)),
		devices: make(map[string]*sshsim.Device, len(c.Devices)),
	}
	for _, d := range c.Devices {
		short := strings.TrimSuffix(d.Hostname, ".sim.local")
		dev := &sshsim.Device{
			Hostname:       short,
			Platform:       string(d.Platform),
			Username:       o.Username,
			Password:       o.Password,
			EnablePassword: o.EnablePassword,
			Behaviour: sshsim.Behaviour{
				Pager:           o.Pager,
				RefuseConfig:    textFor(o.RefuseHost, o.RefuseText, short),
				IgnoreConfig:    textFor(o.IgnoreHost, o.IgnoreText, short),
				DropAfterConfig: hostIn(o.DropHosts, short),
				NoSave:          hostIn(o.NoSaveHosts, short),
				RevertAfter:     o.RevertAfter,
				// Only the platforms that have one. Junos and FortiOS have no enable
				// step at all, and a simulator that asked for an enable password on a
				// Juniper device would be testing the collector against equipment that
				// does not exist.
				RequireEnable: o.EnablePassword != "" && hasEnableMode(d.Platform),
			},
		}
		addr := net.JoinHostPort(d.MgmtIP.String(), strconv.Itoa(o.Port))
		srv, err := sshsim.Listen(addr, dev, nil)
		if err != nil {
			e.Stop()
			return nil, fmt.Errorf("serve a CLI on %s: %w", addr, err)
		}
		e.servers[d.Hostname] = srv
		e.devices[d.Hostname] = dev
	}
	if !o.Quiet {
		log.Printf("%d simulated CLIs on port %d, user %q", len(e.servers), o.Port, o.Username)
	}
	return e, nil
}

// hasEnableMode reports whether the platform has a privileged mode to enter.
func hasEnableMode(p snmpsim.Platform) bool {
	switch p {
	case snmpsim.PlatformIOS, snmpsim.PlatformIOSXE, snmpsim.PlatformNXOS, snmpsim.PlatformEOS:
		return true
	}
	return false
}

func serveControl(c *snmpsim.Campus, opts snmpsim.CampusOptions, addr string, quiet bool, clis *cliEstate) {
	mux := http.NewServeMux()

	// Editing a configuration from outside is what lets a harness make a change happen
	// between two captures, which is the only way to test that a change is detected
	// without waiting for a human to type one.
	mux.HandleFunc("/config-edit", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		dev := clis.Device(host)
		if dev == nil {
			writeJSON(w, http.StatusBadRequest,
				map[string]any{"error": "no simulated CLI for host " + host})
			return
		}
		find := r.URL.Query().Get("find")
		replace := r.URL.Query().Get("replace")
		if find == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "find is required"})
			return
		}
		dev.EditLine(find, replace)
		if !quiet {
			log.Printf("config-edit: %s replaced a line matching %q", host, find)
		}
		writeJSON(w, http.StatusOK, map[string]any{"host": host, "edited": true})
	})

	// What the device actually holds right now, as plain text.
	//
	// This exists for one reason: the product's own read-back is the thing under test
	// in the push harness, so it cannot also be the source of truth. A harness that
	// asked the product whether the product's change worked would pass on a build that
	// never connected to anything.
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		dev := clis.Device(host)
		if dev == nil {
			http.Error(w, "no simulated CLI for host "+host, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, dev.RunningConfig())
	})

	// Whether the device is sitting on an unconfirmed change, and whether the change
	// was applied at all -- the two facts a revert-timer test turns on.
	mux.HandleFunc("/push-state", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		dev := clis.Device(host)
		if dev == nil {
			writeJSON(w, http.StatusBadRequest,
				map[string]any{"error": "no simulated CLI for host " + host})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"host": host, "armed": dev.Armed(), "applied": dev.Applied(),
		})
	})

	// Copying running over startup, as "write memory" does -- so a harness can create
	// unsaved work and then clear it.
	mux.HandleFunc("/config-save", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		dev := clis.Device(host)
		if dev == nil {
			writeJSON(w, http.StatusBadRequest,
				map[string]any{"error": "no simulated CLI for host " + host})
			return
		}
		dev.Save()
		if !quiet {
			log.Printf("config-save: %s wrote running to startup", host)
		}
		writeJSON(w, http.StatusOK, map[string]any{"host": host, "saved": true})
	})

	mux.HandleFunc("/outage", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		stopped, err := c.Outage(host)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if !quiet {
			log.Printf("outage: %s and everything behind it (%d devices) are now dark",
				host, len(stopped))
		}
		writeJSON(w, http.StatusOK, map[string]any{"stopped": stopped, "count": len(stopped)})
	})

	mux.HandleFunc("/restore", func(w http.ResponseWriter, r *http.Request) {
		host := r.URL.Query().Get("host")
		started, err := c.Restore(host, opts)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if !quiet {
			log.Printf("restored: %s (%d devices)", host, len(started))
		}
		writeJSON(w, http.StatusOK, map[string]any{"started": started, "count": len(started)})
	})

	mux.HandleFunc("/state", func(w http.ResponseWriter, r *http.Request) {
		agents := c.Agents()
		type row struct {
			Hostname string `json:"hostname"`
			MgmtIP   string `json:"mgmt_ip"`
			Platform string `json:"platform"`
			Upstream string `json:"upstream,omitempty"`
			Online   bool   `json:"online"`
			Requests int64  `json:"requests"`
		}
		out := make([]row, 0, len(c.Devices))
		for i, d := range c.Devices {
			e := row{
				Hostname: d.Hostname, MgmtIP: d.MgmtIP.String(),
				Platform: string(d.Platform),
			}
			if p := c.Parent[i]; p >= 0 {
				e.Upstream = c.Devices[p].Hostname
			}
			if i < len(agents) && agents[i] != nil {
				e.Online = true
				e.Requests = agents[i].Requests()
			}
			out = append(out, e)
		}
		writeJSON(w, http.StatusOK, map[string]any{"devices": out})
	})

	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil {
		log.Printf("control api stopped: %v", err)
	}
}

func writeJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(body)
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "vantage-simnet: "+format+"\n", args...)
	os.Exit(1)
}

// textFor returns the misbehaviour text for a device, or empty if this is not the
// named device. Matched on the short hostname, which is what an operator reads in the
// product and therefore what they will type into the flag.
func textFor(namedHost, text, host string) string {
	if namedHost == "" || !strings.EqualFold(namedHost, host) {
		return ""
	}
	return text
}
