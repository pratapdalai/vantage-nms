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
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/snmpsim"
)

func main() {
	var (
		baseIP    = flag.String("base-ip", "127.0.0.2", "first management address")
		port      = flag.Int("port", 161, "UDP port every device listens on")
		community = flag.String("community", "public", "SNMPv2c community")
		dists     = flag.Int("dist", 2, "distribution switches")
		access    = flag.Int("access", 3, "access switches per distribution switch")
		control   = flag.String("control", "", "HTTP address for outage injection, e.g. :9900")
		dumpDir   = flag.String("dump-snmprec", "", "write each device's MIB as .snmprec here and exit")
		quiet     = flag.Bool("quiet", false, "only log errors")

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
	)
	flag.Parse()

	if *sendSyslogTo != "" {
		if *syslogPayload == "" {
			fatal("-send-syslog needs -syslog-message")
		}
		if err := sendSyslog(*sendSyslogTo, *syslogSource, *syslogPayload, *syslogCount, *syslogTCP); err != nil {
			fatal("send syslog: %v", err)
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

	if *control != "" {
		go serveControl(campus, opts, *control, *quiet)
		log.Printf("control api on http://%s (POST /outage?host=, /restore?host=, GET /state)", *control)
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

func serveControl(c *snmpsim.Campus, opts snmpsim.CampusOptions, addr string, quiet bool) {
	mux := http.NewServeMux()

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
