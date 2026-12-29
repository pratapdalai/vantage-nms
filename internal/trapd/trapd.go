// Package trapd receives SNMP notifications: v1 traps, v2c traps and v3
// traps/informs.
//
// Two things about this listener need stating plainly, because both are easy to get
// wrong in a way that is invisible until it matters.
//
// The first is that gosnmp's TrapListener does not check the community string. It
// unmarshals the datagram and calls the handler, whatever community arrived -- which
// is reasonable of it, since v1 and v2c have no authentication worth the name and the
// community is a cleartext token in a UDP packet that anyone on the path can read.
// But it means that if this package does not check, nothing does, and the listener
// becomes an open writer into the event store: anyone able to reach port 162 could
// manufacture a linkDown for the core, from a spoofed source address, and the product
// would file it as fact. So the community is checked here, against an explicit
// allow-list, and a trap that fails is counted rather than stored.
//
// The second is that v1 and v2c traps are different protocols wearing the same name.
// A v1 trap has no snmpTrapOID: it carries an enterprise OID, a generic trap number,
// a specific trap number and the agent's own idea of its address. RFC 3584 §3.1
// defines how to translate that into the v2c form, and doing the translation here --
// once, at the edge -- is what lets everything downstream treat a notification as one
// shape. The alternative is every rule, every query and every display dealing with
// both, which is how products end up with a trap view that works for one version.
package trapd

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/snmpx"
)

// Standard OIDs the v2c trap PDU carries in its first two varbinds, per RFC 3416 §4.2.6.
const (
	oidSysUpTime   = "1.3.6.1.2.1.1.3.0"
	oidSnmpTrapOID = "1.3.6.1.6.3.1.1.4.1.0"
	// oidSnmpTrapEnterprise carries the v1 enterprise through a translated trap,
	// per RFC 3584 §3.1 (3).
	oidSnmpTrapEnterprise = "1.3.6.1.6.3.1.1.4.3.0"
)

// Notification is one received trap or inform, normalised across versions.
type Notification struct {
	// Version is "1", "2c" or "3".
	Version string
	// SourceIP is the datagram source: observed, not claimed.
	SourceIP netip.Addr
	// AgentAddress is the address a v1 trap says it came from. It is frequently
	// different from SourceIP -- that is the entire reason the field exists, for
	// traps relayed by a proxy -- and it is frequently wrong, so it is reported
	// alongside the observed address rather than instead of it.
	AgentAddress netip.Addr

	// TrapOID identifies the kind of notification, in v2c form for every version.
	TrapOID string
	// Uptime is the sender's sysUpTime at the moment of the trap, which is how a
	// reboot is detected: a notification whose uptime is lower than the last one
	// means the device restarted in between.
	Uptime time.Duration
	// HasUptime distinguishes "uptime zero" from "no uptime varbind".
	HasUptime bool

	// Varbinds are the remaining bindings, OID to rendered value.
	Varbinds map[string]any

	// Authenticated reports whether the sender proved anything. False for v1/v2c
	// when AcceptAnyCommunity is on, and false for v3 noAuthNoPriv. It is recorded
	// because an unauthenticated event is evidence of a different grade, and a rule
	// that pages someone should be able to decline to act on hearsay.
	Authenticated bool

	// IsInform says the sender wants an acknowledgement, which gosnmp sends for us.
	IsInform bool

	ReceivedAt time.Time
}

// Stats counts what the listener did. Every counter here answers a question that the
// event table cannot: a UDP listener has nobody to return an error to, so a refusal
// leaves no trace unless it is counted.
type Stats struct {
	Received     atomic.Int64
	Unauthorised atomic.Int64
	Malformed    atomic.Int64
	Delivered    atomic.Int64
	QueueDropped atomic.Int64
}

// Handler consumes a notification. It must not block: it is called from the
// listener's read loop, and a slow handler becomes dropped datagrams in the kernel's
// receive buffer, where they are invisible.
type Handler func(Notification)

// Receiver owns the listening socket.
type Receiver struct {
	cfg config.TrapConfig
	log *slog.Logger
	h   Handler

	// communities is the allow-list as a set.
	communities map[string]bool

	tl    *gosnmp.TrapListener
	stats Stats

	mu     sync.Mutex
	closed bool
}

// New builds a receiver. It does not listen until Run is called.
func New(cfg config.TrapConfig, log *slog.Logger, h Handler) *Receiver {
	set := make(map[string]bool, len(cfg.Communities))
	for _, c := range cfg.Communities {
		if c = strings.TrimSpace(c); c != "" {
			set[c] = true
		}
	}
	return &Receiver{cfg: cfg, log: log, h: h, communities: set}
}

// Stats exposes the counters for the health endpoint.
func (r *Receiver) Stats() *Stats { return &r.stats }

// Run listens until ctx is done. It blocks.
func (r *Receiver) Run(done <-chan struct{}) error {
	if r.h == nil {
		return errors.New("trapd: no handler")
	}

	params := &gosnmp.GoSNMP{
		Version: gosnmp.Version2c,
		Logger:  gosnmp.NewLogger(slogAdapter{r.log}),
	}

	if len(r.cfg.V3Users) > 0 {
		table := gosnmp.NewSnmpV3SecurityParametersTable(params.Logger)
		for _, u := range r.cfg.V3Users {
			usm := &gosnmp.UsmSecurityParameters{UserName: u.Username}
			switch {
			case u.PrivPass != "":
				usm.AuthenticationProtocol = authProto(u.AuthProto)
				usm.AuthenticationPassphrase = u.AuthPass
				usm.PrivacyProtocol = privProto(u.PrivProto)
				usm.PrivacyPassphrase = u.PrivPass
			case u.AuthPass != "":
				usm.AuthenticationProtocol = authProto(u.AuthProto)
				usm.AuthenticationPassphrase = u.AuthPass
				usm.PrivacyProtocol = gosnmp.NoPriv
			default:
				usm.AuthenticationProtocol = gosnmp.NoAuth
				usm.PrivacyProtocol = gosnmp.NoPriv
			}
			if err := table.Add(u.Username, usm); err != nil {
				return fmt.Errorf("trapd: v3 user %q: %w", u.Username, err)
			}
		}
		params.SecurityModel = gosnmp.UserSecurityModel
		params.SetTrapSecurityParametersTable(table)
	}

	if r.cfg.AcceptAnyCommunity {
		r.log.Warn("accepting SNMP notifications from any community",
			"consequence", "anyone who can reach this port can write events attributed to any device",
			"fix", "set trap.communities and clear trap.accept_any_community")
	} else if len(r.communities) == 0 && len(r.cfg.V3Users) == 0 {
		r.log.Warn("no trap communities and no v3 users are configured; "+
			"every v1 and v2c notification will be refused",
			"fix", "set trap.communities")
	}

	tl := gosnmp.NewTrapListener()
	tl.Params = params
	tl.OnNewTrap = r.onTrap
	r.mu.Lock()
	r.tl = tl
	r.mu.Unlock()

	errCh := make(chan error, 1)
	go func() {
		// gosnmp's Listen blocks until Close; a bind failure comes back here.
		if err := tl.Listen(r.cfg.Listen); err != nil {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err, ok := <-errCh:
		if ok && err != nil {
			return fmt.Errorf("trapd: listen %s: %w", r.cfg.Listen, err)
		}
		return nil
	case <-tl.Listening():
		r.log.Info("listening for SNMP notifications", "addr", r.cfg.Listen,
			"communities", len(r.communities), "v3_users", len(r.cfg.V3Users))
	}

	select {
	case <-done:
		r.Close()
		return nil
	case err, ok := <-errCh:
		if ok && err != nil {
			return fmt.Errorf("trapd: listen %s: %w", r.cfg.Listen, err)
		}
		return nil
	}
}

// Close stops the listener. Safe to call more than once: shutdown races with a bind
// failure, and gosnmp's Close panics on a listener that never started.
func (r *Receiver) Close() {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed || r.tl == nil {
		return
	}
	r.closed = true
	r.tl.Close()
}

// onTrap is gosnmp's callback. It runs on the read loop, so it does the minimum:
// authorise, translate, hand off.
func (r *Receiver) onTrap(p *gosnmp.SnmpPacket, addr *net.UDPAddr) {
	r.stats.Received.Add(1)

	if p == nil || addr == nil {
		r.stats.Malformed.Add(1)
		return
	}

	src, ok := netip.AddrFromSlice(addr.IP)
	if !ok {
		r.stats.Malformed.Add(1)
		return
	}
	src = src.Unmap()

	n := Notification{
		SourceIP:   src,
		ReceivedAt: time.Now().UTC(),
		Varbinds:   map[string]any{},
		IsInform:   p.PDUType == gosnmp.InformRequest,
	}

	switch p.Version {
	case gosnmp.Version1:
		n.Version = "1"
	case gosnmp.Version2c:
		n.Version = "2c"
	case gosnmp.Version3:
		n.Version = "3"
	default:
		r.stats.Malformed.Add(1)
		return
	}

	if p.Version == gosnmp.Version3 {
		// gosnmp has already verified USM against the configured table by the time
		// this is called; an unverifiable v3 packet never reaches the handler. What
		// is left to record is whether the sender actually authenticated, since
		// noAuthNoPriv proves nothing but is still accepted by the protocol.
		n.Authenticated = p.MsgFlags&gosnmp.AuthNoPriv != 0
	} else {
		if !r.authorise(p.Community) {
			r.stats.Unauthorised.Add(1)
			// The community is a credential. It is counted, never logged: a log line
			// containing a failed community is a log line containing a working one as
			// soon as somebody fat-fingers a character.
			r.log.Warn("refused an SNMP notification with an unaccepted community",
				"source", src.String(), "version", n.Version)
			return
		}
		n.Authenticated = !r.cfg.AcceptAnyCommunity
	}

	if p.Version == gosnmp.Version1 {
		r.translateV1(p, &n)
	} else {
		r.readV2c(p, &n)
	}

	r.stats.Delivered.Add(1)
	r.h(n)
}

// authorise checks a v1/v2c community.
func (r *Receiver) authorise(community string) bool {
	if r.cfg.AcceptAnyCommunity {
		return true
	}
	if len(r.communities) == 0 {
		return false
	}
	return r.communities[community]
}

// translateV1 converts a v1 trap into the v2c shape, per RFC 3584 §3.1.
func (r *Receiver) translateV1(p *gosnmp.SnmpPacket, n *Notification) {
	if p.AgentAddress != "" {
		if a, err := netip.ParseAddr(p.AgentAddress); err == nil {
			n.AgentAddress = a
		}
	}

	// §3.1 (2): for a generic trap 0-5 the OID is snmpTraps.(generic+1); for
	// enterpriseSpecific (6) it is the enterprise, then a zero, then the specific
	// trap number. The interpolated zero is not decoration -- it is what keeps a
	// vendor's trap OIDs from colliding with its object OIDs.
	switch {
	case p.GenericTrap >= 0 && p.GenericTrap <= 5:
		n.TrapOID = "1.3.6.1.6.3.1.1.5." + strconv.Itoa(p.GenericTrap+1)
	case p.GenericTrap == 6:
		ent := strings.TrimPrefix(p.Enterprise, ".")
		if ent == "" {
			// A v1 trap with no enterprise and a specific number is malformed, but
			// it still happened; give it an OID that says so rather than an empty one
			// that would group every such trap together with every other.
			ent = "1.3.6.1.4.1"
		}
		n.TrapOID = ent + ".0." + strconv.Itoa(p.SpecificTrap)
	default:
		// Generic trap numbers above 6 are undefined. Keep the number visible.
		n.TrapOID = "1.3.6.1.6.3.1.1.5." + strconv.Itoa(p.GenericTrap)
	}

	n.Uptime = time.Duration(p.Timestamp) * 10 * time.Millisecond
	n.HasUptime = true

	// §3.1 (3): a translated trap carries the original enterprise, so that
	// information is not lost.
	if p.Enterprise != "" {
		n.Varbinds[oidSnmpTrapEnterprise] = strings.TrimPrefix(p.Enterprise, ".")
	}
	if n.AgentAddress.IsValid() {
		n.Varbinds["agent_address"] = n.AgentAddress.String()
	}

	for _, v := range p.Variables {
		addVarbind(n.Varbinds, v)
	}
}

// readV2c pulls the two mandatory leading varbinds out of a v2c/v3 trap.
func (r *Receiver) readV2c(p *gosnmp.SnmpPacket, n *Notification) {
	for _, v := range p.Variables {
		name := strings.TrimPrefix(v.Name, ".")
		switch name {
		case oidSysUpTime:
			if ticks, ok := snmpx.NewValue(v).Uint(); ok {
				n.Uptime = time.Duration(ticks) * 10 * time.Millisecond
				n.HasUptime = true
			}
		case oidSnmpTrapOID:
			n.TrapOID = strings.TrimPrefix(snmpx.NewValue(v).OID(), ".")
		default:
			addVarbind(n.Varbinds, v)
		}
	}
}

// wellKnownColumns maps the IF-MIB columns that matter for alerting onto names a
// human can type. The raw binding is kept as well, under its OID, so nothing is lost
// -- these are an addition, not a translation.
//
// This exists because of what a trap's varbinds look like without it. A linkDown
// carries 1.3.6.1.2.1.2.2.1.1.7, where the trailing 7 is the ifIndex and is also the
// value. An event rule that wants "one alert per port" has to find that binding, and
// asking an operator to write an OID with an unknown instance suffix on the end is
// asking them not to write the rule. With the alias, the rule groups on if_index and
// the Events drawer prints "if_index 7" instead of a column OID.
var wellKnownColumns = map[string]string{
	"1.3.6.1.2.1.2.2.1.1":     "if_index",
	"1.3.6.1.2.1.2.2.1.2":     "if_descr",
	"1.3.6.1.2.1.2.2.1.7":     "if_admin_status",
	"1.3.6.1.2.1.2.2.1.8":     "if_oper_status",
	"1.3.6.1.2.1.31.1.1.1.1":  "if_name",
	"1.3.6.1.2.1.31.1.1.1.18": "if_alias",
}

// columnAlias returns the friendly name for a columnar OID, by stripping instance
// suffixes one label at a time. A column is identified by prefix because the instance
// part is arbitrary: ifIndex.7 and ifIndex.1.3 are both ifIndex.
func columnAlias(oid string) (string, bool) {
	for rest := oid; ; {
		cut := strings.LastIndexByte(rest, '.')
		if cut <= 0 {
			return "", false
		}
		rest = rest[:cut]
		if name, ok := wellKnownColumns[rest]; ok {
			return name, true
		}
		// Nothing in IF-MIB is shallower than this, so stop rather than walking the
		// whole OID back to the root on every binding of every trap.
		if strings.Count(rest, ".") < 6 {
			return "", false
		}
	}
}

// addVarbind renders one binding into the map.
func addVarbind(dst map[string]any, v gosnmp.SnmpPDU) {
	name := strings.TrimPrefix(v.Name, ".")
	if name == "" {
		return
	}
	val := snmpx.NewValue(v)

	// The alias is written first so the raw binding below cannot be shadowed by it,
	// and only when it is not already present: a trap carrying two ifIndex bindings
	// is carrying two instances of one column, and the first is the one the
	// notification is about.
	if alias, ok := columnAlias(name); ok {
		if _, taken := dst[alias]; !taken {
			if i, ok := val.Int(); ok {
				dst[alias] = i
			} else {
				dst[alias] = val.String()
			}
		}
	}

	// Numbers stay numbers so a rule can compare them; everything else is rendered
	// to text through the same sanitiser the pollers use, which strips the NUL
	// padding and control characters that agents put in OctetStrings.
	switch v.Type {
	case gosnmp.Integer, gosnmp.Counter32, gosnmp.Counter64, gosnmp.Gauge32,
		gosnmp.Uinteger32, gosnmp.TimeTicks:
		if i, ok := val.Int(); ok {
			dst[name] = i
			return
		}
		if u, ok := val.Uint(); ok {
			dst[name] = u
			return
		}
	case gosnmp.ObjectIdentifier:
		dst[name] = strings.TrimPrefix(val.OID(), ".")
		return
	case gosnmp.IPAddress:
		if ip, ok := val.IP(); ok {
			dst[name] = ip.String()
			return
		}
	case gosnmp.Null, gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView:
		// Present but empty. Record the absence rather than dropping the binding:
		// "this OID arrived with no value" is different from "this OID did not
		// arrive", and some agents use the former to mean cleared.
		dst[name] = nil
		return
	}
	dst[name] = val.String()
}

func authProto(s string) gosnmp.SnmpV3AuthProtocol {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "MD5":
		return gosnmp.MD5
	case "SHA":
		return gosnmp.SHA
	case "SHA224":
		return gosnmp.SHA224
	case "SHA256":
		return gosnmp.SHA256
	case "SHA384":
		return gosnmp.SHA384
	case "SHA512":
		return gosnmp.SHA512
	}
	// SHA rather than MD5: an unrecognised name is a configuration error, and the
	// fallback should not be the broken one.
	return gosnmp.SHA
}

func privProto(s string) gosnmp.SnmpV3PrivProtocol {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DES":
		return gosnmp.DES
	case "AES":
		return gosnmp.AES
	case "AES192":
		return gosnmp.AES192
	case "AES256":
		return gosnmp.AES256
	}
	return gosnmp.AES
}

// slogAdapter lets gosnmp's logger write into the structured logger at debug level.
// gosnmp logs per-packet detail, which is debug-grade noise in normal operation and
// indispensable when an integration does not work.
type slogAdapter struct{ log *slog.Logger }

// Two of its lines are not passed on as they are. It reports the community of every
// packet it parses, before this receiver has decided whether to accept it, and the value
// of every binding, which on a relayed trap can be a community too. Turning on debug
// logging to find out why traps are not arriving must not write the estate's communities
// into a file.
func (a slogAdapter) Print(v ...any) { a.log.Debug(fmt.Sprint(v...)) }

func (a slogAdapter) Printf(format string, v ...any) {
	for _, quoted := range []string{"community", "value is", "Last 4 Bytes"} {
		if strings.Contains(format, quoted) {
			a.log.Debug(strings.TrimSpace(format) + " (not logged)")
			return
		}
	}
	a.log.Debug(fmt.Sprintf(format, v...))
}
