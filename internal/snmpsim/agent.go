package snmpsim

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// Agent is a simulated SNMPv2c device listening on one UDP address.
type Agent struct {
	// MIB is the variable store. It may be mutated while the agent is running, which
	// is how a test takes an interface down or reboots a device mid-run.
	MIB *MIB

	opts    AgentOptions
	conn    *net.UDPConn
	started time.Time
	wg      sync.WaitGroup
	closed  atomic.Bool

	requests  atomic.Int64
	dropped   atomic.Int64
	unknownCS atomic.Int64
}

// AgentOptions configures one simulated device.
type AgentOptions struct {
	// Addr is the UDP address to listen on, e.g. "127.0.0.2:161".
	Addr string
	// Community is the only accepted v2c community. Empty means "public".
	Community string

	// MaxResponseBytes caps a response, forcing a bulk walk to take several
	// round-trips exactly as a real agent does. Default 1400. Setting this low is a
	// good way to find a walk loop that assumes one PDU is enough.
	MaxResponseBytes int

	// MaxRepetitions caps what the agent will honour from a GETBULK request,
	// mirroring agents that quietly return fewer rows than asked for.
	MaxRepetitions int

	// Latency is added before every reply.
	Latency time.Duration

	// DropEvery makes the agent ignore every Nth request, to exercise retries.
	// Zero never drops.
	DropEvery int

	// RefuseGetBulk makes the agent reply to GETBULK as though it did not understand
	// it. Real v1-era and some embedded agents do this, and it is why a collector
	// needs a GETNEXT fallback.
	RefuseGetBulk bool
}

// NewAgent creates an agent. Call Start to bind it.
func NewAgent(opts AgentOptions) *Agent {
	if opts.Community == "" {
		opts.Community = "public"
	}
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = 1400
	}
	if opts.MaxRepetitions <= 0 {
		opts.MaxRepetitions = 50
	}
	return &Agent{MIB: NewMIB(), opts: opts}
}

// Addr reports the bound address, which is how a test learns the port when it asked
// for an ephemeral one.
func (a *Agent) Addr() *net.UDPAddr {
	if a.conn == nil {
		return nil
	}
	return a.conn.LocalAddr().(*net.UDPAddr)
}

// Requests reports how many requests the agent has answered.
func (a *Agent) Requests() int64 { return a.requests.Load() }

// Dropped reports how many requests were deliberately ignored, for tests that assert
// a collector retried rather than gave up.
func (a *Agent) Dropped() int64 { return a.dropped.Load() }

// RejectedCommunity reports requests refused for a wrong community.
func (a *Agent) RejectedCommunity() int64 { return a.unknownCS.Load() }

// Start binds the socket and serves until Close.
func (a *Agent) Start() error {
	addr, err := net.ResolveUDPAddr("udp4", a.opts.Addr)
	if err != nil {
		return fmt.Errorf("resolve %s: %w", a.opts.Addr, err)
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", a.opts.Addr, err)
	}
	a.conn = conn
	a.started = time.Now()

	a.wg.Add(1)
	go a.serve()
	return nil
}

// Close stops the agent.
func (a *Agent) Close() error {
	if a.closed.Swap(true) {
		return nil
	}
	err := a.conn.Close()
	a.wg.Wait()
	return err
}

// Uptime is how long the agent has been running, in sysUpTime terms.
func (a *Agent) Uptime() time.Duration { return time.Since(a.started) }

func (a *Agent) serve() {
	defer a.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, peer, err := a.conn.ReadFromUDP(buf)
		if err != nil {
			if a.closed.Load() {
				return
			}
			continue
		}
		req := make([]byte, n)
		copy(req, buf[:n])

		count := a.requests.Add(1)
		if a.opts.DropEvery > 0 && count%int64(a.opts.DropEvery) == 0 {
			a.dropped.Add(1)
			continue
		}

		resp, err := a.handle(req)
		if err != nil || resp == nil {
			continue
		}
		if a.opts.Latency > 0 {
			time.Sleep(a.opts.Latency)
		}
		_, _ = a.conn.WriteToUDP(resp, peer)
	}
}

type varbind struct {
	oid OID
	val Value
}

// handle parses a request and builds the response.
func (a *Agent) handle(req []byte) ([]byte, error) {
	r := &reader{b: req}
	tag, body, err := r.tlv()
	if err != nil || tag != tagSequence {
		return nil, fmt.Errorf("not an SNMP message")
	}

	msg := &reader{b: body}
	_, verBody, err := msg.tlv()
	if err != nil {
		return nil, err
	}
	version, err := decodeInt(verBody)
	if err != nil {
		return nil, err
	}
	// 0 = v1, 1 = v2c. v3 arrives with a wholly different header and is not
	// simulated; refusing it is more honest than answering it badly.
	if version != 1 && version != 0 {
		return nil, fmt.Errorf("unsupported version %d", version)
	}

	_, community, err := msg.tlv()
	if err != nil {
		return nil, err
	}
	if string(community) != a.opts.Community {
		// A real agent answers a wrong community with silence, and that silence is
		// exactly why a collector must try credentials in turn rather than expect an
		// error to tell it which one was wrong.
		a.unknownCS.Add(1)
		return nil, nil
	}

	pduTag, pduBody, err := msg.tlv()
	if err != nil {
		return nil, err
	}

	pdu := &reader{b: pduBody}
	_, ridBody, err := pdu.tlv()
	if err != nil {
		return nil, err
	}
	requestID, _ := decodeInt(ridBody)

	_, f1, err := pdu.tlv()
	if err != nil {
		return nil, err
	}
	field1, _ := decodeInt(f1) // error-status, or non-repeaters for GETBULK

	_, f2, err := pdu.tlv()
	if err != nil {
		return nil, err
	}
	field2, _ := decodeInt(f2) // error-index, or max-repetitions for GETBULK

	vbTag, vbBody, err := pdu.tlv()
	if err != nil || vbTag != tagSequence {
		return nil, fmt.Errorf("malformed varbind list")
	}

	var requested []OID
	vr := &reader{b: vbBody}
	for vr.i < len(vr.b) {
		_, one, err := vr.tlv()
		if err != nil {
			return nil, err
		}
		or := &reader{b: one}
		t, nameBody, err := or.tlv()
		if err != nil || t != tagOID {
			return nil, fmt.Errorf("varbind without a name")
		}
		name, err := decodeOID(nameBody)
		if err != nil {
			return nil, err
		}
		requested = append(requested, name)
	}

	var out []varbind
	switch pduTag {
	case pduGetRequest:
		out = a.doGet(requested)
	case pduGetNextRequest:
		out = a.doGetNext(requested)
	case pduGetBulkRequest:
		if a.opts.RefuseGetBulk || version == 0 {
			// errorStatus 5 = genErr, which is how agents that do not implement
			// GETBULK tend to answer it.
			return a.buildResponse(requestID, 5, 0, a.nullVarbinds(requested)), nil
		}
		out = a.doGetBulk(requested, int(field1), int(field2))
	default:
		return nil, fmt.Errorf("unsupported PDU 0x%02x", pduTag)
	}
	return a.buildResponse(requestID, 0, 0, out), nil
}

func (a *Agent) nullVarbinds(oids []OID) []varbind {
	out := make([]varbind, 0, len(oids))
	for _, o := range oids {
		out = append(out, varbind{oid: o, val: Value{Tag: tagNull}})
	}
	return out
}

func (a *Agent) doGet(oids []OID) []varbind {
	out := make([]varbind, 0, len(oids))
	for _, o := range oids {
		if v, ok := a.MIB.Get(o); ok {
			out = append(out, varbind{oid: o, val: v})
			continue
		}
		// v2c reports a missing instance per-varbind rather than failing the whole
		// PDU. A collector that treats this as a transport error will mark a healthy
		// device unreachable the first time it asks for a vendor OID the platform
		// does not implement.
		out = append(out, varbind{oid: o, val: Value{Tag: tagNoSuchInstance}})
	}
	return out
}

func (a *Agent) doGetNext(oids []OID) []varbind {
	out := make([]varbind, 0, len(oids))
	for _, o := range oids {
		if next, v, ok := a.MIB.Next(o); ok {
			out = append(out, varbind{oid: next, val: v})
			continue
		}
		out = append(out, varbind{oid: o, val: Value{Tag: tagEndOfMibView}})
	}
	return out
}

// doGetBulk implements RFC 3416 section 4.2.3.
func (a *Agent) doGetBulk(oids []OID, nonRepeaters, maxReps int) []varbind {
	if nonRepeaters < 0 {
		nonRepeaters = 0
	}
	if nonRepeaters > len(oids) {
		nonRepeaters = len(oids)
	}
	if maxReps < 0 {
		maxReps = 0
	}
	if maxReps > a.opts.MaxRepetitions {
		maxReps = a.opts.MaxRepetitions
	}

	var out []varbind
	for _, o := range oids[:nonRepeaters] {
		if next, v, ok := a.MIB.Next(o); ok {
			out = append(out, varbind{oid: next, val: v})
		} else {
			out = append(out, varbind{oid: o, val: Value{Tag: tagEndOfMibView}})
		}
	}

	repeaters := make([]OID, len(oids[nonRepeaters:]))
	copy(repeaters, oids[nonRepeaters:])
	done := make([]bool, len(repeaters))

	// Repetition-major order, as the RFC requires: one round of every repeater
	// variable, then the next round. Row-major order here would make a multi-column
	// walk interleave wrongly and silently mis-associate columns.
	for rep := 0; rep < maxReps; rep++ {
		progressed := false
		for i := range repeaters {
			if done[i] {
				continue
			}
			next, v, ok := a.MIB.Next(repeaters[i])
			if !ok {
				out = append(out, varbind{oid: repeaters[i], val: Value{Tag: tagEndOfMibView}})
				done[i] = true
				continue
			}
			out = append(out, varbind{oid: next, val: v})
			repeaters[i] = next
			progressed = true
		}
		if !progressed {
			break
		}
		// Stop early once the response would exceed what the agent will emit. Real
		// agents truncate rather than fragment, and the client is expected to ask
		// again from where it got to.
		if a.sizeOf(out) > a.opts.MaxResponseBytes {
			break
		}
	}
	return out
}

func (a *Agent) sizeOf(vbs []varbind) int {
	n := 0
	uptime := a.Uptime()
	for _, vb := range vbs {
		n += len(encodeOID(vb.oid)) + len(vb.val.encode(uptime)) + 4
	}
	return n
}

func (a *Agent) buildResponse(requestID, errStatus, errIndex int64, vbs []varbind) []byte {
	uptime := a.Uptime()

	var list []byte
	for _, vb := range vbs {
		one := append(encodeOID(vb.oid), vb.val.encode(uptime)...)
		list = append(list, encodeTLV(tagSequence, one)...)
	}

	pdu := encodeInt(tagInteger, requestID)
	pdu = append(pdu, encodeInt(tagInteger, errStatus)...)
	pdu = append(pdu, encodeInt(tagInteger, errIndex)...)
	pdu = append(pdu, encodeTLV(tagSequence, list)...)

	msg := encodeInt(tagInteger, 1) // v2c
	msg = append(msg, encodeTLV(tagOctetStr, []byte(a.opts.Community))...)
	msg = append(msg, encodeTLV(pduResponse, pdu)...)

	return encodeTLV(tagSequence, msg)
}
