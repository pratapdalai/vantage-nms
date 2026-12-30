package main

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/flowsim"
)

// flowOptions is what the -flow flags say. The numbers are wider than the fields they
// end up in, so that a value too large is reported and not cut down.
type flowOptions struct {
	Format, Source, File  string
	Sampling, Domain, Seq uint
	ClockOffset, Uptime   time.Duration
	Templates             string // "with", "none" or "only"
	Repeat                int
	Expanded              bool
	Raw                   string
}

// flowSpec is one flow as written in a -flow-file.
type flowSpec struct {
	Src      netip.Addr   `json:"src"`
	Dst      netip.Addr   `json:"dst"`
	SrcPort  uint16       `json:"sport"`
	DstPort  uint16       `json:"dport"`
	Proto    uint8        `json:"proto"`
	TOS      uint8        `json:"tos"`
	Flags    uint8        `json:"flags"`
	In       uint32       `json:"in"`
	Out      uint32       `json:"out"`
	Bytes    uint64       `json:"bytes"`
	Packets  uint64       `json:"packets"`
	Age      jsonDuration `json:"age"`
	Duration jsonDuration `json:"duration"`
	Egress   bool         `json:"egress"`
	SrcAS    uint32       `json:"src_as"`
	DstAS    uint32       `json:"dst_as"`
}

// jsonDuration reads "90s" where encoding/json would want a count of nanoseconds.
type jsonDuration time.Duration

func (d *jsonDuration) UnmarshalText(text []byte) error {
	v, err := time.ParseDuration(string(text))
	*d = jsonDuration(v)
	return err
}

// sendFlow exports flows from a chosen local address.
//
// The source has to be selectable for the same reason as with syslog: a collector knows
// an exporter by the address its datagrams come from, and a harness that cannot choose
// it can only ever be one device, and never a known one.
//
// The closing line reports the next sequence number, so that a following run can carry
// on from it, or leave a gap on purpose.
func sendFlow(report io.Writer, target string, o flowOptions) error {
	if o.Raw != "" {
		return sendFlowRaw(report, target, o)
	}
	for _, v := range []struct {
		name  string
		value uint
	}{{"-flow-sampling", o.Sampling}, {"-flow-domain", o.Domain}, {"-flow-seq", o.Seq}} {
		if uint64(v.value) > math.MaxUint32 {
			return fmt.Errorf("%s %d does not fit 32 bits", v.name, v.value)
		}
	}
	if o.Templates != "with" && o.Templates != "none" && o.Templates != "only" {
		return fmt.Errorf("-flow-templates %q is not one of with, none, only", o.Templates)
	}
	if o.Repeat < 1 {
		return fmt.Errorf("-flow-repeat %d must be at least 1", o.Repeat)
	}
	var flows []flowsim.Flow
	if o.Templates != "only" {
		if o.File == "" {
			return fmt.Errorf("-flow-file is needed unless -flow-templates is only")
		}
		var err error
		if flows, err = readFlows(o.File); err != nil {
			return err
		}
	}

	conn, err := dialFlow(target, o.Source)
	if err != nil {
		return err
	}
	defer conn.Close()

	exporter := &flowsim.Exporter{
		Format: o.Format, Domain: uint32(o.Domain), Sampling: uint32(o.Sampling),
		ClockOffset: o.ClockOffset, Uptime: o.Uptime, Seq: uint32(o.Seq),
		Expanded: o.Expanded,
		// An sFlow agent names itself inside the datagram. A device normally gives the
		// address it also sends from.
		Agent: conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(),
	}

	// One moment serves the whole run. The uptime is fixed, and reading the clock again
	// would make the boot time that a collector works out from the two drift.
	now := time.Now()
	sent := 0
	send := func(datagrams ...[]byte) error {
		for _, d := range datagrams {
			if d == nil { // the format has no such datagram
				continue
			}
			if _, err := conn.Write(d); err != nil {
				return fmt.Errorf("write datagram %d: %w", sent+1, err)
			}
			sent++
		}
		return nil
	}

	// Templates wait until the first data has been built, so that a flow the format
	// cannot carry stops the run before anything has left.
	var ready [][]byte
	if o.Templates != "none" {
		templates, err := exporter.Templates(now)
		if err != nil {
			return err
		}
		options, err := exporter.SamplingOptions(now)
		if err != nil {
			return err
		}
		ready = append(ready, templates, options)
	}
	if o.Templates != "only" {
		for range o.Repeat {
			data, err := exporter.Data(now, flows)
			if err != nil {
				return err
			}
			if err := send(append(ready, data...)...); err != nil {
				return err
			}
			ready = nil
		}
	}
	if err := send(ready...); err != nil {
		return err
	}
	fmt.Fprintf(report, "sent %d datagrams with %d flows, next sequence %d\n",
		sent, len(flows)*o.Repeat, exporter.Seq)
	return nil
}

func sendFlowRaw(report io.Writer, target string, o flowOptions) error {
	payload, err := os.ReadFile(o.Raw)
	if err != nil {
		return err
	}
	conn, err := dialFlow(target, o.Source)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.Write(payload); err != nil {
		return fmt.Errorf("write %d bytes: %w", len(payload), err)
	}
	fmt.Fprintf(report, "sent 1 datagram of %d bytes\n", len(payload))
	return nil
}

// dialFlow accepts a source with or without a port. The port matters across runs: RFC
// 7011 ties IPFIX templates to the UDP session, source port included, so templates sent
// by one run apply to the data of the next only if both use the same port.
func dialFlow(target, source string) (*net.UDPConn, error) {
	var laddr *net.UDPAddr
	if source != "" {
		from, err := netip.ParseAddrPort(source)
		if err != nil {
			addr, addrErr := netip.ParseAddr(source)
			if addrErr != nil {
				return nil, fmt.Errorf("source %q is neither an address nor address:port", source)
			}
			from = netip.AddrPortFrom(addr, 0)
		}
		laddr = net.UDPAddrFromAddrPort(from)
	}
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, fmt.Errorf("target %q: %w", target, err)
	}
	conn, err := net.DialUDP("udp", laddr, raddr)
	if err != nil {
		return nil, fmt.Errorf("dial %s from %s: %w", target, source, err)
	}
	return conn, nil
}

func readFlows(path string) ([]flowsim.Flow, error) {
	in := os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		in = f
	}

	// A misspelt field would otherwise be sent as zero, and the zero would look like a
	// fault of the collector.
	dec := json.NewDecoder(in)
	dec.DisallowUnknownFields()
	var specs []flowSpec
	if err := dec.Decode(&specs); err != nil {
		return nil, fmt.Errorf("read flows from %s: %w", path, err)
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("%s holds no flows", path)
	}
	flows := make([]flowsim.Flow, len(specs))
	for i, s := range specs {
		flows[i] = flowsim.Flow{
			Src: s.Src, Dst: s.Dst, SrcPort: s.SrcPort, DstPort: s.DstPort,
			Proto: s.Proto, TOS: s.TOS, TCPFlags: s.Flags, InIf: s.In, OutIf: s.Out,
			Bytes: s.Bytes, Packets: s.Packets,
			Age: time.Duration(s.Age), Duration: time.Duration(s.Duration),
			Egress: s.Egress, SrcAS: s.SrcAS, DstAS: s.DstAS,
		}
	}
	return flows, nil
}
