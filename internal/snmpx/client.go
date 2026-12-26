package snmpx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// Version selects the SNMP protocol version.
type Version string

const (
	V2c Version = "2c"
	V3  Version = "3"
)

// Credential carries the secret material needed to reach a device. It is built by the
// caller from an opened vault secret and must not be logged.
type Credential struct {
	Version   Version
	Community string

	// SNMPv3 USM parameters.
	Username  string
	AuthProto string // MD5, SHA, SHA224, SHA256, SHA384, SHA512
	AuthPass  string
	PrivProto string // DES, AES, AES192, AES256
	PrivPass  string
	Context   string
}

// Options configures a client.
type Options struct {
	Target  netip.Addr
	Port    uint16
	Timeout time.Duration
	Retries int
	// MaxRepetitions tunes GETBULK. Too high fragments UDP responses on some
	// platforms; 25 is a safe default that still cuts round-trips dramatically.
	MaxRepetitions uint32
}

// Client is a connected SNMP session.
type Client struct {
	h    *gosnmp.GoSNMP
	opts Options
}

// Dial opens an SNMP session. gosnmp is connectionless for v2c, but v3 performs a
// discovery exchange here, so failures surface immediately rather than on first query.
func Dial(c Credential, o Options) (*Client, error) {
	if !o.Target.IsValid() {
		return nil, errors.New("snmpx: invalid target address")
	}
	if o.Port == 0 {
		o.Port = 161
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Second
	}
	if o.Retries <= 0 {
		o.Retries = 1
	}
	if o.MaxRepetitions == 0 {
		o.MaxRepetitions = 25
	}

	h := &gosnmp.GoSNMP{
		Target:             o.Target.String(),
		Port:               o.Port,
		Timeout:            o.Timeout,
		Retries:            o.Retries,
		MaxRepetitions:     o.MaxRepetitions,
		ExponentialTimeout: false,
	}

	switch c.Version {
	case V3:
		h.Version = gosnmp.Version3
		h.SecurityModel = gosnmp.UserSecurityModel
		usm := &gosnmp.UsmSecurityParameters{
			UserName: c.Username,
		}
		switch {
		case c.PrivPass != "":
			h.MsgFlags = gosnmp.AuthPriv
			usm.AuthenticationProtocol = authProto(c.AuthProto)
			usm.AuthenticationPassphrase = c.AuthPass
			usm.PrivacyProtocol = privProto(c.PrivProto)
			usm.PrivacyPassphrase = c.PrivPass
		case c.AuthPass != "":
			h.MsgFlags = gosnmp.AuthNoPriv
			usm.AuthenticationProtocol = authProto(c.AuthProto)
			usm.AuthenticationPassphrase = c.AuthPass
		default:
			h.MsgFlags = gosnmp.NoAuthNoPriv
			usm.AuthenticationProtocol = gosnmp.NoAuth
			usm.PrivacyProtocol = gosnmp.NoPriv
		}
		h.SecurityParameters = usm
		if c.Context != "" {
			h.ContextName = c.Context
		}
	default:
		h.Version = gosnmp.Version2c
		h.Community = c.Community
		if h.Community == "" {
			return nil, errors.New("snmpx: v2c requires a community string")
		}
	}

	if err := h.Connect(); err != nil {
		return nil, fmt.Errorf("snmp connect %s: %w", o.Target, err)
	}
	return &Client{h: h, opts: o}, nil
}

// Close releases the socket.
func (c *Client) Close() error {
	if c.h != nil && c.h.Conn != nil {
		return c.h.Conn.Close()
	}
	return nil
}

// Target returns the device address.
func (c *Client) Target() netip.Addr { return c.opts.Target }

// Get fetches scalar OIDs. Callers pass base OIDs without the ".0" instance suffix;
// it is appended here so the OID constants stay usable for both Get and Walk.
//
// This means Get cannot read a table cell: asking for "<column>.3" yields
// "<column>.3.0", which no agent has, and the reply is a per-varbind noSuchInstance
// rather than an error. Read table columns with WalkColumn, which is what every
// table-shaped driver metric does.
func (c *Client) Get(ctx context.Context, oids ...string) (map[string]Value, error) {
	if len(oids) == 0 {
		return map[string]Value{}, nil
	}
	req := make([]string, len(oids))
	for i, o := range oids {
		req[i] = "." + strings.TrimPrefix(o, ".") + ".0"
	}

	done := make(chan struct{})
	var pkt *gosnmp.SnmpPacket
	var err error
	go func() {
		defer close(done)
		pkt, err = c.h.Get(req)
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-done:
	}
	if err != nil {
		return nil, fmt.Errorf("snmp get %s: %w", c.opts.Target, err)
	}

	out := make(map[string]Value, len(pkt.Variables))
	for _, v := range pkt.Variables {
		base := strings.TrimSuffix(strings.TrimPrefix(v.Name, "."), ".0")
		out[base] = newValue(v)
	}
	return out, nil
}

// GetOne fetches a single scalar.
func (c *Client) GetOne(ctx context.Context, oid string) (Value, error) {
	m, err := c.Get(ctx, oid)
	if err != nil {
		return Value{}, err
	}
	v, ok := m[strings.TrimPrefix(oid, ".")]
	if !ok {
		return Value{}, fmt.Errorf("snmp get %s: no value returned", oid)
	}
	return v, nil
}

// WalkColumn walks one table column and returns values keyed by the index suffix
// (the part of the OID after the column base).
//
// Keying on the raw suffix rather than a parsed integer is deliberate: LLDP, CDP, IP
// address and route tables all use composite or address-shaped indexes, and throwing
// that structure away would make them unreadable.
func (c *Client) WalkColumn(ctx context.Context, columnOID string) (map[string]Value, error) {
	base := "." + strings.TrimPrefix(columnOID, ".")
	out := map[string]Value{}

	walk := func() error {
		return c.h.BulkWalk(base, func(pdu gosnmp.SnmpPDU) error {
			name := strings.TrimPrefix(pdu.Name, ".")
			prefix := strings.TrimPrefix(base, ".") + "."
			if !strings.HasPrefix(name, prefix) {
				return nil
			}
			out[strings.TrimPrefix(name, prefix)] = newValue(pdu)
			return nil
		})
	}

	done := make(chan error, 1)
	go func() { done <- walk() }()

	var err error
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case err = <-done:
	}

	// Fall back to GETNEXT when GETBULK either failed OR returned nothing.
	//
	// The "returned nothing" half matters more than it looks. An agent that does not
	// implement GETBULK typically answers with genErr and an empty varbind list,
	// which gosnmp reports as a successful walk of zero rows — no error at all. Keying
	// the fallback on an error alone therefore misses the exact case it exists for,
	// and the device is recorded as having no interfaces rather than being re-walked.
	// A device with a genuinely empty table costs one extra GETNEXT and still
	// returns empty, so the only price of being thorough here is a single round-trip.
	if (err != nil || len(out) == 0) && c.h.Version == gosnmp.Version2c {
		retry := map[string]Value{}
		if err2 := c.h.Walk(base, func(pdu gosnmp.SnmpPDU) error {
			name := strings.TrimPrefix(pdu.Name, ".")
			prefix := strings.TrimPrefix(base, ".") + "."
			if !strings.HasPrefix(name, prefix) {
				return nil
			}
			retry[strings.TrimPrefix(name, prefix)] = newValue(pdu)
			return nil
		}); err2 == nil {
			return retry, nil
		}
	}
	if err != nil {
		return nil, fmt.Errorf("snmp walk %s on %s: %w", columnOID, c.opts.Target, err)
	}
	return out, nil
}

// WalkColumns walks several columns of the same table and returns
// index -> column OID -> value.
func (c *Client) WalkColumns(ctx context.Context, columns ...string) (map[string]map[string]Value, error) {
	out := map[string]map[string]Value{}
	for _, col := range columns {
		vals, err := c.WalkColumn(ctx, col)
		if err != nil {
			// A missing optional column (ifXTable on an ancient device, say) must not
			// abort the whole table read.
			continue
		}
		for idx, v := range vals {
			if out[idx] == nil {
				out[idx] = map[string]Value{}
			}
			out[idx][col] = v
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("snmp walk %s: no rows returned", c.opts.Target)
	}
	return out, nil
}

// IndexInt parses an index suffix as a single integer (the common ifIndex case).
func IndexInt(suffix string) (int, bool) {
	n, err := strconv.Atoi(suffix)
	if err != nil {
		return 0, false
	}
	return n, true
}

// IndexParts splits a composite index suffix into its components.
func IndexParts(suffix string) []string {
	if suffix == "" {
		return nil
	}
	return strings.Split(suffix, ".")
}

func authProto(s string) gosnmp.SnmpV3AuthProtocol {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "MD5":
		return gosnmp.MD5
	case "SHA", "SHA1":
		return gosnmp.SHA
	case "SHA224":
		return gosnmp.SHA224
	case "SHA256":
		return gosnmp.SHA256
	case "SHA384":
		return gosnmp.SHA384
	case "SHA512":
		return gosnmp.SHA512
	default:
		return gosnmp.SHA
	}
}

func privProto(s string) gosnmp.SnmpV3PrivProtocol {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "DES":
		return gosnmp.DES
	case "AES", "AES128":
		return gosnmp.AES
	case "AES192":
		return gosnmp.AES192
	case "AES256":
		return gosnmp.AES256
	default:
		return gosnmp.AES
	}
}
