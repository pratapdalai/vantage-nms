package main

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/gosnmp/gosnmp"
)

// sendNotification sends one SNMP trap, so the receiver can be exercised for real
// rather than by unit test alone.
//
// It deliberately supports a v1 trap as well as v2c. The two are different protocols
// wearing the same name -- v1 carries an enterprise OID, a generic number and a
// specific number where v2c carries snmpTrapOID -- and the receiver translates the
// former into the latter per RFC 3584. A test that only ever sends v2c leaves that
// translation unexercised, and the translation is the part most likely to be wrong.
func sendNotification(target, kind, community, source string, ifIndex, count int) error {
	host, portS, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("target %q must be host:port: %w", target, err)
	}
	port, err := strconv.ParseUint(portS, 10, 16)
	if err != nil {
		return fmt.Errorf("bad port in %q: %w", target, err)
	}

	g := &gosnmp.GoSNMP{
		Target:    host,
		Port:      uint16(port),
		Community: community,
		Version:   gosnmp.Version2c,
		Timeout:   3 * time.Second,
		Retries:   0,
	}
	if strings.HasPrefix(kind, "v1-") {
		g.Version = gosnmp.Version1
	}
	if source != "" {
		// Binding a source address is how the harness makes a trap appear to come
		// from a specific simulated device, which is what source resolution is
		// matched on.
		g.LocalAddr = source + ":0"
	}

	if err := g.Connect(); err != nil {
		return fmt.Errorf("connect %s: %w", target, err)
	}
	defer g.Conn.Close()

	trap, err := buildTrap(kind, ifIndex)
	if err != nil {
		return err
	}

	for i := 0; i < count; i++ {
		if _, err := g.SendTrap(trap); err != nil {
			return fmt.Errorf("send %s (%d of %d): %w", kind, i+1, count, err)
		}
	}
	return nil
}

// Standard OIDs. The first two varbinds of a v2c trap are mandatory and in this order
// (RFC 3416 §4.2.6); a receiver that does not find them has not been sent a trap.
const (
	oidSysUpTime   = "1.3.6.1.2.1.1.3.0"
	oidSnmpTrapOID = "1.3.6.1.6.3.1.1.4.1.0"
	oidIfIndex     = "1.3.6.1.2.1.2.2.1.1"
	oidIfAdmin     = "1.3.6.1.2.1.2.2.1.7"
	oidIfOper      = "1.3.6.1.2.1.2.2.1.8"
	oidIfDescr     = "1.3.6.1.2.1.2.2.1.2"
)

func buildTrap(kind string, ifIndex int) (gosnmp.SnmpTrap, error) {
	uptime := gosnmp.SnmpPDU{
		Name: oidSysUpTime, Type: gosnmp.TimeTicks, Value: uint32(123456),
	}
	idx := strconv.Itoa(ifIndex)

	linkVarbinds := func(oper int) []gosnmp.SnmpPDU {
		return []gosnmp.SnmpPDU{
			{Name: oidIfIndex + "." + idx, Type: gosnmp.Integer, Value: ifIndex},
			{Name: oidIfAdmin + "." + idx, Type: gosnmp.Integer, Value: 1},
			{Name: oidIfOper + "." + idx, Type: gosnmp.Integer, Value: oper},
			{Name: oidIfDescr + "." + idx, Type: gosnmp.OctetString,
				Value: "GigabitEthernet0/" + idx},
		}
	}

	trapOID := func(oid string) gosnmp.SnmpPDU {
		return gosnmp.SnmpPDU{Name: oidSnmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: oid}
	}

	switch kind {
	case "link-down":
		return gosnmp.SnmpTrap{Variables: append(
			[]gosnmp.SnmpPDU{uptime, trapOID("1.3.6.1.6.3.1.1.5.3")},
			linkVarbinds(2)...)}, nil

	case "link-up":
		return gosnmp.SnmpTrap{Variables: append(
			[]gosnmp.SnmpPDU{uptime, trapOID("1.3.6.1.6.3.1.1.5.4")},
			linkVarbinds(1)...)}, nil

	case "cold-start":
		return gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{
			uptime, trapOID("1.3.6.1.6.3.1.1.5.1"),
		}}, nil

	case "auth-failure":
		return gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{
			uptime, trapOID("1.3.6.1.6.3.1.1.5.5"),
		}}, nil

	case "bgp-down":
		return gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{
			uptime, trapOID("1.3.6.1.2.1.15.7.2"),
			{Name: "1.3.6.1.2.1.15.3.1.14.192.0.2.1", Type: gosnmp.OctetString, Value: "\x00\x00"},
			{Name: "1.3.6.1.2.1.15.3.1.2.192.0.2.1", Type: gosnmp.Integer, Value: 2},
		}}, nil

	case "enterprise":
		// An OID this build has no name for. The receiver must keep it numeric
		// rather than inventing a label, which is the behaviour worth testing.
		return gosnmp.SnmpTrap{Variables: []gosnmp.SnmpPDU{
			uptime, trapOID("1.3.6.1.4.1.99999.1.2.3"),
			{Name: "1.3.6.1.4.1.99999.2.1", Type: gosnmp.OctetString, Value: "vendor detail"},
		}}, nil

	case "v1-link-down":
		// Generic trap 2 is linkDown. The receiver should translate this to
		// 1.3.6.1.6.3.1.1.5.3 -- generic+1 -- and report it identically to the v2c
		// form above.
		return gosnmp.SnmpTrap{
			Enterprise:   "1.3.6.1.4.1.9",
			AgentAddress: "127.0.0.2",
			GenericTrap:  2,
			SpecificTrap: 0,
			Timestamp:    123456,
			Variables:    linkVarbinds(2),
		}, nil

	case "v1-enterprise":
		// Generic trap 6 is enterpriseSpecific: the OID becomes the enterprise, a
		// zero, then the specific number.
		return gosnmp.SnmpTrap{
			Enterprise:   "1.3.6.1.4.1.9",
			AgentAddress: "127.0.0.2",
			GenericTrap:  6,
			SpecificTrap: 42,
			Timestamp:    123456,
		}, nil
	}

	return gosnmp.SnmpTrap{}, fmt.Errorf("unknown trap kind %q", kind)
}
