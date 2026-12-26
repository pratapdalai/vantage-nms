package snmpx

import (
	"context"
	"net/netip"
	"strconv"
	"strings"
)

// SystemInfo is the system group plus ENTITY-MIB chassis identity.
type SystemInfo struct {
	Descr       string
	ObjectID    string
	Name        string
	Location    string
	Contact     string
	UptimeSecs  float64
	Model       string
	Serial      string
	SoftwareRev string
}

// CollectSystem reads the system group. This is the first thing discovery does, and
// its success is what proves a device is SNMP-reachable with the given credential.
func CollectSystem(ctx context.Context, c *Client) (SystemInfo, error) {
	var si SystemInfo
	vals, err := c.Get(ctx,
		OIDSysDescr, OIDSysObjectID, OIDSysName, OIDSysLocation, OIDSysContact, OIDSysUpTime)
	if err != nil {
		return si, err
	}
	si.Descr = vals[OIDSysDescr].String()
	si.ObjectID = vals[OIDSysObjectID].OID()
	si.Name = vals[OIDSysName].String()
	si.Location = vals[OIDSysLocation].String()
	si.Contact = vals[OIDSysContact].String()
	if secs, ok := vals[OIDSysUpTime].Ticks(); ok {
		si.UptimeSecs = secs
	}
	return si, nil
}

// CollectChassis reads model and serial from ENTITY-MIB, preferring the row whose
// entPhysicalClass is chassis(3). Many platforms expose dozens of entities (fans,
// sensors, transceivers); picking the chassis avoids reporting a fan's serial as the
// device serial.
func CollectChassis(ctx context.Context, c *Client) (model, serial, swRev string) {
	classes, err := c.WalkColumn(ctx, OIDEntPhysicalClass)
	if err != nil {
		return "", "", ""
	}
	models, _ := c.WalkColumn(ctx, OIDEntPhysicalModelName)
	serials, _ := c.WalkColumn(ctx, OIDEntPhysicalSerialNum)
	revs, _ := c.WalkColumn(ctx, OIDEntPhysicalSoftwareRev)
	descrs, _ := c.WalkColumn(ctx, OIDEntPhysicalDescr)

	// Lowest index wins among chassis rows: on a stack that is the master unit.
	best := ""
	for idx, v := range classes {
		if n, ok := v.Int(); !ok || n != EntPhysicalClassChassis {
			continue
		}
		if best == "" || indexLess(idx, best) {
			best = idx
		}
	}
	if best == "" {
		return "", "", ""
	}

	model = strings.TrimSpace(models[best].String())
	if model == "" {
		model = strings.TrimSpace(descrs[best].String())
	}
	serial = strings.TrimSpace(serials[best].String())
	swRev = strings.TrimSpace(revs[best].String())
	return model, serial, swRev
}

// IfRow is one interface as reported by IF-MIB.
type IfRow struct {
	IfIndex     int
	Name        string
	Descr       string
	Alias       string
	IfType      int
	MTU         int
	SpeedBps    uint64
	PhysAddr    string
	AdminStatus int
	OperStatus  int

	// Counters. HC* are the 64-bit variants and are preferred when present.
	InOctets    uint64
	OutOctets   uint64
	HasHC       bool
	InErrors    uint64
	OutErrors   uint64
	InDiscards  uint64
	OutDiscards uint64
}

// CollectInterfaces reads the interface table.
//
// It walks ifTable and ifXTable together and merges them, because neither alone is
// sufficient: ifXTable has the usable names, aliases and 64-bit counters, but is
// absent on older agents; ifTable is universal but its 32-bit counters wrap too fast
// to be trusted on high-speed ports.
func CollectInterfaces(ctx context.Context, c *Client) ([]IfRow, error) {
	table, err := c.WalkColumns(ctx,
		OIDIfIndex, OIDIfDescr, OIDIfType, OIDIfMtu, OIDIfSpeed, OIDIfPhysAddress,
		OIDIfAdminStatus, OIDIfOperStatus,
		OIDIfInOctets, OIDIfOutOctets, OIDIfInErrors, OIDIfOutErrors,
		OIDIfInDiscards, OIDIfOutDiscards,
		OIDIfName, OIDIfAlias, OIDIfHighSpeed, OIDIfHCInOctets, OIDIfHCOutOctets,
	)
	if err != nil {
		return nil, err
	}

	rows := make([]IfRow, 0, len(table))
	for idx, cols := range table {
		ifIndex, ok := IndexInt(idx)
		if !ok {
			continue
		}
		r := IfRow{IfIndex: ifIndex}

		r.Descr = cols[OIDIfDescr].String()
		r.Name = cols[OIDIfName].String()
		if r.Name == "" {
			r.Name = r.Descr
		}
		r.Alias = cols[OIDIfAlias].String()
		r.IfType = int(cols[OIDIfType].IntOr(0))
		r.MTU = int(cols[OIDIfMtu].IntOr(0))
		r.PhysAddr = cols[OIDIfPhysAddress].MAC()
		r.AdminStatus = int(cols[OIDIfAdminStatus].IntOr(0))
		r.OperStatus = int(cols[OIDIfOperStatus].IntOr(0))

		// ifHighSpeed is in Mbps and is the only correct source above 4 Gbps, where
		// ifSpeed saturates at 4294967295.
		if hs, ok := cols[OIDIfHighSpeed].Uint(); ok && hs > 0 {
			r.SpeedBps = hs * 1_000_000
		} else if sp, ok := cols[OIDIfSpeed].Uint(); ok {
			r.SpeedBps = sp
		}

		if in, ok := cols[OIDIfHCInOctets].Uint(); ok {
			r.InOctets, r.HasHC = in, true
		} else if in, ok := cols[OIDIfInOctets].Uint(); ok {
			r.InOctets = in
		}
		if out, ok := cols[OIDIfHCOutOctets].Uint(); ok {
			r.OutOctets, r.HasHC = out, true
		} else if out, ok := cols[OIDIfOutOctets].Uint(); ok {
			r.OutOctets = out
		}

		r.InErrors, _ = cols[OIDIfInErrors].Uint()
		r.OutErrors, _ = cols[OIDIfOutErrors].Uint()
		r.InDiscards, _ = cols[OIDIfInDiscards].Uint()
		r.OutDiscards, _ = cols[OIDIfOutDiscards].Uint()

		rows = append(rows, r)
	}
	return rows, nil
}

// CollectAddresses reads ipAddrTable and returns prefixes grouped by ifIndex.
func CollectAddresses(ctx context.Context, c *Client) (map[int][]netip.Prefix, error) {
	ifIdx, err := c.WalkColumn(ctx, OIDIPAdEntIfIndex)
	if err != nil {
		return nil, err
	}
	masks, _ := c.WalkColumn(ctx, OIDIPAdEntNetMask)

	out := map[int][]netip.Prefix{}
	for idx, v := range ifIdx {
		// The table index is the IPv4 address itself.
		addr, err := netip.ParseAddr(idx)
		if err != nil {
			continue
		}
		n, ok := v.Int()
		if !ok {
			continue
		}
		bits := 32
		if m, ok := masks[idx]; ok {
			if pl, ok := m.MaskToPrefixLen(); ok {
				bits = pl
			}
		}
		p := netip.PrefixFrom(addr, bits)
		if p.IsValid() {
			out[int(n)] = append(out[int(n)], p)
		}
	}
	return out, nil
}

// NeighborRow is one adjacency sighting.
type NeighborRow struct {
	LocalIfIndex int
	LocalPortID  string
	ChassisID    string
	SysName      string
	PortID       string
	PortDescr    string
	Platform     string
	MgmtAddr     string
}

// CollectLLDP reads the LLDP remote systems table.
//
// The table index is timeMark.localPortNum.remIndex, so the local port is the second
// component. On most platforms localPortNum equals ifIndex; where it does not, the
// caller resolves the port by name using LocalPortID.
func CollectLLDP(ctx context.Context, c *Client) ([]NeighborRow, error) {
	table, err := c.WalkColumns(ctx,
		OIDLLDPRemChassisID, OIDLLDPRemPortID, OIDLLDPRemPortDesc, OIDLLDPRemSysName)
	if err != nil {
		return nil, err
	}
	locPorts, _ := c.WalkColumn(ctx, OIDLLDPLocPortID)
	mgmt := collectLLDPMgmtAddrs(ctx, c)

	var out []NeighborRow
	for idx, cols := range table {
		parts := IndexParts(idx)
		if len(parts) < 3 {
			continue
		}
		localPort, err := strconv.Atoi(parts[1])
		if err != nil {
			continue
		}
		r := NeighborRow{
			LocalIfIndex: localPort,
			ChassisID:    cols[OIDLLDPRemChassisID].MAC(),
			SysName:      cols[OIDLLDPRemSysName].String(),
			PortID:       cols[OIDLLDPRemPortID].String(),
			PortDescr:    cols[OIDLLDPRemPortDesc].String(),
			// The advertised management address is the strongest way to tie a
			// neighbour to a device already in inventory, because it is the same key
			// the device is held under. Without it an LLDP-only estate — which is
			// most modern fabrics — falls back to matching a chassis MAC against the
			// interface MAC table, or worse to matching on hostname.
			MgmtAddr: mgmt[strings.Join(parts[:3], ".")],
		}
		// A chassis ID that is not a MAC comes back as plain text.
		if r.ChassisID == "" {
			r.ChassisID = cols[OIDLLDPRemChassisID].String()
		}
		if lp, ok := locPorts[parts[1]]; ok {
			r.LocalPortID = lp.String()
		}
		out = append(out, r)
	}
	return out, nil
}

// collectLLDPMgmtAddrs reads lldpRemManAddrTable and returns the IPv4 management
// address per remote entry, keyed by timeMark.localPortNum.remIndex.
//
// The address is in the INDEX, not in a column: the table is indexed by
// lldpRemTimeMark, lldpRemLocalPortNum, lldpRemIndex, lldpRemManAddrSubtype and
// lldpRemManAddr, where the last is a length-prefixed octet string. So the suffix
// reads timeMark.port.remIndex.subtype.length.address-bytes, and any column of the
// table will do to enumerate it — the value itself is not what is wanted.
//
// Failure is silent and returns an empty map: plenty of devices run LLDP without
// advertising a management address at all, and that is not an error.
func collectLLDPMgmtAddrs(ctx context.Context, c *Client) map[string]string {
	rows, err := c.WalkColumn(ctx, OIDLLDPRemManAddrIfID)
	if err != nil || len(rows) == 0 {
		return map[string]string{}
	}

	out := make(map[string]string, len(rows))
	for idx := range rows {
		parts := IndexParts(idx)
		// 3 index components + subtype + length + at least one address byte.
		if len(parts) < 6 {
			continue
		}
		// AddressFamilyNumbers: 1 is IPv4, 2 is IPv6. Only IPv4 is resolved here,
		// since the inventory is keyed on an IPv4 management address.
		if parts[3] != "1" {
			continue
		}
		length, err := strconv.Atoi(parts[4])
		if err != nil || length != 4 || len(parts) < 9 {
			continue
		}
		addr := strings.Join(parts[5:9], ".")
		if ip, err := netip.ParseAddr(addr); err != nil || !ip.Is4() {
			continue
		}
		key := strings.Join(parts[:3], ".")
		// First one wins: a device advertising several addresses for one neighbour
		// gives no basis for preferring a later one.
		if _, seen := out[key]; !seen {
			out[key] = addr
		}
	}
	return out
}

// CollectCDP reads the Cisco CDP cache. Index is ifIndex.deviceIndex, so unlike LLDP
// the local interface is directly usable.
func CollectCDP(ctx context.Context, c *Client) ([]NeighborRow, error) {
	table, err := c.WalkColumns(ctx,
		OIDCDPCacheDeviceID, OIDCDPCacheDevicePort, OIDCDPCachePlatform, OIDCDPCacheAddress)
	if err != nil {
		return nil, err
	}

	var out []NeighborRow
	for idx, cols := range table {
		parts := IndexParts(idx)
		if len(parts) < 1 {
			continue
		}
		ifIndex, err := strconv.Atoi(parts[0])
		if err != nil {
			continue
		}
		r := NeighborRow{
			LocalIfIndex: ifIndex,
			SysName:      cols[OIDCDPCacheDeviceID].String(),
			PortID:       cols[OIDCDPCacheDevicePort].String(),
			Platform:     cols[OIDCDPCachePlatform].String(),
		}
		if ip, ok := cols[OIDCDPCacheAddress].IP(); ok {
			r.MgmtAddr = ip.String()
		}
		out = append(out, r)
	}
	return out, nil
}

// RouteRow is one forwarding-table entry.
type RouteRow struct {
	Prefix   netip.Prefix
	NextHop  netip.Addr
	IfIndex  int
	Protocol string
	Metric   int
}

// CollectRoutes reads ipCidrRouteTable.
//
// The index encodes dest(4) . mask(4) . tos(1) . nexthop(4), which is where the
// prefix and next hop actually come from — the columns only carry the interface,
// protocol and metric.
func CollectRoutes(ctx context.Context, c *Client, limit int) ([]RouteRow, error) {
	table, err := c.WalkColumns(ctx,
		OIDIPCidrRouteIfIndex, OIDIPCidrRouteProto, OIDIPCidrRouteMetric1)
	if err != nil {
		return nil, err
	}

	var out []RouteRow
	for idx, cols := range table {
		parts := IndexParts(idx)
		if len(parts) != 13 {
			continue
		}
		dest, ok1 := addrFromParts(parts[0:4])
		mask, ok2 := addrFromParts(parts[4:8])
		nh, ok3 := addrFromParts(parts[9:13])
		if !ok1 || !ok2 {
			continue
		}
		bits, ok := maskBits(mask)
		if !ok {
			continue
		}
		p := netip.PrefixFrom(dest, bits)
		if !p.IsValid() {
			continue
		}
		r := RouteRow{
			Prefix:   p.Masked(),
			IfIndex:  int(cols[OIDIPCidrRouteIfIndex].IntOr(0)),
			Protocol: routeProtoName(cols[OIDIPCidrRouteProto].IntOr(0)),
			Metric:   int(cols[OIDIPCidrRouteMetric1].IntOr(0)),
		}
		if ok3 {
			r.NextHop = nh
		}
		out = append(out, r)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func addrFromParts(parts []string) (netip.Addr, bool) {
	if len(parts) != 4 {
		return netip.Addr{}, false
	}
	var b [4]byte
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return netip.Addr{}, false
		}
		b[i] = byte(n)
	}
	return netip.AddrFrom4(b), true
}

func maskBits(mask netip.Addr) (int, bool) {
	if !mask.Is4() {
		return 0, false
	}
	b := mask.As4()
	ones := 0
	for _, octet := range b {
		for i := 7; i >= 0; i-- {
			if octet&(1<<uint(i)) == 0 {
				return ones, true
			}
			ones++
		}
	}
	return ones, true
}

// routeProtoName maps IANA ipRouteProto values to names an engineer recognises.
// routeProtoName maps ipCidrRouteProto to the name an operator would use.
//
// The values are IANAipRouteProtocol (RFC 2096), NOT the older ipRouteProto
// enumeration from RFC 1213 — the two disagree from value 9 onwards, and getting
// them confused labels every OSPF route as BGP and every BGP route as IDPR. Since
// the protocol is shown on every hop of a path trace, that is a wrong answer in the
// place the product is meant to be authoritative.
//
//	other(1)      local(2)       netmgmt(3)     icmp(4)
//	egp(5)        ggp(6)         hello(7)       rip(8)
//	is-is(9)      es-is(10)      ciscoIgrp(11)  bbnSpfIgp(12)
//	ospf(13)      bgp(14)        idpr(15)       ciscoEigrp(16)
//	dvmrp(17)
func routeProtoName(n int64) string {
	switch n {
	case 1:
		return "other"
	case 2:
		return "local"
	case 3:
		// netmgmt means "put there by management" — a static route, as every
		// operator and every other NMS calls it.
		return "static"
	case 4:
		return "icmp"
	case 5:
		return "egp"
	case 6:
		return "ggp"
	case 7:
		return "hello"
	case 8:
		return "rip"
	case 9:
		return "isis"
	case 10:
		return "es-is"
	case 11:
		return "igrp"
	case 12:
		return "bbn-spf-igp"
	case 13:
		return "ospf"
	case 14:
		return "bgp"
	case 15:
		return "idpr"
	case 16:
		return "eigrp"
	case 17:
		return "dvmrp"
	default:
		return "other"
	}
}

// indexLess compares two dotted index suffixes numerically component by component.
func indexLess(a, b string) bool {
	ap, bp := IndexParts(a), IndexParts(b)
	for i := 0; i < len(ap) && i < len(bp); i++ {
		an, aerr := strconv.Atoi(ap[i])
		bn, berr := strconv.Atoi(bp[i])
		if aerr != nil || berr != nil {
			if ap[i] != bp[i] {
				return ap[i] < bp[i]
			}
			continue
		}
		if an != bn {
			return an < bn
		}
	}
	return len(ap) < len(bp)
}
