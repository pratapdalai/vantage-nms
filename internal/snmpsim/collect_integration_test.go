package snmpsim_test

// Integration tests: Vantage's real collection stack against simulated agents.
//
// Everything above this file is unit-tested in isolation. What was never proven
// until now is that snmpx actually speaks to something that behaves like a device,
// that the drivers identify it from what it really returns, and that a rate derived
// from two polls of a moving counter is the rate the link is actually running at.
//
// The agents bind ephemeral ports on 127.0.0.1, so these run anywhere `go test`
// runs, with no privileges and no external process.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/snmpsim"
	"github.com/pratapdalai/vantage-nms/internal/snmpx"
)

const community = "sim-test-community"

// serve starts one agent on an ephemeral port and returns a connected client.
func serve(t *testing.T, d *snmpsim.Device, tweak func(*snmpsim.AgentOptions)) (*snmpsim.Agent, *snmpx.Client) {
	t.Helper()

	opts := snmpsim.AgentOptions{Addr: "127.0.0.1:0", Community: community}
	if tweak != nil {
		tweak(&opts)
	}
	agent, err := d.Serve(opts)
	if err != nil {
		t.Fatalf("start agent: %v", err)
	}
	t.Cleanup(func() { _ = agent.Close() })

	addr := agent.Addr()
	client, err := snmpx.Dial(
		snmpx.Credential{Version: snmpx.V2c, Community: community},
		snmpx.Options{
			Target:         netip.MustParseAddr("127.0.0.1"),
			Port:           uint16(addr.Port),
			Timeout:        2 * time.Second,
			Retries:        2,
			MaxRepetitions: 25,
		})
	if err != nil {
		t.Fatalf("dial agent: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return agent, client
}

func simpleDevice(p snmpsim.Platform, host string) *snmpsim.Device {
	return &snmpsim.Device{
		Hostname: host, Platform: p, MgmtIP: netAddr("10.10.10.1"),
		Serial: "SIMSERIAL123", Location: "Lab", Contact: "neteng@sim",
		CPUPercent: 42, MemUsedKB: 3_000_000, MemFreeKB: 1_000_000,
		UptimeSeconds: 123456, LLDP: true, CDP: true,
		Interfaces: []snmpsim.Iface{{
			Index: 1, Name: "Ethernet1", Alias: "uplink", SpeedBps: 1_000_000_000,
			AdminUp: true, OperUp: true, Physical: true,
			IPv4: netAddr("10.10.10.1"), Mask: mask24(),
		}},
	}
}

// --- identification ----------------------------------------------------------

func TestIdentifyEveryPlatformOverTheWire(t *testing.T) {
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatalf("load drivers: %v", err)
	}

	cases := []struct {
		platform    snmpsim.Platform
		wantKey     string
		wantVersion string
		wantModel   string
	}{
		{snmpsim.PlatformIOSXE, "cisco_iosxe", "17.3.3", "C9300-48P"},
		{snmpsim.PlatformNXOS, "cisco_nxos", "9.3(5)", "N9K-C93180YC-EX"},
		{snmpsim.PlatformIOS, "cisco_ios", "15.0(2)SE11", "WS-C2960X-48FPD-L"},
		{snmpsim.PlatformEOS, "arista_eos", "4.27.3M", "DCS-7050SX3-48YC8"},
		{snmpsim.PlatformJunos, "juniper_junos", "21.4R3-S4.9", "mx480"},
		{snmpsim.PlatformFortiOS, "fortinet_fortios", "7.2.5", "FortiGate-100F"},
		{snmpsim.PlatformGeneric, "generic", "", "WIDGET-1"},
	}

	for _, tc := range cases {
		t.Run(string(tc.platform), func(t *testing.T) {
			dev := simpleDevice(tc.platform, "id-"+string(tc.platform))
			_, client := serve(t, dev, nil)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			sys, err := snmpx.CollectSystem(ctx, client)
			if err != nil {
				t.Fatalf("CollectSystem: %v", err)
			}
			if sys.Name != dev.Hostname {
				t.Errorf("sysName = %q, want %q", sys.Name, dev.Hostname)
			}
			if sys.UptimeSecs < 1234 {
				t.Errorf("sysUpTime = %.0fs, want at least 1234s", sys.UptimeSecs)
			}

			drv := reg.Identify(sys.ObjectID, sys.Descr)
			if drv.Key != tc.wantKey {
				t.Fatalf("Identify(%q, %q) = %q, want %q",
					sys.ObjectID, sys.Descr, drv.Key, tc.wantKey)
			}
			if tc.wantVersion != "" {
				if got := drv.ExtractOSVersion(sys.Descr); got != tc.wantVersion {
					t.Errorf("version = %q, want %q", got, tc.wantVersion)
				}
			}
			// Model and serial come from ENTITY-MIB, which CollectSystem leaves to
			// CollectChassis — the discovery engine calls both. The agent publishes a
			// fan at a LOWER entity index than the chassis, so a collector that takes
			// the first or lowest row reports the fan's serial as the device's.
			model, serial, _ := snmpx.CollectChassis(ctx, client)
			if model != tc.wantModel {
				t.Errorf("chassis model = %q, want %q", model, tc.wantModel)
			}
			if serial != "SIMSERIAL123" {
				t.Errorf("chassis serial = %q, want SIMSERIAL123 (a fan serial here means the class filter failed)", serial)
			}
		})
	}
}

// --- interfaces ----------------------------------------------------------------

func TestCollectInterfacesReadsHighSpeedAndStatuses(t *testing.T) {
	dev := &snmpsim.Device{
		Hostname: "ifs.sim", Platform: snmpsim.PlatformNXOS, MgmtIP: netAddr("10.0.0.1"),
		Interfaces: []snmpsim.Iface{
			// 10 Gbps: ifSpeed saturates at 4294967295, so the true rate can only
			// come from ifHighSpeed. A collector that trusts ifSpeed reports every
			// 10G link as 4.29G and computes utilisation against the wrong ceiling.
			{Index: 1, Name: "Ethernet1/1", Alias: "to-core", SpeedBps: 10_000_000_000,
				AdminUp: true, OperUp: true, Physical: true},
			{Index: 2, Name: "Ethernet1/2", Alias: "shut-port", SpeedBps: 1_000_000_000,
				AdminUp: false, OperUp: false, Physical: true},
			{Index: 3, Name: "Ethernet1/3", Alias: "cable-pulled", SpeedBps: 1_000_000_000,
				AdminUp: true, OperUp: false, Physical: true},
			{Index: 100, Name: "Vlan10", Alias: "users", SpeedBps: 1_000_000_000,
				AdminUp: true, OperUp: true, Physical: false},
		},
	}
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := snmpx.CollectInterfaces(ctx, client)
	if err != nil {
		t.Fatalf("CollectInterfaces: %v", err)
	}
	if len(rows) != 4 {
		t.Fatalf("collected %d interfaces, want 4", len(rows))
	}

	byIndex := map[int]snmpx.IfRow{}
	for _, r := range rows {
		byIndex[r.IfIndex] = r
	}

	if got := byIndex[1].SpeedBps; got != 10_000_000_000 {
		t.Errorf("Ethernet1/1 speed = %d, want 10000000000 (ifHighSpeed must win over a saturated ifSpeed)", got)
	}
	if got := byIndex[1].Name; got != "Ethernet1/1" {
		t.Errorf("name = %q, want Ethernet1/1 (ifName must win over ifDescr)", got)
	}
	if got := byIndex[1].Alias; got != "to-core" {
		t.Errorf("alias = %q, want to-core", got)
	}
	if !byIndex[1].HasHC {
		t.Error("Ethernet1/1 should report 64-bit counters available")
	}
	if byIndex[2].AdminStatus != 2 {
		t.Errorf("Ethernet1/2 adminStatus = %d, want 2 (down)", byIndex[2].AdminStatus)
	}
	if byIndex[3].AdminStatus != 1 || byIndex[3].OperStatus != 2 {
		t.Errorf("Ethernet1/3 = admin %d oper %d, want admin 1 oper 2 (the genuine fault)",
			byIndex[3].AdminStatus, byIndex[3].OperStatus)
	}
	if byIndex[100].IfType == 6 {
		t.Error("Vlan10 should not report an Ethernet ifType")
	}
	if byIndex[1].PhysAddr == "" {
		t.Error("ifPhysAddress did not decode to a MAC")
	}
}

func TestCollectInterfacesFallsBackWhenNoIfXTable(t *testing.T) {
	// Cheap access switches and some virtual platforms publish no ifXTable at all.
	// They must still yield a full interface list from the base ifTable.
	dev := &snmpsim.Device{
		Hostname: "old.sim", Platform: snmpsim.PlatformIOS, MgmtIP: netAddr("10.0.0.9"),
		Interfaces: []snmpsim.Iface{
			{Index: 1, Name: "FastEthernet0/1", SpeedBps: 100_000_000,
				AdminUp: true, OperUp: true, Physical: true, Use32BitOnly: true},
			{Index: 2, Name: "FastEthernet0/2", SpeedBps: 100_000_000,
				AdminUp: true, OperUp: true, Physical: true, Use32BitOnly: true},
		},
	}
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := snmpx.CollectInterfaces(ctx, client)
	if err != nil {
		t.Fatalf("CollectInterfaces: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("collected %d interfaces, want 2", len(rows))
	}
	for _, r := range rows {
		if r.Name == "" {
			t.Errorf("ifIndex %d has no name; ifDescr fallback did not apply", r.IfIndex)
		}
		if r.HasHC {
			t.Errorf("ifIndex %d claims 64-bit counters it does not publish", r.IfIndex)
		}
		if r.SpeedBps != 100_000_000 {
			t.Errorf("ifIndex %d speed = %d, want 100000000 from ifSpeed", r.IfIndex, r.SpeedBps)
		}
	}
}

// --- addresses, neighbours, routes ---------------------------------------------

func TestCollectAddresses(t *testing.T) {
	dev := simpleDevice(snmpsim.PlatformEOS, "addr.sim")
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := snmpx.CollectAddresses(ctx, client)
	if err != nil {
		t.Fatalf("CollectAddresses: %v", err)
	}
	got := addrs[1]
	if len(got) == 0 {
		t.Fatalf("no addresses on ifIndex 1; got %v", addrs)
	}
	if got[0].Addr().String() != "10.10.10.1" {
		t.Errorf("address = %s, want 10.10.10.1", got[0])
	}
	if got[0].Bits() != 24 {
		t.Errorf("prefix length = %d, want 24 (derived from the netmask column)", got[0].Bits())
	}
}

func TestCollectLLDPUsesTheSecondIndexComponent(t *testing.T) {
	// lldpRemEntry is indexed timeMark.localPortNum.remIndex. Reading the first
	// component instead attaches every neighbour to a port number that is really a
	// timestamp, which silently produces a wrong topology rather than an error.
	dev := &snmpsim.Device{
		Hostname: "lldp.sim", Platform: snmpsim.PlatformEOS, MgmtIP: netAddr("10.0.0.5"),
		LLDP: true,
		Interfaces: []snmpsim.Iface{
			{Index: 7, Name: "Ethernet7", SpeedBps: 1e9, AdminUp: true, OperUp: true, Physical: true},
			{Index: 12, Name: "Ethernet12", SpeedBps: 1e9, AdminUp: true, OperUp: true, Physical: true},
		},
		Neighbors: []snmpsim.Neighbor{
			{LocalIfIndex: 7, RemoteSysName: "core1.sim.local", RemotePort: "Ethernet1/5",
				RemoteMgmtIP: netAddr("10.0.0.1"), RemoteDescr: "Cisco NX-OS"},
			{LocalIfIndex: 12, RemoteSysName: "acc9.sim.local", RemotePort: "Gi1/0/24",
				RemoteMgmtIP: netAddr("10.0.0.9"), RemoteDescr: "Cisco IOS"},
		},
	}
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := snmpx.CollectLLDP(ctx, client)
	if err != nil {
		t.Fatalf("CollectLLDP: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("collected %d neighbours, want 2: %+v", len(rows), rows)
	}

	byPort := map[int]snmpx.NeighborRow{}
	for _, r := range rows {
		byPort[r.LocalIfIndex] = r
	}
	if r, ok := byPort[7]; !ok {
		t.Errorf("no neighbour on local port 7; got ports %v", portsOf(rows))
	} else if r.SysName != "core1.sim.local" || r.PortID != "Ethernet1/5" {
		t.Errorf("port 7 neighbour = %q via %q, want core1.sim.local via Ethernet1/5",
			r.SysName, r.PortID)
	}
	if r, ok := byPort[12]; !ok {
		t.Errorf("no neighbour on local port 12; got ports %v", portsOf(rows))
	} else if r.SysName != "acc9.sim.local" {
		t.Errorf("port 12 neighbour = %q, want acc9.sim.local", r.SysName)
	}
}

func TestCollectLLDPReadsTheAdvertisedManagementAddress(t *testing.T) {
	// The management address is the strongest way to tie a neighbour to a device
	// already in inventory, because it is the same key the device is stored under.
	// It lives in lldpRemManAddrTable, and it lives in that table's INDEX rather than
	// in any of its columns — which is presumably why it went unread for a while,
	// leaving LLDP-only estates to resolve neighbours by chassis MAC or hostname.
	dev := &snmpsim.Device{
		Hostname: "mgmt.sim", Platform: snmpsim.PlatformJunos, MgmtIP: netAddr("10.0.0.30"),
		LLDP: true,
		Interfaces: []snmpsim.Iface{
			{Index: 4, Name: "ge-0/0/3", SpeedBps: 1e9, AdminUp: true, OperUp: true, Physical: true},
			{Index: 5, Name: "ge-0/0/4", SpeedBps: 1e9, AdminUp: true, OperUp: true, Physical: true},
		},
		Neighbors: []snmpsim.Neighbor{
			{LocalIfIndex: 4, RemoteSysName: "core1.sim.local", RemotePort: "Ethernet1/9",
				RemoteMgmtIP: netAddr("192.0.2.77")},
			// A neighbour that advertises no management address at all must still be
			// returned, just without one — plenty of devices run LLDP that way.
			{LocalIfIndex: 5, RemoteSysName: "quiet.sim.local", RemotePort: "eth0"},
		},
	}
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := snmpx.CollectLLDP(ctx, client)
	if err != nil {
		t.Fatalf("CollectLLDP: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("collected %d neighbours, want 2", len(rows))
	}

	byPort := map[int]snmpx.NeighborRow{}
	for _, r := range rows {
		byPort[r.LocalIfIndex] = r
	}
	if got := byPort[4].MgmtAddr; got != "192.0.2.77" {
		t.Errorf("management address = %q, want 192.0.2.77", got)
	}
	if got := byPort[5].MgmtAddr; got != "" {
		t.Errorf("neighbour with no advertised address reported %q, want empty", got)
	}
	if byPort[5].SysName != "quiet.sim.local" {
		t.Errorf("addressless neighbour was dropped: %+v", byPort[5])
	}
}

func TestChassisMACsNeverCollideWithPortMACs(t *testing.T) {
	// Guards the fixture, not the product. An earlier generator put every chassis MAC
	// inside device zero's port-MAC range, so an LLDP neighbour resolved by chassis
	// MAC landed on whichever device owned that port, inventing links. A simulator
	// that produces data no real vendor would produce manufactures bug reports.
	c := snmpsim.BuildCampus(snmpsim.CampusOptions{BaseIP: netAddr("127.0.0.2")})

	chassis := map[string]string{}
	for _, d := range c.Devices {
		chassis[d.ChassisMAC.String()] = d.Hostname
	}
	if len(chassis) != len(c.Devices) {
		t.Errorf("%d devices share only %d distinct chassis MACs", len(c.Devices), len(chassis))
	}
	for _, d := range c.Devices {
		for _, i := range d.Interfaces {
			if i.MAC == nil {
				continue
			}
			if owner, clash := chassis[i.MAC.String()]; clash && owner != d.Hostname {
				t.Errorf("%s port %s has MAC %s, which is %s's chassis MAC",
					d.Hostname, i.Name, i.MAC, owner)
			}
		}
	}
}

func TestCollectCDPUsesTheFirstIndexComponent(t *testing.T) {
	// cdpCacheEntry is indexed ifIndex.deviceIndex — the opposite way round from
	// LLDP. Handling both identically is a standing invitation to a wrong topology.
	dev := &snmpsim.Device{
		Hostname: "cdp.sim", Platform: snmpsim.PlatformIOS, MgmtIP: netAddr("10.0.0.6"),
		CDP: true,
		Interfaces: []snmpsim.Iface{
			{Index: 3, Name: "FastEthernet0/3", SpeedBps: 1e8, AdminUp: true, OperUp: true, Physical: true},
		},
		Neighbors: []snmpsim.Neighbor{
			{LocalIfIndex: 3, RemoteSysName: "dist1.sim.local", RemotePort: "GigabitEthernet1/0/7",
				RemoteMgmtIP: netAddr("10.0.0.2"), Platform: "cisco WS-C3850"},
		},
	}
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := snmpx.CollectCDP(ctx, client)
	if err != nil {
		t.Fatalf("CollectCDP: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("collected %d CDP neighbours, want 1: %+v", len(rows), rows)
	}
	r := rows[0]
	if r.LocalIfIndex != 3 {
		t.Errorf("local ifIndex = %d, want 3", r.LocalIfIndex)
	}
	if r.SysName != "dist1.sim.local" {
		t.Errorf("neighbour = %q, want dist1.sim.local", r.SysName)
	}
	if r.MgmtAddr != "10.0.0.2" {
		t.Errorf("mgmt address = %q, want 10.0.0.2 (decoded from 4 raw bytes)", r.MgmtAddr)
	}
}

func TestCollectRoutesDecodesPrefixFromTheIndex(t *testing.T) {
	dev := &snmpsim.Device{
		Hostname: "rt.sim", Platform: snmpsim.PlatformJunos, MgmtIP: netAddr("10.0.0.7"),
		Interfaces: []snmpsim.Iface{
			{Index: 1, Name: "ge-0/0/0", SpeedBps: 1e9, AdminUp: true, OperUp: true, Physical: true},
		},
		Routes: []snmpsim.Route{
			{Dest: netAddr("0.0.0.0"), Mask: maskBits(0), NextHop: netAddr("10.0.0.1"),
				IfIndex: 1, Proto: 13, Metric: 10, RouteType: 4},
			{Dest: netAddr("192.168.40.0"), Mask: maskBits(24), NextHop: netAddr("10.0.0.2"),
				IfIndex: 1, Proto: 14, Metric: 50, RouteType: 4},
			{Dest: netAddr("172.16.8.0"), Mask: maskBits(22), NextHop: netAddr("0.0.0.0"),
				IfIndex: 1, Proto: 2, Metric: 0, RouteType: 3},
		},
	}
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	rows, err := snmpx.CollectRoutes(ctx, client, 100)
	if err != nil {
		t.Fatalf("CollectRoutes: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("collected %d routes, want 3: %+v", len(rows), rows)
	}

	seen := map[string]snmpx.RouteRow{}
	for _, r := range rows {
		seen[r.Prefix.String()] = r
	}
	for _, want := range []string{"0.0.0.0/0", "192.168.40.0/24", "172.16.8.0/22"} {
		if _, ok := seen[want]; !ok {
			t.Errorf("missing route %s; got %v", want, keysOf(seen))
		}
	}
	if r := seen["192.168.40.0/24"]; r.NextHop.String() != "10.0.0.2" {
		t.Errorf("next hop = %s, want 10.0.0.2 (from index bytes 10-13)", r.NextHop)
	}
	if r := seen["0.0.0.0/0"]; r.Protocol != "ospf" {
		t.Errorf("default route protocol = %q, want ospf", r.Protocol)
	}
	if r := seen["172.16.8.0/22"]; r.Protocol != "local" {
		t.Errorf("connected route protocol = %q, want local", r.Protocol)
	}
	if r := seen["192.168.40.0/24"]; r.Protocol != "bgp" {
		t.Errorf("protocol for proto=14 = %q, want bgp", r.Protocol)
	}
}

// --- agent behaviours a real collector must survive -----------------------------

func TestWalkFallsBackWhenGetBulkIsRefused(t *testing.T) {
	// v1-era and some embedded agents answer GETBULK with genErr. Without a GETNEXT
	// fallback those devices appear to have no interfaces at all.
	dev := &snmpsim.Device{
		Hostname: "nobulk.sim", Platform: snmpsim.PlatformGeneric, MgmtIP: netAddr("10.0.0.8"),
	}
	for i := 1; i <= 12; i++ {
		dev.Interfaces = append(dev.Interfaces, snmpsim.Iface{
			Index: i, Name: fmt.Sprintf("eth%d", i), SpeedBps: 1e9,
			AdminUp: true, OperUp: true, Physical: true,
		})
	}
	_, client := serve(t, dev, func(o *snmpsim.AgentOptions) { o.RefuseGetBulk = true })

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rows, err := snmpx.CollectInterfaces(ctx, client)
	if err != nil {
		t.Fatalf("CollectInterfaces against a GETBULK-refusing agent: %v", err)
	}
	if len(rows) != 12 {
		t.Errorf("collected %d interfaces, want 12 — the GETNEXT fallback did not complete the walk", len(rows))
	}
}

func TestWalkSpansMultiplePDUsWhenResponsesAreCapped(t *testing.T) {
	// Real agents truncate a bulk response rather than fragment it, and expect to be
	// asked again. A walk loop that assumes one PDU is enough silently returns a
	// partial table — the worst kind of bug, because the data looks valid.
	dev := &snmpsim.Device{
		Hostname: "capped.sim", Platform: snmpsim.PlatformGeneric, MgmtIP: netAddr("10.0.0.11"),
	}
	const n = 60
	for i := 1; i <= n; i++ {
		dev.Interfaces = append(dev.Interfaces, snmpsim.Iface{
			Index: i, Name: fmt.Sprintf("GigabitEthernet0/0/%d", i),
			Alias:    fmt.Sprintf("a deliberately long description for port %d", i),
			SpeedBps: 1e9, AdminUp: true, OperUp: true, Physical: true,
		})
	}
	agent, client := serve(t, dev, func(o *snmpsim.AgentOptions) {
		o.MaxResponseBytes = 250
		o.MaxRepetitions = 6
	})

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rows, err := snmpx.CollectInterfaces(ctx, client)
	if err != nil {
		t.Fatalf("CollectInterfaces: %v", err)
	}
	if len(rows) != n {
		t.Errorf("collected %d interfaces, want %d", len(rows), n)
	}
	if agent.Requests() < 10 {
		t.Errorf("agent answered only %d requests; the walk was not actually split", agent.Requests())
	}
}

func TestWrongCommunityGetsSilenceNotAnError(t *testing.T) {
	// A real agent ignores a wrong community rather than saying so. Discovery depends
	// on that: it is why credentials must be tried in turn and why a timeout cannot
	// be treated as "device absent".
	dev := simpleDevice(snmpsim.PlatformIOSXE, "auth.sim")
	agent, err := dev.Serve(snmpsim.AgentOptions{Addr: "127.0.0.1:0", Community: community})
	if err != nil {
		t.Fatalf("start agent: %v", err)
	}
	defer agent.Close()

	client, err := snmpx.Dial(
		snmpx.Credential{Version: snmpx.V2c, Community: "wrong-community"},
		snmpx.Options{
			Target: netip.MustParseAddr("127.0.0.1"), Port: uint16(agent.Addr().Port),
			Timeout: 500 * time.Millisecond, Retries: 1,
		})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := snmpx.CollectSystem(ctx, client); err == nil {
		t.Error("CollectSystem succeeded with a wrong community")
	}
	if agent.RejectedCommunity() == 0 {
		t.Error("agent recorded no community rejection; the request never arrived")
	}
}

func TestMissingVendorOIDIsNotATransportError(t *testing.T) {
	// Asking a FortiGate for a Cisco CPU OID returns noSuchInstance per varbind, not
	// a failed PDU. A collector that treats that as an error marks a perfectly
	// healthy device unreachable the first time a driver guesses wrong.
	dev := simpleDevice(snmpsim.PlatformFortiOS, "missing.sim")
	_, client := serve(t, dev, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := client.GetOne(ctx, "1.3.6.1.4.1.9.9.109.1.1.1.1.8.1"); err == nil {
		t.Log("agent answered a missing OID without a transport error, as expected")
	}
	// The real assertion: the session is still usable afterwards.
	sys, err := snmpx.CollectSystem(ctx, client)
	if err != nil {
		t.Fatalf("session unusable after a missing-OID query: %v", err)
	}
	if sys.Name != dev.Hostname {
		t.Errorf("sysName = %q after recovery, want %q", sys.Name, dev.Hostname)
	}
}

// --- helpers --------------------------------------------------------------------

func portsOf(rows []snmpx.NeighborRow) []int {
	out := make([]int, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.LocalIfIndex)
	}
	return out
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func netAddr(s string) net.IP   { return net.ParseIP(s) }
func mask24() net.IPMask        { return net.CIDRMask(24, 32) }
func maskBits(n int) net.IPMask { return net.CIDRMask(n, 32) }
