package snmpsim

import (
	"fmt"
	"net"
	"sort"
)

// Campus is a set of simulated devices wired to each other.
type Campus struct {
	Devices []*Device
	// Parent[i] is the index of the device through which device i reaches the
	// collector, or -1 for the root. It is recorded at build time so an injected
	// outage can take down everything genuinely behind a device, which is what makes
	// a suppression test against this estate mean anything.
	Parent []int
	agents []*Agent
}

// CampusOptions shapes the generated estate.
type CampusOptions struct {
	// BaseIP is the first management address. Each device takes the next one, so
	// 127.0.0.2 with ten devices uses 127.0.0.2 through 127.0.0.11.
	//
	// On both Windows and Linux the whole of 127.0.0.0/8 is loopback and binds
	// without privilege, which is what lets this run on the real SNMP port and
	// therefore exercise discovery completely unmodified.
	BaseIP net.IP
	// Port is the UDP port every device listens on. 161 keeps discovery honest.
	Port int
	// Community every device accepts.
	Community string
	// AccessPerDistribution is how many access switches hang off each distribution
	// switch.
	AccessPerDistribution int
	// Distributions is how many distribution switches hang off the core.
	Distributions int
}

// linkSpec records one cabling decision so both ends can advertise each other.
type linkSpec struct {
	aDev, bDev     int
	aIndex, bIndex int
	aName, bName   string
}

// BuildCampus generates a deliberately mixed-vendor estate.
//
// The mix is the point. A single-vendor simulation proves only that one driver
// works; the failures that matter in the field come from an estate where a Nexus
// core speaks LLDP, a Catalyst access layer speaks CDP, a Juniper edge speaks neither
// to the Cisco kit, and the collector has to reconcile all of it into one graph.
func BuildCampus(opts CampusOptions) *Campus {
	if opts.BaseIP == nil {
		opts.BaseIP = net.IPv4(127, 0, 0, 2)
	}
	if opts.Port == 0 {
		opts.Port = 161
	}
	if opts.Community == "" {
		opts.Community = "public"
	}
	if opts.Distributions == 0 {
		opts.Distributions = 2
	}
	if opts.AccessPerDistribution == 0 {
		opts.AccessPerDistribution = 3
	}

	c := &Campus{}
	ipAt := func(n int) net.IP {
		base := opts.BaseIP.To4()
		v := uint32(base[0])<<24 | uint32(base[1])<<16 | uint32(base[2])<<8 | uint32(base[3])
		v += uint32(n)
		return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
	}

	// Device 0: the core, a Nexus speaking LLDP first.
	core := &Device{
		Hostname: "core1.sim.local", Platform: PlatformNXOS,
		Serial: "FDO21120U8N", Location: "DC1 Row 4 Rack 2",
		Contact: "neteng@sim.local", CPUPercent: 23,
		MemUsedKB: 6_200_000, MemFreeKB: 10_100_000,
		UptimeSeconds: 8_640_000, LLDP: true, CDP: true,
	}
	c.Devices = append(c.Devices, core)

	// Distribution layer: IOS-XE Catalyst 9000s, CDP and LLDP both on.
	for i := 0; i < opts.Distributions; i++ {
		c.Devices = append(c.Devices, &Device{
			Hostname: fmt.Sprintf("dist%d.sim.local", i+1), Platform: PlatformIOSXE,
			Serial: fmt.Sprintf("FOC2309L%03d", i+1), Location: "Building A IDF",
			CPUPercent: uint64(31 + i*7), MemUsedKB: 2_800_000, MemFreeKB: 1_400_000,
			UptimeSeconds: 2_592_000, LLDP: true, CDP: true,
		})
	}

	// Access layer: alternating classic IOS and Arista EOS. The classic IOS switches
	// publish CDP only and omit the 64-bit counters, which is exactly the combination
	// that catches a collector assuming ifXTable is always there.
	for i := 0; i < opts.Distributions*opts.AccessPerDistribution; i++ {
		if i%2 == 0 {
			c.Devices = append(c.Devices, &Device{
				Hostname: fmt.Sprintf("acc%d.sim.local", i+1), Platform: PlatformIOS,
				Serial: fmt.Sprintf("FCW2142A%03d", i+1), Location: "Building A Floor 2",
				CPUPercent: uint64(12 + i), MemUsedKB: 94_000, MemFreeKB: 28_000,
				UptimeSeconds: 1_209_600, CDP: true,
			})
		} else {
			c.Devices = append(c.Devices, &Device{
				Hostname: fmt.Sprintf("acc%d.sim.local", i+1), Platform: PlatformEOS,
				Serial: fmt.Sprintf("JPE1942%04d", i+1), Location: "Building B Floor 1",
				CPUPercent: uint64(8 + i), MemUsedKB: 3_100_000, MemFreeKB: 4_900_000,
				UptimeSeconds: 604_800, LLDP: true,
			})
		}
	}

	// A Juniper WAN edge and a FortiGate, both hanging off the core. These two make
	// the estate genuinely multi-vendor and give path trace something to route over.
	edgeIdx := len(c.Devices)
	c.Devices = append(c.Devices, &Device{
		Hostname: "wan-edge1.sim.local", Platform: PlatformJunos,
		Serial: "JN123A4B5C6", Location: "DC1 Row 1 Rack 1",
		CPUPercent: 44, MemUsedKB: 7_900_000, MemFreeKB: 8_400_000,
		UptimeSeconds: 15_552_000, LLDP: true,
	})
	fwIdx := len(c.Devices)
	c.Devices = append(c.Devices, &Device{
		Hostname: "fw1.sim.local", Platform: PlatformFortiOS,
		Serial: "FG100FT920000001", Location: "DC1 Row 1 Rack 3",
		CPUPercent: 57, MemUsedKB: 5_600_000, MemFreeKB: 2_300_000,
		UptimeSeconds: 4_320_000, LLDP: true,
	})

	for i, d := range c.Devices {
		d.MgmtIP = ipAt(i)
		// The device index goes in the FOURTH byte, matching the interface MACs
		// assigned below, so a chassis MAC can never equal another device's port MAC.
		// It could in an earlier version, and the collector duly resolved an Arista's
		// LLDP neighbour to whichever device happened to own that port — a phantom
		// link, from a fixture that no real vendor would produce.
		d.ChassisMAC = net.HardwareAddr{0x00, 0x1c, 0x2d, byte(i), 0x00, 0x00}
	}

	c.Parent = make([]int, len(c.Devices))
	for i := range c.Parent {
		c.Parent[i] = -1
	}

	// --- cabling ---
	var links []linkSpec
	nextPort := make([]int, len(c.Devices))
	for i := range nextPort {
		nextPort[i] = 1
	}
	portName := func(dev int) (int, string) {
		idx := nextPort[dev]
		nextPort[dev]++
		switch c.Devices[dev].Platform {
		case PlatformNXOS:
			return idx, fmt.Sprintf("Ethernet1/%d", idx)
		case PlatformIOSXE:
			return idx, fmt.Sprintf("GigabitEthernet1/0/%d", idx)
		case PlatformIOS:
			return idx, fmt.Sprintf("FastEthernet0/%d", idx)
		case PlatformEOS:
			return idx, fmt.Sprintf("Ethernet%d", idx)
		case PlatformJunos:
			return idx, fmt.Sprintf("ge-0/0/%d", idx-1)
		case PlatformFortiOS:
			return idx, fmt.Sprintf("port%d", idx)
		default:
			return idx, fmt.Sprintf("eth%d", idx)
		}
	}
	cable := func(a, b int) {
		ai, an := portName(a)
		bi, bn := portName(b)
		links = append(links, linkSpec{aDev: a, bDev: b, aIndex: ai, bIndex: bi, aName: an, bName: bn})
		// a is always the side nearer the core in every call below, so this records
		// the dependency direction as the cabling is laid.
		if c.Parent[b] == -1 {
			c.Parent[b] = a
		}
	}

	for i := 0; i < opts.Distributions; i++ {
		cable(0, 1+i)
	}
	for i := 0; i < opts.Distributions*opts.AccessPerDistribution; i++ {
		dist := 1 + (i % opts.Distributions)
		acc := 1 + opts.Distributions + i
		cable(dist, acc)
	}
	cable(0, edgeIdx)
	cable(0, fwIdx)

	// --- interfaces and neighbours, derived from the cabling ---
	speedFor := func(dev int) uint64 {
		switch c.Devices[dev].Platform {
		case PlatformNXOS, PlatformEOS:
			return 10_000_000_000
		case PlatformIOS:
			return 100_000_000
		default:
			return 1_000_000_000
		}
	}

	type ifKey struct{ dev, index int }
	built := map[ifKey]bool{}

	addIface := func(dev, index int, name, alias string, in, out float64) {
		if built[ifKey{dev, index}] {
			return
		}
		built[ifKey{dev, index}] = true
		d := c.Devices[dev]
		d.Interfaces = append(d.Interfaces, Iface{
			Index: index, Name: name, Alias: alias,
			SpeedBps: speedFor(dev), AdminUp: true, OperUp: true, Physical: true,
			MAC:   net.HardwareAddr{0x00, 0x1c, 0x2d, byte(dev), byte(index >> 8), byte(index)},
			InBps: in, OutBps: out,
			// Classic IOS access switches publish no ifXTable, so the collector has
			// to fall back to the wrapping 32-bit counters for them.
			Use32BitOnly: d.Platform == PlatformIOS,
		})
	}

	for n, l := range links {
		// Deterministic but varied load, so utilisation figures differ per link and a
		// test can tell one from another.
		in := float64(40_000_000 * (n%5 + 1))
		out := float64(25_000_000 * (n%3 + 1))
		aCap := float64(speedFor(l.aDev))
		bCap := float64(speedFor(l.bDev))
		limit := aCap
		if bCap < limit {
			limit = bCap
		}
		if in > limit*0.9 {
			in = limit * 0.4
		}
		if out > limit*0.9 {
			out = limit * 0.2
		}

		aDesc := "to " + c.Devices[l.bDev].Hostname
		bDesc := "to " + c.Devices[l.aDev].Hostname
		addIface(l.aDev, l.aIndex, l.aName, aDesc, in, out)
		addIface(l.bDev, l.bIndex, l.bName, bDesc, out, in)

		// Both ends advertise the other. A link is only trusted at full confidence
		// when it is seen from both sides, so one-sided data would silently downgrade
		// every link in the estate.
		c.Devices[l.aDev].Neighbors = append(c.Devices[l.aDev].Neighbors, Neighbor{
			LocalIfIndex: l.aIndex,
			// Neighbours advertise the bare hostname, not the FQDN the device reports
			// in sysName. Resolving the two to the same device is a normalisation
			// problem every real estate has.
			RemoteSysName:    c.Devices[l.bDev].Hostname,
			RemotePort:       l.bName,
			RemoteDescr:      string(c.Devices[l.bDev].Platform),
			RemoteMgmtIP:     c.Devices[l.bDev].MgmtIP,
			RemoteChassisMAC: c.Devices[l.bDev].ChassisMAC,
			Platform:         c.Devices[l.bDev].Model,
		})
		c.Devices[l.bDev].Neighbors = append(c.Devices[l.bDev].Neighbors, Neighbor{
			LocalIfIndex:     l.bIndex,
			RemoteSysName:    c.Devices[l.aDev].Hostname,
			RemotePort:       l.aName,
			RemoteDescr:      string(c.Devices[l.aDev].Platform),
			RemoteMgmtIP:     c.Devices[l.aDev].MgmtIP,
			RemoteChassisMAC: c.Devices[l.aDev].ChassisMAC,
			Platform:         c.Devices[l.aDev].Model,
		})
	}

	// Management interface carrying the address discovery reaches the device on, plus
	// a loopback so the collector sees a non-physical interface it must not alert on.
	for i, d := range c.Devices {
		mgmtIdx := 900
		d.Interfaces = append(d.Interfaces, Iface{
			Index: mgmtIdx, Name: mgmtName(d.Platform), Alias: "management",
			SpeedBps: 1_000_000_000, AdminUp: true, OperUp: true, Physical: true,
			IPv4: d.MgmtIP, Mask: net.CIDRMask(32, 32),
			MAC: net.HardwareAddr{0x00, 0x1c, 0x2d, 0xee, byte(i >> 8), byte(i)},
		})
		d.Interfaces = append(d.Interfaces, Iface{
			Index: 901, Name: "Loopback0", Alias: "router-id",
			SpeedBps: 8_000_000_000, AdminUp: true, OperUp: true, Physical: false,
			IPv4: net.IPv4(10, 255, 0, byte(i+1)), Mask: net.CIDRMask(32, 32),
		})
		// One administratively shut port on every device. Alerting must never report
		// these: it is the operator's own decision being read back to them.
		d.Interfaces = append(d.Interfaces, Iface{
			Index: 902, Name: shutName(d.Platform), Alias: "decommissioned",
			SpeedBps: 1_000_000_000, AdminUp: false, OperUp: false, Physical: true,
		})
		sort.Slice(d.Interfaces, func(x, y int) bool {
			return d.Interfaces[x].Index < d.Interfaces[y].Index
		})
	}

	c.buildRouting(edgeIdx)
	return c
}

func mgmtName(p Platform) string {
	switch p {
	case PlatformNXOS:
		return "mgmt0"
	case PlatformEOS:
		return "Management1"
	case PlatformJunos:
		return "fxp0"
	case PlatformFortiOS:
		return "mgmt"
	default:
		return "Vlan99"
	}
}

func shutName(p Platform) string {
	switch p {
	case PlatformNXOS:
		return "Ethernet1/48"
	case PlatformIOSXE:
		return "GigabitEthernet1/0/48"
	case PlatformIOS:
		return "FastEthernet0/24"
	case PlatformEOS:
		return "Ethernet48"
	case PlatformJunos:
		return "ge-0/0/47"
	default:
		return "port16"
	}
}

// buildRouting gives every device enough routing state for a path trace to run.
//
// Each device gets a connected route for its own management address, a default route
// pointing at the next hop toward the core, and the core gets a route to the WAN edge
// for an off-site prefix. That is the minimum that makes a trace mean something: a
// trace over invented routes proves nothing.
func (c *Campus) buildRouting(edgeIdx int) {
	core := c.Devices[0]
	for i, d := range c.Devices {
		d.Routes = append(d.Routes, Route{
			Dest: d.MgmtIP, Mask: net.CIDRMask(32, 32),
			NextHop: net.IPv4zero, IfIndex: 900, Proto: 2, RouteType: 3, Metric: 0,
		})
		d.Routes = append(d.Routes, Route{
			Dest: net.IPv4(10, 255, 0, byte(i+1)), Mask: net.CIDRMask(32, 32),
			NextHop: net.IPv4zero, IfIndex: 901, Proto: 2, RouteType: 3, Metric: 0,
		})
		if i == 0 {
			continue
		}
		// Everything that is not local goes up toward the core.
		d.Routes = append(d.Routes, Route{
			Dest: net.IPv4zero, Mask: net.CIDRMask(0, 32),
			NextHop: core.MgmtIP, IfIndex: 1, Proto: 13, RouteType: 4, Metric: 10,
		})
	}

	// The core knows how to reach every device directly, and sends an external
	// prefix to the WAN edge.
	for i, d := range c.Devices {
		if i == 0 {
			continue
		}
		core.Routes = append(core.Routes, Route{
			Dest: d.MgmtIP, Mask: net.CIDRMask(32, 32),
			NextHop: d.MgmtIP, IfIndex: 1, Proto: 13, RouteType: 4, Metric: 20,
		})
	}
	core.Routes = append(core.Routes, Route{
		Dest: net.IPv4(198, 51, 100, 0), Mask: net.CIDRMask(24, 32),
		NextHop: c.Devices[edgeIdx].MgmtIP, IfIndex: 1, Proto: 14, RouteType: 4, Metric: 50,
	})
	c.Devices[edgeIdx].Routes = append(c.Devices[edgeIdx].Routes, Route{
		Dest: net.IPv4(198, 51, 100, 0), Mask: net.CIDRMask(24, 32),
		NextHop: net.IPv4zero, IfIndex: 1, Proto: 2, RouteType: 3, Metric: 0,
	})
}

// Start binds an agent for every device.
func (c *Campus) Start(opts CampusOptions) error {
	if opts.Port == 0 {
		opts.Port = 161
	}
	if opts.Community == "" {
		opts.Community = "public"
	}
	for _, d := range c.Devices {
		a, err := d.Serve(AgentOptions{
			Addr:      fmt.Sprintf("%s:%d", d.MgmtIP, opts.Port),
			Community: opts.Community,
		})
		if err != nil {
			c.Stop()
			return fmt.Errorf("%s: %w", d.Hostname, err)
		}
		c.agents = append(c.agents, a)
	}
	return nil
}

// Stop closes every agent.
func (c *Campus) Stop() {
	for _, a := range c.agents {
		if a != nil {
			_ = a.Close()
		}
	}
	c.agents = nil
}

// Agents exposes the running agents, so a test can take one down or inspect counts.
func (c *Campus) Agents() []*Agent { return c.agents }

// AgentFor returns the agent serving a hostname.
func (c *Campus) AgentFor(hostname string) *Agent {
	for i, d := range c.Devices {
		if d.Hostname == hostname && i < len(c.agents) {
			return c.agents[i]
		}
	}
	return nil
}

// Seeds returns every management address, for pointing discovery at the estate.
func (c *Campus) Seeds() []string {
	out := make([]string, 0, len(c.Devices))
	for _, d := range c.Devices {
		out = append(out, d.MgmtIP.String())
	}
	return out
}

// Downstream returns the indices of every device that reaches the collector through
// the given device, including the device itself.
func (c *Campus) Downstream(index int) []int {
	out := []int{index}
	for {
		grew := false
		for i, p := range c.Parent {
			if p < 0 {
				continue
			}
			for _, have := range out {
				if p == have && !contains(out, i) {
					out = append(out, i)
					grew = true
					break
				}
			}
		}
		if !grew {
			break
		}
	}
	sort.Ints(out)
	return out
}

// IndexOf finds a device by hostname.
func (c *Campus) IndexOf(hostname string) int {
	for i, d := range c.Devices {
		if d.Hostname == hostname {
			return i
		}
	}
	return -1
}

// Outage stops the named device and everything behind it, which is what actually
// happens when a core switch fails: the devices below it do not fail, they simply
// stop being reachable. Returns the hostnames taken offline.
func (c *Campus) Outage(hostname string) ([]string, error) {
	idx := c.IndexOf(hostname)
	if idx < 0 {
		return nil, fmt.Errorf("no device named %q", hostname)
	}
	var stopped []string
	for _, i := range c.Downstream(idx) {
		if i < len(c.agents) && c.agents[i] != nil {
			_ = c.agents[i].Close()
			c.agents[i] = nil
			stopped = append(stopped, c.Devices[i].Hostname)
		}
	}
	return stopped, nil
}

// Restore brings the named device and everything behind it back.
func (c *Campus) Restore(hostname string, opts CampusOptions) ([]string, error) {
	idx := c.IndexOf(hostname)
	if idx < 0 {
		return nil, fmt.Errorf("no device named %q", hostname)
	}
	if opts.Port == 0 {
		opts.Port = 161
	}
	if opts.Community == "" {
		opts.Community = "public"
	}
	var started []string
	for _, i := range c.Downstream(idx) {
		if i < len(c.agents) && c.agents[i] != nil {
			continue
		}
		d := c.Devices[i]
		a, err := d.Serve(AgentOptions{
			Addr:      fmt.Sprintf("%s:%d", d.MgmtIP, opts.Port),
			Community: opts.Community,
		})
		if err != nil {
			return started, fmt.Errorf("%s: %w", d.Hostname, err)
		}
		c.agents[i] = a
		started = append(started, d.Hostname)
	}
	return started, nil
}

func contains(xs []int, v int) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
