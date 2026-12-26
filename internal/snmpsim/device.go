package snmpsim

import (
	"fmt"
	"net"
	"strings"
)

// Platform identifies which vendor MIBs a simulated device presents.
type Platform string

const (
	PlatformIOSXE   Platform = "cisco_iosxe"
	PlatformNXOS    Platform = "cisco_nxos"
	PlatformIOS     Platform = "cisco_ios"
	PlatformEOS     Platform = "arista_eos"
	PlatformJunos   Platform = "juniper_junos"
	PlatformFortiOS Platform = "fortinet_fortios"
	PlatformGeneric Platform = "generic"
)

// Iface describes one simulated interface.
type Iface struct {
	Index int
	Name  string
	Alias string
	// SpeedBps is the nominal line rate; ifSpeed and ifHighSpeed are derived from it.
	SpeedBps uint64
	// AdminUp and OperUp default to true when the interface is built by a helper.
	AdminUp bool
	OperUp  bool
	// Physical marks an Ethernet port; false produces a VLAN or loopback ifType.
	Physical bool
	MAC      net.HardwareAddr
	// IPv4 and Mask, when set, add an ipAddrTable row.
	IPv4 net.IP
	Mask net.IPMask
	// InBps and OutBps make the octet counters advance at that rate, which is what
	// lets a test assert a derived utilisation figure rather than only a parse.
	InBps  float64
	OutBps float64
	// ErrorsPerSec advances the error counters.
	ErrorsPerSec float64
	// Use32BitOnly omits the ifXTable high-capacity counters, as cheap access
	// switches and some virtual platforms do. A collector must then fall back to the
	// 32-bit counters and cope with their wrapping.
	Use32BitOnly bool
	// InOctetsStart and OutOctetsStart seed the octet counters. Parking one just
	// below 2^32 is how a test makes a wrap happen within a few seconds instead of
	// waiting for one to come around naturally.
	InOctetsStart  uint64
	OutOctetsStart uint64
}

// Neighbor is one entry in a device's LLDP or CDP table.
type Neighbor struct {
	// LocalIfIndex is the port the neighbour was seen on.
	LocalIfIndex int
	// RemoteSysName is the neighbour's hostname as it advertises it.
	RemoteSysName string
	RemotePort    string
	RemoteDescr   string
	// RemoteMgmtIP is advertised in the CDP cache address and the LLDP management
	// address table. It is the strongest signal for resolving a neighbour to a
	// device already in inventory.
	RemoteMgmtIP net.IP
	// RemoteChassisMAC backs lldpRemChassisId.
	RemoteChassisMAC net.HardwareAddr
	Platform         string
}

// Route is one ipCidrRouteTable row.
type Route struct {
	Dest      net.IP
	Mask      net.IPMask
	NextHop   net.IP
	IfIndex   int
	Proto     int // IANA ipCidrRouteProto: 2 local, 3 netmgmt/static, 13 ospf, 14 bgp
	Metric    int
	RouteType int // 3 = local (directly attached), 4 = remote
}

// Device describes a whole simulated device. Build sets up the MIB from it.
type Device struct {
	Hostname    string
	MgmtIP      net.IP
	Platform    Platform
	Model       string
	OSVersion   string
	Serial      string
	Location    string
	Contact     string
	Description string // overrides the generated sysDescr when set

	Interfaces []Iface
	Neighbors  []Neighbor
	Routes     []Route

	CPUPercent    uint64
	MemUsedKB     uint64
	MemFreeKB     uint64
	ChassisMAC    net.HardwareAddr
	UptimeSeconds uint64

	// LLDP and CDP control which neighbour tables are published. Most platforms
	// publish one or both; a device that publishes neither still has to be
	// discoverable, which is what makes subnet and routing inference necessary.
	LLDP bool
	CDP  bool
}

// platformProfile holds the identity strings a platform presents. These match the
// real sysObjectID and sysDescr shapes the drivers are written against.
type platformProfile struct {
	sysObjectID  string
	descrFmt     string
	defaultModel string
	defaultOS    string
	vendorMIB    func(d *Device, m *MIB)
}

var profiles = map[Platform]platformProfile{
	PlatformIOSXE: {
		sysObjectID:  "1.3.6.1.4.1.9.1.2494",
		descrFmt:     "Cisco IOS Software [Amsterdam], Catalyst L3 Switch Software (CAT9K_IOSXE), Version %s, RELEASE SOFTWARE (fc7)",
		defaultModel: "C9300-48P",
		defaultOS:    "17.3.3",
		vendorMIB: func(d *Device, m *MIB) {
			// CISCO-PROCESS-MIB cpmCPUTotal5minRev, a table indexed by entity.
			m.SetGauge("1.3.6.1.4.1.9.9.109.1.1.1.1.8.1", d.CPUPercent)
			m.SetGauge("1.3.6.1.4.1.9.9.109.1.1.1.1.8.7", d.CPUPercent/2)
			// CISCO-MEMORY-POOL-MIB used/free, in bytes.
			m.Set(MustParseOID("1.3.6.1.4.1.9.9.48.1.1.1.5.1"),
				Value{Tag: tagGauge32, Int: d.MemUsedKB * 1024})
			m.Set(MustParseOID("1.3.6.1.4.1.9.9.48.1.1.1.6.1"),
				Value{Tag: tagGauge32, Int: d.MemFreeKB * 1024})
		},
	},
	PlatformNXOS: {
		sysObjectID:  "1.3.6.1.4.1.9.12.3.1.3.1084",
		descrFmt:     "Cisco NX-OS(tm) n9000, Software (n9000-dk9), Version %s, RELEASE SOFTWARE Copyright (c) 2002-2020 by Cisco Systems, Inc.",
		defaultModel: "N9K-C93180YC-EX",
		defaultOS:    "9.3(5)",
		vendorMIB: func(d *Device, m *MIB) {
			// CISCO-SYSTEM-EXT-MIB, scalars already expressed as percentages.
			m.SetGauge("1.3.6.1.4.1.9.9.305.1.1.1.0", d.CPUPercent)
			total := d.MemUsedKB + d.MemFreeKB
			pct := uint64(0)
			if total > 0 {
				pct = d.MemUsedKB * 100 / total
			}
			m.SetGauge("1.3.6.1.4.1.9.9.305.1.1.2.0", pct)
		},
	},
	PlatformIOS: {
		sysObjectID:  "1.3.6.1.4.1.9.1.1208",
		descrFmt:     "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version %s, RELEASE SOFTWARE (fc3)",
		defaultModel: "WS-C2960X-48FPD-L",
		defaultOS:    "15.0(2)SE11",
		vendorMIB: func(d *Device, m *MIB) {
			m.SetGauge("1.3.6.1.4.1.9.9.109.1.1.1.1.8.1", d.CPUPercent)
			m.Set(MustParseOID("1.3.6.1.4.1.9.9.48.1.1.1.5.1"),
				Value{Tag: tagGauge32, Int: d.MemUsedKB * 1024})
			m.Set(MustParseOID("1.3.6.1.4.1.9.9.48.1.1.1.6.1"),
				Value{Tag: tagGauge32, Int: d.MemFreeKB * 1024})
		},
	},
	PlatformEOS: {
		sysObjectID:  "1.3.6.1.4.1.30065.1.3011.7050",
		descrFmt:     "Arista Networks EOS version %s running on an Arista Networks DCS-7050SX3-48YC8",
		defaultModel: "DCS-7050SX3-48YC8",
		defaultOS:    "4.27.3M",
		vendorMIB: func(d *Device, m *MIB) {
			// hrProcessorLoad, one row per core: the driver averages them.
			for core := 1; core <= 4; core++ {
				load := d.CPUPercent
				if core%2 == 0 && load > 4 {
					load -= 4
				}
				m.SetInt(fmt.Sprintf("1.3.6.1.2.1.25.3.3.1.2.%d", core), int64(load))
			}
			m.Set(MustParseOID("1.3.6.1.4.1.30065.3.1.1.2.0"),
				Value{Tag: tagGauge32, Int: d.MemUsedKB})
			m.Set(MustParseOID("1.3.6.1.4.1.30065.3.1.1.3.0"),
				Value{Tag: tagGauge32, Int: d.MemFreeKB})
		},
	},
	PlatformJunos: {
		sysObjectID:  "1.3.6.1.4.1.2636.1.1.1.2.29",
		descrFmt:     "Juniper Networks, Inc. mx480 internet router, kernel JUNOS %s, Build date: 2022-10-14",
		defaultModel: "mx480",
		defaultOS:    "21.4R3-S4.9",
		vendorMIB: func(d *Device, m *MIB) {
			// jnxOperatingCPU / jnxOperatingBuffer across routing engines and FPCs.
			m.SetGauge("1.3.6.1.4.1.2636.3.1.13.1.8.9.1.0.0", d.CPUPercent)
			m.SetGauge("1.3.6.1.4.1.2636.3.1.13.1.8.7.1.0.0", d.CPUPercent/3)
			total := d.MemUsedKB + d.MemFreeKB
			pct := uint64(0)
			if total > 0 {
				pct = d.MemUsedKB * 100 / total
			}
			m.SetGauge("1.3.6.1.4.1.2636.3.1.13.1.11.9.1.0.0", pct)
		},
	},
	PlatformFortiOS: {
		sysObjectID:  "1.3.6.1.4.1.12356.101.1.10001",
		descrFmt:     "FortiGate-100F v%s,build1517,230606 (GA.M)",
		defaultModel: "FortiGate-100F",
		defaultOS:    "7.2.5",
		vendorMIB: func(d *Device, m *MIB) {
			m.SetGauge("1.3.6.1.4.1.12356.101.4.1.3.0", d.CPUPercent)
			total := d.MemUsedKB + d.MemFreeKB
			pct := uint64(0)
			if total > 0 {
				pct = d.MemUsedKB * 100 / total
			}
			m.SetGauge("1.3.6.1.4.1.12356.101.4.1.4.0", pct)
		},
	},
	PlatformGeneric: {
		sysObjectID:  "1.3.6.1.4.1.99999.1.1",
		descrFmt:     "SomeVendor Widget OS %s",
		defaultModel: "WIDGET-1",
		defaultOS:    "1.0",
		// No vendor MIB at all. A generic device must still yield reachability,
		// interfaces and addresses, which is the floor the product promises for
		// anything that speaks SNMP.
		vendorMIB: func(d *Device, m *MIB) {},
	},
}

// ifTypes for the IF-MIB ifType column.
const (
	ifTypeEthernet = 6
	ifTypeSoftLoop = 24
	ifTypeL2VLAN   = 53
)

// Build populates a MIB from the device description.
func (d *Device) Build(m *MIB) {
	p, ok := profiles[d.Platform]
	if !ok {
		p = profiles[PlatformGeneric]
	}
	if d.OSVersion == "" {
		d.OSVersion = p.defaultOS
	}
	if d.Model == "" {
		d.Model = p.defaultModel
	}
	descr := d.Description
	if descr == "" {
		descr = fmt.Sprintf(p.descrFmt, d.OSVersion)
	}

	// --- system group ---
	m.SetString("1.3.6.1.2.1.1.1.0", descr)
	m.SetOID("1.3.6.1.2.1.1.2.0", p.sysObjectID)
	// sysUpTime advances in hundredths of a second from the agent's start, offset by
	// however long the device claims to have been up already.
	m.Set(MustParseOID("1.3.6.1.2.1.1.3.0"), Value{
		Tag: tagTimeTicks, Int: d.UptimeSeconds * 100, Rate: 100, Wrap: 1 << 32,
	})
	m.SetString("1.3.6.1.2.1.1.4.0", d.Contact)
	m.SetString("1.3.6.1.2.1.1.5.0", d.Hostname)
	m.SetString("1.3.6.1.2.1.1.6.0", d.Location)
	m.SetInt("1.3.6.1.2.1.1.7.0", 78)

	// --- ENTITY-MIB ---
	//
	// A real chassis publishes dozens of entities: fans, power supplies, sensors and
	// transceivers, each with its own model and serial. The fan is deliberately given
	// the LOWEST index here, because that is the trap: a collector that takes the
	// first entity row, or the lowest-numbered one, reports a fan's serial as the
	// device serial. Only filtering on entPhysicalClass gets this right.
	//
	// entPhysicalClass: 3 chassis, 6 powerSupply, 7 fan, 8 sensor, 10 port.
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.2.1", "Fan Tray 1")
	m.SetInt("1.3.6.1.2.1.47.1.1.1.1.5.1", 7)
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.7.1", "FanTray1")
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.11.1", "FAN-SERIAL-0001")
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.13.1", "FAN-T1")

	m.SetString("1.3.6.1.2.1.47.1.1.1.1.2.2", d.Model+" chassis")
	m.SetInt("1.3.6.1.2.1.47.1.1.1.1.5.2", 3)
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.7.2", d.Hostname)
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.10.2", d.OSVersion)
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.11.2", d.Serial)
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.13.2", d.Model)

	m.SetString("1.3.6.1.2.1.47.1.1.1.1.2.3", "Power Supply 1")
	m.SetInt("1.3.6.1.2.1.47.1.1.1.1.5.3", 6)
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.7.3", "PSU1")
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.11.3", "PSU-SERIAL-0001")
	m.SetString("1.3.6.1.2.1.47.1.1.1.1.13.3", "PWR-C1-715WAC")

	d.buildInterfaces(m)
	d.buildAddresses(m)
	if d.LLDP {
		d.buildLLDP(m)
	}
	if d.CDP {
		d.buildCDP(m)
	}
	d.buildRoutes(m)
	p.vendorMIB(d, m)
}

func (d *Device) buildInterfaces(m *MIB) {
	for _, i := range d.Interfaces {
		ix := i.Index
		ifType := ifTypeEthernet
		switch {
		case !i.Physical && strings.HasPrefix(strings.ToLower(i.Name), "lo"):
			ifType = ifTypeSoftLoop
		case !i.Physical:
			ifType = ifTypeL2VLAN
		}

		m.SetInt(fmt.Sprintf("1.3.6.1.2.1.2.2.1.1.%d", ix), int64(ix))
		m.SetString(fmt.Sprintf("1.3.6.1.2.1.2.2.1.2.%d", ix), i.Name)
		m.SetInt(fmt.Sprintf("1.3.6.1.2.1.2.2.1.3.%d", ix), int64(ifType))
		m.SetInt(fmt.Sprintf("1.3.6.1.2.1.2.2.1.4.%d", ix), 1500)

		// ifSpeed is a 32-bit Gauge in bits per second, so it saturates at about
		// 4.29 Gbps. Anything faster must be read from ifHighSpeed, and a collector
		// that trusts ifSpeed alone reports every 10G link as 4.29G.
		speed := i.SpeedBps
		if speed > 4294967295 {
			speed = 4294967295
		}
		m.SetGauge(fmt.Sprintf("1.3.6.1.2.1.2.2.1.5.%d", ix), speed)

		mac := i.MAC
		if mac == nil {
			mac = net.HardwareAddr{0x00, 0x1c, 0x2d, byte(ix >> 8), byte(ix), 0x01}
		}
		m.SetBytes(fmt.Sprintf("1.3.6.1.2.1.2.2.1.6.%d", ix), mac)

		admin, oper := 2, 2
		if i.AdminUp {
			admin = 1
		}
		if i.OperUp && i.AdminUp {
			oper = 1
		}
		m.SetInt(fmt.Sprintf("1.3.6.1.2.1.2.2.1.7.%d", ix), int64(admin))
		m.SetInt(fmt.Sprintf("1.3.6.1.2.1.2.2.1.8.%d", ix), int64(oper))
		m.Set(MustParseOID(fmt.Sprintf("1.3.6.1.2.1.2.2.1.9.%d", ix)),
			Value{Tag: tagTimeTicks, Int: 0})

		// 32-bit octet counters, which wrap. At 10 Gbps a Counter32 of octets wraps
		// in about three seconds, so these exist to be fallen back from, not relied
		// upon.
		inStart, outStart := i.InOctetsStart, i.OutOctetsStart
		if inStart == 0 {
			inStart = 1_000_000
		}
		if outStart == 0 {
			outStart = 2_000_000
		}
		m.SetCounter32(fmt.Sprintf("1.3.6.1.2.1.2.2.1.10.%d", ix), inStart, i.InBps/8)
		m.SetCounter32(fmt.Sprintf("1.3.6.1.2.1.2.2.1.16.%d", ix), outStart, i.OutBps/8)
		m.SetCounter32(fmt.Sprintf("1.3.6.1.2.1.2.2.1.13.%d", ix), 0, 0)
		m.SetCounter32(fmt.Sprintf("1.3.6.1.2.1.2.2.1.14.%d", ix), 0, i.ErrorsPerSec)
		m.SetCounter32(fmt.Sprintf("1.3.6.1.2.1.2.2.1.19.%d", ix), 0, 0)
		m.SetCounter32(fmt.Sprintf("1.3.6.1.2.1.2.2.1.20.%d", ix), 0, 0)

		if i.Use32BitOnly {
			continue
		}

		// ifXTable: the names and counters a collector should actually prefer.
		m.SetString(fmt.Sprintf("1.3.6.1.2.1.31.1.1.1.1.%d", ix), i.Name)
		m.SetCounter64(fmt.Sprintf("1.3.6.1.2.1.31.1.1.1.6.%d", ix), inStart, i.InBps/8)
		m.SetCounter64(fmt.Sprintf("1.3.6.1.2.1.31.1.1.1.10.%d", ix), outStart, i.OutBps/8)
		m.SetGauge(fmt.Sprintf("1.3.6.1.2.1.31.1.1.1.15.%d", ix), i.SpeedBps/1_000_000)
		m.SetString(fmt.Sprintf("1.3.6.1.2.1.31.1.1.1.18.%d", ix), i.Alias)
	}
}

func (d *Device) buildAddresses(m *MIB) {
	for _, i := range d.Interfaces {
		if i.IPv4 == nil {
			continue
		}
		ip := i.IPv4.To4()
		if ip == nil {
			continue
		}
		key := ip.String()
		m.SetIP("1.3.6.1.2.1.4.20.1.1."+key, ip)
		m.SetInt("1.3.6.1.2.1.4.20.1.2."+key, int64(i.Index))
		mask := i.Mask
		if mask == nil {
			mask = net.CIDRMask(24, 32)
		}
		m.SetIP("1.3.6.1.2.1.4.20.1.3."+key, net.IP(mask).To4())
	}
}

func (d *Device) buildLLDP(m *MIB) {
	for n, nb := range d.Neighbors {
		// lldpRemEntry is indexed by lldpRemTimeMark.lldpRemLocalPortNum.lldpRemIndex,
		// so the local port is the SECOND component. Reading the first by mistake
		// attaches every neighbour to a port number that is really a timestamp.
		idx := fmt.Sprintf("0.%d.%d", nb.LocalIfIndex, n+1)

		chassis := nb.RemoteChassisMAC
		if chassis == nil {
			chassis = net.HardwareAddr{0x00, 0x1c, 0x2d, 0xff, byte(n), 0x00}
		}
		m.SetBytes("1.0.8802.1.1.2.1.4.1.1.5."+idx, chassis)
		m.SetString("1.0.8802.1.1.2.1.4.1.1.7."+idx, nb.RemotePort)
		m.SetString("1.0.8802.1.1.2.1.4.1.1.8."+idx, nb.RemoteDescr)
		m.SetString("1.0.8802.1.1.2.1.4.1.1.9."+idx, nb.RemoteSysName)
		m.SetString("1.0.8802.1.1.2.1.4.1.1.10."+idx, nb.RemoteDescr)

		if ip := nb.RemoteMgmtIP.To4(); ip != nil {
			// lldpRemManAddrTable is indexed by the remote entry plus the address
			// family (1 = IPv4) and the address bytes themselves.
			suffix := fmt.Sprintf("%s.1.4.%d.%d.%d.%d", idx, ip[0], ip[1], ip[2], ip[3])
			m.SetInt("1.0.8802.1.1.2.1.4.2.1.3."+suffix, 2)
			m.SetInt("1.0.8802.1.1.2.1.4.2.1.4."+suffix, int64(nb.LocalIfIndex))
		}
	}
	for _, i := range d.Interfaces {
		if !i.Physical {
			continue
		}
		m.SetString(fmt.Sprintf("1.0.8802.1.1.2.1.3.7.1.3.%d", i.Index), i.Name)
		m.SetString(fmt.Sprintf("1.0.8802.1.1.2.1.3.7.1.4.%d", i.Index), i.Alias)
	}
}

func (d *Device) buildCDP(m *MIB) {
	for n, nb := range d.Neighbors {
		// cdpCacheEntry is indexed by ifIndex.deviceIndex — the local port really is
		// first here, the opposite of LLDP. Getting these two the same way round is a
		// standing invitation to a wrong topology.
		idx := fmt.Sprintf("%d.%d", nb.LocalIfIndex, n+1)
		m.SetInt("1.3.6.1.4.1.9.9.23.1.2.1.1.3."+idx, 1)
		if ip := nb.RemoteMgmtIP.To4(); ip != nil {
			m.SetBytes("1.3.6.1.4.1.9.9.23.1.2.1.1.4."+idx, []byte(ip))
		}
		m.SetString("1.3.6.1.4.1.9.9.23.1.2.1.1.6."+idx, nb.RemoteSysName)
		m.SetString("1.3.6.1.4.1.9.9.23.1.2.1.1.7."+idx, nb.RemotePort)
		m.SetString("1.3.6.1.4.1.9.9.23.1.2.1.1.8."+idx, nb.Platform)
	}
}

func (d *Device) buildRoutes(m *MIB) {
	for _, r := range d.Routes {
		dest := r.Dest.To4()
		nh := r.NextHop.To4()
		if dest == nil {
			continue
		}
		if nh == nil {
			nh = net.IPv4zero.To4()
		}
		mask := net.IP(r.Mask).To4()
		if mask == nil {
			mask = net.IP(net.CIDRMask(24, 32)).To4()
		}
		// ipCidrRouteEntry index: dest(4) . mask(4) . tos(1) . nexthop(4).
		idx := fmt.Sprintf("%d.%d.%d.%d.%d.%d.%d.%d.0.%d.%d.%d.%d",
			dest[0], dest[1], dest[2], dest[3],
			mask[0], mask[1], mask[2], mask[3],
			nh[0], nh[1], nh[2], nh[3])

		routeType := r.RouteType
		if routeType == 0 {
			routeType = 4
		}
		proto := r.Proto
		if proto == 0 {
			proto = 3
		}
		m.SetInt("1.3.6.1.2.1.4.24.4.1.5."+idx, int64(r.IfIndex))
		m.SetInt("1.3.6.1.2.1.4.24.4.1.6."+idx, int64(routeType))
		m.SetInt("1.3.6.1.2.1.4.24.4.1.7."+idx, int64(proto))
		m.SetInt("1.3.6.1.2.1.4.24.4.1.11."+idx, int64(r.Metric))
	}
}

// Serve builds the device's MIB and starts an agent for it.
func (d *Device) Serve(opts AgentOptions) (*Agent, error) {
	a := NewAgent(opts)
	d.Build(a.MIB)
	if err := a.Start(); err != nil {
		return nil, err
	}
	return a, nil
}
