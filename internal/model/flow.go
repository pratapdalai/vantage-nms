package model

import (
	"net/netip"
	"sort"
	"strconv"
	"time"
)

// FlowRow is the traffic of one conversation in one minute, as one device saw it.
type FlowRow struct {
	Time time.Time
	// LastTime is the last minute, where several were added up for a list.
	LastTime time.Time
	DeviceID int64
	// InIf and OutIf are ifIndex values, 0 where the device did not say.
	InIf, OutIf uint32
	Egress      bool
	// Folded is what was too small to keep apart, added up. Src and Dst say nothing then.
	Folded           bool
	Src, Dst         netip.Addr
	SrcPort, DstPort uint16
	Proto, TOS       uint8
	TCPFlags         uint8
	AppPort          uint16
	SrcAS, DstAS     uint32

	Bytes, Packets, Flows int64
	// Rate is one in how many packets was looked at, and 0 or 1 for all of them. Bytes and
	// Packets have been multiplied by it.
	Rate int64
}

// FlowExporter is a device that sends flow data, or an address that does.
type FlowExporter struct {
	SourceIP         netip.Addr
	State            EventSourceState
	DeviceID         *int64
	Hostname         string
	Decided          bool
	Format           string
	AgentIP          netip.Addr
	Sampling         int64
	SamplingOverride int64
	ClockSkewSec     int64
	Held             int64
	FirstSeen        time.Time
	LastSeen         time.Time

	// The rest is about the window that was asked for.
	FlowCounts
}

// FlowCounts is what an exporter sent and what became of it.
type FlowCounts struct {
	Datagrams   int64 `json:"datagrams"`
	Records     int64 `json:"records"`
	Sequenced   int64 `json:"sequenced"`
	Lost        int64 `json:"lost"`
	Refused     int64 `json:"refused"`
	Limited     int64 `json:"limited"`
	Dropped     int64 `json:"dropped"`
	Malformed   int64 `json:"malformed"`
	Undescribed int64 `json:"undescribed"`
	Unscaled    int64 `json:"unscaled"`
}

// LostPct is the share that did not arrive, by the exporter's own numbering.
func (c FlowCounts) LostPct() float64 {
	if c.Lost <= 0 {
		return 0
	}
	return float64(c.Lost) * 100 / float64(c.Lost+max(c.Sequenced, 0))
}

// FlowDimension is what traffic can be broken down by.
type FlowDimension string

// Dimensions.
const (
	FlowBySource       FlowDimension = "source"
	FlowByDestination  FlowDimension = "destination"
	FlowByHost         FlowDimension = "host"
	FlowByConversation FlowDimension = "conversation"
	FlowByApplication  FlowDimension = "application"
	FlowByProtocol     FlowDimension = "protocol"
	FlowByDSCP         FlowDimension = "dscp"
	FlowByDevice       FlowDimension = "device"
	FlowByInInterface  FlowDimension = "in_interface"
	FlowByOutInterface FlowDimension = "out_interface"
	FlowBySourceAS     FlowDimension = "source_as"
	FlowByDestAS       FlowDimension = "destination_as"
)

// FlowDimensionInfo describes one for a reader.
type FlowDimensionInfo struct {
	ID    FlowDimension `json:"id"`
	Label string        `json:"label"`
	Note  string        `json:"note,omitempty"`
	// NeedsDevice is a breakdown that means something for one device only. With all of them,
	// each conversation is counted at one, and an interface of any other that it crossed
	// would seem to be idle.
	NeedsDevice bool `json:"needs_device,omitempty"`
}

// FlowDimensions is what the API and the UI offer, in the order they offer it.
var FlowDimensions = []FlowDimensionInfo{
	{ID: FlowByApplication, Label: "Applications", Note: "Told by the port, not by looking inside. Anything can run on port 443."},
	{ID: FlowByConversation, Label: "Conversations", Note: "One direction each: what A sent to B and what B sent back are two rows."},
	{ID: FlowBySource, Label: "Senders"},
	{ID: FlowByDestination, Label: "Receivers"},
	{ID: FlowByHost, Label: "Hosts", Note: "Sent and received together. Every byte has two ends, so these shares add up to 200%."},
	{ID: FlowByProtocol, Label: "Protocols"},
	{ID: FlowByDSCP, Label: "QoS marking", Note: "As the packets carried it where they were observed."},
	{ID: FlowByDevice, Label: "Observed by", Note: "The device each conversation is counted at. It may have crossed others."},
	{ID: FlowByInInterface, Label: "Came in on", NeedsDevice: true},
	{ID: FlowByOutInterface, Label: "Went out on", NeedsDevice: true},
	{ID: FlowBySourceAS, Label: "Source AS", Note: "0 where the exporter does not know."},
	{ID: FlowByDestAS, Label: "Destination AS", Note: "0 where the exporter does not know."},
}

// Info describes a dimension. ok is false for one that this build does not have.
func (d FlowDimension) Info() (info FlowDimensionInfo, ok bool) {
	for _, i := range FlowDimensions {
		if i.ID == d {
			return i, true
		}
	}
	return FlowDimensionInfo{}, false
}

// FlowFilter selects traffic.
type FlowFilter struct {
	From, To time.Time
	DeviceID *int64
	// IfIndex, with Side, is one interface of DeviceID.
	IfIndex *int64
	Side    string // in, out, or empty for both
	Src     *netip.Prefix
	Dst     *netip.Prefix
	Host    *netip.Prefix // either end
	Port    *int          // the application's
	Proto   *int
}

// ByAddress is a filter that traffic whose addresses were not kept cannot be held against.
func (f FlowFilter) ByAddress() bool { return f.Src != nil || f.Dst != nil || f.Host != nil }

// flowApps names what usually runs on a port. It is short on purpose: a name for every
// registered port would call a random high one "rmiregistry", and a wrong name is worse
// than a number.
var flowApps = map[uint8]map[uint16]string{
	6: {
		20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 43: "WHOIS", 49: "TACACS+",
		53: "DNS", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC portmapper", 119: "NNTP",
		135: "Windows RPC", 139: "NetBIOS session", 143: "IMAP", 179: "BGP", 389: "LDAP", 443: "HTTPS",
		445: "SMB", 465: "SMTPS", 502: "Modbus", 514: "Remote shell", 515: "LPD", 554: "RTSP",
		587: "Mail submission", 636: "LDAPS", 830: "NETCONF", 853: "DNS over TLS", 860: "iSCSI",
		873: "rsync", 902: "VMware ESXi", 989: "FTPS data", 990: "FTPS", 993: "IMAPS", 995: "POP3S",
		1433: "SQL Server", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS", 3128: "HTTP proxy",
		3260: "iSCSI", 3268: "LDAP global catalog", 3306: "MySQL", 3389: "RDP", 5060: "SIP", 5061: "SIP over TLS",
		5432: "PostgreSQL", 5671: "AMQP over TLS", 5672: "AMQP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM over TLS",
		6379: "Redis", 6443: "Kubernetes API", 8080: "HTTP alternate", 8443: "HTTPS alternate", 8883: "MQTT over TLS",
		9042: "Cassandra", 9092: "Kafka", 9100: "Printing", 9200: "Elasticsearch", 10250: "Kubelet",
		11211: "memcached", 27017: "MongoDB", 57400: "gNMI",
	},
	17: {
		53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 88: "Kerberos", 111: "RPC portmapper", 123: "NTP",
		137: "NetBIOS names", 138: "NetBIOS datagrams", 161: "SNMP", 162: "SNMP traps", 389: "LDAP",
		443: "QUIC", 500: "IKE", 514: "Syslog", 520: "RIP", 546: "DHCPv6", 547: "DHCPv6", 1194: "OpenVPN",
		1645: "RADIUS", 1646: "RADIUS accounting", 1701: "L2TP", 1812: "RADIUS", 1813: "RADIUS accounting",
		1900: "SSDP", 1985: "HSRP", 2055: "NetFlow", 2049: "NFS", 3389: "RDP", 3478: "STUN", 3784: "BFD",
		4500: "IPsec NAT traversal", 4739: "IPFIX", 4789: "VXLAN", 5060: "SIP", 5246: "CAPWAP control",
		5247: "CAPWAP data", 5353: "mDNS", 5355: "LLMNR", 6081: "Geneve", 6343: "sFlow", 51820: "WireGuard",
	},
}

var ipProtocols = map[uint8]string{
	1: "ICMP", 2: "IGMP", 4: "IP in IP", 6: "TCP", 17: "UDP", 33: "DCCP", 41: "IPv6 in IP", 46: "RSVP", 47: "GRE",
	50: "ESP", 51: "AH", 58: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP", 115: "L2TP", 132: "SCTP",
	136: "UDP-Lite",
}

// ProtocolName names an IP protocol number.
func ProtocolName(p uint8) string {
	if n, ok := ipProtocols[p]; ok {
		return n
	}
	return "IP protocol " + strconv.Itoa(int(p))
}

func hasPorts(proto uint8) bool {
	return proto == 6 || proto == 17 || proto == 33 || proto == 132 || proto == 136
}

// AppPort picks the one of two ports that says what a conversation is. That is the one
// that is known, and otherwise the lower: the side that opens a connection is given a high
// one.
func AppPort(proto uint8, a, b uint16) uint16 {
	if !hasPorts(proto) {
		return 0
	}
	if a == 0 || b == 0 {
		return max(a, b)
	}
	low, high := min(a, b), max(a, b)
	_, knownLow := flowApps[proto][low]
	_, knownHigh := flowApps[proto][high]
	switch {
	case high == portNFS && low >= 512 && low < 1024:
		// Its clients take a port that only an administrator can have, and some of those have
		// a name of their own.
		return high
	case knownHigh && !knownLow && (high < firstEphemeral || low >= firstEphemeral):
		return high
	}
	return low
}

const (
	portNFS = 2049
	// firstEphemeral is where the ports begin that the side which opens a connection is given
	// on most systems. One of them can have a name by accident.
	firstEphemeral = 32768
)

// AppIsNamed reports a port this build has a name for.
func AppIsNamed(proto uint8, port uint16) bool {
	_, ok := flowApps[proto][port]
	return ok
}

// AppName is what to call the traffic of a protocol and port. Port 0 is a protocol that
// has none, the later fragments of a packet, or ports that were too small to keep apart.
func AppName(proto uint8, port uint16) string {
	name := ProtocolName(proto)
	if !hasPorts(proto) {
		return name
	}
	if port == 0 {
		return name + ", other ports"
	}
	if app, ok := flowApps[proto][port]; ok {
		return app
	}
	return name + " port " + strconv.Itoa(int(port))
}

// NamedPorts lists the ports of a protocol this build has a name for.
func NamedPorts(proto uint8) []int32 {
	out := make([]int32, 0, len(flowApps[proto]))
	for p := range flowApps[proto] {
		out = append(out, int32(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

var dscpNames = map[uint8]string{
	0: "Best effort", 8: "CS1", 10: "AF11", 12: "AF12", 14: "AF13", 16: "CS2", 18: "AF21", 20: "AF22", 22: "AF23",
	24: "CS3", 26: "AF31", 28: "AF32", 30: "AF33", 32: "CS4", 34: "AF41", 36: "AF42", 38: "AF43", 40: "CS5",
	44: "Voice admit", 46: "EF", 48: "CS6", 56: "CS7", 1: "Lower effort",
}

// DSCPName names a differentiated services code point.
func DSCPName(d uint8) string {
	if n, ok := dscpNames[d]; ok {
		return n
	}
	return "DSCP " + strconv.Itoa(int(d))
}
