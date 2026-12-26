// Package model holds the core domain types for the platform.
//
// Architectural rule (see research/03-GAPS-AND-STRATEGY.md §3): there is exactly ONE
// inventory. Discovery, polling, topology, alerting and path tracing are all consumers of
// the Device/Interface records defined here. No subsystem keeps its own device list.
package model

import (
	"net/netip"
	"time"
)

// ---------------------------------------------------------------------------
// Tenancy & sites
// ---------------------------------------------------------------------------

// Tenant is the isolation boundary. Every queryable row carries a TenantID so that
// RBAC scoping and MSP multi-tenancy are enforceable in the data layer, not the UI.
type Tenant struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	CreatedAt time.Time `json:"created_at"`
}

// Site is a physical or logical location used for grouping, collector affinity and
// site-based licensing.
type Site struct {
	ID        int64     `json:"id"`
	TenantID  int64     `json:"tenant_id"`
	Name      string    `json:"name"`
	Code      string    `json:"code"`
	Region    string    `json:"region,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Devices
// ---------------------------------------------------------------------------

// DeviceRole drives topology layout and, importantly, alert dependency inference:
// a core device failing suppresses everything beneath it.
type DeviceRole string

const (
	RoleUnknown      DeviceRole = "unknown"
	RoleCore         DeviceRole = "core"
	RoleDistribution DeviceRole = "distribution"
	RoleAccess       DeviceRole = "access"
	RoleWANEdge      DeviceRole = "wan_edge"
	RoleFirewall     DeviceRole = "firewall"
	RoleLoadBalancer DeviceRole = "load_balancer"
	RoleWireless     DeviceRole = "wireless"
	RoleServer       DeviceRole = "server"
)

// DeviceStatus is the current reachability verdict produced by the poller.
type DeviceStatus string

const (
	StatusUnknown     DeviceStatus = "unknown"
	StatusUp          DeviceStatus = "up"
	StatusDown        DeviceStatus = "down"
	StatusDegraded    DeviceStatus = "degraded"
	StatusMaintenance DeviceStatus = "maintenance"
	// StatusUnreachable means we cannot poll it, but a dependency is down — so the
	// device itself is not blamed. This distinction is what kills alert storms.
	StatusUnreachable DeviceStatus = "unreachable"
)

// Device is the central inventory record.
type Device struct {
	ID       int64  `json:"id"`
	TenantID int64  `json:"tenant_id"`
	SiteID   *int64 `json:"site_id,omitempty"`

	Hostname string     `json:"hostname"`
	MgmtIP   netip.Addr `json:"mgmt_ip"`

	// Platform is the driver key (e.g. "cisco_iosxe"). It selects the declarative
	// driver that knows how to identify, poll and parse this device.
	Platform string `json:"platform"`
	Vendor   string `json:"vendor"`
	Model    string `json:"model,omitempty"`

	OSVersion    string `json:"os_version,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`

	SysObjectID string `json:"sys_object_id,omitempty"`
	SysDescr    string `json:"sys_descr,omitempty"`
	SysName     string `json:"sys_name,omitempty"`
	SysLocation string `json:"sys_location,omitempty"`

	Role   DeviceRole   `json:"role"`
	Status DeviceStatus `json:"status"`

	// CredentialID references the vault entry used to reach this device. The secret
	// itself is never loaded into this struct.
	CredentialID *int64 `json:"credential_id,omitempty"`

	// CollectorID is the collector responsible for this device (site affinity).
	CollectorID *int64 `json:"collector_id,omitempty"`

	PollIntervalSec int  `json:"poll_interval_sec"`
	Monitored       bool `json:"monitored"`

	FirstSeen   time.Time  `json:"first_seen"`
	LastSeen    time.Time  `json:"last_seen"`
	LastPolled  *time.Time `json:"last_polled,omitempty"`
	LastChanged *time.Time `json:"last_changed,omitempty"`

	Labels map[string]string `json:"labels,omitempty"`
}

// ---------------------------------------------------------------------------
// Interfaces
// ---------------------------------------------------------------------------

// IfStatus mirrors IF-MIB ifAdminStatus / ifOperStatus.
type IfStatus string

const (
	IfUp             IfStatus = "up"
	IfDown           IfStatus = "down"
	IfTesting        IfStatus = "testing"
	IfUnknown        IfStatus = "unknown"
	IfDormant        IfStatus = "dormant"
	IfNotPresent     IfStatus = "notPresent"
	IfLowerLayerDown IfStatus = "lowerLayerDown"
)

// IfStatusFromMIB converts an IF-MIB integer status to IfStatus.
func IfStatusFromMIB(v int) IfStatus {
	switch v {
	case 1:
		return IfUp
	case 2:
		return IfDown
	case 3:
		return IfTesting
	case 5:
		return IfDormant
	case 6:
		return IfNotPresent
	case 7:
		return IfLowerLayerDown
	default:
		return IfUnknown
	}
}

// Interface is a monitored port. Interfaces are the unit most incumbents charge for;
// we deliberately do not meter on them (see strategy Gap 2).
type Interface struct {
	ID       int64 `json:"id"`
	DeviceID int64 `json:"device_id"`
	TenantID int64 `json:"tenant_id"`

	IfIndex     int    `json:"ifindex"`
	Name        string `json:"name"`
	Alias       string `json:"alias,omitempty"`
	Description string `json:"description,omitempty"`

	IfType   int    `json:"iftype"`
	PhysAddr string `json:"phys_addr,omitempty"`
	SpeedBps uint64 `json:"speed_bps"`
	MTU      int    `json:"mtu,omitempty"`

	AdminStatus IfStatus `json:"admin_status"`
	OperStatus  IfStatus `json:"oper_status"`

	// Addresses assigned to this interface, used by the L3 topology builder and the
	// path tracer to match subnets between devices.
	Addresses []netip.Prefix `json:"addresses,omitempty"`

	VRF string `json:"vrf,omitempty"`

	Monitored   bool       `json:"monitored"`
	LastChanged *time.Time `json:"last_changed,omitempty"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// IsPhysical reports whether the ifType denotes a real port worth alerting on.
func (i Interface) IsPhysical() bool {
	switch i.IfType {
	case ifTypeEthernetCsmacd, ifTypeGigabitEthernet, ifTypeFastEther,
		ifTypeFastEtherFX, ifTypeIeee8023adLag:
		return true
	}
	return false
}

// IF-MIB ifType values for ports we consider physical for alerting purposes.
const (
	ifTypeEthernetCsmacd  = 6
	ifTypeFastEther       = 62
	ifTypeFastEtherFX     = 69
	ifTypeGigabitEthernet = 117
	ifTypeIeee8023adLag   = 161
)

// ---------------------------------------------------------------------------
// Topology
// ---------------------------------------------------------------------------

// LinkLayer records which layer the adjacency was proven at.
type LinkLayer string

const (
	LayerL2 LinkLayer = "l2"
	LayerL3 LinkLayer = "l3"
)

// DiscoverySource records how a link was learned, so operators can judge its
// trustworthiness and we can prefer stronger evidence when sources disagree.
type DiscoverySource string

const (
	SourceLLDP    DiscoverySource = "lldp"
	SourceCDP     DiscoverySource = "cdp"
	SourceRouting DiscoverySource = "routing"
	SourceSubnet  DiscoverySource = "subnet"
	SourceManual  DiscoverySource = "manual"
)

// Link is a topology edge between two interfaces. Links are undirected; the builder
// normalises A/B ordering by device ID so a bidirectional LLDP sighting collapses to
// one row.
type Link struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id"`

	ADeviceID int64  `json:"a_device_id"`
	AIfID     *int64 `json:"a_if_id,omitempty"`
	BDeviceID int64  `json:"b_device_id"`
	BIfID     *int64 `json:"b_if_id,omitempty"`

	Layer  LinkLayer       `json:"layer"`
	Source DiscoverySource `json:"source"`

	// Confidence is 0..1. Bidirectionally-confirmed LLDP scores 1.0; a single-sided
	// CDP sighting scores lower; subnet inference lower still.
	Confidence float64 `json:"confidence"`

	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// Neighbor is a raw adjacency sighting from LLDP/CDP before it is resolved into a Link.
type Neighbor struct {
	DeviceID    int64           `json:"device_id"`
	LocalIfIdx  int             `json:"local_ifindex"`
	LocalIfName string          `json:"local_if_name"`
	Source      DiscoverySource `json:"source"`

	RemoteChassisID string `json:"remote_chassis_id,omitempty"`
	RemoteSysName   string `json:"remote_sys_name,omitempty"`
	RemotePortID    string `json:"remote_port_id,omitempty"`
	RemotePortDescr string `json:"remote_port_descr,omitempty"`
	RemoteMgmtAddr  string `json:"remote_mgmt_addr,omitempty"`
	RemotePlatform  string `json:"remote_platform,omitempty"`

	SeenAt time.Time `json:"seen_at"`
}

// ---------------------------------------------------------------------------
// Routing (for path trace)
// ---------------------------------------------------------------------------

// Route is one entry of a device's forwarding table, used by the path tracer to
// compute a path without sending a single packet.
type Route struct {
	DeviceID  int64        `json:"device_id"`
	VRF       string       `json:"vrf"`
	Prefix    netip.Prefix `json:"prefix"`
	NextHop   netip.Addr   `json:"next_hop"`
	OutIfIdx  int          `json:"out_ifindex"`
	OutIfName string       `json:"out_if_name,omitempty"`
	Protocol  string       `json:"protocol"`
	Metric    int          `json:"metric"`
	AdminDist int          `json:"admin_distance"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

// CredentialKind selects how the secret material is interpreted.
type CredentialKind string

const (
	CredSNMPv2c CredentialKind = "snmp_v2c"
	CredSNMPv3  CredentialKind = "snmp_v3"
	CredSSH     CredentialKind = "ssh"
	CredAPIKey  CredentialKind = "api_key"
)

// Credential is the public half of a vault entry. Secret material lives encrypted in
// the vault and is never present in this struct nor in any API response
// (see strategy Gap 6).
type Credential struct {
	ID        int64          `json:"id"`
	TenantID  int64          `json:"tenant_id"`
	Name      string         `json:"name"`
	Kind      CredentialKind `json:"kind"`
	Username  string         `json:"username,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
	// LastUsedAt supports per-use credential auditing.
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

// Sample is one time-series point. Tags are kept narrow deliberately: device and
// interface identity are columns, not labels, so queries stay index-friendly.
type Sample struct {
	Time     time.Time
	TenantID int64
	DeviceID int64
	IfID     *int64
	Metric   string
	Value    float64
}

// Common metric names.
const (
	MetricICMPReachable = "icmp.reachable"
	// MetricSNMPReachable records whether the SNMP collection succeeded. A device that
	// answers ping but not SNMP is alive and unmonitored, which is its own incident:
	// without this metric that state is visible only as a status on the inventory page
	// and nothing is alertable, so an estate can go dark quietly.
	MetricSNMPReachable = "snmp.reachable"
	MetricICMPRTTms     = "icmp.rtt_ms"
	MetricICMPLossPct   = "icmp.loss_pct"
	MetricIfInOctets    = "if.in_octets"
	MetricIfOutOctets   = "if.out_octets"
	MetricIfInBps       = "if.in_bps"
	MetricIfOutBps      = "if.out_bps"
	MetricIfInErrors    = "if.in_errors"
	MetricIfOutErrors   = "if.out_errors"
	MetricIfInDiscards  = "if.in_discards"
	MetricIfOutDiscards = "if.out_discards"

	// Per-second rates derived from the four counters above.
	//
	// The raw counters are kept because they are the truth the device reported, but
	// they are lifetime totals and nothing should ever be thresholded against one: a
	// switch that has been up a month has passed any interesting number and can never
	// come back under it, because a counter does not go down. A rule written against
	// the raw counter therefore fires on every port and never clears.
	MetricIfInErrorsPerS    = "if.in_errors_per_s"
	MetricIfOutErrorsPerS   = "if.out_errors_per_s"
	MetricIfInDiscardsPerS  = "if.in_discards_per_s"
	MetricIfOutDiscardsPerS = "if.out_discards_per_s"
	MetricIfUtilInPct       = "if.util_in_pct"
	MetricIfUtilOutPct      = "if.util_out_pct"
	MetricIfOperStatus      = "if.oper_status"
	MetricCPUPct            = "cpu.util_pct"
	MetricMemPct            = "mem.util_pct"
	MetricSysUptime         = "sys.uptime_sec"
	MetricPollDurationMs    = "poll.duration_ms"
)
