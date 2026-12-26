// Package snmpx is the SNMP collection layer: a thin, typed wrapper over gosnmp plus
// the standard-MIB object identifiers the platform relies on.
//
// Standard MIBs live here because they are genuinely universal. Anything
// vendor-specific belongs in a declarative driver (internal/drivers) so that adding
// support for new hardware is a data change, not a code change — see
// research/03-GAPS-AND-STRATEGY.md §3 rule 6.
package snmpx

// SNMPv2-MIB / system group. These are scalars: append ".0" when fetching.
const (
	OIDSysDescr    = "1.3.6.1.2.1.1.1"
	OIDSysObjectID = "1.3.6.1.2.1.1.2"
	OIDSysUpTime   = "1.3.6.1.2.1.1.3"
	OIDSysContact  = "1.3.6.1.2.1.1.4"
	OIDSysName     = "1.3.6.1.2.1.1.5"
	OIDSysLocation = "1.3.6.1.2.1.1.6"
	OIDSysServices = "1.3.6.1.2.1.1.7"
)

// IF-MIB ifTable columns, indexed by ifIndex.
const (
	OIDIfIndex       = "1.3.6.1.2.1.2.2.1.1"
	OIDIfDescr       = "1.3.6.1.2.1.2.2.1.2"
	OIDIfType        = "1.3.6.1.2.1.2.2.1.3"
	OIDIfMtu         = "1.3.6.1.2.1.2.2.1.4"
	OIDIfSpeed       = "1.3.6.1.2.1.2.2.1.5"
	OIDIfPhysAddress = "1.3.6.1.2.1.2.2.1.6"
	OIDIfAdminStatus = "1.3.6.1.2.1.2.2.1.7"
	OIDIfOperStatus  = "1.3.6.1.2.1.2.2.1.8"
	OIDIfLastChange  = "1.3.6.1.2.1.2.2.1.9"
	OIDIfInOctets    = "1.3.6.1.2.1.2.2.1.10"
	OIDIfInDiscards  = "1.3.6.1.2.1.2.2.1.13"
	OIDIfInErrors    = "1.3.6.1.2.1.2.2.1.14"
	OIDIfOutOctets   = "1.3.6.1.2.1.2.2.1.16"
	OIDIfOutDiscards = "1.3.6.1.2.1.2.2.1.19"
	OIDIfOutErrors   = "1.3.6.1.2.1.2.2.1.20"
)

// IF-MIB ifXTable. The 64-bit counters matter: on a 10G interface a 32-bit octet
// counter wraps in about three seconds at line rate, which makes ifInOctets useless
// for anything fast. Always prefer the HC variants when the device offers them.
const (
	OIDIfName        = "1.3.6.1.2.1.31.1.1.1.1"
	OIDIfHCInOctets  = "1.3.6.1.2.1.31.1.1.1.6"
	OIDIfHCOutOctets = "1.3.6.1.2.1.31.1.1.1.10"
	OIDIfHighSpeed   = "1.3.6.1.2.1.31.1.1.1.15"
	OIDIfAlias       = "1.3.6.1.2.1.31.1.1.1.18"
)

// IP-MIB ipAddrTable, indexed by IPv4 address.
const (
	OIDIPAdEntAddr    = "1.3.6.1.2.1.4.20.1.1"
	OIDIPAdEntIfIndex = "1.3.6.1.2.1.4.20.1.2"
	OIDIPAdEntNetMask = "1.3.6.1.2.1.4.20.1.3"
)

// IP-FORWARD-MIB ipCidrRouteTable, indexed by dest.mask.tos.nexthop.
const (
	OIDIPCidrRouteIfIndex = "1.3.6.1.2.1.4.24.4.1.5"
	OIDIPCidrRouteType    = "1.3.6.1.2.1.4.24.4.1.6"
	OIDIPCidrRouteProto   = "1.3.6.1.2.1.4.24.4.1.7"
	OIDIPCidrRouteMetric1 = "1.3.6.1.2.1.4.24.4.1.11"
)

// LLDP-MIB. The remote table is indexed by timeMark.localPortNum.remIndex, so the
// local port is the second component of the index suffix.
const (
	OIDLLDPLocPortID     = "1.0.8802.1.1.2.1.3.7.1.3"
	OIDLLDPLocPortDesc   = "1.0.8802.1.1.2.1.3.7.1.4"
	OIDLLDPRemChassisID  = "1.0.8802.1.1.2.1.4.1.1.5"
	OIDLLDPRemPortID     = "1.0.8802.1.1.2.1.4.1.1.7"
	OIDLLDPRemPortDesc   = "1.0.8802.1.1.2.1.4.1.1.8"
	OIDLLDPRemSysName    = "1.0.8802.1.1.2.1.4.1.1.9"
	OIDLLDPRemSysDesc    = "1.0.8802.1.1.2.1.4.1.1.10"
	OIDLLDPRemManAddrTbl = "1.0.8802.1.1.2.1.4.2.1"
	// lldpRemManAddrIfId. Walked only to enumerate the table: the management address
	// itself lives in the row's INDEX, not in any column.
	OIDLLDPRemManAddrIfID = "1.0.8802.1.1.2.1.4.2.1.4"
)

// CISCO-CDP-MIB cdpCacheTable, indexed by ifIndex.deviceIndex.
const (
	OIDCDPCacheAddressType = "1.3.6.1.4.1.9.9.23.1.2.1.1.3"
	OIDCDPCacheAddress     = "1.3.6.1.4.1.9.9.23.1.2.1.1.4"
	OIDCDPCacheDeviceID    = "1.3.6.1.4.1.9.9.23.1.2.1.1.6"
	OIDCDPCacheDevicePort  = "1.3.6.1.4.1.9.9.23.1.2.1.1.7"
	OIDCDPCachePlatform    = "1.3.6.1.4.1.9.9.23.1.2.1.1.8"
)

// ENTITY-MIB, used for chassis model and serial number across vendors.
const (
	OIDEntPhysicalDescr       = "1.3.6.1.2.1.47.1.1.1.1.2"
	OIDEntPhysicalClass       = "1.3.6.1.2.1.47.1.1.1.1.5"
	OIDEntPhysicalName        = "1.3.6.1.2.1.47.1.1.1.1.7"
	OIDEntPhysicalModelName   = "1.3.6.1.2.1.47.1.1.1.1.13"
	OIDEntPhysicalSerialNum   = "1.3.6.1.2.1.47.1.1.1.1.11"
	OIDEntPhysicalSoftwareRev = "1.3.6.1.2.1.47.1.1.1.1.10"
)

// entPhysicalClass value for the chassis itself.
const EntPhysicalClassChassis = 3
