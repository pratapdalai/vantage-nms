package devconf

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// "no" and the line it is about do not always undo that line and nothing else. Every case
// here did harm, or was refused, when a plan was made without knowing the command.
func TestARestoreKnowsWhatACommandDoes(t *testing.T) {
	const (
		pim   = "router bgp 65000\n neighbor PG peer-group\n neighbor PG remote-as 65001\n"
		peer  = pim + " neighbor 10.0.0.1 remote-as 65001\n neighbor 10.0.0.1 description core\n neighbor 10.0.0.1 password 7 0822455D0A16\n address-family ipv4\n  neighbor 10.0.0.1 activate\n exit-address-family"
		trunk = "interface Gi1/0/1\n switchport trunk allowed vlan 10,20,30\n switchport trunk allowed vlan add 40,50\n switchport mode trunk"
		acl   = "access-list 10 permit 10.0.0.1\naccess-list 10 permit 10.0.0.2\naccess-list 10 permit 10.0.0.3"
	)
	group := strings.Replace(peer, "10.0.0.1 remote-as 65001", "10.0.0.1 peer-group PG", 1)
	for _, c := range []struct{ name, platform, from, to, want string }{
		// Ports that say nothing about being shut down.
		{"a routed port that is switched again", "cisco_nxos",
			"interface Ethernet1/1\n  no switchport\n  mtu 9216\n  ip address 10.0.0.1/30\n  no shutdown",
			"interface Ethernet1/1\n  switchport access vlan 10\n  mtu 9216",
			"interface Ethernet1/1\n  no ip address 10.0.0.1/30\n  switchport\n  switchport access vlan 10\n  no shutdown"},
		{"a switched port that is routed, and down", "cisco_nxos",
			"interface Ethernet1/1\n  mtu 9216", "interface Ethernet1/1\n  no switchport\n  mtu 9216",
			"interface Ethernet1/1\n  no switchport\n  shutdown"},
		{"one the device does not show yet", "cisco_nxos",
			"interface Vlan1\n  mtu 1", "interface Vlan1\n  mtu 1\ninterface Ethernet1/2\n  no switchport\ninterface Ethernet1/3\n  no switchport\n  no shutdown\ninterface Ethernet1/4\n  mtu 1\ninterface Vlan2\n  mtu 1",
			"interface Ethernet1/2\n  no switchport\n  shutdown\ninterface Ethernet1/3\n  no switchport\n  no shutdown\ninterface Ethernet1/4\n  mtu 1\ninterface Vlan2\n  mtu 1"},
		{"a routed port that goes down", "cisco_nxos",
			"interface Ethernet1/1\n  no switchport\n  no shutdown", "interface Ethernet1/1\n  no switchport",
			"interface Ethernet1/1\n  shutdown"},
		{"and one that comes up", "cisco_nxos",
			"interface Vlan10\n  mtu 1500", "interface Vlan10\n  mtu 1500\n  no shutdown",
			"interface Vlan10\n  no shutdown"},
		{"a switched port that comes up", "cisco_nxos",
			"interface Ethernet1/1\n  shutdown\n  mtu 1", "interface Ethernet1/1\n  mtu 1",
			"interface Ethernet1/1\n  no shutdown"},
		{"down by itself where the system says so", "cisco_nxos",
			"system default switchport shutdown\ninterface Ethernet1/1\n  no shutdown\n  mtu 1",
			"system default switchport shutdown\ninterface Ethernet1/1\n  mtu 1",
			"interface Ethernet1/1\n  shutdown"},
		{"a subinterface", "cisco_nxos",
			"interface Ethernet1/1.5\n  mtu 1\n  no shutdown", "interface Ethernet1/1.5\n  mtu 1",
			"interface Ethernet1/1.5\n  shutdown"},
		{"anything else is not shut down for want of a line", "cisco_nxos",
			"interface mgmt0\n  no shutdown\nrouter bgp 1\n  neighbor 10.0.0.1\n    no shutdown\n    remote-as 1",
			"interface mgmt0\n  mtu 1\nrouter bgp 1\n  neighbor 10.0.0.1\n    remote-as 1",
			"interface mgmt0\n  mtu 1"},
		{"on EOS a service is", "arista_eos",
			"management api http-commands\n   protocol http\n   no shutdown", "management api http-commands\n   protocol http",
			"management api http-commands\n   shutdown"},
		{"passive by default", "cisco_iosxe",
			"router ospf 1\n passive-interface default\n no passive-interface Gi1\n no passive-interface Gi2",
			"router ospf 1\n passive-interface default\n no passive-interface Gi1",
			"router ospf 1\n passive-interface Gi2"},
		{"and not", "cisco_iosxe",
			"router ospf 1\n passive-interface default\n no passive-interface Gi1", "router ospf 1\n router-id 1.1.1.1",
			"router ospf 1\n no passive-interface default\n router-id 1.1.1.1"},

		// VLANs.
		{"one VLAN more", "cisco_nxos",
			"vlan 1,10\nvlan 10\n  name users", "vlan 1,10,20\nvlan 10\n  name users\nvlan 20\n  name voice",
			"vlan 20\n  name voice"},
		{"one VLAN less", "cisco_iosxe", "vlan 10,20-22\n!\nip routing", "vlan 10,20,22\n!\nip routing", "no vlan 21"},
		{"a VLAN that loses its name", "cisco_nxos", "vlan 1,10,20\nvlan 20\n  name voice", "vlan 1,10,20",
			"vlan 20\n  no name voice"},
		{"one that gets a name", "arista_eos",
			"vlan 10,20,30\nvlan 40\n   name x", "vlan 10,20\nvlan 30\n   name y\nvlan 40\n   name x",
			"vlan 30\n   name y"},
		{"VLANs that come and go", "arista_eos",
			"vlan 15\n   name old\nvlan 10,20", "vlan 7,10,30-32", "vlan 7,30-32\nno vlan 15,20"},
		{"VLANs that are always there", "cisco_iosxe", "vlan 1,1002-1005,1100", "vlan 1100-1101", "vlan 1101"},

		// Lists.
		{"an entry of a numbered list", "cisco_ios", acl, strings.Replace(acl, "\naccess-list 10 permit 10.0.0.2", "", 1),
			"no access-list 10\naccess-list 10 permit 10.0.0.1\naccess-list 10 permit 10.0.0.3"},
		{"another at its end", "cisco_ios", acl, acl + "\naccess-list 10 deny any log\nip routing",
			"access-list 10 deny any log\nip routing"},
		{"all of it", "cisco_ios", acl + "\nline vty 0 4\n access-class 10 in", "line vty 0 4\n login",
			"line vty 0 4\n no access-class 10 in\n login\nno access-list 10"},
		{"the first line of a trunk", "cisco_iosxe", trunk, strings.Replace(trunk, "10,20,30", "10,20", 1),
			"interface Gi1/0/1\n switchport trunk allowed vlan 10,20\n switchport trunk allowed vlan add 40,50"},
		{"the second", "cisco_iosxe", trunk, strings.Replace(trunk, "40,50", "40,60", 1),
			"interface Gi1/0/1\n switchport trunk allowed vlan 10,20,30\n switchport trunk allowed vlan add 40,60"},
		{"both", "cisco_iosxe", trunk, "interface Gi1/0/1\n switchport mode trunk",
			"interface Gi1/0/1\n no switchport trunk allowed vlan"},

		// Addresses.
		{"an interface without an address", "cisco_iosxe",
			"interface Vlan10\n ip address 10.1.0.1 255.255.255.0 secondary\n ip address 10.0.0.1 255.255.255.0", "interface Vlan10\n no ip address",
			"interface Vlan10\n no ip address 10.1.0.1 255.255.255.0 secondary\n no ip address"},
		{"or without the line", "cisco_iosxe",
			"interface Gi1\n no switchport\n ip address 10.1.0.1 255.255.255.0 secondary\n ip address 10.0.0.1 255.255.255.0\n mtu 9000", "interface Gi1\n switchport mode access",
			"interface Gi1\n no mtu 9000\n no ip address 10.1.0.1 255.255.255.0 secondary\n no ip address 10.0.0.1 255.255.255.0\n switchport\n switchport mode access"},
		{"another address", "cisco_iosxe",
			"interface Vlan10\n ip address 10.1.0.1 255.255.255.0 secondary\n ip address 10.0.0.1 255.255.255.0", "interface Vlan10\n ip address 10.1.0.1 255.255.255.0 secondary\n ip address 10.0.0.2 255.255.255.0",
			"interface Vlan10\n ip address 10.0.0.2 255.255.255.0"},
		{"the one it had becomes a further one", "cisco_iosxe",
			"interface Vlan10\n ip address 10.0.0.1 255.255.255.0", "interface Vlan10\n ip address 10.0.0.1 255.255.255.0 secondary\n ip address 10.9.0.1 255.255.255.0",
			"interface Vlan10\n ip address 10.9.0.1 255.255.255.0\n ip address 10.0.0.1 255.255.255.0 secondary"},

		// Policies.
		{"a class of a queuing policy", "cisco_nxos",
			"policy-map type queuing out\n  class type queuing c-out-8q-q-default\n    bandwidth remaining percent 100",
			"policy-map type queuing out\n  class type queuing c-out-8q-q3\n    bandwidth remaining percent 20\n  class type queuing c-out-8q-q-default\n    bandwidth remaining percent 100",
			"policy-map type queuing out\n  class type queuing c-out-8q-q3\n    bandwidth remaining percent 20"},
		{"the default class of another kind", "cisco_nxos",
			"policy-map type qos P\n  class type qos class-default\n    set qos-group 1",
			"policy-map type qos P\n  class A\n    set qos-group 2\n  class type qos class-default\n    set qos-group 1",
			"policy-map type qos P\n  class A\n    set qos-group 2"},

		// What others are made with.
		{"a feature", "cisco_nxos",
			"feature hsrp\nfeature vpc\ninterface Vlan10\n  no shutdown\n  hsrp 10\n    ip 10.0.0.1\ninterface port-channel10\n  switchport mode trunk\n  vpc 10",
			"interface Vlan10\n  no shutdown\ninterface port-channel10\n  switchport mode trunk",
			"interface Vlan10\n  no hsrp 10\ninterface port-channel10\n  no vpc 10\nno feature vpc\nno feature hsrp"},
		{"a class and a policy", "cisco_iosxe",
			"class-map match-any VOICE\n match dscp ef\npolicy-map WAN\n class VOICE\n  priority\ninterface Gi1\n service-policy output WAN",
			"class-map match-any VOIP\n match dscp ef\npolicy-map WAN2\n class VOIP\n  priority\ninterface Gi1\n service-policy output WAN2",
			"class-map match-any VOIP\n match dscp ef\npolicy-map WAN2\n class VOIP\n  priority\ninterface Gi1\n no service-policy output WAN\n service-policy output WAN2\nno policy-map WAN\nno class-map match-any VOICE"},
		{"a class of the same name", "cisco_iosxe",
			"class-map match-any A\n match dscp ef", "class-map match-all A\n match dscp ef",
			"no class-map match-any A\nclass-map match-all A\n match dscp ef"},
		{"a VRF", "cisco_iosxe",
			"ip domain name a\nvrf definition A\n rd 1:1\nrouter bgp 65000\n address-family ipv4 vrf A\n  redistribute static\nip route vrf A 0.0.0.0 0.0.0.0 10.0.0.1",
			"router bgp 65000\n address-family ipv4\n  redistribute static",
			"no ip route vrf A 0.0.0.0 0.0.0.0 10.0.0.1\nno ip domain name a\nrouter bgp 65000\n no address-family ipv4 vrf A\n address-family ipv4\n  redistribute static\nno vrf definition A"},
		{"and back", "cisco_iosxe",
			"router bgp 65000\n address-family ipv4\n  redistribute static",
			"ip domain name a\nvrf definition A\n rd 1:1\nrouter bgp 65000\n address-family ipv4\n  redistribute static\nip route vrf A 0.0.0.0 0.0.0.0 10.0.0.1",
			"ip domain name a\nvrf definition A\n rd 1:1\nip route vrf A 0.0.0.0 0.0.0.0 10.0.0.1"},
		{"another number for the whole of BGP", "cisco_iosxe",
			"router bgp 65000\n bgp router-id 1.1.1.1", "router bgp 65001\n bgp router-id 1.1.1.1",
			"no router bgp 65000\nrouter bgp 65001\n bgp router-id 1.1.1.1"},

		// Neighbours, accounts, names.
		{"a neighbour that joins a group", "cisco_iosxe", peer, group,
			"router bgp 65000\n no neighbor 10.0.0.1 remote-as 65001\n neighbor 10.0.0.1 peer-group PG\n neighbor 10.0.0.1 description core\n neighbor 10.0.0.1 password 7 0822455D0A16\n address-family ipv4\n  neighbor 10.0.0.1 activate"},
		{"and leaves it", "cisco_iosxe", group, peer,
			"router bgp 65000\n no neighbor 10.0.0.1 peer-group PG\n neighbor 10.0.0.1 remote-as 65001\n neighbor 10.0.0.1 description core\n neighbor 10.0.0.1 password 7 0822455D0A16\n address-family ipv4\n  neighbor 10.0.0.1 activate"},
		{"the line that makes it goes last", "cisco_iosxe",
			pim + " neighbor 10.0.0.1 description core\n neighbor 10.0.0.1 peer-group PG", strings.TrimSpace(pim),
			"router bgp 65000\n no neighbor 10.0.0.1 description core\n no neighbor 10.0.0.1 peer-group PG"},
		{"another group", "cisco_iosxe", group, strings.Replace(group, "10.0.0.1 peer-group PG", "10.0.0.1 peer-group PH", 1),
			"router bgp 65000\n neighbor 10.0.0.1 peer-group PH"},
		{"a neighbour that is gone is not switched on first", "cisco_iosxe",
			"router bgp 1\n neighbor 10.0.0.1 remote-as 1\n address-family ipv4\n  no neighbor 10.0.0.1 activate", "router bgp 1\n address-family ipv4",
			"router bgp 1\n no neighbor 10.0.0.1 remote-as 1"},
		{"another password", "cisco_nxos",
			"username bob password 5 $5$aa role network-admin\nusername bob role vdc-admin", "username bob password 5 $5$bb role network-admin\nusername bob role vdc-admin",
			"username bob password 5 $5$bb role network-admin"},
		{"another name", "cisco_iosxe", "hostname a", "hostname b", "hostname b"},

		// The rest of a line.
		{"routes that are no longer redistributed", "cisco_iosxe",
			"router ospf 1\n redistribute static subnets route-map R\n redistribute bgp 65000 subnets\n network 10.0.0.0 0.255.255.255 area 0", "router ospf 1\n network 10.0.0.0 0.255.255.255 area 0",
			"router ospf 1\n no redistribute bgp 65000\n no redistribute static"},
		{"and those that are, another way", "cisco_iosxe",
			"router ospf 1\n redistribute static subnets route-map R", "router ospf 1\n redistribute static subnets",
			"router ospf 1\n no redistribute static subnets route-map R\n redistribute static subnets"},
		{"NX-OS takes it with the options", "cisco_nxos",
			"router ospf 1\n  redistribute static route-map R\n  router-id 1.1.1.1", "router ospf 1\n  router-id 1.1.1.1",
			"router ospf 1\n  no redistribute static route-map R"},
		{"half a command is not one", "arista_eos",
			"no enable password\nno aaa root", "enable password sha512 $6$abc\naaa root secret sha512 $6$def",
			"enable password sha512 $6$abc\naaa root secret sha512 $6$def"},

		// Text.
		{"a comment", "arista_eos",
			"interface Ethernet1\n   mtu 9000", "interface Ethernet1\n   !! owned by B\n   !! ask first\n   mtu 9000",
			"interface Ethernet1\n   !! owned by B\n   !! ask first"},
		{"another one", "arista_eos",
			"interface Ethernet1\n   !! owned by A\n   mtu 9000", "interface Ethernet1\n   !! owned by B\n   mtu 9000",
			"interface Ethernet1\n   no comment\n   !! owned by B"},
		{"none", "arista_eos",
			"interface Ethernet1\n   !! owned by A\n   mtu 9000", "interface Ethernet1\n   mtu 9000",
			"interface Ethernet1\n   no comment"},
		{"spaces in a banner", "arista_eos",
			"banner login\n   KEEP\nEOF", "banner login\nKEEP\nEOF", "no banner login\nbanner login\nKEEP\nEOF"},
		{"a script", "arista_eos",
			"event-handler H\n   trigger on-boot\n   action bash\n      echo one\n      exit\n      EOF\nhostname a", "event-handler H\n   trigger on-boot\n   action bash\n      echo two\n      exit\n      EOF\nhostname b",
			"event-handler H\n   no action bash\n   action bash\n      echo two\n      exit\n      EOF\nhostname b"},
		{"a macro", "cisco_ios",
			"macro name desk\nswitchport mode access\nspanning-tree portfast\n@\nip routing", "macro name desk\nswitchport mode access\n@\nip routing",
			"no macro name desk\nmacro name desk\nswitchport mode access\n@"},
		{"the banner of a VPN group", "cisco_ios",
			"crypto isakmp client configuration group G\n key abc\n banner ^Cwelcome\nreload is planned ^C\n pool P", "crypto isakmp client configuration group G\n key abc\n banner ^Call is\nwell ^C\n pool P",
			"crypto isakmp client configuration group G\n no banner\n banner #all is\nwell #"},

		{"on IOS it separates blocks", "cisco_iosxe", "a b", "a b\n!! owned by B", ""},

		// What a line adds to, what goes along with it, and what there can be only one of.
		{"an account that is no longer an administrator", "cisco_iosxe", "username bob privilege 15 secret 9 $9$aa",
			"username bob secret 9 $9$aa",
			"username bob privilege 1\nusername bob secret 9 $9$aa"},
		{"or not by its role", "cisco_nxos", "username bob password 5 $5$aa  role network-admin",
			"username bob password 5 $5$aa  role network-operator",
			"username bob password 5 $5$aa  role network-operator\nno username bob role network-admin"},
		{"but still by a line of its own", "cisco_nxos", "username bob password 5 $5$aa  role network-admin",
			"username bob password 5 $5$aa  role network-operator\nusername bob role network-admin",
			"username bob password 5 $5$aa  role network-operator\nusername bob role network-admin"},
		{"another kind of credential", "cisco_iosxe", "username bob secret 5 $1$aa\nusername bob aaa attribute list L\nusername bob autocommand x",
			"username bob password 7 0822\nusername bob aaa attribute list L",
			"no username bob\nusername bob password 7 0822\nusername bob aaa attribute list L"},
		{"what else its line said", "cisco_iosxe", "username bob privilege 15 view V secret 9 a",
			"username bob privilege 15 secret 9 a",
			"no username bob\nusername bob privilege 15 secret 9 a"},
		{"both, on EOS", "arista_eos", "username bob privilege 15 role network-admin secret sha512 a\nusername bob ssh-key k",
			"username bob secret sha512 a\nusername bob ssh-key k",
			"username bob privilege 1\nusername bob secret sha512 a\nno username bob role"},
		{"a VLAN more in a group", "arista_eos", "vlan 10\n   name x\nvlan 11-12\n   trunk group A",
			"vlan 5,11-12\n   trunk group A\nvlan 10\n   name x",
			"vlan 5\n   trunk group A"},
		{"one less", "arista_eos", "vlan 5,11-12\n   trunk group A",
			"vlan 11-12\n   trunk group A",
			"no vlan 5"},
		{"one that leaves it", "arista_eos", "vlan 11-12\n   trunk group A",
			"vlan 11\n   trunk group A\nvlan 12\n   trunk group B",
			"vlan 12\n   no trunk group A\n   trunk group B"},
		{"a group under another name", "cisco_iosxe", "router bgp 1\n neighbor PG peer-group\n neighbor PG remote-as 2\n neighbor 10.0.0.1 peer-group PG\n neighbor 10.0.0.1 description x\n neighbor 10.0.0.1 password 7 08\n address-family ipv4\n  neighbor PG send-community\n  neighbor 10.0.0.1 activate",
			"router bgp 1\n neighbor PH peer-group\n neighbor PH remote-as 2\n neighbor 10.0.0.1 peer-group PH\n neighbor 10.0.0.1 description x\n neighbor 10.0.0.1 password 7 08\n address-family ipv4\n  neighbor PH send-community\n  neighbor 10.0.0.1 activate",
			"router bgp 1\n address-family ipv4\n  no neighbor PG send-community\nrouter bgp 1\n no neighbor PG peer-group\n neighbor PH peer-group\n neighbor PH remote-as 2\n neighbor 10.0.0.1 peer-group PH\n neighbor 10.0.0.1 description x\n neighbor 10.0.0.1 password 7 08\n address-family ipv4\n  neighbor PH send-community\n  neighbor 10.0.0.1 activate"},
		{"a group that goes", "cisco_iosxe", "router bgp 1\n neighbor PG peer-group\n neighbor PG remote-as 2\n neighbor 10.0.0.1 peer-group PG\n neighbor 10.0.0.1 description x\n neighbor 10.0.0.9 remote-as 1\n address-family ipv4\n  neighbor 10.0.0.1 activate",
			"router bgp 1\n neighbor 10.0.0.9 remote-as 1\n address-family ipv4",
			"router bgp 1\n address-family ipv4\n  no neighbor 10.0.0.1 activate\nrouter bgp 1\n no neighbor 10.0.0.1 description x\n no neighbor PG peer-group"},
		{"and on EOS", "arista_eos", "router bgp 1\n   neighbor PG peer group\n   neighbor PG remote-as 2\n   neighbor 10.0.0.1 peer group PG\n   neighbor 10.0.0.9 remote-as 1",
			"router bgp 1\n   neighbor 10.0.0.9 remote-as 1",
			"router bgp 1\n   no neighbor PG peer group"},
		{"a VLAN of another number", "cisco_iosxe", "vlan 10\n name users",
			"vlan 20\n name users",
			"vlan 10\n no name users\nvlan 20\n name users\nno vlan 10"},
		{"two that swap names", "cisco_iosxe", "vlan 10\n name a\nvlan 20\n name b",
			"vlan 10\n name b\nvlan 20\n name a",
			"vlan 10\n no name a\nvlan 20\n no name b\nvlan 10\n name b\nvlan 20\n name a"},
		{"names can be alike on EOS", "arista_eos", "vlan 10\n   name users",
			"vlan 20\n   name users",
			"vlan 20\n   name users\nno vlan 10"},
		{"a VNI", "cisco_nxos", "vlan 1,10\nvlan 10\n  vn-segment 10010",
			"vlan 1,20\nvlan 20\n  vn-segment 10010",
			"vlan 10\n  no vn-segment 10010\nvlan 20\n  vn-segment 10010\nno vlan 10"},
		{"a vPC", "cisco_nxos", "interface port-channel9\n  switchport mode trunk\ninterface port-channel10\n  vpc 10",
			"interface port-channel9\n  switchport mode trunk\n  vpc 10\ninterface port-channel10\n  mtu 9216",
			"interface port-channel10\n  no vpc 10\ninterface port-channel9\n  vpc 10\ninterface port-channel10\n  mtu 9216"},
		{"a VRF under another name", "cisco_iosxe", "vrf definition A\n rd 1:1\n address-family ipv4\ninterface Vlan10\n vrf forwarding A\n ip address 10.0.0.1 255.255.255.0\nrouter bgp 1\n address-family ipv4 vrf A\n  redistribute static\nip route vrf A 0.0.0.0 0.0.0.0 10.0.0.9",
			"vrf definition B\n rd 1:1\n address-family ipv4\ninterface Vlan10\n vrf forwarding B\n ip address 10.0.0.1 255.255.255.0\nrouter bgp 1\n address-family ipv4 vrf B\n  redistribute static\nip route vrf B 0.0.0.0 0.0.0.0 10.0.0.9",
			"no ip route vrf A 0.0.0.0 0.0.0.0 10.0.0.9\nrouter bgp 1\n no address-family ipv4 vrf A\ninterface Vlan10\n no vrf forwarding A\nno vrf definition A\nvrf definition B\n rd 1:1\n address-family ipv4\ninterface Vlan10\n vrf forwarding B\n ip address 10.0.0.1 255.255.255.0\nrouter bgp 1\n address-family ipv4 vrf B\n  redistribute static\nip route vrf B 0.0.0.0 0.0.0.0 10.0.0.9"},
		{"a longer line does not say the shorter", "cisco_iosxe", "no spanning-tree vlan 10\nip routing",
			"spanning-tree vlan 10 priority 4096\nip routing",
			"spanning-tree vlan 10\nspanning-tree vlan 10 priority 4096"},
		{"what a new neighbour would do by itself", "cisco_iosxe", "router bgp 1\n neighbor PG peer-group\n neighbor PG remote-as 2\n neighbor 10.0.0.1 remote-as 2\n address-family ipv4\n  no neighbor 10.0.0.1 activate\n address-family vpnv4\n  neighbor 10.0.0.1 activate",
			"router bgp 1\n neighbor PG peer-group\n neighbor PG remote-as 2\n neighbor 10.0.0.1 peer-group PG\n address-family ipv4\n  no neighbor 10.0.0.1 activate\n address-family vpnv4\n  neighbor 10.0.0.1 activate",
			"router bgp 1\n no neighbor 10.0.0.1 remote-as 2\n neighbor 10.0.0.1 peer-group PG\n address-family ipv4\n  no neighbor 10.0.0.1 activate\nrouter bgp 1\n address-family vpnv4\n  neighbor 10.0.0.1 activate"},
		{"a port that is what all of them become", "cisco_nxos", "no system default switchport\ninterface Ethernet1/1\n  switchport\n  switchport access vlan 10",
			"interface Ethernet1/1\n  switchport access vlan 10",
			"system default switchport"},
		{"and the other way about", "cisco_nxos", "interface Ethernet1/1\n  no switchport\n  ip address 10.0.0.1/30",
			"no system default switchport\ninterface Ethernet1/1\n  ip address 10.0.0.1/30",
			"no system default switchport"},
		{"on EOS", "arista_eos", "switchport default mode routed\ninterface Ethernet1\n   switchport\n   mtu 9000",
			"interface Ethernet1\n   mtu 9000",
			"no switchport default mode routed"},
		{"a default route", "cisco_iosxe", "ip route 0.0.0.0 0.0.0.0 10.0.0.1\nip routing",
			"ip routing\nip route 0.0.0.0 0.0.0.0 10.0.0.2",
			"ip route 0.0.0.0 0.0.0.0 10.0.0.2\nno ip route 0.0.0.0 0.0.0.0 10.0.0.1"},
		{"the same hop, with another name", "cisco_iosxe", "ip route 0.0.0.0 0.0.0.0 10.0.0.1 name a\nip route 0.0.0.0 0.0.0.0 10.0.0.2",
			"ip route 0.0.0.0 0.0.0.0 10.0.0.3\nip route 0.0.0.0 0.0.0.0 10.0.0.1 name b",
			"ip route 0.0.0.0 0.0.0.0 10.0.0.3\nno ip route 0.0.0.0 0.0.0.0 10.0.0.2\nip route 0.0.0.0 0.0.0.0 10.0.0.1 name b"},
		{"a route inside a VRF", "cisco_nxos", "vrf context management\n  ip route 0.0.0.0/0 10.0.0.1",
			"vrf context management\n  ip route 0.0.0.0/0 10.0.0.2",
			"vrf context management\n  ip route 0.0.0.0/0 10.0.0.2\n  no ip route 0.0.0.0/0 10.0.0.1"},
		{"by an interface that goes", "cisco_iosxe", "interface Dialer1\n mtu 1\nip route 0.0.0.0 0.0.0.0 Dialer1",
			"ip route 0.0.0.0 0.0.0.0 10.0.0.1",
			"no ip route 0.0.0.0 0.0.0.0 Dialer1\nno interface Dialer1\nip route 0.0.0.0 0.0.0.0 10.0.0.1"},
		{"by one that stays", "cisco_iosxe", "ip route 0.0.0.0 0.0.0.0 Gi1 10.0.0.1",
			"ip route 0.0.0.0 0.0.0.0 Gi2",
			"ip route 0.0.0.0 0.0.0.0 Gi2\nno ip route 0.0.0.0 0.0.0.0 Gi1 10.0.0.1"},
		{"another gateway", "cisco_iosxe", "ip default-gateway 10.0.0.1",
			"ip default-gateway 10.0.0.2",
			"ip default-gateway 10.0.0.2"},
		{"a source of two words", "cisco_iosxe", "router isis\n redistribute isis ip level-2 into level-1 route-map R\n net 1",
			"router isis\n net 1",
			"router isis\n no redistribute isis ip level-2 into level-1"},
		{"text of another kind", "cisco_iosxe", "parameter-map type webauth global\n banner text ^Chello\nthere^C\n virtual-ip ipv4 192.0.2.1",
			"parameter-map type webauth global\n banner text ^Chello\nthere^C\n virtual-ip ipv4 192.0.2.2",
			"parameter-map type webauth global\n no virtual-ip ipv4 192.0.2.1\n virtual-ip ipv4 192.0.2.2"},
		{"or outside a block", "cisco_iosxe", "aaa authentication banner ^CHello\nthere\n^C\nip routing",
			"aaa authentication banner ^CHello\nyou\n^C\nip routing",
			"no aaa authentication banner\naaa authentication banner #Hello\nyou\n#"},
		{"an address that moves", "cisco_iosxe", "interface Vlan10\n ip address 10.0.0.1 255.255.255.0\ninterface Vlan20\n mtu 1500",
			"interface Vlan10\n mtu 1500\ninterface Vlan20\n mtu 1500\n ip address 10.0.0.1 255.255.255.0",
			"interface Vlan10\n no ip address\ninterface Vlan10\n mtu 1500\ninterface Vlan20\n ip address 10.0.0.1 255.255.255.0"},
		{"two that swap", "cisco_iosxe", "interface Vlan10\n ip address 10.0.0.1 255.255.255.0\ninterface Vlan20\n ip address 10.0.1.1 255.255.255.0",
			"interface Vlan10\n ip address 10.0.1.1 255.255.255.0\ninterface Vlan20\n ip address 10.0.0.1 255.255.255.0",
			"interface Vlan10\n no ip address\ninterface Vlan20\n no ip address\ninterface Vlan10\n ip address 10.0.1.1 255.255.255.0\ninterface Vlan20\n ip address 10.0.0.1 255.255.255.0"},
		{"a network inside another", "cisco_iosxe", "interface Vlan10\n ip address 10.0.0.1 255.255.0.0\n ipv6 address 2001:DB8::1/64\ninterface Vlan20\n mtu 1500",
			"interface Vlan10\n ip address 10.1.0.1 255.255.0.0\ninterface Vlan20\n mtu 1500\n ip address 10.0.7.1 255.255.255.0\n ipv6 address 2001:DB8::2/64",
			"interface Vlan10\n no ip address\n no ipv6 address 2001:DB8::1/64\ninterface Vlan10\n ip address 10.1.0.1 255.255.0.0\ninterface Vlan20\n ip address 10.0.7.1 255.255.255.0\n ipv6 address 2001:DB8::2/64"},
		{"an interface that goes into a VRF", "cisco_iosxe", "interface Vlan10\n ip address 10.0.0.1 255.255.0.0\n ip helper-address 1.1.1.1\n ipv6 address 2001:DB8::1/64\n mtu 1500",
			"interface Vlan10\n vrf forwarding A\n ip address 10.0.0.1 255.255.0.0\n ip helper-address 1.1.1.1\n ipv6 address 2001:DB8::1/64\n mtu 1500",
			"interface Vlan10\n vrf forwarding A\n ip address 10.0.0.1 255.255.0.0\n ipv6 address 2001:DB8::1/64"},
		{"or out of it", "cisco_nxos", "interface Vlan10\n  vrf member A\n  no ip redirects\n  ip address 10.0.0.1/24\n  mtu 9216\n  hsrp 10\n    ip 10.0.0.9",
			"interface Vlan10\n  no ip redirects\n  ip address 10.0.0.1/24\n  mtu 9216\n  hsrp 10\n    ip 10.0.0.9",
			"interface Vlan10\n  no vrf member A\n  no ip redirects\n  ip address 10.0.0.1/24\n  hsrp 10\n    ip 10.0.0.9"},
		{"an image that is to be started first", "cisco_iosxe",
			"boot system flash:new.bin\nip routing", "boot system flash:old.bin\nboot system flash:new.bin\nip routing",
			"no boot system flash:new.bin\nboot system flash:old.bin\nboot system flash:new.bin"},
		{"and one that is not", "cisco_iosxe",
			"boot system flash:new.bin\nip routing", "boot system flash:new.bin\nboot system flash:old.bin\nip routing", "boot system flash:old.bin"},
		{"the peers of a crypto map", "cisco_iosxe",
			"crypto map M 10 ipsec-isakmp\n set peer 192.0.2.2\n set transform-set T\n match address A", "crypto map M 10 ipsec-isakmp\n set peer 192.0.2.1\n set peer 192.0.2.2\n set transform-set T\n match address A",
			"crypto map M 10 ipsec-isakmp\n no set peer 192.0.2.2\n set peer 192.0.2.1\n set peer 192.0.2.2"},
		{"a line that is open no more", "cisco_iosxe",
			"line vty 0 4\n no login\n transport input ssh", "line vty 0 4\n login local\n transport input ssh", "line vty 0 4\n login local"},
		{"or as it is by itself", "cisco_iosxe",
			"line vty 0 4\n no login\n transport input ssh", "line vty 0 4\n transport input ssh", "line vty 0 4\n login"},
		{"entries of a list, whose order counts", "cisco_iosxe", "ip access-list extended X\n permit ip any any\n deny ip any any",
			"ip access-list extended X\n deny ip any any\n permit ip any any",
			"ip access-list extended X\n no permit ip any any\n permit ip any any"},

		{"an account of which only another line stays", "cisco_iosxe",
			"username bob secret 9 a\nusername bob aaa attribute list L", "username bob aaa attribute list L",
			"no username bob\nusername bob aaa attribute list L"},
		{"a network around another", "cisco_iosxe",
			"interface Vlan10\n ip address 10.0.7.1 255.255.255.0\n mtu 1500\ninterface Vlan20\n mtu 1500", "interface Vlan10\n mtu 1500\ninterface Vlan20\n mtu 1500\n ip address 10.0.0.1 255.255.0.0",
			"interface Vlan10\n no ip address\ninterface Vlan20\n ip address 10.0.0.1 255.255.0.0"},
		{"and one inside another", "cisco_iosxe",
			"interface Vlan10\n ip address 10.0.0.1 255.255.0.0\n mtu 1500\ninterface Vlan20\n mtu 1500", "interface Vlan10\n mtu 1500\ninterface Vlan20\n mtu 1500\n ip address 10.0.7.1 255.255.255.0",
			"interface Vlan10\n no ip address\ninterface Vlan20\n ip address 10.0.7.1 255.255.255.0"},
		{"a further address that moves, and the first stays", "cisco_iosxe",
			"interface Vlan10\n ip address 10.0.1.1 255.255.255.0 secondary\n ip address 10.0.0.1 255.255.255.0\ninterface Vlan20\n no ip address", "interface Vlan10\n ip address 10.0.0.1 255.255.255.0\ninterface Vlan20\n ip address 10.0.1.1 255.255.255.0",
			"interface Vlan10\n no ip address 10.0.1.1 255.255.255.0 secondary\ninterface Vlan20\n ip address 10.0.1.1 255.255.255.0"},
		{"one of two", "cisco_nxos",
			"interface Vlan10\n  no shutdown\n  ipv6 address 2001:db8:1::1/64\n  ipv6 address 2001:db8:2::1/64\ninterface Vlan20\n  no shutdown", "interface Vlan10\n  no shutdown\n  ipv6 address 2001:db8:1::1/64\ninterface Vlan20\n  no shutdown\n  ipv6 address 2001:db8:2::1/64",
			"interface Vlan10\n  no ipv6 address 2001:db8:2::1/64\ninterface Vlan20\n  ipv6 address 2001:db8:2::1/64"},
		{"half of a network that moves", "arista_eos",
			"interface Vlan10\n   ip address 10.0.0.1/24\ninterface Vlan20\n   mtu 9000", "interface Vlan10\n   ip address 10.0.0.1/25\ninterface Vlan20\n   mtu 9000\n   ip address 10.0.0.129/25",
			"interface Vlan10\n   ip address 10.0.0.1/25\ninterface Vlan20\n   ip address 10.0.0.129/25"},
		{"the first address moves and a further one stays", "cisco_iosxe",
			"interface Vlan10\n ip address 10.0.1.1 255.255.255.0 secondary\n ip address 10.0.0.1 255.255.255.0\ninterface Vlan20\n mtu 1", "interface Vlan10\n ip address 10.0.1.1 255.255.255.0\ninterface Vlan20\n mtu 1\n ip address 10.0.0.1 255.255.255.0",
			"interface Vlan10\n no ip address\ninterface Vlan10\n ip address 10.0.1.1 255.255.255.0\ninterface Vlan20\n ip address 10.0.0.1 255.255.255.0"},
		{"in two VRFs it is not the same network", "cisco_iosxe",
			"interface Vlan10\n vrf forwarding A\n mtu 1500\ninterface Vlan20\n vrf forwarding B\n ip address 10.0.0.1 255.255.255.0", "interface Vlan10\n vrf forwarding A\n mtu 1500\n ip address 10.0.0.1 255.255.255.0\ninterface Vlan20\n vrf forwarding B",
			"interface Vlan10\n ip address 10.0.0.1 255.255.255.0\ninterface Vlan20\n no ip address 10.0.0.1 255.255.255.0"},
		{"an interface that goes needs no more than that", "cisco_nxos",
			"interface Vlan10\n  no shutdown\n  ip address 10.0.0.1/24\ninterface port-channel10\n  vpc 10\ninterface Vlan20\n  no shutdown\ninterface port-channel9\n  mtu 1500", "interface Vlan20\n  no shutdown\n  ip address 10.0.0.1/24\ninterface port-channel9\n  mtu 1500\n  vpc 10",
			"no interface port-channel10\nno interface Vlan10\ninterface Vlan20\n  ip address 10.0.0.1/24\ninterface port-channel9\n  vpc 10"},
		{"a group goes after those in it, wherever it stands", "cisco_iosxe",
			"router bgp 1\n neighbor 10.0.0.1 remote-as 1\n neighbor 10.0.0.1 description x\n neighbor PG peer-group\n neighbor 10.0.0.1 peer-group PG\n network 10.0.0.0", "router bgp 1\n network 10.0.0.0",
			"router bgp 1\n no neighbor 10.0.0.1 description x\n no neighbor 10.0.0.1 remote-as 1\n no neighbor PG peer-group"},
		{"a group that says nothing about itself", "cisco_iosxe",
			"router bgp 1\n neighbor PG peer-group\n neighbor 10.0.0.1 peer-group PG\n neighbor 10.0.0.1 description x", "router bgp 1\n neighbor PH peer-group\n neighbor 10.0.0.1 peer-group PH\n neighbor 10.0.0.1 description x",
			"router bgp 1\n no neighbor PG peer-group\n neighbor PH peer-group\n neighbor 10.0.0.1 peer-group PH\n neighbor 10.0.0.1 description x"},
		{"a routed port on EOS where all of them become that", "arista_eos",
			"interface Ethernet1\n   no switchport\n   mtu 9000", "switchport default mode routed\ninterface Ethernet1\n   mtu 9000",
			"switchport default mode routed"},

		// FortiOS closes its blocks, and does not indent all of them.
		{"a VDOM that has nothing in it any more is not deleted", "fortinet_fortios",
			"config vdom\nedit root\nnext\nedit A\nnext\nend\nconfig vdom\nedit A\nconfig firewall policy\n    edit 1\n    next\nend\nend",
			"config vdom\nedit root\nnext\nedit A\nnext\nend",
			"config vdom\nedit A\nconfig firewall policy\n    delete 1\nend\nnext\nend"},
		{"FortiOS says which VDOM", "fortinet_fortios",
			"config vdom\nedit root\nnext\nedit A\nnext\nend\nconfig vdom\nedit root\nconfig firewall policy\n    edit 1\n        set action accept\n    next\nend\nend\nconfig vdom\nedit A\nconfig firewall policy\n    edit 1\n        set action accept\n    next\nend\nend",
			"config vdom\nedit root\nnext\nedit A\nnext\nend\nconfig vdom\nedit root\nconfig firewall policy\n    edit 1\n        set action accept\n    next\nend\nend\nconfig vdom\nedit A\nconfig firewall policy\n    edit 1\n        set action deny\n    next\nend\nend",
			"config vdom\nedit A\nconfig firewall policy\n    edit 1\n        set action deny\n    next\nend\nnext\nend"},
	} {
		p, err := PlanBetween(lines(c.from), lines(c.to), planDriver(t, c.platform))
		if got := strings.Join((Plan{Body: p}).Commands(), "\n"); err != nil || got != c.want {
			t.Errorf("%s: %v\n%s\nwant\n%s", c.name, err, got, c.want)
		}
	}
}

// Four thousand VLANs do not fit in one command.
func TestALongListOfVLANsIsSentInParts(t *testing.T) {
	var odd []string
	for v := 3; v < 1000; v += 2 {
		odd = append(odd, fmt.Sprint(v))
	}
	p, err := PlanBetween(lines("vlan 10"), lines("vlan 10,"+strings.Join(odd, ",")), planDriver(t, "cisco_iosxe"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range texts(p) {
		if len(l) > 200 {
			t.Errorf("%d characters: %s", len(l), l)
		}
		got = append(got, strings.Split(strings.TrimPrefix(l, "vlan "), ",")...)
	}
	if !slices.Equal(got, odd) {
		t.Errorf("got %v", got)
	}
}

// Only the order is another one. That is a difference, and nothing here changes it.
func TestAnotherOrderIsNotNothing(t *testing.T) {
	policy := func(ids ...string) []string {
		out := []string{"config firewall policy"}
		for _, id := range ids {
			out = append(out, "    edit "+id, "        set action accept", "    next")
		}
		return append(out, "end")
	}
	d := planDriver(t, "fortinet_fortios")
	if p, err := PlanBetween(policy("1", "2"), policy("2", "1"), d); !errors.Is(err, ErrOnlyOrder) {
		t.Errorf("%v %v", p, err)
	}
	// A rollback that leaves the order as it is does not bring back what was there.
	d = planDriver(t, "cisco_iosxe")
	a, b := "interface Vlan10\n mtu 9000", "interface Vlan20\n shutdown"
	for _, c := range []struct {
		to    string
		exact bool
	}{{b + "\n no mtu\n" + a, false}, {a + "\n" + b + "\n no mtu", true}} {
		p, err := PlanRestore(padded(t, c.to, d.Key).Raw, d, DeviceContext{}, padded(t, a+"\n"+b, d.Key), nil, model.PushOptions{})
		if err != nil || slices.Contains(p.Rollback.Notes, model.NoteExact) != c.exact {
			t.Errorf("%v %v", p.Rollback.Notes, err)
		}
	}
}

// What a plan leaves out on purpose is not missing afterwards, and all else is.
func TestOnlyWhatCanBeSentIsLookedForAfterwards(t *testing.T) {
	conf := "interface Ethernet1\n mtu 9000\n!\nbanner login ^C\n! keep out !\n^C\n!\nip routing"
	for _, c := range []struct {
		platform, held string
		matches        bool
	}{
		{"cisco_iosxe", conf, true},
		{"cisco_iosxe", strings.Replace(conf, " mtu 9000\n!", " mtu 9000", 1), true},
		{"cisco_iosxe", strings.Replace(conf, "! keep out !", "!", 1), false},
		{"cisco_iosxe", strings.Replace(conf, "mtu 9000", "mtu 1500", 1), false},
		{"arista_eos", "interface Ethernet1\n mtu 9000\n !! owned by B", false},
	} {
		want := lines(conf)
		if c.platform == "arista_eos" {
			want = lines("interface Ethernet1\n mtu 9000")
		}
		v := Verify(Plan{}, want, nil, Prepared{Lines: lines(c.held)}, planDriver(t, c.platform))
		if v.Matches != c.matches {
			t.Errorf("%+v for\n%s", v, c.held)
		}
	}
}

// A device takes "^C" for a caret, and ends the banner at the next one.
func TestABannerThatWouldEndEarlyIsNotSent(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	cur := padded(t, "ip routing", d.Key)
	for body, bad := range map[string]bool{
		"banner motd ^C\n ( ^.^ )\nno ip routing\n^C": true,
		"banner motd #\nroom #4\nno ip routing\n#":    false, // ends where it says
		"banner motd ^C\nkeep out\n^C":                false,
		"banner motd ^Ckeep ^ out^C":                  false,
		"banner motd ^Ckeep ^ out\nno ip routing\n^C": true,
	} {
		if _, err := PlanSnippet(body, d, DeviceContext{}, cur, nil, model.PushOptions{}); errors.Is(err, ErrBannerEnds) != bad {
			t.Errorf("%q: %v", body, err)
		}
	}
	// A restore picks another character, and says so if there is none.
	every := " ( ^.^ ) #%~@$|+=*&;_<>[]{}\nno ip routing"
	for text, bad := range map[string]bool{every: true, strings.Replace(every, "}", "", 1): false} {
		_, err := PlanRestore(padded(t, "ip routing\nbanner login ^C\n"+text+"\n^C", d.Key).Raw, d, DeviceContext{}, cur, nil, model.PushOptions{})
		if errors.Is(err, ErrBannerEnds) != bad {
			t.Errorf("%q: %v", text, err)
		}
	}
	if _, err := PlanSnippet("banner motd\nkeep ^ out\nEOF", planDriver(t, "arista_eos"), DeviceContext{}, padded(t, "ip routing", "arista_eos"), nil, model.PushOptions{}); err != nil {
		t.Error(err)
	}
}

// Where a line stands means nothing, except where it does. A device that shows what was put
// back somewhere else holds what it should, and if that were called a difference the change
// would be undone again, every time.
func TestTheOrderOfLinesCountsWhereItMeansSomething(t *testing.T) {
	for _, c := range []struct {
		name, want, held string
		matches          bool
	}{
		{"blocks", "route-map A permit 10\n set metric 1\nroute-map B permit 10\n set metric 2", "route-map B permit 10\n set metric 2\nroute-map A permit 10\n set metric 1", true},
		{"blocks of one kind", "class-map match-any A\n match dscp 1\nclass-map match-any B\n match dscp 2", "class-map match-any B\n match dscp 2\nclass-map match-any A\n match dscp 1", true},
		{"lines", "ntp server 1.1.1.1\nlogging host 3.3.3.3\nntp server 2.2.2.2", "ntp server 2.2.2.2\nlogging host 3.3.3.3\nntp server 1.1.1.1", true},
		{"lines in a block", "interface Vlan10\n mtu 9000\n shutdown", "interface Vlan10\n shutdown\n mtu 9000", true},
		{"a line in another block", "interface Vlan10\n mtu 9000\ninterface Vlan20\n shutdown", "interface Vlan10\n shutdown\ninterface Vlan20\n mtu 9000", false},
		{"an access list", "ip access-list extended X\n permit ip any any\n deny ip any any", "ip access-list extended X\n deny ip any any\n permit ip any any", false},
		{"a numbered one", "access-list 10 permit any\naccess-list 10 deny any", "access-list 10 deny any\naccess-list 10 permit any", false},
		{"a policy", "policy-map P\n class A\n  police 1\n class B\n  police 2", "policy-map P\n class B\n  police 2\n class A\n  police 1", false},
		{"servers", "aaa group server radius R\n server name A\n server name B", "aaa group server radius R\n server name B\n server name A", false},
		{"images", "boot system flash:a.bin\nboot system flash:b.bin", "boot system flash:b.bin\nboot system flash:a.bin", false},
		{"what nothing is known about", "frobnicate this 1\nfrobnicate this 2", "frobnicate this 2\nfrobnicate this 1", false},
		{"one of a kind", "frobnicate this 1\ntwiddle that 2", "twiddle that 2\nfrobnicate this 1", true},
		{"keys", "crypto isakmp key 6 A address 1.1.1.1\ncrypto isakmp key 6 B address 2.2.2.2", "crypto isakmp key 6 B address 2.2.2.2\ncrypto isakmp key 6 A address 1.1.1.1", true},
		{"members", "object-group service S\n tcp eq 22\n tcp eq 443\n tcp range 1 9", "object-group service S\n tcp range 1 9\n tcp eq 443\n tcp eq 22", true},
		{"translations", "ip nat inside source static 10.0.0.1 1.1.1.1\nip nat inside source static 10.0.0.2 1.1.1.2", "ip nat inside source static 10.0.0.2 1.1.1.2\nip nat inside source static 10.0.0.1 1.1.1.1", true},
		{"transform sets", "crypto ipsec transform-set A esp-aes\ncrypto ipsec transform-set B esp-3des", "crypto ipsec transform-set B esp-3des\ncrypto ipsec transform-set A esp-aes", true},
		{"empty blocks", "ip vrf A\nip vrf B\nvrf definition C\nvrf definition D", "ip vrf B\nip vrf A\nvrf definition D\nvrf definition C", true},
		{"a class that is matched by nothing", "class-map match-any A\nclass-map match-any B", "class-map match-any B\nclass-map match-any A", true},
		{"schedules", "ip sla schedule 1 life forever\nip sla schedule 2 life forever", "ip sla schedule 2 life forever\nip sla schedule 1 life forever", true},
		{"servers of the old kind", "radius-server host 1.1.1.1\nradius-server host 2.2.2.2", "radius-server host 2.2.2.2\nradius-server host 1.1.1.1", false},
		{"name servers", "ip name-server 1.1.1.1\nip name-server 2.2.2.2", "ip name-server 2.2.2.2\nip name-server 1.1.1.1", false},
	} {
		d := planDriver(t, "cisco_iosxe")
		if v := Verify(Plan{}, lines(c.want), nil, Prepared{Lines: lines(c.held)}, d); v.Matches != c.matches {
			t.Errorf("%s: %+v", c.name, v)
		}
		// The planner and the read-back have to agree.
		if _, err := PlanBetween(lines(c.held), lines(c.want), d); errors.Is(err, ErrOnlyOrder) != (c.matches || c.name == "a policy") && c.name != "a policy" {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// What was taken out and is put back goes to the end, on a device that keeps lines in the
	// order they were typed. That is what was asked for.
	for from, want := range map[string]string{
		"crypto isakmp key 6 B address 2.2.2.2": "crypto isakmp key 6 A address 1.1.1.1\ncrypto isakmp key 6 B address 2.2.2.2",
		"object-group service S\n tcp eq 443":   "object-group service S\n tcp eq 22\n tcp eq 443",
	} {
		to := padded(t, want, "cisco_iosxe")
		held := restoreOnto(t, "cisco_iosxe", padded(t, from, "cisco_iosxe"), to.Raw)
		if v := Verify(Plan{}, to.Lines, nil, Prepared{Raw: held, Lines: lines(held)}, planDriver(t, "cisco_iosxe")); !v.Matches {
			t.Errorf("%s: %+v", from, v)
		}
	}
	v := Verify(Plan{}, lines("class-map A\n match dscp 1\nclass-map B\n match dscp 2"), nil,
		Prepared{Lines: lines("class-map B\n match dscp 3\nclass-map A\n match dscp 1")}, planDriver(t, "cisco_iosxe"))
	if v.ResidualAdds != 1 || v.ResidualRemoves != 1 || v.Residual[0].Around == nil {
		t.Errorf("%+v", v)
	}
}

// A device can say more than one name for the same thing, and refuse the second.
func TestWhatADeviceSaysWithAPercentSign(t *testing.T) {
	for _, key := range []string{"cisco_ios", "cisco_iosxe"} {
		d := planDriver(t, key)
		for reply, refused := range map[string]bool{
			"% NOTE: This new crypto map will remain disabled until a peer\n        and a valid access list have been configured.": false,
			"% Warning: use /31 mask on non point-to-point interface cautiously":                                                   false,
			"% Access VLAN does not exist. Creating vlan 20":                                                                       false,
			"% Interface GigabitEthernet0/1 IPv4 disabled and address(es) removed due to enabling VRF A":                           false,
			"% Not all config may be removed and may reappear after reactivating the sub-interface":                                false,
			"% Access VLAN does not exist.\n% Invalid input detected at '^' marker.":                                               true,
			"% IPv4 and IPv6 addresses from all interfaces in VRF A have been removed":                                             false,
			"% IP addresses from all interfaces in VRF A have been removed":                                                        false,
			"% Generating 2048 bit RSA keys, keys will be non-exportable...":                                                       false,
			"% 10.0.0.0 overlaps with Vlan10":                                                                                      true,
			"%VLAN #20 and #10 have an identical name: users":                                                                      true,
			"Command authorization failed.":                                                                                        true,
			"%LINK-3-UPDOWN: Interface Vlan10, changed state to up":                                                                false,
		} {
			if d.IsCommandError(reply) != refused {
				t.Errorf("%s: %q", key, reply)
			}
		}
		for reply, asks := range map[string]bool{
			"This operation will remove all username related configurations with same name.\r\nDo you want to continue? [confirm]": true,
			"Proceed with reload? [confirm]": false,
		} {
			if d.AsksToProceed(reply) != asks {
				t.Errorf("%s: %q", key, reply)
			}
		}
	}
	if d := planDriver(t, "cisco_nxos"); d.IsCommandError("% Deleted all L3 config on interface Vlan10") || d.AsksToProceed("Proceed? [confirm]") {
		t.Error("cisco_nxos")
	}
}
