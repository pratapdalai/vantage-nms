package devconf

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// padded is a configuration made long enough to be taken for one.
func padded(t *testing.T, text, platform string) Prepared {
	t.Helper()
	more := strings.Repeat("ntp server 192.0.2.1\n", 6)
	switch platform {
	case "fortinet_fortios":
		more = "config system dns\n" + strings.Repeat("    set primary 192.0.2.1\n", 6) + "end\n"
	case "juniper_junos":
		more = "event-options {\n" + strings.Repeat("    max-policies 9;\n", 6) + "}\n"
	}
	p, err := Prepare(more+text, planDriver(t, platform), nil)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// What each platform's own way of nesting means for a change: whether there is anything to
// do, and whether it landed.
func TestAChangeIsLookedForWhereItGoes(t *testing.T) {
	const (
		acl    = "ip access-list extended MGMT\n permit tcp host 10.1.1.1 any eq 22\n deny ip any any"
		oldACL = "hostname r1\nip access-list extended MGMT\n permit ip any any\n deny ip any any\nip access-list extended OTHER\n permit tcp host 10.1.1.1 any eq 22\n"
		newACL = "hostname r1\nip access-list extended OTHER\n permit tcp host 10.1.1.1 any eq 22\n" + acl + "\n"

		families = "router bgp 65000\n neighbor 10.0.0.1 remote-as 65001\n !\n address-family ipv4 vrf A\n  neighbor 10.0.0.1 activate\n exit-address-family\n !\n address-family ipv4 vrf B\n  redistribute connected\n exit-address-family\n"
		famB     = "router bgp 65000\n address-family ipv4 vrf B\n  neighbor 10.0.0.1 activate\n exit-address-family"

		ports = "interface Ethernet1\n   shutdown\n!\ninterface Ethernet2\n   description uplink\n!\ninterface Ethernet3\n"

		forti = "config system interface\n    edit \"port1\"\n        set vdom \"root\"\n        set ip 10.0.0.1 255.255.255.0\n        set allowaccess ping https ssh\n    next\n    edit \"port2\"\n        set vdom \"root\"\n        set status down\n    next\nend\nconfig system admin\n    edit \"ops\"\n        set password ENC SH2abcdefgh\n    next\nend\n"

		junos = "system {\n    host-name x;\n    services {\n        ssh;\n        netconf {\n            ssh;\n        }\n    }\n    login {\n        user bob {\n            class super-user;\n            authentication {\n                encrypted-password \"$6$abc\"; ## SECRET-DATA\n            }\n        }\n    }\n}\ninterfaces {\n    ge-0/0/0 {\n        description uplink;\n        unit 0 {\n            family ethernet-switching {\n                vlan {\n                    members [ blue green ];\n                }\n            }\n        }\n    }\n    ge-0/0/1 {\n        disable;\n    }\n}\nsnmp {\n    community Kestrel7Reed {\n        authorization read-only;\n        clients {\n            10.0.0.0/8;\n        }\n    }\n}\nrouting-options {\n    static {\n        route 0.0.0.0/0 next-hop 10.0.0.254;\n    }\n}\n"
	)
	for _, c := range []struct {
		name, platform, body, before, after string
		nothing                             bool // there is nothing to do
		adds, removes, unclear              int
	}{
		{name: "a list is replaced", platform: "cisco_ios", body: "no ip access-list extended MGMT\n" + acl, before: oldACL, after: newACL},
		{name: "a list is replaced, on EOS", platform: "arista_eos", body: "no ip access-list MGMT\nip access-list MGMT\n   10 permit ip any any", before: "hostname s1\n", after: "ip access-list MGMT\n   10 permit ip any any\n"},
		{name: "a list is only removed", platform: "cisco_ios", body: "no ip access-list extended MGMT\n" + acl, before: oldACL, after: strings.ReplaceAll(oldACL, "extended MGMT", "extended M2"), adds: 2},
		{name: "a list was not removed", platform: "cisco_ios", body: "no ip access-list extended MGMT", before: oldACL, after: oldACL, removes: 1},
		{name: "a host is put back", platform: "cisco_nxos", body: "no logging host 10.0.0.1\nlogging host 10.0.0.1", before: "hostname n1", after: "logging host 10.0.0.1"},
		{name: "added, then taken away", platform: "cisco_ios", body: "ip access-list extended T\n permit ip any any\nno ip access-list extended T", before: "hostname r1", after: "hostname r1"},
		{name: "added, and one like it taken away elsewhere", platform: "cisco_ios", body: "interface Ethernet2\n shutdown\ninterface Ethernet1\n no shutdown", before: ports, after: strings.Replace(ports, "   shutdown\n", "", 1), adds: 1},
		{name: "the same line in another address family", platform: "cisco_ios", body: famB, before: families, after: families, adds: 1},
		{name: "in this address family", platform: "cisco_ios", body: famB, before: families, after: strings.Replace(families, "  redistribute", "  neighbor 10.0.0.1 activate\n  redistribute", 1)},
		{name: "with exits", platform: "cisco_ios", body: "interface Ethernet2\n shutdown\n exit\nip routing\nend", before: ports, after: strings.Replace(ports, "description uplink", "shutdown", 1) + "ip routing"},
		{name: "with exits, and one missing", platform: "cisco_ios", body: "interface Ethernet2\n shutdown\n exit\nip routing", before: ports, after: ports + "ip routing", adds: 1},
		{name: "without indentation", platform: "cisco_nxos", body: "interface Ethernet2\nshutdown\ninterface Ethernet1\nno shutdown", before: ports, after: "interface Ethernet1\ninterface Ethernet2\n  shutdown"},
		{name: "without indentation, and one missing", platform: "cisco_nxos", body: "interface Ethernet1\nshutdown\ninterface Ethernet3\nshutdown", before: "hostname n", after: ports, adds: 1},
		{name: "only exits", platform: "cisco_ios", body: "exit\n!", before: ports, after: ports, nothing: true},
		{name: "all there, with exits", platform: "cisco_ios", body: "interface Ethernet1\n shutdown\n exit", before: ports, after: ports, nothing: true},
		{name: "an EOS device ignores its own indentation", platform: "arista_eos", body: "interface Ethernet1\n shutdown", before: ports, after: ports, nothing: true},
		{name: "a hashed password", platform: "cisco_iosxe", body: "username ops privilege 15 secret 0 Teal7Harbour", before: "hostname r", after: "username ops privilege 15 secret 9 $9$abcdefgh", unclear: 1},
		{name: "a password that is not there", platform: "cisco_iosxe", body: "username ops privilege 15 secret 0 Teal7Harbour", before: "hostname r", after: "username other privilege 15 secret 9 $9$abcdefgh", adds: 1},
		{name: "exec and default commands", platform: "cisco_iosxe", body: "default interface Ethernet1\ndo clear counters\nip routing", before: "hostname r", after: "ip routing", unclear: 2},

		// What a device writes in its own way, or not at all.
		{name: "empty address families", platform: "cisco_iosxe", body: "vrf definition CUST\n rd 65000:1\n !\n address-family ipv4\n exit-address-family\n !\n address-family ipv6\n exit-address-family", before: "hostname r", after: "vrf definition CUST\n rd 65000:1\n !\n address-family ipv4\n exit-address-family\n !\n address-family ipv6\n exit-address-family"},
		{name: "a second address family", platform: "cisco_iosxe", body: "router bgp 65000\n address-family ipv4 vrf A\n exit-address-family\n address-family ipv4 vrf B\n  redistribute static\n exit-address-family", before: families, after: families, adds: 1},
		{name: "a range of interfaces", platform: "cisco_iosxe", body: "interface range GigabitEthernet1/0/1 - 2\n switchport access vlan 10", before: "hostname s", after: "interface GigabitEthernet1/0/1\n switchport access vlan 10\ninterface GigabitEthernet1/0/2\n switchport access vlan 10", unclear: 1},
		{name: "every line", platform: "cisco_iosxe", body: "line vty 0 15\n transport input ssh", before: "line vty 0 4\n login", after: "line vty 0 4\n login\n transport input ssh\nline vty 5 15\n transport input ssh", unclear: 1},
		{name: "a VLAN added to a trunk", platform: "cisco_iosxe", body: "interface Ethernet1\n switchport trunk allowed vlan add 30\n description t", before: "interface Ethernet1\n switchport trunk allowed vlan 10", after: "interface Ethernet1\n description t\n switchport trunk allowed vlan 10,30", unclear: 1},
		{name: "a VLAN shown in a list", platform: "arista_eos", body: "vlan 30", before: "vlan 10,20", after: "vlan 10,20,28-31"},
		{name: "a VLAN that is not", platform: "arista_eos", body: "vlan 30", before: "vlan 10,20", after: "vlan 10,20", adds: 1},
		{name: "a numbered list", platform: "arista_eos", body: "ip access-list MGMT\n   permit tcp 10.1.1.0/24 any\n   deny ip any any", before: "hostname s", after: "ip access-list MGMT\n   10 permit tcp 10.1.1.0/24 any\n   20 deny ip any any"},
		{name: "a numbered list, sent again", platform: "arista_eos", body: "ip access-list MGMT\n   permit tcp 10.1.1.0/24 any", before: "ip access-list MGMT\n   10 permit tcp 10.1.1.0/24 any", nothing: true},
		{name: "prefix lists", platform: "cisco_iosxe", body: "ip prefix-list PL permit 10.0.0.0/8\nip prefix-list PM seq 10 permit 10.0.0.0/8\naccess-list 10 permit 10.0.0.1", before: "hostname s", after: "ip prefix-list PL seq 5 permit 10.0.0.0/8\nip prefix-list PM\n   seq 10 permit 10.0.0.0/8\nip access-list standard 10\n 10 permit 10.0.0.1"},
		{name: "a mask", platform: "arista_eos", body: "interface Vlan9\n   ip address 10.0.0.1 255.255.255.0", before: "hostname s", after: "interface Vlan9\n   ip address 10.0.0.1/24"},
		{name: "a line rewritten", platform: "cisco_ios", body: "ip access-list extended T\n permit ip 10.0.0.1 0.0.0.0 any", before: "hostname r", after: "ip access-list extended T\n permit ip host 10.0.0.1 any", unclear: 1},
		{name: "a line ignored, when another landed", platform: "cisco_ios", body: "interface Ethernet9\n switchport trunk native vlan 9\n switchport trunk encapsulation dot1q\n mtu 9000", before: "interface Ethernet9", after: "interface Ethernet9\n switchport trunk native vlan 9", adds: 2},
		{name: "defaults", platform: "cisco_iosxe", body: "interface Ethernet9\n switchport mode access\n speed auto\n description x\nrouter bgp 65000\n address-family ipv4 unicast\n  network 10.0.0.0", before: "hostname s", after: "interface Ethernet9\n description x\nrouter bgp 65000\n address-family ipv4\n  network 10.0.0.0", unclear: 2},
		{name: "credentials in other forms", platform: "cisco_iosxe", body: "username ops privilege 15 algorithm-type scrypt secret Teal7Harbour\nenable algorithm-type scrypt secret Teal7Harbour\nntp authentication-key 1 md5 Teal7Harbour\nsnmp-server user nms G v3 auth sha Teal7Harbour", before: "hostname s", after: "username ops privilege 15 secret 9 $9$abc\nenable secret 9 $9$abc\nntp authentication-key 1 md5 072C285F4D06 7", unclear: 4},
		{name: "a hashed password, sent again", platform: "cisco_iosxe", body: "username ops privilege 15 secret Teal7Harbour", before: "username ops privilege 15 secret 9 $9$abc", after: "username ops privilege 15 secret 9 $9$abc", unclear: 1},
		{name: "one line added and taken away", platform: "cisco_ios", body: "logging host 10.0.0.1\nno logging host 10.0.0.1", before: "hostname r", after: "hostname r"},
		{name: "one landed and one like it ignored", platform: "cisco_ios", body: "interface Ethernet9\n no switchport trunk native vlan 5\n switchport trunk native vlan 9", before: "interface Ethernet9\n switchport trunk native vlan 5", after: "interface Ethernet9\n mtu 9000", adds: 1},
		{name: "out of an address family", platform: "cisco_nxos", body: "router bgp 65000\naddress-family ipv4 vrf A\ntemplate x\nexit-address-family\nneighbor 10.0.0.1 remote-as 65001", before: "hostname n", after: "router bgp 65000\n  neighbor 10.0.0.1 remote-as 65001\n  address-family ipv4 vrf A\n    template x\n      y"},
		{name: "a banner", platform: "cisco_iosxe", body: "banner login #\nAuthorized use only\nexit now\n#\nip routing", before: "hostname s", after: "banner login ^C\nAuthorized use only\nexit now\n^C\nip routing"},
		{name: "another banner", platform: "arista_eos", body: "banner motd\n! Authorized use only !\nEOF", before: "banner motd\nWelcome\nEOF", after: "banner motd\nWelcome\nEOF", adds: 1},
		{name: "a shorter banner", platform: "arista_eos", body: "banner motd\nAuthorized use only\nEOF", before: "banner motd\nWelcome\nAuthorized use only\nEOF", after: "banner motd\nWelcome\nAuthorized use only\nEOF", adds: 1},
		{name: "removals in few words", platform: "cisco_iosxe", body: "interface Ethernet9\n no description\n no ip address\nno username bob", before: "interface Ethernet9\n description old\n ip address 10.0.0.1 255.255.255.0\nusername bob privilege 1", after: "interface Ethernet9\n description old\nusername bob privilege 1", unclear: 2},
		{name: "an entry removed by number", platform: "arista_eos", body: "ip access-list T\n   no 10\n   no deny ip any any", before: "ip access-list T\n   10 permit ip any any\n   20 deny ip any any", after: "ip access-list T\n   10 permit ip any any\n   20 deny ip any any", removes: 2},
		{name: "a route in a VRF", platform: "cisco_nxos", body: "vrf context MGMT\nip route 0.0.0.0/0 10.1.1.1", before: "ip route 0.0.0.0/0 10.1.1.1", after: "ip route 0.0.0.0/0 10.1.1.1\nvrf context MGMT\n  ip route 0.0.0.0/0 10.1.1.1"},
		{name: "a route that is only outside the VRF", platform: "cisco_nxos", body: "vrf context MGMT\nip route 0.0.0.0/0 10.1.1.1", before: "vrf context MGMT\nip route 0.0.0.0/0 10.1.1.1", after: "vrf context MGMT\nip route 0.0.0.0/0 10.1.1.1", unclear: 1},

		{name: "a FortiOS port, when another is down", platform: "fortinet_fortios", body: "config system interface\nedit port1\nset status down\nnext\nend", before: forti, after: strings.Replace(forti, "set ip", "set status down\n        set ip", 1)},
		{name: "a FortiOS port that stayed up", platform: "fortinet_fortios", body: "config system interface\nedit port1\nset status down\nnext\nend", before: forti, after: forti, unclear: 1},
		{name: "a FortiOS block that is not shown", platform: "fortinet_fortios", body: "config system ntp\nset ntpsync disable\nend", before: forti, after: forti, unclear: 1},
		{name: "a FortiOS value that stayed", platform: "fortinet_fortios", body: "config system interface\n    edit \"port1\"\n        set ip 10.0.0.2/24\n    next\nend", before: forti, after: forti, adds: 1},
		{name: "FortiOS writes it its own way", platform: "fortinet_fortios", body: "config system interface\nedit port1\nset ip 10.0.0.1/24\nset allowaccess ssh ping https\nend", before: forti, after: forti, nothing: true},
		{name: "a FortiOS entry that was not made", platform: "fortinet_fortios", body: "config system interface\nedit vlan9\nset vdom root\nnext\nend", before: forti, after: forti, adds: 2},
		{name: "a FortiOS entry deleted", platform: "fortinet_fortios", body: "config system interface\ndelete port2\nend", before: forti, after: forti, removes: 1},
		{name: "a FortiOS entry made again", platform: "fortinet_fortios", body: "config system interface\ndelete port2\nedit port2\nset vdom root\nnext\nend", before: forti, after: forti},
		{name: "a FortiOS setting given twice", platform: "fortinet_fortios", body: "config system interface\nedit port2\nset status up\nset status down\nend", before: "config system global\nend", after: forti},
		{name: "FortiOS members added one by one", platform: "fortinet_fortios", body: "config firewall addrgrp\nedit g\nappend member a\nappend member b\nend", before: forti, after: forti + "config firewall addrgrp\n    edit \"g\"\n        set member \"b\"\n    next\nend\n", adds: 1},
		{name: "a FortiOS key", platform: "fortinet_fortios", body: "config vpn certificate local\nedit c\nset private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----\"\nnext\nend", before: forti, after: forti + "config vpn certificate local\n    edit \"c\"\n        set private-key \"-----BEGIN ENCRYPTED PRIVATE KEY-----\nxyz\n-----END ENCRYPTED PRIVATE KEY-----\"\n    next\nend\n", unclear: 1},
		{name: "a FortiOS password", platform: "fortinet_fortios", body: "config system admin\nedit ops\nset password Teal7Harbour\nnext\nend", before: forti, after: forti, unclear: 1},

		{name: "a Junos statement", platform: "juniper_junos", body: "set system host-name y", before: junos, after: strings.Replace(junos, "host-name x", "host-name y", 1)},
		{name: "a Junos statement that did not land", platform: "juniper_junos", body: "set system host-name y", before: junos, after: junos, adds: 1},
		{name: "a Junos interface, when another is disabled", platform: "juniper_junos", body: "set interfaces ge-0/0/0 disable", before: junos, after: junos, adds: 1},
		{name: "a Junos interface that is disabled", platform: "juniper_junos", body: "set interfaces ge-0/0/1 disable", before: junos, after: junos, nothing: true},
		{name: "a Junos deletion that did not happen", platform: "juniper_junos", body: "delete system services ssh", before: junos, after: junos, removes: 1},
		{name: "a Junos deletion", platform: "juniper_junos", body: "delete system services ssh", before: junos, after: strings.Replace(junos, "        ssh;\n", "", 1)},
		{name: "a Junos replacement", platform: "juniper_junos", body: "delete interfaces ge-0/0/1\nset interfaces ge-0/0/1 disable", before: junos, after: junos},
		{name: "a Junos list and route", platform: "juniper_junos", body: "edit interfaces ge-0/0/0 unit 0\nset family ethernet-switching vlan members green\ntop\nset routing-options static route 0/0 next-hop 10.0.0.254\nset routing-options static route 0.0.0.0/0 next-hop 10.0.0.254", before: junos, after: junos, adds: 1},
		{name: "Junos quotes", platform: "juniper_junos", body: "set interfaces ge-0/0/0 description \"uplink\"", before: junos, after: junos, nothing: true},
		{name: "a level only Junos knows", platform: "juniper_junos", body: "edit interfaces ge-0/0/0 unit 0\nup\nset disable\ntop\nset system host-name x", before: "system {\n}", after: junos, unclear: 1},
		{name: "a Junos list", platform: "juniper_junos", body: "set policy-options community C members [ 65000:1 65000:2 ]", before: junos, after: junos + "policy-options {\n    community C members [ 65000:1 65000:2 ];\n}\n"},
		{name: "a Junos list, deleted", platform: "juniper_junos", body: "delete policy-options community C members [ 65000:1 65000:2 ]", before: junos + "policy-options {\n    community C members [ 65000:1 65000:2 ];\n}\n", after: junos + "policy-options {\n    community C members [ 65000:1 65000:2 ];\n}\n", removes: 1},
		{name: "Junos text with punctuation", platform: "juniper_junos", body: "set interfaces ge-0/0/0 description \"core; [ x ] ## y {\"", before: junos, after: strings.Replace(junos, "description uplink;", "description \"core; [ x ] ## y {\"; ## changed", 1)},
		{name: "Junos text that begins the same", platform: "juniper_junos", body: "set interfaces ge-0/0/0 description \"core\"", before: junos, after: strings.Replace(junos, "description uplink;", "description \"core uplink\";", 1), adds: 1},
		{name: "a Junos statement that is deactivated", platform: "juniper_junos", body: "set system services ssh", before: strings.Replace(junos, "        ssh;\n        net", "        inactive: ssh;\n        net", 1), after: strings.Replace(junos, "        ssh;\n        net", "        inactive: ssh;\n        net", 1), unclear: 1},
		{name: "a Junos secret among other things", platform: "juniper_junos", body: "set system radius-server 10.1.1.1 secret Teal7Harbour timeout 5", before: junos, after: junos + "system {\n    radius-server {\n        10.1.1.1 {\n            secret \"$9$abc\"; ## SECRET-DATA\n            timeout 5;\n        }\n    }\n}\n", unclear: 1},
		{name: "a Junos password", platform: "juniper_junos", body: "set system login user bob authentication plain-text-password-value Teal7Harbour", before: junos, after: junos, unclear: 1},
		{name: "two things about one Junos object", platform: "juniper_junos", body: "set snmp community Kestrel7Reed authorization read-only clients 10.0.0.0/8", before: "system {\n}", after: junos},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := planDriver(t, c.platform)
			prepare := func(text string) Prepared { return padded(t, text, c.platform) }
			plan, err := PlanSnippet(c.body, d, DeviceContext{Platform: c.platform}, prepare(c.before), nil, model.PushOptions{})
			if c.nothing != errors.Is(err, ErrNothingToDo) || !c.nothing && err != nil {
				t.Fatalf("planning: %v", err)
			}
			if c.nothing {
				return
			}
			if sent := strings.Join(plan.Commands(), "\n"); sent != c.body {
				t.Errorf("sent:\n%s", sent)
			}
			v := Verify(plan, nil, prepare(c.before).Lines, prepare(c.after), d)
			if v.ResidualAdds != c.adds || v.ResidualRemoves != c.removes || v.Unclear != c.unclear {
				t.Errorf("%d missing, %d still there, %d not known: %+v", v.ResidualAdds, v.ResidualRemoves, v.Unclear, v)
			}
			if v.Checked && v.Matches != (c.adds+c.removes == 0) || !v.Checked && (v.Matches || v.Reason == "") {
				t.Errorf("%+v", v)
			}
		})
	}
}

// Whoever may write a change is not told which credentials the device has.
func TestAPlanDoesNotAnswerGuesses(t *testing.T) {
	const right = "Kestrel7Reed"
	for _, c := range []struct{ platform, conf, body string }{
		{"cisco_ios", "snmp-server community " + right + " RO", "snmp-server community %s RO"},
		{"cisco_ios", "snmp-server community " + right + " RO\n access 10", "snmp-server community %s RO\n access 10"},
		{"arista_eos", "router ospf 1\n   area 0.0.0.0\ninterface Ethernet1\n   ip ospf authentication-key " + right, "interface Ethernet1\n   ip ospf authentication-key %s"},
		{"fortinet_fortios", "config system snmp community\n    edit 1\n        set name \"" + right + "\"\n    next\nend", "config system snmp community\nedit 1\nset name %s\nnext\nend"},
		{"juniper_junos", "snmp {\n    community " + right + " {\n        authorization read-only;\n    }\n}", "set snmp community %s authorization read-only"},
		{"juniper_junos", "snmp {\n    community " + right + " {\n        authorization read-only;\n    }\n}", "edit snmp community %s\nset authorization read-only"},
		{"juniper_junos", "snmp {\n    community " + right + " {\n        authorization read-only;\n    }\n}", "edit snmp community %s\ntop\nexit\nset authorization read-only"},
		{"juniper_junos", "snmp {\n    community " + right + " {\n        authorization read-only;\n    }\n}", "set \"snmp\" community %s"},
		{"fortinet_fortios", "config system snmp community\n    edit 1\n        set name \"" + right + "\"\n    next\nend", "config system  \"snmp\"  community\nedit 1\nset name %s\nnext\nend"},
		{"fortinet_fortios", "config system snmp community\n    edit 1\n        set name \"" + right + "\"\n    next\nend", "config system snmp community\nedit 1\nappend name %s\nnext\nend"},
		{"cisco_ios", "snmp-server community " + right + " RO", "snmp-server community\u2003%s RO"},
		{"cisco_ios", "snmp-server community " + right + " RO", "snmp-server community\v%s RO"},
		{"cisco_ios", "interface Ethernet1\n ip ospf authentication-key " + right + "\n description uplink", "interface Ethernet1\n ip ospf authentication-key %s\n exit\ndescription uplink"},
		{"cisco_ios", "interface Ethernet1\n description uplink\nsnmp-server community " + right + " RO", "interface Ethernet1\nsnmp-server community %s RO\ndescription uplink"},
	} {
		d, cur := planDriver(t, c.platform), padded(t, c.conf, c.platform)
		shape := func(guess string) string {
			red := NewCallerRedactor([]byte("k"), "job", d.Config.Redact)
			p, err := PlanSnippet(strings.ReplaceAll(c.body, "%s", guess), d, DeviceContext{Platform: c.platform}, cur, red, model.PushOptions{})
			if err != nil {
				return err.Error()
			}
			var b strings.Builder
			for _, plan := range []model.PushPlan{p.Display, p.Rollback} {
				for _, l := range plan.Lines {
					if strings.Contains(l.Text, guess) {
						t.Errorf("%s, %q: shown as %q", c.platform, c.body, l.Text)
					}
					b.WriteString(string(l.Op) + " " + strings.ReplaceAll(secretSpanRe.ReplaceAllString(l.Text, "#"), guess, "#") + "\n")
				}
				b.WriteString("--\n")
			}
			return b.String()
		}
		if a, b := shape(right), shape("Plover3Fern"); a != b {
			t.Errorf("%s, %q: the right guess is planned as\n%s\nand a wrong one as\n%s", c.platform, c.body, a, b)
		}
	}
}

// However it is typed: what counts is whether the line it is found as has a credential.
func TestALineIsAsSecretAsTheOneItIs(t *testing.T) {
	d := planDriver(t, "juniper_junos")
	red := NewRedactor(nil, d.Config.Redact)
	conf := heldForPlanning([]string{"snmp {", "    community Kestrel7Reed {", "        authorization read-only;", "    }", "}"}, red)
	in := []model.PushPlanLine{{Text: `set snmp com"munity" Kestrel7Reed`, Around: &model.LineSurroundings{}}}
	if p := place(in, conf, d, red)[0]; !p.already || !p.secret {
		t.Errorf("%+v", p)
	}
}

// The estimate has to be commands the platform has.
func TestARollbackIsWrittenInThePlatformsOwnWords(t *testing.T) {
	for _, c := range []struct{ platform, conf, body, want string }{
		{"cisco_ios", "interface Vlan9", "interface Vlan9\n ip address 10.0.0.1 255.255.255.0\n no shutdown\n exit\nip routing",
			"no ip routing\ninterface Vlan9\n shutdown\n no ip address 10.0.0.1 255.255.255.0"},
		{"juniper_junos", "system {\n    host-name x;\n}", "set system host-name x\nset system domain-name y\ndelete system services telnet",
			"set system services telnet\ndelete system domain-name y"},
		{"fortinet_fortios", "config system global\n    set hostname x\nend", "config system global\n    set hostname x\n    set timezone 04\nend",
			"config system global\n    unset timezone\nend"},
		{"fortinet_fortios", "config system global\n    set hostname x\nend", "config system replacemsg auth x\n    set buffer \"<html>\nend\n</html>\"\nend",
			"config system replacemsg auth x\n    unset buffer\nend"},
		{"cisco_iosxe", "router bgp 65000\n address-family ipv4 vrf A\n  redistribute connected", "router bgp 65000\n address-family ipv4 vrf A\n  neighbor 10.0.0.1 activate\n exit-address-family\n address-family ipv4 vrf B\n  redistribute static\n exit-address-family\n neighbor 10.0.0.1 remote-as 65001",
			"router bgp 65000\n no neighbor 10.0.0.1 remote-as 65001\n no address-family ipv4 vrf B\nrouter bgp 65000\n address-family ipv4 vrf A\n  no neighbor 10.0.0.1 activate"},
		{"cisco_iosxe", "hostname r", "banner login #\nexit now\n#", "no banner login"},
		{"cisco_iosxe", "hostname r", "default interface GigabitEthernet1/0/20\nip routing\ndefault-information originate", "no default-information originate\nno ip routing"},
		{"juniper_junos", "system {\n    host-name x;\n}", "edit logical-systems A\nset interfaces ge-0/0/0 description \"a b\"\ntop\nset system host-name y",
			"delete system host-name y\ndelete logical-systems A interfaces ge-0/0/0 description \"a b\""},
	} {
		d, cur := planDriver(t, c.platform), padded(t, c.conf, c.platform)
		p, err := PlanSnippet(c.body, d, DeviceContext{Platform: c.platform}, cur, nil, model.PushOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(texts(p.Rollback.Lines), "\n"); got != c.want {
			t.Errorf("%s:\n%s\nwant\n%s", c.platform, got, c.want)
		}
	}
}

// The block a line is in is shown beside it, and is named by a line of the plan.
func TestTheNameOfABlockIsMaskedAsItsLineIs(t *testing.T) {
	d := planDriver(t, "fortinet_fortios")
	red := NewCallerRedactor([]byte("k"), "job", d.Config.Redact)
	body := "config system snmp community\nedit 1\nset name Kestrel7Reed\n config hosts\n edit 1\n set ip 10.0.0.1\n next\n end\nnext\nend"
	p, err := PlanSnippet(body, d, DeviceContext{Platform: d.Key}, Prepared{Lines: []string{"config system global", "end"}}, red, model.PushOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// And one stored before lines knew their surroundings.
	old := make([]model.PushPlanLine, len(p.Body))
	for i, l := range p.Body {
		l.Around = nil
		old[i] = l
	}
	shown := append(redactLines(old, red, ""), p.Display.Lines...)
	for _, l := range append(shown, p.Rollback.Lines...) {
		if strings.Contains(l.Text+l.Section, "Kestrel7Reed") {
			t.Errorf("%+v", l)
		}
	}
}

// A change that lists guesses and then has the device show what it has.
func TestARecordedReplyDoesNotAnswerGuesses(t *testing.T) {
	s := scrubFor(t, "snmp-server community Plover3Fern RO", "snmp-server community Kestrel7Reed RO", "username x secret Dunlin5Moor")
	const reply = "snmp-server community %s RO\nset by hand: %s"
	want := s.text(strings.ReplaceAll(reply, "%s", "Never-Sent-44"))
	want = want[:strings.IndexByte(want, '\n')]
	for _, value := range []string{"Kestrel7Reed", "Dunlin5Moor"} {
		got := s.text(strings.ReplaceAll(reply, "%s", value))
		if strings.Contains(got, value) {
			t.Errorf("%s", got)
		}
		if first := got[:strings.IndexByte(got, '\n')]; first != want {
			t.Errorf("%q tells that it was sent, against %q", first, want)
		}
	}
	msg := s.message("the device refused a configuration command: snmp-server community Kestrel7Reed RO -> snmp-server community Kestrel7Reed RO")
	command, answer, _ := strings.Cut(msg, " -> ")
	if strings.Contains(msg, "Kestrel") || strings.HasSuffix(command, answer) || answer != want {
		t.Errorf("%s", msg)
	}
}

func TestNoMaskIsSentToADevice(t *testing.T) {
	for _, v := range []string{"[secret:password:0a1b2c]", "[redacted]", "[masked]"} {
		if _, err := Substitute("username admin secret "+v, DeviceContext{}, nil); !errors.Is(err, ErrMaskedText) {
			t.Errorf("%s: %v", v, err)
		}
		if _, err := Substitute("username admin secret {{p}}", DeviceContext{}, map[string]string{"p": v}); !errors.Is(err, ErrMaskedText) {
			t.Errorf("%s as a value: %v", v, err)
		}
	}
	if _, err := Substitute("description [core] masked", DeviceContext{}, nil); err != nil {
		t.Error(err)
	}
}

// Text that forgets to close its blocks, and many credentials against a long flat
// configuration. While a change is verified, a revert timer is running.
func TestPlacingALargeChangeIsNotSlow(t *testing.T) {
	lines := func(n int, f func(int) string) string {
		var b strings.Builder
		for i := range n {
			b.WriteString(f(i))
		}
		return b.String()
	}
	flat := lines(60_000, func(i int) string { return fmt.Sprintf("username u%d secret 9 $9$abc%d\n", i, i) })
	for _, c := range []struct{ name, platform, body, conf string }{
		{"config without end", "fortinet_fortios", lines(6000, func(int) string { return "config firewall address\n" }), ""},
		{"edit without end", "fortinet_fortios", lines(1500, func(i int) string { return fmt.Sprintf("config firewall address\nedit a%d\nset x 1\nnext\n", i) }), ""},
		{"deeper and deeper", "cisco_ios", lines(700, func(i int) string { return strings.Repeat(" ", i) + "class a\n" }), ""},
		{"credentials", "cisco_ios", lines(1000, func(i int) string { return fmt.Sprintf("username n%d secret 0 Teal7Harbour\n", i) }), flat},
	} {
		d := planDriver(t, c.platform)
		body := splitBody(c.body)
		in := make([]model.PushPlanLine, len(body))
		for i, text := range body {
			in[i] = model.PushPlanLine{Text: text, Around: &model.LineSurroundings{}}
		}
		conf := held{lines: padded(t, c.conf, c.platform).Lines}
		if took := fastest(5*time.Second, func() { place(in, conf, d, NewRedactor(nil, d.Config.Redact)) }); took > 5*time.Second {
			t.Errorf("%s: %v", c.name, took)
		} else {
			t.Logf("%s: %v", c.name, took)
		}
	}
}

// A restore names the block of each line it changes, and that name can be a line of a
// banner with a login in it.
func TestARestoreMasksTheBlockItIsIn(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	red := NewRedactor([]byte("k"), d.Config.Redact)
	conf := func(ext string) string {
		return strings.Repeat("ntp server 192.0.2.1\n", 6) + "banner motd ^C\nOut of band login: admin / Saffron37x\n   call extension " + ext + "\n^C\nend"
	}
	cur, err := Prepare(conf("100"), d, nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := PlanRestore(conf("200"), d, DeviceContext{Platform: d.Key}, cur, red, model.PushOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range append(p.Display.Lines, p.Rollback.Lines...) {
		if strings.Contains(l.Text+l.Section, "Saffron37x") {
			t.Errorf("%+v", l)
		}
	}
}
