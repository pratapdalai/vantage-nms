package devconf

import (
	"errors"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/sshsim"
)

// Every line that is sent goes into the block it was in, by way of every block around
// that. What goes, goes from the inside out.
func TestARestoreSendsEachLineIntoItsBlock(t *testing.T) {
	bgp := "router bgp 65000\n neighbor 10.0.0.1 remote-as 65001\n address-family ipv4 vrf A\n  neighbor 10.0.0.1 activate\n exit-address-family\n address-family ipv4 vrf B\n  neighbor 10.0.0.1 activate\n exit-address-family"
	for _, c := range []struct{ name, platform, from, to, want string }{
		{"a line in the second of two blocks", "cisco_iosxe", bgp,
			strings.Replace(bgp, "vrf B\n", "vrf B\n  maximum-paths 4\n", 1),
			"router bgp 65000\n address-family ipv4 vrf B\n  maximum-paths 4"},
		{"a line in each of them", "cisco_iosxe", bgp,
			strings.ReplaceAll(bgp, " activate\n", " activate\n  maximum-paths 4\n"),
			"router bgp 65000\n address-family ipv4 vrf A\n  maximum-paths 4\nrouter bgp 65000\n address-family ipv4 vrf B\n  maximum-paths 4"},
		{"what goes and what comes", "cisco_iosxe", bgp,
			strings.Replace(bgp, "vrf B\n  neighbor 10.0.0.1 activate", "vrf B\n  redistribute static", 1),
			"router bgp 65000\n address-family ipv4 vrf B\n  no neighbor 10.0.0.1 activate\n  redistribute static"},
		{"an inner block that goes", "cisco_iosxe", bgp, strings.Split(bgp, "\n address-family ipv4 vrf B")[0],
			"router bgp 65000\n no address-family ipv4 vrf B"},
		{"an inner block that comes", "cisco_iosxe", strings.Split(bgp, "\n address-family ipv4 vrf B")[0], bgp,
			"router bgp 65000\n address-family ipv4 vrf B\n  neighbor 10.0.0.1 activate"},
		{"a neighbour goes after what is said about it", "cisco_iosxe", bgp, "router bgp 65000\n address-family ipv4 vrf A\n exit-address-family\n address-family ipv4 vrf B\n exit-address-family",
			"router bgp 65000\n address-family ipv4 vrf B\n  no neighbor 10.0.0.1 activate\nrouter bgp 65000\n address-family ipv4 vrf A\n  no neighbor 10.0.0.1 activate\nrouter bgp 65000\n no neighbor 10.0.0.1 remote-as 65001"},
		{"another number for a neighbour that stays", "cisco_iosxe", bgp, strings.Replace(bgp, "65001", "65002", 1),
			"router bgp 65000\n neighbor 10.0.0.1 remote-as 65002"},
		{"three deep", "cisco_nxos",
			"router bgp 65000\n  vrf A\n    neighbor 10.0.0.1\n      remote-as 65001\n    neighbor 10.0.0.2\n      remote-as 65002",
			"router bgp 65000\n  vrf A\n    neighbor 10.0.0.1\n      remote-as 65001\n    neighbor 10.0.0.2\n      remote-as 65002\n      address-family ipv4 unicast\n        send-community",
			"router bgp 65000\n  vrf A\n    neighbor 10.0.0.2\n      address-family ipv4 unicast\n        send-community"},
		{"a block under another name, with the same in it", "cisco_iosxe",
			"interface Vlan10\n mtu 9000\n shutdown", "interface Vlan20\n mtu 9000\n shutdown",
			"no interface Vlan10\ninterface Vlan20\n mtu 9000\n shutdown"},
		{"an inner one", "cisco_iosxe", strings.Split(bgp, "\n address-family ipv4 vrf B")[0],
			strings.Replace(strings.Split(bgp, "\n address-family ipv4 vrf B")[0], "vrf A", "vrf C", 1),
			"router bgp 65000\n no address-family ipv4 vrf A\n address-family ipv4 vrf C\n  neighbor 10.0.0.1 activate"},
		{"a block that is emptied", "cisco_iosxe", "interface Vlan10\n mtu 9000\n shutdown", "interface Vlan10",
			"interface Vlan10\n no shutdown\n no mtu 9000"},
		{"lines that begin with no", "cisco_iosxe",
			"no ip http server\ninterface Vlan10\n no ip address\ninterface Gi1\n no switchport\n shutdown",
			"ip http server\ninterface Vlan10\n ip address 10.0.0.1 255.255.255.0\ninterface Gi1\n no shutdown\n switchport mode access",
			"ip http server\ninterface Vlan10\n ip address 10.0.0.1 255.255.255.0\ninterface Gi1\n switchport\n no shutdown\n switchport mode access"},
		{"separators are not commands", "cisco_iosxe", "a b\n!\ninterface Vlan10\n shutdown\n!\nend", "a b\n!\nend", "no interface Vlan10"},
		{"nor are the marks around the boot lines", "cisco_iosxe", "a b", "a b\nboot-start-marker\nboot system flash\nboot-end-marker", "boot system flash"},
		{"a banner is one command", "cisco_iosxe", "banner login ^C\nkeep out\n^C\nip routing", "banner login ^C\nroom #4\n^C\nip routing",
			"no banner login\nbanner login %\nroom #4\n%"},
		{"and is not looked into for blocks", "cisco_iosxe", "banner login ^C\ninterface Vlan10\n shutdown\n^C\nip routing", "ip routing", "no banner login"},
		{"a certificate is one command", "cisco_iosxe",
			"crypto pki certificate chain X\n certificate self-signed 01\n  30820101 AAAA\n  30820101 AAAA\n  \tquit",
			"crypto pki certificate chain X\n certificate self-signed 01\n  30820101 BBBB\n  30820101 BBBB\n  \tquit",
			"crypto pki certificate chain X\n no certificate self-signed 01\n certificate self-signed 01\n  30820101 BBBB\n  30820101 BBBB\n  \tquit"},
		{"a class goes to the end of its policy", "cisco_iosxe",
			"policy-map P\n class A\n  police 1\n class C\n  police 3\n class class-default\n  police 9",
			"policy-map P\n class A\n  police 1\n class B\n  police 2\n class C\n  police 3\n class class-default\n  police 9",
			"policy-map P\n no class C\n class B\n  police 2\npolicy-map P\n class C\n  police 3"},
		{"lines whose block was lost", "cisco_iosxe", "  x y\n z\na b", "a b", " no z\n  no x y"},
		{"Junos is shown its blocks", "juniper_junos",
			"system {\n    login {\n        user a {\n            uid 1;\n        }\n    }\n}", "system {\n    login {\n        user b {\n            uid 1;\n        }\n    }\n}",
			"system {\n    login {\n        delete user a\n        user b {\n            uid 1;"},
		{"FortiOS closes them", "fortinet_fortios",
			"config system interface\n    edit \"port1\"\n        set mtu 1400\n        set alias \"x\"\n    next\n    edit \"port2\"\n        set mtu 1400\n    next\nend",
			"config system interface\n    edit \"port1\"\n        set mtu 1500\n    next\n    edit \"port3\"\n    next\nend",
			"config system interface\n    delete \"port2\"\n    edit \"port1\"\n        unset alias\n        set mtu 1500\n    next\n    edit \"port3\"\n    next\nend"},
	} {
		p, err := PlanBetween(lines(c.from), lines(c.to), planDriver(t, c.platform))
		if got := strings.Join((Plan{Body: p}).Commands(), "\n"); err != nil || got != c.want {
			t.Errorf("%s: %v\n%s\nwant\n%s", c.name, err, got, c.want)
		}
	}
}

// Every command that reaches the device is in the plan, the ones that only go somewhere
// among them.
func TestARestoreShowsWhereItLeavesABlock(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	a := "router bgp 1\n address-family ipv4 vrf A\n  maximum-paths 1\ninterface Vlan10\n mtu 9000\nip routing"
	b := "router bgp 1\n address-family ipv4 vrf A\n  maximum-paths 2\ninterface Vlan10\n mtu 1400\nip routing"
	p, err := PlanRestore(padded(t, b, d.Key).Raw, d, DeviceContext{}, padded(t, a, d.Key), nil, model.PushOptions{})
	if err != nil {
		t.Fatal(err)
	}
	want := "configure terminal\nrouter bgp 1\n address-family ipv4 vrf A\n  no maximum-paths 1\n  maximum-paths 2\n" +
		"exit\nexit\ninterface Vlan10\n no mtu 9000\n mtu 1400\nend"
	if got := strings.Join(texts(p.Display.Lines), "\n"); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if !slices.Contains(p.Display.Notes, model.NoteLeaving) {
		t.Error("nothing says that fewer may be sent")
	}
	if got := (Plan{Body: p.Body}).Commands(); slices.Contains(got, "exit") {
		t.Errorf("the sender adds these itself: %q", got)
	}
}

// Two devices can hold the same blocks in another order. There is nothing to send for
// that, and it is not the same configuration either.
func TestBlocksInAnotherOrderAreNotTakenAway(t *testing.T) {
	d := planDriver(t, "cisco_iosxe")
	a, b := "interface Vlan10\n mtu 9000", "interface Vlan20\n shutdown"
	cur := padded(t, a+"\n"+b, d.Key)
	_, err := PlanRestore(padded(t, b+"\n"+a, d.Key).Raw, d, DeviceContext{}, cur, nil, model.PushOptions{})
	if !errors.Is(err, ErrOnlyOrder) {
		t.Errorf("got %v", err)
	}
	p, err := PlanRestore(padded(t, b+"\n no mtu\n"+a, d.Key).Raw, d, DeviceContext{}, cur, nil, model.PushOptions{})
	if got := strings.Join(texts(p.Body), "\n"); err != nil || got != "interface Vlan20\n no mtu" {
		t.Errorf("%v\n%s", err, got)
	}
	if _, err = PlanRestore(cur.Raw+"\n!", d, DeviceContext{}, cur, nil, model.PushOptions{}); !errors.Is(err, ErrNothingToDo) {
		t.Errorf("a separator: %v", err)
	}
}

// A credential two blocks down is recognised by the blocks it is in, and those are named by
// lines of the plan.
func TestARestoreMasksWhatIsInAnInnerBlock(t *testing.T) {
	d := planDriver(t, "cisco_nxos")
	conf := "router bgp 65000\n  vrf A\n    neighbor 10.0.0.1\n      remote-as 65001"
	cur := padded(t, conf, d.Key)
	red := NewRedactor([]byte("k"), d.Config.Redact)
	p, err := PlanRestore(padded(t, conf+"\n      password 3 5795f46c5ed8c6a1", d.Key).Raw, d, DeviceContext{}, cur, red, model.PushOptions{})
	if err != nil {
		t.Fatal(err)
	}
	shown := strings.Join(append(texts(p.Display.Lines), texts(p.Rollback.Lines)...), "\n")
	if strings.Contains(shown, "5795f46c5ed8c6a1") || p.Display.Secrets != 1 {
		t.Errorf("%d masked:\n%s", p.Display.Secrets, shown)
	}
	for _, c := range []struct{ platform, from, to string }{
		{"cisco_iosxe", "radius server A\n key 1111\nkey chain K\n key 5\n  key-string 2222", "radius server A\n key 4471\nkey chain K\n key 6\n  key-string 7719"},
		{"cisco_nxos", conf + "\nkey chain K\n  key 5\n    key-string 2222", conf + "\n      password 4471\nkey chain K\n  key 6\n    key-string 7719"},
	} {
		d := planDriver(t, c.platform)
		p, err := PlanBetween(lines(c.from), lines(c.to), d)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range p {
			if l.Around == nil {
				t.Errorf("%q does not say where it stands, so all of the plan is masked without knowing", l.Text)
			}
		}
		got := strings.Join(texts(redactLines(p, NewRedactor([]byte("k"), d.Config.Redact), "no ")), "\n")
		for _, s := range []string{"4471", "7719", "1111", "2222"} {
			if strings.Contains(got, s) {
				t.Errorf("%s: %s is readable in\n%s", c.platform, s, got)
			}
		}
		if !strings.Contains(got, "\n key 6") && !strings.Contains(got, "\n  key 6") {
			t.Errorf("%s: the number of a key is masked in\n%s", c.platform, got)
		}
	}
	for _, l := range p.Display.Lines {
		if l.Op != model.PlanControl && l.Section != "router bgp 65000" {
			t.Errorf("%q is filed under %q", l.Text, l.Section)
		}
	}
}

// The whole of it, against devices that do not look at indentation: what is asked for is
// what the device ends up with, whichever block the session was left in.
func TestARestoreOfNestedBlocksLandsWhereItShould(t *testing.T) {
	for _, c := range []struct{ platform, from, to string }{
		{"cisco_iosxe",
			"vrf definition A\n address-family ipv4\n exit-address-family\nrouter bgp 65000\n neighbor 10.0.0.1 remote-as 65001\n neighbor 10.0.0.2 remote-as 65002\n address-family ipv4 vrf A\n  neighbor 10.0.0.1 activate\n address-family ipv4 vrf B\n  neighbor 10.0.0.2 activate",
			"vrf definition A\n address-family ipv4\n  maximum routes 100 80\n exit-address-family\nrouter bgp 65000\n neighbor 10.0.0.1 remote-as 65001\n address-family ipv4 vrf A\n  neighbor 10.0.0.1 activate\n address-family ipv4 vrf B\n  neighbor 10.0.0.1 activate\nsnmp-server location here\nip route 0.0.0.0 0.0.0.0 10.0.0.9"},
		{"cisco_nxos",
			"vrf context M\n  ip route 0.0.0.0/0 10.0.0.1\nrouter bgp 65000\n  vrf A\n    neighbor 10.0.0.1\n      description a",
			"vrf context M\n  ip route 0.0.0.0/0 10.0.0.2\nrouter bgp 65000\n  vrf A\n    neighbor 10.0.0.1\n      description a\n    neighbor 10.0.0.2\n      description b\n  vrf B\n    neighbor 10.0.0.1\n      description c\nip route 0.0.0.0/0 10.0.0.3"},
		{"arista_eos",
			"router bgp 65000\n   neighbor 10.0.0.1 remote-as 65001\n   vlan 10\n      rd 1:10\nvlan 20\n   name old",
			"router bgp 65000\n   neighbor 10.0.0.1 remote-as 65001\n   vlan 10\n      rd 1:11\n   vlan 20\n      rd 1:20\nvlan 20\n   name new"},
		{"cisco_ios",
			"policy-map P\n class A\n  police 1\n class B\n  police 2\nbanner login ^C\nold\n^C",
			"policy-map P\n class A\n  police 1\n class B\n  police 3\nbanner login ^C\nkeep out\n  all of you\n^C"},
	} {
		t.Run(c.platform, func(t *testing.T) {
			t.Parallel()
			d := planDriver(t, c.platform)
			target := padded(t, c.to, c.platform)
			dev := restoreOnto(t, c.platform, padded(t, c.from, c.platform), target.Raw)
			if got := treeOf(diffTree(lines(dev), d)); got != treeOf(diffTree(target.Lines, d)) {
				t.Errorf("the device holds\n%s", dev)
			}
		})
	}
}

// restoreOnto restores a configuration on a simulated device and returns what it holds.
func restoreOnto(t *testing.T, platform string, from Prepared, to string) string {
	t.Helper()
	d := planDriver(t, platform)
	p, err := PlanRestore(to, d, DeviceContext{Platform: platform}, from, nil, model.PushOptions{})
	if err != nil {
		t.Fatal(err)
	}
	dev := &sshsim.Device{Hostname: "r1", Platform: platform, Username: "u", Password: "p", Running: from.Raw}
	_, host, port := startSim(t, dev, nil)
	sess, ctx, done := dialSim(t, host, port, dev, d)
	defer done()
	opts := model.DefaultPushOptions()
	opts.Confirm = false
	ap := newTestApplier(t, sess, d, "vantage-1-1", opts)
	if err := ap.Apply(ctx, p); err != nil {
		t.Fatalf("%v\n%s", err, ap.Result().Transcript)
	}
	return dev.RunningConfig()
}

// eachVLAN takes blocks for several VLANs apart.
func eachVLAN(nodes []*diffNode) (out []*diffNode) {
	for _, n := range nodes {
		if vlans := vlansOf(n); len(vlans) > 1 && len(n.kids) > 0 {
			for _, v := range vlans {
				out = append(out, &diffNode{key: fmt.Sprintf("vlan %d", v), kids: n.kids})
			}
			continue
		}
		out = append(out, n)
	}
	return out
}

// treeOf writes blocks down with the lines of each in one order.
func treeOf(nodes []*diffNode) string {
	out := make([]string, len(nodes))
	for i, n := range nodes {
		out[i] = n.key
		if len(n.kids) > 0 {
			out[i] += "\n  " + strings.ReplaceAll(treeOf(n.kids), "\n", "\n  ")
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), "\n")
}

// Any configuration can be turned into any other.
func TestARestoreGetsFromAnyConfigurationToAnyOther(t *testing.T) {
	rounds := 40
	if n, err := strconv.Atoi(os.Getenv("VANTAGE_RESTORE_ROUNDS")); err == nil {
		rounds = n
	}
	if testing.Short() {
		rounds = 8
	}
	platforms := []string{"cisco_iosxe", "cisco_nxos", "arista_eos", "cisco_ios"}
	for i := range rounds {
		platform := platforms[i%len(platforms)]
		t.Run(fmt.Sprintf("%d-%s", i, platform), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewSource(int64(i)))
			from, to := anyConfig(r, platform), anyConfig(r, platform)
			d := planDriver(t, platform)
			target := padded(t, to, platform)
			dev := restoreOnto(t, platform, padded(t, from, platform), target.Raw)
			tree := func(conf []string) string { return treeOf(eachVLAN(diffTree(conf, d))) }
			if got, want := tree(lines(dev)), tree(target.Lines); got != want {
				diff, _ := Diff(strings.Split(want, "\n"), strings.Split(got, "\n"))
				for _, e := range diff {
					if e.Op != model.DiffEqual {
						t.Errorf("%s %s", e.Op, e.Text)
					}
				}
				t.Errorf("from\n%s\n\nto\n%s\n\nthe device holds\n%s", from, to, dev)
			}
			images := func(conf string) string {
				return strings.Join(slices.DeleteFunc(lines(conf), func(s string) bool { return !strings.HasPrefix(s, "boot ") }), "\n")
			}
			if images(dev) != images(to) {
				t.Errorf("it would start\n%s\nand not\n%s", images(dev), images(to))
			}
		})
	}
}

func anyConfig(r *rand.Rand, platform string) string {
	var out []string
	say := func(indent int, format string, args ...any) {
		out = append(out, strings.Repeat(" ", indent)+fmt.Sprintf(format, args...))
	}
	maybe := func() bool { return r.Intn(2) == 0 }
	nxos, eos := platform == "cisco_nxos", platform == "arista_eos"
	some := func(of ...string) (kept []string) {
		for _, s := range of {
			if maybe() {
				kept = append(kept, s)
			}
		}
		return kept
	}
	if nxos {
		for _, f := range some("hsrp", "vpc") {
			say(0, "feature %s", f)
		}
	}
	features := strings.Join(out, " ")
	role := []string{"", " role admin", " role oper"}[r.Intn(3)]
	switch privilege := []string{"", " privilege 15", " privilege 7"}[r.Intn(3)]; {
	case maybe():
	case nxos:
		say(0, "username bob password 5 %d%s", r.Intn(2), role)
		if role != "" && maybe() {
			say(0, "username bob role %s", map[string]string{" role admin": "oper", " role oper": "admin"}[role])
		}
	case eos:
		say(0, "username bob%s%s %s", privilege, role, []string{"nopassword", "secret sha512 0", "secret sha512 1"}[r.Intn(3)])
	default:
		say(0, "username bob%s %s %d", privilege, []string{"secret 9", "password 7"}[r.Intn(2)], r.Intn(2))
		if maybe() {
			say(0, "username bob aaa attribute list %s", role+"L")
		}
	}
	// VLANs, as each platform lists them.
	var plain []string
	var named []int
	if nxos {
		plain = []string{"1"}
	}
	for v := 10; v < 15; v++ {
		if k := r.Intn(3); k == 2 {
			named = append(named, v)
			if nxos {
				plain = append(plain, fmt.Sprint(v))
			}
		} else if k == 1 {
			plain = append(plain, fmt.Sprint(v))
		}
	}
	if len(plain) > 0 {
		say(0, "vlan %s", strings.Join(plain, ","))
	}
	names := r.Perm(6) // no two VLANs have the same
	for i, v := range named {
		say(0, "vlan %d", v)
		say(1, "name n%d", names[i])
	}
	if group := some("20", "21", "22", "23"); eos && len(group) > 0 {
		say(0, "vlan %s", strings.Join(group, ","))
		say(1, "trunk group G%d", r.Intn(2))
	}
	policy := ""
	if maybe() {
		class := []string{"match-any A", "match-any B"}[r.Intn(2)]
		policy = "P" + class[len(class)-1:]
		say(0, "class-map %s", class)
		say(1, "match dscp %d", r.Intn(2))
		say(0, "policy-map %s", policy)
		say(1, "class %s", class[len(class)-1:])
		say(2, "police %d", 1+r.Intn(2))
	}
	var vrfs []int
	rds := r.Perm(4)
	for v := range 3 {
		if maybe() {
			vrfs = append(vrfs, v)
			say(0, "vrf definition V%d", v)
			say(1, "rd 1:%d", rds[v])
			if maybe() {
				say(1, "ip route 10.0.0.0 255.0.0.0 10.0.0.%d", r.Intn(3))
			}
			if maybe() {
				say(1, "address-family ipv4")
				say(2, "route-target export 1:%d", r.Intn(3))
			}
		}
	}
	// Some have a second network, which can be on another interface the next time.
	if !nxos && !eos {
		for _, image := range r.Perm(3)[:r.Intn(4)] {
			say(0, "boot system flash:%d.bin", image)
		}
	}
	second := r.Perm(8)
	nets := r.Perm(5) // and no two interfaces an address in the same network
	for v := range 4 {
		if maybe() {
			say(0, "interface Vlan%d", v)
			say(1, "description d%d", r.Intn(2))
			if len(vrfs) > 0 && maybe() {
				say(1, "%s V%d", map[bool]string{true: "vrf member", false: "vrf forwarding"}[nxos], vrfs[r.Intn(len(vrfs))])
			}
			if eos && maybe() {
				say(1, "!! note %d", r.Intn(2))
			}
			// One of them is always shown.
			if k := r.Intn(3); k == 0 {
				say(1, "no ip address")
			} else {
				if maybe() {
					say(1, "ip address 10.%d.0.%d 255.255.0.0 secondary", nets[v], 3-k)
				}
				if second[v] < 4 {
					say(1, "ip address 12.%d.0.1 255.255.%d.0 secondary", second[v], 255*r.Intn(2))
				}
				say(1, "ip address 10.%d.0.%d 255.255.0.0", nets[v], k)
			}
			if policy != "" && maybe() {
				say(1, "service-policy output %s", policy)
			}
			if strings.Contains(features, "hsrp") && maybe() {
				say(1, "hsrp %d", r.Intn(2))
			}
			if maybe() {
				// Of these, NX-OS shows the ones that are up.
				say(1, "%s", map[bool]string{true: "no shutdown", false: "shutdown"}[platform == "cisco_nxos"])
			}
		}
	}
	for p := range 2 {
		if r.Intn(3) == 0 {
			continue
		}
		say(0, "interface Ethernet1/%d", p)
		say(1, "description e%d", p)
		if k := r.Intn(4); k > 0 && maybe() && !(k == 1 && p == 0) {
			say(1, "%s", []string{"", "no switchport\n ip address 11.1.0.1 255.0.0.0", map[bool]string{true: "no switchport\n no shutdown", false: "no switchport"}[nxos], "shutdown"}[k])
		} else if k > 0 {
			say(1, "switchport trunk allowed vlan 1%d", r.Intn(3))
			if k > 1 {
				say(1, "switchport trunk allowed vlan add 2%d", r.Intn(3))
			}
		}
	}
	if maybe() {
		say(0, "router ospf 1")
		say(1, "router-id 1.1.1.%d", r.Intn(2))
		for _, s := range some("static", "connected") {
			say(1, "redistribute %s%s", s, []string{"", " subnets", " subnets route-map R", " route-map R"}[r.Intn(4)])
		}
	}
	if r.Intn(4) > 0 {
		say(0, "router bgp %d", 65000+r.Intn(5)/4)
		var peers []int
		groups := some("PG", "PH")
		for _, g := range groups {
			say(1, "neighbor %s peer-group", g)
			if maybe() {
				say(1, "neighbor %s remote-as %d", g, 65001+r.Intn(2))
			}
			if maybe() {
				say(1, "neighbor %s password 7 0%d", g, r.Intn(2))
			}
		}
		for p := range 3 {
			if maybe() {
				peers = append(peers, p)
				if len(groups) > 0 && maybe() {
					say(1, "neighbor 10.0.0.%d peer-group %s", p, groups[r.Intn(len(groups))])
				} else {
					say(1, "neighbor 10.0.0.%d remote-as %d", p, 65001+r.Intn(2))
				}
				if maybe() {
					say(1, "neighbor 10.0.0.%d description p%d", p, r.Intn(2))
				}
			}
		}
		if !eos && len(peers) > 0 && maybe() {
			say(1, "address-family ipv4")
			for _, p := range peers {
				say(2, "%sneighbor 10.0.0.%d activate", []string{"", "no "}[r.Intn(2)], p)
			}
			say(1, "exit-address-family")
		}
		for _, v := range vrfs {
			if maybe() {
				say(1, "address-family ipv4 vrf V%d", v)
				say(2, "maximum-paths %d", 1+r.Intn(3))
				for _, p := range peers {
					if maybe() {
						say(2, "neighbor 10.0.0.%d activate", p)
					}
				}
				if platform != "arista_eos" {
					say(1, "exit-address-family")
				}
			}
		}
	}
	for i := range 3 {
		for _, hop := range r.Perm(3)[:r.Intn(3)] {
			say(0, "ip route 10.%d.0.0 255.255.0.0 10.0.0.%d%s", i, hop, []string{"", " 200", " name x"}[r.Intn(3)])
		}
	}
	for _, v := range vrfs {
		if maybe() {
			say(0, "ip route vrf V%d 0.0.0.0 0.0.0.0 10.0.0.%d", v, r.Intn(2))
		}
	}
	if maybe() {
		say(0, "snmp-server location s%d", r.Intn(2))
	}
	if !nxos && !eos {
		for i := range r.Intn(4) {
			say(0, "access-list 10 permit 10.0.0.%d", 2*i+r.Intn(2))
		}
		if maybe() {
			say(0, "banner login ^C\nroom %d\n^C", r.Intn(2))
		}
		if maybe() {
			say(0, "banner exec ^Cshort %d^C", r.Intn(2))
		}
		if maybe() {
			say(0, "macro name desk\nswitchport mode access\nmtu %d\n@", r.Intn(2))
		}
	}
	if eos {
		if maybe() {
			say(0, "banner login\n%% %d not authorized\nEOF", r.Intn(2))
		}
		if maybe() {
			say(0, "event-handler H")
			say(1, "action bash\n    echo %d\n    EOF", r.Intn(2))
			say(1, "delay %d", r.Intn(2))
		}
	}
	for k := range 2 {
		if maybe() {
			say(0, "key chain K%d", k)
			say(1, "key %d", r.Intn(2))
			say(2, "key-string 7 0%d", r.Intn(2))
		}
	}
	for k := range 2 {
		if maybe() {
			say(0, "route-map R permit %d0", k+1)
			say(1, "set metric %d", r.Intn(3))
		}
	}
	return strings.Join(out, "\n")
}

// A configuration cannot be made that takes long to compare.
func TestAnyConfigurationIsComparedInGoodTime(t *testing.T) {
	d, limit := planDriver(t, "cisco_iosxe"), 3*time.Second
	many := map[string]int{"lists": 16000, "addresses": 16000}
	for name, line := range map[string]func(side, i int) string{
		"deep":  func(side, i int) string { return strings.Repeat(" ", i) + "x" },
		"equal": func(side, i int) string { return " x" },
		"neighbours": func(side, i int) string {
			if i == 0 {
				return "router bgp 1"
			}
			return fmt.Sprintf(" neighbor %c%d remote-as 1", 'a'+side, i)
		},
		"lists": func(side, i int) string { return fmt.Sprintf("access-list 10 permit %d", i+side) },
		"addresses": func(side, i int) string {
			return fmt.Sprintf("interface Vlan%d\n ip address 10.%d.%d.1 255.255.255.0", i+side, i/256, i%256)
		},
		"other": func(side, i int) string { return fmt.Sprintf("%*s x%d", i%5, "", i*2+side) },
		"moved": func(side, i int) string {
			if side == 1 {
				i = 3999 - i
			}
			return fmt.Sprintf("a%d\n b", i)
		},
	} {
		var side [2][]string
		for s := range side {
			for i := range max(many[name], 4000) {
				side[s] = append(side[s], lines(line(s, i))...)
			}
		}
		took := fastest(limit, func() { _, _ = PlanBetween(side[0], side[1], d) })
		if took > limit {
			t.Errorf("%s: %v", name, took)
		}
	}
}
