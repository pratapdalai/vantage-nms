package alerting

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// work announces maintenance for a device, and ends it.
func (l *engineLab) work(device int64) (end func()) {
	l.t.Helper()
	w := l.id(`INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at)
		VALUES ($1, 'work', jsonb_build_object('device_ids', jsonb_build_array($2::bigint)), now() - interval '30 days', now() + interval '1 hour') RETURNING id`, l.tenant, device)
	return func() { l.exec(`DELETE FROM maintenance_windows WHERE id = $1`, w) }
}

// reachable has the rule of the lab look at whether a device answers to ping, as the shipped one
// does.
func (l *engineLab) reachable() {
	l.t.Helper()
	l.exec(`UPDATE alert_rules SET metric = $2, comparison = 'lt', threshold = 1, for_duration_sec = 120, clear_duration_sec = 120 WHERE id = $1`, l.rule, model.MetricICMPReachable)
}

// ask is one poll of a device.
func (l *engineLab) ask(device int64, answers bool) {
	l.t.Helper()
	status, value := "down", 0.0
	if answers {
		status, value = "up", 1
	}
	l.measure(device, nil, model.MetricICMPReachable, value)
	l.poll(status, device)
}

// An event is in the window of its rule for five minutes. What it was about lasts longer, and so
// does an outage.
func TestAnEventAlertThatWasWithheldIsJudgedAgainWhenTheReasonIsOver(t *testing.T) {
	const day = 24 * time.Hour
	// Each withholds the alert that c.do has raised, and returns what ends that.
	maintenance := func(l *campus) func() {
		end := l.work(l.dist)
		l.event(l.dist, "SESSION with 10.9.9.9 lost")
		l.cycle()
		return end
	}
	ancestor := func(l *campus) func() {
		l.event(l.dist, "SESSION with 10.9.9.9 lost")
		l.poll("down", l.core1)
		l.cycle()
		return func() { l.poll("up", l.core1) }
	}
	neighbour := func(l *campus) func() {
		l.poll("down", l.dist)
		l.event(l.core2, "SESSION with 10.0.0.4 lost")
		l.cycle()
		return func() { l.poll("up", l.dist) }
	}
	for _, c := range []struct {
		what  string
		mode  string
		do    func(*campus) func()
		after time.Duration
		// told is what is told at once, and when the time for a clearing event is over.
		told, late string
		clears     bool
	}{
		{"maintenance", "match", maintenance, 10 * time.Minute, "fire dist", "", false},
		{"a device above it is down", "match", ancestor, 10 * time.Minute, "", "fire dist", false},
		{"a neighbour is down", "match", neighbour, 10 * time.Minute, "", "fire core2", false},
		{"a neighbour is down for a day", "match", neighbour, day, "", "fire core2", false},
		{"maintenance for longer than events are read again", "match", maintenance, 9 * day, "fire dist", "", false},
		{"a neighbour is down for longer than that", "match", neighbour, 9 * day, "", "fire core2", false},
		{"maintenance, and it is over before that", "match", maintenance, 10 * time.Minute, "", "", true},
		{"a neighbour is down, and it is over when that is back", "match", neighbour, 10 * time.Minute, "", "", true},
		// A restart during announced work is what was announced.
		{"maintenance, and a person closes it", "manual", maintenance, 10 * time.Minute, "", "", false},
		{"maintenance that has just ended, and a person closes it", "manual", maintenance, time.Minute, "", "", false},
		{"a device above it is down, and a person closes it", "manual", ancestor, 10 * time.Minute, "", "fire dist", false},
		{"a neighbour is down, and a person closes it", "manual", neighbour, day, "", "fire core2", false},
		{"a neighbour is down for longer than events are read again, and a person closes it", "manual", neighbour, 9 * day, "", "fire core2", false},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := newCampus(t)
			l.exec(`UPDATE alert_rules SET window_sec = 300 WHERE id = $1`, l.eventRule("SESSION", c.mode, "device"))
			n := l.listen()
			end := c.do(l)
			step := func(what, told string) {
				t.Helper()
				l.cycle()
				if got := n.next(); got != told {
					t.Errorf("%s: told %q, want %q", what, got, told)
				}
			}
			step("while it is withheld", "")
			if got := l.alerts(); got != "suppressed open" {
				t.Fatalf("the alert is %q", got)
			}
			l.pass(c.after)
			step("after the window", "")
			if got := l.text(`SELECT state || ' ' || value FROM alerts WHERE tenant_id = $1`, l.tenant); got != "suppressed 1" {
				t.Errorf("after the window the alert is %q", got)
			}
			if c.clears {
				l.event(l.id(`SELECT device_id FROM alerts WHERE tenant_id = $1`, l.tenant), "OVER")
			}
			end()
			step("at the end", c.told)
			l.pass(3 * time.Minute)
			step("later", c.late)
			step("later still", "")
			want := "firing open"
			if c.clears {
				want = "resolved"
			} else if c.told+c.late == "" {
				want = "suppressed open"
				// The next one is not what was announced.
				l.event(l.dist, "SESSION with 10.9.9.9 lost")
				defer step("one more event", "fire dist")
			}
			if got := l.alerts(); got != want {
				t.Errorf("the alert is %q, want %q", got, want)
			}
		})
	}
}

// A neighbour that comes and goes does not put off for ever what is wrong here.
func TestAFlappingNeighbourDoesNotWithholdAnAlertForEver(t *testing.T) {
	for _, mode := range []string{"match", "manual"} {
		for _, ago := range []time.Duration{time.Minute, 9 * 24 * time.Hour} { // Then the event is not read any more.
			t.Run(fmt.Sprintf("%s, %v later", mode, ago), func(t *testing.T) {
				l := newCampus(t)
				l.eventRule("SESSION", mode, "device")
				n := l.listen()
				l.event(l.dist, "SESSION with 10.9.9.9 lost")
				l.poll("down", l.core1)
				l.cycle()
				l.pass(ago)
				l.cycle()
				l.poll("up", l.core1)
				for i := range 4 {
					l.exec(`UPDATE devices SET last_changed = now() WHERE id = $1`, l.core2)
					l.cycle()
					want := ""
					if i == 3 { // after three minutes
						want = "fire dist"
					}
					if got := n.next(); i != 2 && got != want || i == 2 && got != "" && got != "fire dist" {
						t.Errorf("after %d minutes, told %q, want %q", i, got, want)
					} else if got != "" {
						break
					}
					l.pass(time.Minute)
				}
				l.cycle()
				if len(l.engine.held) != 0 {
					t.Errorf("the engine still remembers %v", l.engine.held)
				}
			})
		}
	}
	// What is behind a device never is the reason, and the end of the work is.
	t.Run("a device behind it", func(t *testing.T) {
		l := newCampus(t)
		l.eventRule("SESSION", "match", "device")
		n := l.listen()
		end := l.work(l.dist)
		l.event(l.dist, "SESSION with 10.9.9.9 lost")
		l.cycle()
		l.exec(`UPDATE devices SET last_changed = now() WHERE id = $1`, l.access)
		end()
		l.cycle()
		if got := n.next(); got != "fire dist" {
			t.Errorf("told %q", got)
		}
	})
}

// A device that is taken out of monitoring while it is down stays down on paper.
func TestADeviceThatIsNotWatchedAnyMoreIsNoReason(t *testing.T) {
	l := newCampus(t)
	l.eventRule("SESSION", "match", "device")
	n := l.listen()
	l.poll("down", l.dist)
	l.event(l.core2, "SESSION with 10.0.0.4 lost")
	l.cycle()
	l.pass(9 * 24 * time.Hour)
	l.cycle()
	if got := n.next(); got != "" {
		t.Errorf("while it is watched, told %q", got)
	}
	l.exec(`UPDATE devices SET monitored = false WHERE id = $1`, l.dist)
	l.cycle()
	if got := n.next(); got != "fire core2" {
		t.Errorf("when it is not, told %q", got)
	}
}

// An alert from announced work that nobody has closed does not lower the threshold of its rule.
func TestWhatIsLeftFromWorkDoesNotLowerTheThreshold(t *testing.T) {
	l := newCampus(t)
	l.exec(`UPDATE alert_rules SET threshold = 3 WHERE id = $1`, l.eventRule("LOGIN", "manual", "device"))
	n := l.listen()
	logins := func(times int, want string) {
		t.Helper()
		for range times {
			l.event(l.dist, "LOGIN failed")
		}
		l.cycle()
		if got := n.next(); got != want {
			t.Errorf("after %d more, told %q, want %q", times, got, want)
		}
	}
	end := l.work(l.dist)
	logins(3, "")
	if got := l.alerts(); got != "suppressed open" {
		t.Fatalf("during the work the alert is %q", got)
	}
	end()
	l.pass(24 * time.Hour)
	logins(1, "")
	logins(1, "")
	if got := l.alerts(); got != "suppressed open" {
		t.Errorf("only a person closes it, and it is %q", got)
	}
	logins(1, "fire dist")
}

// An alert can be open for months. Its events are read for as far back as the rule reads any.
func TestTheEventsOfAnOldAlertAreNotReadForMonths(t *testing.T) {
	l := newCampus(t)
	l.eventRule("SESSION", "match", "device")
	l.event(l.core2, "SESSION with 10.9.9.9 lost")
	l.cycle()
	l.pass(9 * 24 * time.Hour)
	l.poll("down", l.dist)
	l.event(l.core2, "SESSION with 10.0.0.4 lost")
	l.cycle()
	if got := l.all(); got != "core2 suppressed dist" {
		t.Errorf("%q: the event of nine days ago was read", got)
	}
}

// Announced work that begins while the core is down does not take the place of the reason.
func TestWorkDoesNotHideWhatHappenedBeforeIt(t *testing.T) {
	l := newCampus(t)
	l.eventRule("SESSION", "manual", "device")
	n := l.listen()
	l.poll("down", l.dist)
	l.event(l.core2, "SESSION with 10.0.0.4 lost")
	l.cycle()
	end := l.work(l.core2)
	l.cycle()
	l.poll("up", l.dist)
	l.pass(3 * time.Minute)
	l.cycle()
	if got := n.next(); got != "" {
		t.Errorf("during the work, told %q", got)
	}
	end()
	l.cycle()
	if got := n.next(); got != "fire core2" {
		t.Errorf("after both, told %q", got)
	}
}

// The word a rule groups by can be a secret. The alert is found again by what it was masked to, also
// when its event has left the window.
func TestAnAlertWithAMaskedKeyIsFoundAgain(t *testing.T) {
	l := newCampus(t)
	l.SetEventMask(func(s string) string { return strings.ReplaceAll(s, "s3cret", "***") })
	// The event that ends it names the same word, and so it has to differ in something else.
	l.exec(`UPDATE alert_rules SET window_sec = 300, event_match = event_match || '{"app_names":["alarm"]}' WHERE id = $1`,
		l.eventRule(`community (\S+)`, "match", "interface"))
	n := l.listen()
	end := l.work(l.dist)
	l.event(l.dist, "community s3cret refused")
	l.exec(`UPDATE events SET app_name = 'alarm' WHERE tenant_id = $1`, l.tenant)
	l.cycle()
	l.pass(10 * time.Minute)
	l.cycle()
	l.event(l.dist, "OVER, community s3cret accepted")
	l.cycle()
	end()
	l.cycle()
	if got := l.alerts() + ": " + n.next(); got != "resolved: " {
		t.Errorf("it is over, and the alert is %q", got)
	}
}

// What a rule has open for another device, and what is over, says nothing about a new event.
func TestAnOldEventDoesNotSpeakAgainstANewOne(t *testing.T) {
	for _, ago := range []time.Duration{10 * time.Minute, 24 * time.Hour} {
		for _, by := range []string{"an event", "a person"} {
			t.Run(fmt.Sprintf("ended by %s %v ago", by, ago), func(t *testing.T) {
				l := newCampus(t)
				l.eventRule("SESSION", "match", "device")
				l.event(l.access, "SESSION with 10.7.7.7 lost")
				l.cycle()
				l.pass(48 * time.Hour)
				l.event(l.dist, "SESSION with 10.9.9.9 lost")
				l.cycle()
				if by == "an event" {
					l.event(l.dist, "OVER")
				} else if err := l.CloseAlert(l.ctx, l.tenant, l.id(`SELECT id FROM alerts WHERE device_id = $1`, l.dist), "asha"); err != nil {
					t.Fatal(err)
				}
				l.cycle()
				l.pass(ago)
				l.poll("down", l.core1)
				l.poll("up", l.core2, l.dist, l.access)
				l.event(l.dist, "SESSION with 10.0.0.2 lost")
				n := l.listen()
				l.cycle()
				if got := l.all(); got != "access firing, dist suppressed core1" {
					t.Errorf("the open alerts are %q", got)
				}
				if got := n.next(); got != "" {
					t.Errorf("told %q", got)
				}
			})
		}
	}
}

// A neighbour that is down explains the port that is known to lead to it, if it is still watched,
// and no other port.
func TestANeighbourThatIsDownExplainsOnlyThePortToIt(t *testing.T) {
	for _, c := range []struct {
		what string
		do   func(l *campus, toDist, other int64)
		want string
	}{
		{"the port to it", func(l *campus, toDist, _ int64) {
			l.link(l.core2, &toDist, l.dist, nil)
			l.measure(l.core2, &toDist, model.MetricIfOperStatus, 0)
		}, "core2 suppressed dist"},
		{"another port, and it is not known which one leads to it", func(l *campus, _, other int64) {
			l.measure(l.core2, &other, model.MetricIfOperStatus, 0)
		}, "core2 firing"},
		{"another port, and it is known by one of two links only", func(l *campus, toDist, other int64) {
			l.link(l.core2, &toDist, l.dist, nil)
			l.measure(l.core2, &other, model.MetricIfOperStatus, 0)
		}, "core2 firing"},
		{"the port to it, and it is not monitored any more", func(l *campus, toDist, _ int64) {
			l.link(l.core2, &toDist, l.dist, nil)
			l.exec(`UPDATE devices SET monitored = false WHERE id = $1`, l.dist)
			l.measure(l.core2, &toDist, model.MetricIfOperStatus, 0)
		}, "core2 firing"},
		{"an event about it", func(l *campus, _, _ int64) {
			l.eventRule("SESSION", "match", "device")
			l.event(l.core2, "SESSION with 10.0.0.4 lost")
		}, "core2 suppressed dist"},
		{"an event about it, and it is not monitored any more", func(l *campus, _, _ int64) {
			l.exec(`UPDATE devices SET monitored = false WHERE id = $1`, l.dist)
			l.eventRule("SESSION", "match", "device")
			l.event(l.core2, "SESSION with 10.0.0.4 lost")
		}, "core2 firing"},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := newCampus(t) // The link from core2 to dist has no port on this side.
			l.portRule()
			l.poll("down", l.dist)
			c.do(l, l.port(l.core2, 1), l.port(l.core2, 2))
			l.cycle()
			if got := l.all(); got != c.want {
				t.Errorf("%q, want %q", got, c.want)
			}
		})
	}
}

// core1 is one of two and has been dead for an hour. The devices behind it went on answering.
func TestADeadRedundantDeviceDoesNotExplainWhatDiesLater(t *testing.T) {
	for _, c := range []struct {
		what string
		down func(l *campus) []int64
		want string
	}{
		{"access dies behind dist, which answers", func(l *campus) []int64 { return []int64{l.access} }, "access firing, core1 firing"},
		{"dist dies, and access with it", func(l *campus) []int64 { return []int64{l.dist, l.access} }, "access suppressed dist, core1 firing, dist firing"},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := newCampus(t)
			l.reachable()
			l.exec(`UPDATE alert_rules SET for_duration_sec = 0 WHERE id = $1`, l.rule)
			l.ask(l.core1, false)
			l.pass(time.Hour)
			l.ask(l.core1, false)
			for _, d := range []int64{l.core2, l.dist, l.access} {
				l.ask(d, true)
			}
			l.cycle()
			l.pass(time.Minute)
			for _, d := range c.down(l) {
				l.ask(d, false)
			}
			l.cycle()
			if got := l.all(); got != c.want {
				t.Errorf("%q, want %q", got, c.want)
			}
		})
	}
	t.Run("all of them die together", func(t *testing.T) {
		l := newCampus(t)
		l.reachable()
		l.exec(`UPDATE alert_rules SET for_duration_sec = 0 WHERE id = $1`, l.rule)
		l.pass(time.Minute)
		for _, d := range []int64{l.core1, l.dist, l.access} {
			l.ask(d, false)
		}
		l.cycle()
		if got := l.all(); got != "access suppressed core1, core1 firing, dist suppressed core1" {
			t.Errorf("%q", got)
		}
	})
}

// The devices behind a core switch that is back are asked one after the other. Until it is the
// turn of one, what is known of it is from the outage.
func TestAfterAnOutageOnlyANewMeasurementIsNews(t *testing.T) {
	outage := func(t *testing.T, samples bool) (*engineLab, *told) {
		l := newEngineLab(t, 5)
		l.reachable()
		l.depend(l.devices[0], nil)
		for _, d := range l.devices[1:] {
			l.depend(d, &l.devices[0])
		}
		n := l.listen()
		l.poll("up", l.devices...)
		for range 3 {
			l.pass(100 * time.Second)
			for _, d := range l.devices {
				if samples {
					l.ask(d, false)
				} else {
					l.poll("down", d)
				}
			}
			l.cycle()
		}
		if got := n.next(); got != "fire r1" {
			t.Fatalf("while the core is down, told %q", got)
		}
		return l, n
	}
	for _, samples := range []bool{true, false} {
		t.Run(fmt.Sprintf("with samples of ping: %v", samples), func(t *testing.T) {
			l, n := outage(t, samples)
			ask := func(i int, answers bool) {
				if samples {
					l.ask(l.devices[i], answers)
				} else {
					l.poll(map[bool]string{true: "up", false: "down"}[answers], l.devices[i])
				}
			}
			ask(0, true)
			l.cycle()
			l.cycle()
			if got := n.next(); got != "" {
				t.Errorf("only the core was asked, and told %q", got)
			}
			ask(1, true)
			ask(2, true)
			ask(3, false)
			l.cycle()
			if got := n.next(); got != "fire r4" {
				t.Errorf("three were asked, and told %q", got)
			}
			l.pass(130 * time.Second)
			for _, i := range []int{0, 1, 2} {
				ask(i, true)
			}
			l.cycle()
			if got := strings.Split(n.next(), ", "); !slices.Contains(got, "fire r5") || !slices.Contains(got, "resolve r1") || len(got) != 2 {
				t.Errorf("r5 was not asked for more than two minutes, and told %q", got)
			}
			if got := l.all(); got != "r4 firing, r5 firing" {
				t.Errorf("at the end %q are open", got)
			}
		})
	}
	// The outage is over shortly before the work is.
	for _, c := range []struct {
		what   string
		before int // polls that find the devices down before the window is opened
	}{{"work begins during the outage", 2}, {"the outage lies within the work", 0}} {
		t.Run(c.what, func(t *testing.T) {
			l := newCampus(t)
			l.reachable()
			n := l.listen()
			down := []int64{l.core1, l.dist, l.access}
			end := func() {}
			l.pass(time.Minute)
			for i := range 4 {
				if i == c.before {
					l.exec(`INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at) VALUES ($1, 'work', '{}', now() - interval '1 hour', now() + interval '1 hour')`, l.tenant)
					end = func() { l.exec(`DELETE FROM maintenance_windows WHERE tenant_id = $1`, l.tenant) }
				}
				for _, d := range down {
					l.ask(d, false)
				}
				l.cycle()
				l.pass(time.Minute)
			}
			l.ask(l.core1, true)
			l.cycle()
			end()
			l.cycle()
			if got := n.next(); got != "" {
				t.Errorf("only the core was asked, and told %q", got)
			}
			l.ask(l.dist, true)
			l.ask(l.access, false)
			l.cycle()
			if got := n.next(); got != "fire access" {
				t.Errorf("all were asked, and told %q", got)
			}
		})
	}
	t.Run("the collector sees the estate again during work", func(t *testing.T) {
		l, n, _, _ := scopeLab(t)
		l.exec(`INSERT INTO maintenance_windows (tenant_id, name, selector, starts_at, ends_at) VALUES ($1, 'work', '{}', now() - interval '1 hour', now() + interval '1 hour')`, l.tenant)
		l.cycle()
		for _, d := range l.devices[:4] {
			l.measure(d, nil, model.MetricSNMPReachable, 1)
		}
		l.cycle()
		l.exec(`DELETE FROM maintenance_windows WHERE tenant_id = $1`, l.tenant)
		l.cycle()
		if got := n.next(); got != "incident.resolve" {
			t.Errorf("two were not asked yet, and told %q", got)
		}
	})
	t.Run("the next look at the estate fails", func(t *testing.T) {
		l, n, p, _ := scopeLab(t)
		for _, d := range l.devices[:4] {
			l.measure(d, nil, model.MetricSNMPReachable, 1)
		}
		l.cycle()
		p.Fail("latest_snmp", -1)
		l.cycle()
		if got := n.next(); got != "incident.resolve" {
			t.Errorf("two were not asked yet, and told %q", got)
		}
		l.engine.scopeDoubt.since = time.Now().Add(-benefitOfDoubt - time.Second)
		l.cycle()
		if got := n.next(); strings.Count(got, "fire") != 2 {
			t.Errorf("nothing is assumed any more, and told %q", got)
		}
	})
	t.Run("the core is deleted", func(t *testing.T) {
		l, n := outage(t, true)
		l.exec(`DELETE FROM devices WHERE id = $1`, l.devices[0])
		l.cycle()
		if got := n.next(); strings.Count(got, "fire") != 4 {
			t.Errorf("nothing explains the others any more, and told %q", got)
		}
	})
	t.Run("the collector sees the estate again", func(t *testing.T) {
		l, n, _, _ := scopeLab(t)
		answer := func(value float64, devices ...int64) {
			for _, d := range devices {
				l.measure(d, nil, model.MetricSNMPReachable, value)
			}
		}
		answer(1, l.devices[:4]...)
		l.cycle()
		l.cycle()
		if got := n.next(); got != "incident.resolve" {
			t.Errorf("two were not asked yet, and told %q", got)
		}
		answer(0, l.devices[4])
		l.cycle()
		if got := n.next(); got != "fire r5" {
			t.Errorf("one more was asked, and told %q", got)
		}
		l.pass(130 * time.Second)
		l.cycle()
		if got := n.next(); got != "fire r6" {
			t.Errorf("the last one was not asked for more than two minutes, and told %q", got)
		}
	})
}

// Without the right to send pings there are no samples of them, and the status of the device is
// all there is.
func TestADeviceThatIsNotPingedComesBack(t *testing.T) {
	l := newEngineLab(t, 1)
	l.reachable()
	n := l.listen()
	step := func(what, status, state, told string) {
		t.Helper()
		l.pass(130 * time.Second)
		l.poll(status, l.devices[0])
		l.cycle()
		if got := l.alerts() + "; " + n.next(); got != state+"; "+told {
			t.Errorf("%s: %q, want %q", what, got, state+"; "+told)
		}
	}
	step("it is up", "up", "", "")
	step("it is down", "down", "pending open", "")
	step("it stays down", "down", "firing open", "fire r1")
	step("it is back", "degraded", "resolved", "resolve r1")
	if got := l.text(`SELECT ended_because FROM alerts WHERE tenant_id = $1`, l.tenant); got != "" {
		t.Errorf("that is an ordinary end, and it says %q", got)
	}
	step("it is down again", "down", "resolved, pending open", "")
	step("and stays down", "down", "resolved, firing open", "fire r1")
}

// walk lets time go by in steps of ten seconds. Each device is asked once in a minute, at its own
// time, and the rules are evaluated twice in a minute.
func (l *engineLab) walk(d time.Duration, order []int64, answers func(int64) bool) {
	l.t.Helper()
	for at := time.Duration(0); at < d; at += 10 * time.Second {
		slot := int(at/(10*time.Second)) % 6
		for i, dev := range order {
			if i%6 == slot {
				l.ask(dev, answers(dev))
			}
		}
		if slot%3 == 2 {
			l.cycle()
		}
		l.pass(10 * time.Second)
	}
}

// The core dies, and with it all that is behind it. It comes back, and one of the devices does not.
// That makes two alerts, whoever the poller asks first.
func TestAnOutageIsOneMessageFromItsBeginningToItsEnd(t *testing.T) {
	for _, first := range []string{"the core", "the access switches"} {
		t.Run("the poller asks "+first+" first", func(t *testing.T) {
			l := newEngineLab(t, 7) // the core, two distribution switches, four access switches
			l.reachable()
			for i, parent := range []int{-1, 0, 0, 1, 1, 2, 2} {
				if parent < 0 {
					l.depend(l.devices[i], nil)
				} else {
					l.depend(l.devices[i], &l.devices[parent])
				}
			}
			d := l.devices
			order := d
			if first != "the core" {
				// The core is the last, and one distribution switch is asked before what is
				// behind it.
				order = []int64{d[6], d[5], d[4], d[3], d[2], d[0], d[1]}
			}
			n := l.listen()
			dead := l.devices[6]
			l.walk(2*time.Minute, order, func(int64) bool { return true })
			if got := n.next(); got != "" {
				t.Errorf("before it, told %q", got)
			}
			l.walk(7*time.Minute, order, func(int64) bool { return false })
			if got := n.next(); got != "fire r1" {
				t.Errorf("during the outage, told %q", got)
			}
			l.walk(6*time.Minute, order, func(d int64) bool { return d != dead })
			got := strings.Split(n.next(), ", ")
			slices.Sort(got)
			if want := []string{"fire r7", "resolve r1"}; !slices.Equal(got, want) {
				t.Errorf("after it, told %q, want %q", got, want)
			}
			if got := l.all(); got != "r7 firing" {
				t.Errorf("at the end %q are open", got)
			}
		})
	}
}

// One of two cores is dead for a day, and nobody but the pager notices. Then something behind it
// dies.
func TestADeviceThatDiesADayAfterARedundantCoreIsOneMoreMessage(t *testing.T) {
	for _, c := range []struct {
		what string
		dies func(l *campus) []int64
		told string
		open string
	}{
		{"an access switch", func(l *campus) []int64 { return []int64{l.access} }, "fire access", "access firing, core1 firing"},
		{"a distribution switch, and what is behind it", func(l *campus) []int64 { return []int64{l.dist, l.access} }, "fire dist",
			"access suppressed dist, core1 firing, dist firing"},
	} {
		t.Run(c.what, func(t *testing.T) {
			l := newCampus(t)
			l.reachable()
			n := l.listen()
			down := map[int64]bool{}
			answers := func(d int64) bool { return !down[d] }
			l.walk(time.Minute, l.devices, answers)
			down[l.core1] = true
			l.walk(4*time.Minute, l.devices, answers)
			if got := n.next(); got != "fire core1" {
				t.Errorf("when core1 dies, told %q", got)
			}
			l.pass(24 * time.Hour)
			l.walk(2*time.Minute, l.devices, answers)
			if got := n.next(); got != "" {
				t.Errorf("a day later, told %q", got)
			}
			for _, d := range c.dies(l) {
				down[d] = true
			}
			l.walk(5*time.Minute, l.devices, answers)
			if got := n.next(); got != c.told {
				t.Errorf("then, told %q, want %q", got, c.told)
			}
			if got := l.all(); got != c.open {
				t.Errorf("%q are open, want %q", got, c.open)
			}
		})
	}
}
