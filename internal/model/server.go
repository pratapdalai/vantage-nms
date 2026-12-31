package model

import (
	"slices"
	"strings"
)

// The kinds of work a server can be set up for, as it announces them to the others.
const (
	WorkPolling    = "poller"
	WorkAlerting   = "alerting"
	WorkDiscovery  = "discovery"
	WorkNotify     = "notify"
	WorkReporting  = "reporting"
	WorkBackup     = "backup"
	WorkPush       = "push"
	WorkCompliance = "compliance"
	WorkSyslog     = "syslog"
	WorkTrap       = "trap"
	WorkFlow       = "flow"
)

// serverWork puts each kind of work into words. The setting that turns it on is its name and
// ".enabled".
var serverWork = []struct {
	name, doing string
	// hears is what devices send to one server's address. No other server can take that over,
	// whatever it is set up for.
	hears string
}{
	{name: WorkPolling, doing: "polling devices"},
	{name: WorkAlerting, doing: "evaluating alerts"},
	{name: WorkDiscovery, doing: "discovering devices"},
	{name: WorkNotify, doing: "sending notifications"},
	{name: WorkReporting, doing: "running scheduled reports and service levels"},
	{name: WorkBackup, doing: "backing up configurations"},
	{name: WorkPush, doing: "applying configuration changes"},
	{name: WorkCompliance, doing: "checking compliance"},
	{name: WorkSyslog, doing: "receiving syslog messages", hears: "syslog messages"},
	{name: WorkTrap, doing: "receiving SNMP traps", hears: "SNMP traps"},
	{name: WorkFlow, doing: "receiving flow data", hears: "flow data"},
}

// WorkLeft is what became of the work of a server that is gone.
type WorkLeft struct {
	// TakenOver is done by at least one of the others.
	TakenOver []string
	// Undone is done by nobody now.
	Undone []string
	// Unheard is what devices sent to this server's own address, whether or not another one listens as well.
	Unheard []string
}

// LeftBehind compares what a server did with what the servers that are running do.
func LeftBehind(did, running []string) WorkLeft {
	var w WorkLeft
	for _, k := range serverWork {
		if !slices.Contains(did, k.name) {
			continue
		}
		if k.hears != "" {
			w.Unheard = append(w.Unheard, k.name)
		}
		switch {
		case !slices.Contains(running, k.name):
			w.Undone = append(w.Undone, k.name)
		case k.hears == "":
			w.TakenOver = append(w.TakenOver, k.name)
		}
	}
	return w
}

// String says it to people, in whole sentences. Empty for a server that did nothing but answer
// requests.
func (w WorkLeft) String() string {
	var out []string
	var undone, settings, heard []string
	for _, k := range serverWork {
		if slices.Contains(w.Undone, k.name) {
			undone = append(undone, k.doing)
			settings = append(settings, k.name+".enabled")
		}
		if slices.Contains(w.Unheard, k.name) {
			heard = append(heard, k.hears)
		}
	}
	switch {
	case len(undone) > 0:
		out = append(out, "No running server does this now: "+InWords(undone, "and")+
			". Start it again, or set "+InWords(settings, "and")+" on another server.")
		if len(w.TakenOver) > 0 {
			out = append(out, "The rest of its work has been taken over.")
		}
	case len(w.TakenOver) > 0:
		out = append(out, "Its work has been taken over.")
	}
	if len(heard) > 0 {
		out = append(out, "Devices that send "+InWords(heard, "or")+" to its own address are not heard.")
	}
	return strings.Join(out, " ")
}

// InWords lists things in a sentence: "a", "a and b", "a, b and c".
func InWords(list []string, last string) string {
	switch len(list) {
	case 0:
		return ""
	case 1:
		return list[0]
	}
	return strings.Join(list[:len(list)-1], ", ") + " " + last + " " + list[len(list)-1]
}
