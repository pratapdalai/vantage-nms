package sshsim

import "strings"

// Text that is typed over several lines: a banner, a script, a macro. The device takes
// every line as text until the end comes, and prints no prompt in between.

// shownDelim is what IOS shows at both ends of a banner, whatever was typed.
const shownDelim = "^C"

type prose struct {
	opening string   // the command, as it is shown
	name    string   // what "no" is said to
	ends    string   // what ends it
	alone   bool     // the end is a line of its own
	text    []string // as it is shown
}

// opensProse reports a command that text follows. A delimiter is one character, so a "^C"
// copied off a screen is a caret.
func (d *Device) opensProse(cmd string) *prose {
	words := strings.SplitN(cmd, " ", 3)
	switch {
	case cmd == "action bash":
		return &prose{opening: cmd, name: cmd, ends: "EOF", alone: true}
	case strings.HasPrefix(cmd, "macro name "):
		return &prose{opening: cmd, name: cmd, ends: "@", alone: true}
	case len(words) < 2 || !strings.EqualFold(words[0], "banner"):
		return nil
	case d.Platform == "arista_eos":
		return &prose{opening: cmd, name: cmd, ends: "EOF", alone: true}
	case len(words) < 3 || words[2] == "" || strings.Contains(words[2][1:], words[2][:1]):
		return nil
	}
	name := "banner " + words[1]
	return &prose{opening: name + " " + shownDelim + words[2][1:], name: name, ends: words[2][:1]}
}

// add takes one line more, and reports whether it was the last.
func (p *prose) add(line string) bool {
	if p.alone {
		p.text = append(p.text, line)
		return strings.TrimSpace(line) == p.ends
	}
	line, _, over := strings.Cut(line, p.ends)
	if over {
		line += shownDelim
	}
	p.text = append(p.text, line)
	return over
}

// keep puts the text in the configuration, in the place of what was there under its name.
func (d *Device) keep(p *prose, path []string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	lines := strings.Split(d.running, "\n")
	if strings.HasPrefix(p.name, "banner ") || strings.HasPrefix(p.name, "macro ") {
		path = nil
	}
	if at, end, ok := findBlock(lines, path); ok {
		if i := findLine(lines, at, end, p.name, true); i >= 0 {
			lines = append(lines[:i:i], lines[lineEnd(lines, i):]...)
		}
	}
	lines = insert(lines, path, strings.Join(append([]string{p.opening}, p.text...), "\n"))
	d.running = strings.Join(lines, "\n")
	d.Running, d.changed = d.running, true
	d.applied++
}

// proseOver is how to tell the last line of the text that a line of the configuration
// opens, nil if it opens none or ends it itself.
func proseOver(line string) func(string) bool {
	line = strings.TrimSpace(line)
	alone := func(ends string) func(string) bool {
		return func(s string) bool { return strings.TrimSpace(s) == ends }
	}
	switch {
	case line == "action bash":
		return alone("EOF")
	case strings.HasPrefix(line, "macro name "):
		return alone("@")
	case !strings.HasPrefix(line, "banner "):
		return nil
	case len(strings.Fields(line)) == 2:
		return alone("EOF")
	case strings.Count(line, shownDelim) == 1:
		return func(s string) bool { return strings.Contains(s, shownDelim) }
	}
	return nil
}
