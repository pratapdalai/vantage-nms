package devconf

import (
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Masking what a device says, as opposed to what it is configured with.
//
// A device that is told to log configuration commands logs them as they were typed:
//
//	%PARSER-5-CFGLOG_LOGGEDCMD: User:ops logged command:username bob secret Winter24
//
// and that line goes to the event stream every signed-in user reads, into the summary of
// any alert a rule raises on it, and from there to a chat channel. The device could have
// been told to hide the credential and often has not been.
//
// Unlike a configuration, a message is mostly English with perhaps a command inside it,
// and there is no sealed original: what is masked here is gone. So the command is found
// first and read as one, and the rest is read as prose.

// MessageMasker masks credentials in event text.
type MessageMasker struct{ red *Redactor }

// NewMessageMasker builds one. Its tokens mean nothing outside this process.
func NewMessageMasker(reg *drivers.Registry) (*MessageMasker, error) {
	red, err := NewOneTimeRedactor(AllRedactSpecs(reg))
	if err != nil {
		return nil, err
	}
	return &MessageMasker{red}, nil
}

var (
	// loggedRe are the ways a command is quoted in a message.
	loggedRe = []*pattern{
		// IOS and EOS: "logged command:X", "cmd=X".
		mustPattern(`(?i)\b(?:command|cmd|cli|cmd_data)\s*(?:[:=]|\bis\b)\s*(\S.*)$`),
		// Junos and ASA: "command 'X'", "executed the 'X' command". The second is for a
		// message that was cut short.
		mustPattern(`(?i)\b(?:command|cmd|executed|executed the|executing)\s+'(.+)'`),
		mustPattern(`(?i)\b(?:command|cmd|executed|executed the|executing)\s+'([^']+)$`),
		// Junos, auditing a change: "set: [snmp community X authorization]".
		mustPattern(`(?i)\b(?:set|delete|other|replace|create|deactivate|activate|rename|insert|copy|to)\s*: \[([^\]]*)(?:\]|$)`),
		// A message that is JSON.
		mustPattern(`(?i)"(?:command|cmd|cmdline|cmd_data)"\s*:\s*"((?:[^"\\]|\\.)*)`),
	}
	// auditedRe is the value in the same message, before and after.
	auditedRe = mustPattern(`(?i): \[([^\]]*)\]\s*(?:"([^"]*)"|<[^>]*>)\s*->\s*"([^"]*)(?:"|$)`)
	// communityRe is the community a request came with, where the message quotes it.
	communityRe = []*pattern{
		mustPattern(`(?i)\bcommunity(?:\s+(?:name|string))?(?:\s+(?:is|was))?\s*[:=]?\s*(?:"([^"]+)"|'([^']+)'|\(([^()\s]+)\))`),
		// Junos: "unauthorized SNMP community from 10.0.0.9 to 10.0.0.1 (X)".
		mustPattern(`(?i)\bcommunity\s+from\s+\S+(?:\s+to\s+\S+)?\s+\(([^()\s]+)\)`),
		mustPattern(`(?i)\bcommunity\s+(?:name|string)\s+(?:is\s+|was\s+)?([^\s"'()]+)`),
	}
	// setToRe is a credential in a sentence: "Password for user bob set to X".
	setToRe = mustPattern(`(?i)\b(?:password|passwd|passphrase|secret|key|psk|community)\b[^:="]{0,60}?\b(?:set|changed|reset|updated|is\s+now)\s+(?:to\s+)?["']?([^\s"']+)`)
	// FortiOS: cfgpath="system.snmp.community" ... cfgattr="name[old->new]".
	fortiPathRe = mustPattern(`(?i)\bcfgpath="([^"]*)"`)
	fortiAttrRe = []*pattern{
		mustPattern(`([\w\-]+)\[([^\]]+)\]`),
		// "neighbor:10.0.0.1[password[X]]".
		mustPattern(`([\w\-]+)\[([^\[\]]+)\]`),
	}
)

// Mask returns msg with any credential in it masked.
//
// It never fails, whatever it is given: the listener takes a packet from anybody.
func (m *MessageMasker) Mask(msg string) (out string) {
	if m == nil || msg == "" {
		return msg
	}
	defer func() {
		if recover() != nil {
			out = withheldMessage
		}
	}()
	if strings.Contains(msg, "\n") {
		lines, _ := m.red.Redact(strings.Split(msg, "\n"))
		for i := range lines {
			lines[i] = m.line(lines[i])
		}
		return strings.Join(lines, "\n")
	}
	return m.line(msg)
}

// withheldMessage stands for one that could not be checked in reasonable time.
const withheldMessage = "[message withheld: it could not be checked for credentials]"

// passing reports whether what a pattern found is part of a sentence, or somebody's
// address, which in a message is evidence.
func passing(w string) bool {
	return remark(w) || addressRe.MatchString(strings.Trim(w, "()[],;"))
}

// knownCommunity are BGP communities that go by name.
var knownCommunity = wordSet(`no-export no-advertise internet local-as ro rw read-only read-write public-key`)

func (m *MessageMasker) line(msg string) string {
	text := plainSpaces(msg)
	// Less than a line of configuration gets: there may be thousands of these a second.
	work := &effort{8<<10 + 8*len(text)}
	spans := scanLine(text, lineContext{freeText: true, message: true, work: work})
	// The drivers' own patterns, those an operator has added included. One is written for
	// the start of a line, and in a message a command starts where it is quoted.
	low := fold(text)
	var own []*rule
	for i := range m.red.rules {
		if rl := &m.red.rules[i]; rl.end == nil && rl.re.possible(low) {
			own = append(own, rl)
		}
	}
	// remarks says that what is there may be a sentence that begins like a command.
	patterns := func(from, to int, remarks bool) {
		for _, rl := range own {
			if !work.spend(to - from) {
				return
			}
			for _, sp := range rl.spans(text[from:to], fold(text[from:to])) {
				if sp = sp.moved(from); !remarks || !passing(firstWord(text[sp.start:])) {
					spans = append(spans, sp)
				}
			}
		}
	}
	command := func(from, to int, remarks bool) {
		patterns(from, to, remarks)
		// How a terminal showed the end of it.
		to = from + len(strings.TrimRight(strings.TrimSuffix(text[from:to], "<cr>"), " "))
		for _, sp := range scanLine(text[from:to], lineContext{typed: true, sentence: remarks, message: remarks, work: work}) {
			spans = append(spans, sp.moved(from))
		}
	}
	for _, re := range communityRe {
		for _, g := range re.FindAllStringSubmatchIndex(text, -1) {
			for k := 2; k < len(g); k += 2 {
				if g[k] < 0 {
					continue
				}
				if v := strings.ToLower(text[g[k]:g[k+1]]); !remark(v) && !addressRe.MatchString(v) && !communityLead[v] && !knownCommunity[v] {
					spans = append(spans, span{g[k], g[k+1], model.SecretCommunity, false})
				}
			}
		}
	}
	for _, g := range setToRe.FindAllStringSubmatchIndex(text, -1) {
		if v := strings.ToLower(strings.TrimRight(text[g[2]:g[3]], ".,;:!?)")); len(v) >= 6 && strongRe.MatchString(v) &&
			!remark(v) && !addressRe.MatchString(v) && !numberRe.MatchString(v) && !referenceRe.MatchString(v) {
			spans = append(spans, span{g[2], g[2] + len(v), model.SecretPassword, false})
		}
	}
	for _, re := range loggedRe {
		// Again from inside what was found: "%ACCOUNTING-6-CMD: admin ... cmd=password X".
		for at := 0; at < len(text) && work.spend(len(text)-at); {
			g := re.FindStringSubmatchIndex(text[at:])
			if g == nil {
				break
			}
			command(at+g[2], at+g[3], false)
			at += max(g[2], 1)
		}
	}
	// "%HA_EM-6-LOG: applet: snmp-server community X RO", "admin:configure terminal ;
	// snmp-server community X".
	for i := 0; i < len(text) && !work.spent(); i++ {
		// An alert puts what it is about first, and quotes the message after a dash.
		quoted := strings.HasPrefix(text[i:], "— ")
		if text[i] != ':' && text[i] != ';' && !quoted && i > 0 {
			continue
		}
		from := i
		if text[i] == ':' || text[i] == ';' {
			from++
		} else if quoted {
			from += len("—")
		}
		for from < len(text) && text[from] == ' ' {
			from++
		}
		patterns(from, len(text), true)
		if commandRe.MatchString(text[from:min(len(text), from+256)]) {
			command(from, len(text), true)
		}
	}
	if g := auditedRe.FindStringSubmatchIndex(text); g != nil {
		path := text[g[2]:g[3]]
		for _, k := range []int{4, 6} {
			if g[k] < 0 || g[k] == g[k+1] {
				continue
			}
			// Is it a credential where the path says it goes?
			for _, sp := range scanLine(path+" "+text[g[k]:g[k+1]], lineContext{typed: true, work: work}) {
				if sp.end > len(path)+1 {
					spans = append(spans, span{g[k], g[k+1], sp.class, false})
					break
				}
			}
		}
	}
	if p := fortiPathRe.FindStringSubmatch(text); p != nil {
		community := strings.Contains(strings.ToLower(p[1]), "snmp.community")
		attrs := append(fortiAttrRe[0].FindAllStringSubmatchIndex(text, -1), fortiAttrRe[1].FindAllStringSubmatchIndex(text, -1)...)
		for _, g := range attrs {
			name := strings.ToLower(text[g[2]:g[3]])
			class := model.SecretClass("")
			switch {
			case community && name == "name":
				class = model.SecretCommunity
			case notHeads[name] || starsRe.MatchString(text[g[4]:g[5]]):
			case passwordHeadRe.MatchString(name), keyHeadRe.MatchString(name), tokenHeadRe.MatchString(name):
				class = model.SecretPassword
			}
			if class != "" {
				spans = append(spans, span{g[4], g[5], class, false})
			}
		}
	}
	if work.spent() {
		return withheldMessage
	}
	var found []Secret
	return m.red.maskSpans(msg, spans, &found)
}
