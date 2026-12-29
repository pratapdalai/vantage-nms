package devconf

import (
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Commands that are not alone on their line, not written out in full, or whose
// credential no word announces.

// positional are the commands that give a credential by its place alone. Each is a form
// from that platform's command reference; nothing about the value itself gives it away.
var positional = []struct {
	re    *pattern
	class model.SecretClass
}{
	{mustPattern(`(?i)^\s*rmon\s+(?:hc)?event\s.*?\btrap\s+(\S+)`), model.SecretCommunity},
	{mustPattern(`(?i)\bsnmp\s+(?:get|get-next|get-bulk|set|inform|trap)\s+(?:v1|v2c)\s+\S+\s+(?:vrf\s+\S+\s+)?([^\s"]+)`), model.SecretCommunity},
	{mustPattern(`(?i)^\s*chat-script\s.*?word\S*\s+"?([^\s"]+)`), model.SecretPassword},
	{mustPattern(`(?i)^\s*kerberos\s+srvtab\s+entry\s.*\s(\S+)\s*$`), model.SecretKey},
	{mustPattern(`(?i)^\s*credentials\s+[^\s{]+\s+([^\s{]+)`), model.SecretPassword},
	{mustPattern(`(?i)\bauthentication\s+credential\s+\S+\s+(\S+)`), model.SecretPassword},
	{mustPattern(`(?i)\burl\s+authentication\s+\S+\s+\S+\s+(\S+)`), model.SecretPassword},
	{mustPattern(`(?i)\bcapf-auth-str\s+(\S+)`), model.SecretPassword},
	{mustPattern(`(?i)\bsim\s+(?:authenticate\s+\d|unlock)\s+(\d\S*)`), model.SecretPassword},
	{mustPattern(`(?i)\bprofile\s+create\s+\d+\s+\S+\s+(?:chap|pap|pap_chap)\s+\S+\s+(\S+)`), model.SecretPassword},
	{mustPattern(`(?i)^\s*license\s+\d\s+(\S{16,})`), model.SecretToken},
	{mustPattern(`(?i)\blicense\s+smart\s.*\bidtoken\s+(\S+)`), model.SecretToken},
	{mustPattern(`(?i)\bcrypto\s+(?:key|pki|ca)\s+(?:export|import)\s.*?\b(?:pem|pkcs12)\s+(?:terminal|url\s+\S+|\S+:\S*)\s+(?:(?:3des|des|aes\S*)\s+)?(\S+)\s*$`), model.SecretPassword},
	{mustPattern(`(?i)\bkey\s+config-key\s+(?:password-encryption|ascii|\d+)\s+(\S+)`), model.SecretKey},
	{mustPattern(`(?i)\bkey\s+config-key\s.*\sold\s+(\S+)`), model.SecretKey},
	{mustPattern(`(?i)\bsshpass\s+-p\s*['"]?([^\s'"]+)`), model.SecretPassword},
	{mustPattern(`(?i)\bauthorization:\s*(?:[a-z][\w\-]*\s+)?([^\s"'\\]+)`), model.SecretToken},
	{mustPattern(`(?i)\b(?:x-[\w\-]*(?:token|key|secret|auth)[\w\-]*|[\w\-]+-token|api-?key):\s*([^\s"'\\]+)`), model.SecretToken},
	{mustPattern(`(?i)\bcookie:\s*([^\s"'\\]+)`), model.SecretToken},

	// A token's PIN; and what the adaptive security appliance and the wireless controller,
	// which answer as IOS does, take without announcing it.
	{mustPattern(`(?i)\bcrypto\s+pki\s+token\s+\S+\s+(?:(?:admin|user)\s+)?login\s+([^\s"]+)`), model.SecretPassword},
	{mustPattern(`(?i)^\s*config\s+(?:radius|tacacs)\s+(?:auth|acct|athr|mgmtauth)\w*\s+add\s+\d+\s.*?\b(?:ascii|hex)\s+(\S+)`), model.SecretKey},
	{mustPattern(`(?i)^\s*config\s+(?:radius|tacacs)\s+\w+\s+add\s+encrypt\s.*\s(\S+)\s*$`), model.SecretKey},
	{mustPattern(`(?i)^\s*config\s+(?:mgmtuser|netuser)\s+(?:add|password)\s+\S+\s+(\S+)`), model.SecretPassword},
	{mustPattern(`(?i)^\s*config\s+snmp\s+v3user\s+create\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)`), model.SecretKey},
	{mustPattern(`(?i)^\s*config\s+snmp\s+v3user\s+create\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)`), model.SecretKey},
	{mustPattern(`\blftp\s.*?-u\s*[^\s,"]+,([^\s"]+)`), model.SecretPassword},
	{mustPattern(`\bsmbclient\s.*?-U\s*[^\s%"]+%([^\s"]+)`), model.SecretPassword},

	// Tools run from a script, each with its own letter for it.
	{mustPattern(`\bsnmp(?:get|walk|set|trap|inform|getnext|bulkget|bulkwalk|table|status)\s.*?\s-c\s*([^\s"']+)`), model.SecretCommunity},
	{mustPattern(`\bsnmp(?:get|walk|set|trap|inform|getnext|bulkget|bulkwalk|table|status)\s.*?\s-A\s*([^\s"']+)`), model.SecretPassword},
	{mustPattern(`\bsnmp(?:get|walk|set|trap|inform|getnext|bulkget|bulkwalk|table|status)\s.*?\s-X\s*([^\s"']+)`), model.SecretPassword},
	{mustPattern(`\bldap(?:search|modify|add|delete|whoami)\s.*?\s-w\s*([^\s"']+)`), model.SecretPassword},
	{mustPattern(`\bipmitool\s.*?\s-P\s*([^\s"']+)`), model.SecretPassword},
	{mustPattern(`\bmysql(?:dump|admin)?\s.*?\s-p([^\s"']+)`), model.SecretPassword},
	{mustPattern(`\bredis-cli\s.*?\s-a\s+([^\s"']+)`), model.SecretPassword},
	{mustPattern(`\bpass:([^\s"']+)`), model.SecretPassword},
	// The switch of a remote-desktop client.
	{mustPattern(`(?:^|[\s"])/p:([^\s"]+)`), model.SecretPassword},

	// FortiOS.
	{mustPattern(`(?i)\bexec\w*\s+(?:backup|restore)\s+\S+\s+s?ftp\s+\S+\s+\S+\s+\S+\s+([^\s"]+)`), model.SecretPassword},
	{mustPattern(`(?i)\bexec\w*\s+(?:backup|restore)\s+\S+\s+tftp\s+\S+\s+\S+\s+([^\s"]+)`), model.SecretPassword},
	{mustPattern(`(?i)\bexec\w*\s+vpn\s+certificate\s.*\bp12\s+([^\s"]+)`), model.SecretPassword},
	{mustPattern(`(?i)\bexec\w*\s+central-mgmt\s+register-device\s+\S+\s+([^\s"]+)`), model.SecretPassword},
	{mustPattern(`(?i)\bdiag\w*\s+test\s+authserver\s.*\s(\S+)\s*$`), model.SecretPassword},
	// ASA, the way it was written before each server had a stanza.
	{mustPattern(`(?i)^\s*aaa-server\s+\S+\s+\([^)]*\)\s+host\s+\S+\s+([^\s"]+)`), model.SecretKey},
	{mustPattern(`(?i)/bot\d+:([\w\-]{16,})`), model.SecretToken},
}

// aaaTestFlags may follow the password in "test aaa group X user password".
var aaaTestFlags = wordSet(`legacy new-code blocked users count rate profile delay accounting`)

// namedValueRe is a variable given a value: what it is for is in its name.
var namedValueRe = mustPattern(`(?i)^\s*(?:cli\s+var\s+name|action\s+\S+\s+set|option)\s+(\S+)\s+(?:value\s+)?"?([^"]+?)"?\s*$`)

// Commands inside a line that is not itself one.
var (
	embeddedRe = mustPattern(`(?i)^\s*(?:` +
		// A line pasted with the prompt it was typed at.
		`[\w.@:/\-]+(?:\([\w\-]+\))?[#>]\s*|do\s+|` +
		`(?:action\s+\S+\s+)?cli\s+(?:command\s+)?|cli\s+alias\s+name\s+\S+\s+|` +
		`(?:guestshell\s+)?run\s+(?:bash\s+)?)([a-z].*)$`)
	aliasRe = mustPattern(`(?i)^\s*alias\s+(\S+\s+)?\S+\s+(.*)$`)
	// commentRe is a command somebody has commented out and not deleted.
	commentRe = mustPattern(`^\s*(?:[!#]+|/\*+)\s*(\S.*)$`)
	// annotateRe is Junos putting a comment on a statement, which it names in full.
	annotateRe = mustPattern(`(?i)^\s*annotate\s+([^"]+)"`)

	// commandRe tells such a command from a sentence.
	commandRe = mustPattern(`(?i)^(?:(?:no|default|set)\s+)?(?:snmp|ena(?:ble)?\s+(?:sec|pas)|user(?:name)?\s+\S+\s+(?:pri|sec|pas|rol)|` +
		`tacacs|radius|aaa\s|crypto\s|key\s+(?:\d|chain|config-)|key-s|ntp\s|ip\s|ipv6\s|standby\s|vrrp\s|glbp\s|hsrp\s|neigh\S*\s|area\s+\d|ppp\s|vtp\s|` +
		`test\s+aaa|ldap|cts\s|license\s|conf|mpls\s|set\s|psk|wpa|(?:password|secret)\s+\d\s)`)
	mailRe = mustPattern(`^[\w.+\-]+@[\w\-]+(?:\.[\w\-]+)+\W?$`)
)

type part struct {
	from, to int
	ctx      lineContext
}

// embedded finds the commands within a line. Each is shorter than the line, so scanning
// them in turn ends.
func embedded(line string, ctx lineContext) []part {
	var out []part
	inner := lineContext{parents: ctx.parents, typed: true}
	// A piece of a message is no more a command than the whole was.
	same := func(parents []string) lineContext {
		return lineContext{parents: parents, typed: ctx.typed, message: ctx.message, freeText: ctx.message && ctx.freeText, sentence: ctx.message && ctx.sentence}
	}

	// NX-OS joins several with " ; ", and keeps a scheduled job that way.
	if from, cut := 0, splitJoined(line); len(cut) > 0 {
		for _, at := range append(cut, len(line)) {
			out = append(out, part{from, at, same(ctx.parents)})
			from = at + 1
		}
		return out
	}
	if from, cut := 0, splitBraces(line); len(cut) > 0 {
		parents := ctx.parents
		for _, at := range append(cut, len(line)) {
			seg := line[from:at]
			if !ctx.work.spend(8 * len(parents)) {
				return nil
			}
			head := strings.ToLower(strings.TrimSpace(strings.TrimRight(seg, "{")))
			if strings.TrimSpace(seg) != "" {
				out = append(out, part{from, at, same(parents)})
			}
			switch {
			case strings.HasSuffix(seg, "{"):
				// A copy, since the parts before hold on to what they were given.
				parents = into(append(make([]string, 0, len(parents)+1), parents...), head)
			case strings.HasSuffix(strings.TrimSpace(seg), "}") && len(parents) > len(ctx.parents):
				parents = parents[:len(parents)-1]
			}
			from = at
		}
		return out
	}
	if m := annotateRe.FindStringSubmatchIndex(line); m != nil {
		out = append(out, part{m[2], m[3], inner})
	}
	if m := embeddedRe.FindStringSubmatchIndex(line); m != nil && !ctx.freeText {
		out = append(out, part{m[2], len(line), inner})
	}
	if m := aliasRe.FindStringSubmatchIndex(line); m != nil {
		// IOS has the mode before the name and EOS does not.
		starts := []int{m[4]}
		if m[2] >= 0 {
			starts = append(starts, m[3])
		}
		for _, at := range starts {
			if commandRe.MatchString(line[at:]) {
				out = append(out, part{at, len(line), inner})
			}
		}
	}
	if m := commentRe.FindStringSubmatchIndex(line); m != nil && commandRe.MatchString(line[m[2]:]) {
		c := inner
		c.sentence = true
		out = append(out, part{m[2], len(line), c})
	}
	return out
}

// splitJoined returns where the " ; " of joined commands are, outside quotes.
func splitJoined(line string) []int {
	if !strings.Contains(line, " ; ") {
		return nil
	}
	var out []int
	quoted := false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '"':
			quoted = !quoted
		case ';':
			if !quoted && i > 0 && line[i-1] == ' ' && i+1 < len(line) && line[i+1] == ' ' {
				out = append(out, i)
			}
		}
	}
	return out
}

// splitBraces cuts a stanza written on one line after each of its braces and semicolons.
func splitBraces(line string) []int {
	open := strings.Index(line, "{ ")
	if open < 0 || strings.Contains(line, "{{") || strings.Contains(line, `{\"`) {
		return nil
	}
	var out []int
	quoted := false
	for i := 0; i+1 < len(line); i++ {
		switch line[i] {
		case '"':
			quoted = !quoted
		case '{', '}', ';':
			if !quoted {
				out = append(out, i+1)
			}
		}
	}
	return out
}

// spell writes out the abbreviations in a command somebody typed. A device accepts any
// unambiguous beginning of a word and stores the whole of it, so these are never in a
// configuration that was read back; they are in templates, in changes, and in the
// commands an applet or an alias holds. Only what the words are taken for changes, never
// the text.
func spell(words []word) {
	at := func(i int) string {
		if i < 0 || i >= len(words) || words[i].quoted {
			return ""
		}
		return words[i].low
	}
	first := 0
	for at(first) == "no" || at(first) == "default" || at(first) == "do" {
		first++
	}
	if w := at(first); strings.HasPrefix(w, "sh") && strings.HasPrefix("show", w) {
		return
	}
	begins := func(w, full string, n int) bool { return len(w) >= n && strings.HasPrefix(full, w) }
	if w := at(first); begins(w, "snmp-server", 5) {
		words[first].low = "snmp-server"
	}
	snmp := strings.HasPrefix(at(first), "snmp")
	for i := first; i < len(words); i++ {
		w := at(i)
		if w == "" || at(i-1) == "|" {
			continue
		}
		low := ""
		switch {
		case snmp && i == first+1 && begins(w, "community", 3):
			low = "community"
		case snmp && i == first+1 && begins(w, "host", 2):
			low = "host"
		case snmp && begins(w, "version", 3):
			low = "version"
		case snmp && begins(w, "auth", 2) && i > first+1:
			low = "auth"
		case snmp && begins(w, "priv", 2) && i > first+1:
			low = "priv"
		case begins(w, "password", 3) && !strings.HasPrefix(at(i+1), "log"):
			low = "password"
		case begins(w, "secret", 3):
			low = "secret"
		case begins(w, "psksecret", 3):
			low = "psksecret"
		case begins(w, "key", 1) && len(w) < 3 && (strings.HasPrefix(at(first), "tacacs") || strings.HasPrefix(at(first), "radius")):
			low = "key"
		case w == "hex" && at(i-2) == "key-id":
			low = "hex-key"
		case begins(w, "key-string", 5):
			low = "key-string"
		case begins(w, "key-octet-string", 5):
			low = "key-octet-string"
		case begins(w, "pre-shared-key", 5):
			low = "pre-shared-key"
		case begins(w, "authentication-key", 15), begins(w, "auth-key", 6):
			low = "authentication-key"
		case begins(w, "message-digest-key", 3) && numberRe.MatchString(at(i+1)):
			low = "message-digest-key"
		case begins(w, "hello-authentication", 7):
			low = "hello-authentication"
		case begins(w, "hex-key", 5):
			low = "hex-key"
		case !snmp && begins(w, "authentication", 4) && w != "auth-":
			low = "authentication"
		case strings.HasSuffix(w, "-pass"):
			low = w + "word"
		default:
			continue
		}
		words[i].low = low
	}
}

// positions finds the credentials the table above describes.
func (s *scanner) positions() {
	for _, p := range positional {
		s.findAll(p.re, 1, p.class, func(m []int) bool {
			v := strings.ToLower(s.line[m[2]:m[3]])
			return !noValue[v] && !passwordHeadRe.MatchString(v) && !strings.HasPrefix(v, "$_")
		})
	}
	if m := namedValueRe.FindStringSubmatchIndex(s.line); m != nil &&
		envNameRe.MatchString(s.line[m[2]:m[3]]) && !aboutRe.MatchString(s.line[m[2]:m[3]]) &&
		!strings.HasPrefix(s.line[m[4]:m[5]], "$") && !strings.HasPrefix(s.line[m[4]:m[5]], "/") {
		s.out = append(s.out, span{m[4], m[5], model.SecretPassword, false})
	}
	if s.at(s.first) == "test" && s.at(s.first+1) == "aaa" {
		for i := len(s.words) - 1; i > s.first+3; i-- {
			if !aaaTestFlags[s.at(i)] {
				s.mark(i, model.SecretPassword)
				break
			}
		}
	}
}

// loginPairRe is a login written down for people: "login: admin / Summer24".
var loginPairRe = mustPattern(`(?i)(?:\b(?:login|logon|portal|user(?:name)?|creds?|credentials?|account)\b\W{0,3}[\w.@\-]+\s*[/:|]|\b(?:admin|root|administrator|guest)\s*[/:]|\bsnmp\s+(?:ro\s+|rw\s+)?string:?)\s*([^\s/"]{6,})`)
