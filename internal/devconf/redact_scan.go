package devconf

import (
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Finding the credentials in a line of configuration.
//
// This used to be a list of regular expressions, one per command somebody had thought
// of, each knowing exactly how many words stand between the command and its value. It
// failed in the way such a list always fails, silently and in the direction that
// matters: "enable secret 5 <hash>" was masked and "enable secret level 5 5 <hash>" was
// not; "pre-shared-key <psk>" was masked and in "pre-shared-key local <psk>" the word
// "local" was masked and the key printed beside it.
//
// So the line is read as words instead. A word introduces a credential ("password",
// "key-string", "community"); some words may stand between it and the value (a type
// digit, an algorithm, "level 5", "address 10.0.0.1"); some words mean there is no value
// at all ("password encryption", "key chain"). Anything else in that position is a
// credential. The unknown case is therefore masked, where in a list of patterns the
// unknown case is printed.

// span is a stretch of a line to mask.
type span struct {
	start, end int
	class      model.SecretClass
	// salted marks a value the device encrypts afresh each time it prints it.
	salted bool
}

// word is one word of a line. A quoted string is one word and its quotes are outside
// [start, end), so a masked value keeps them.
type word struct {
	start, end int
	text       string
	low        string
	quoted     bool
	// closed reports a statement terminator straight after the word: "secret foo;".
	closed bool
}

func splitWords(line string) []word {
	var out []word
	for i := 0; i < len(line); {
		if line[i] == ' ' || line[i] == '\t' {
			i++
			continue
		}
		if line[i] == '\'' {
			// Not a quote to every device, but to whoever typed it.
			if n := strings.IndexByte(line[i+1:], '\''); n > 0 && (i+n+2 == len(line) || line[i+n+2] == ' ' || line[i+n+2] == ';') {
				w := word{start: i + 1, end: i + 1 + n, quoted: true}
				w.text = line[w.start:w.end]
				w.low = strings.ToLower(w.text)
				out = append(out, w)
				i = w.end + 1
				continue
			}
		}
		if line[i] == '"' {
			// A quote is an ordinary character in an IOS password, so one with text hard
			// against its end did not close anything.
			if n := closingQuote(line, i+1); n >= 0 && (n+1 == len(line) || !isWordByte(line[n+1])) {
				w := word{start: i + 1, end: n, quoted: true}
				w.text = line[w.start:w.end]
				w.low = strings.ToLower(w.text)
				i = n + 1
				if i < len(line) && line[i] == ';' {
					w.closed = true
					i++
				}
				out = append(out, w)
				continue
			}
		}
		j := i
		if strings.HasPrefix(line[i:], "{{") {
			// "{{ name }}" is one placeholder and not three words.
			if n := strings.Index(line[i:], "}}"); n > 0 {
				j = i + n + 2
			}
		}
		for j < len(line) && line[j] != ' ' && line[j] != '\t' {
			j++
		}
		w := word{start: i, end: j}
		if w.end-w.start > 1 && line[w.end-1] == ';' {
			w.end--
			w.closed = true
		}
		w.text = line[w.start:w.end]
		w.low = strings.ToLower(w.text)
		out = append(out, w)
		i = j
	}
	return out
}

func closingQuote(s string, from int) int {
	for i := from; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return i
		}
	}
	return -1
}

func wordSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

var (
	// passwordHeadRe matches a word that introduces a password, by how it ends, so that
	// "auth-password-l1", "set-psksecret" and a vendor's next invention are all covered
	// by one entry. The things that END in one of these and are not credentials are
	// named in notHeads.
	passwordHeadRe = mustPattern(`^(?:[\w.\-]*[-_.])?(?:password|passwd|passphrase|passcode|passwort|uploadpass|common-pw|authpwd|privpwd|ftppass|userpass|authpass|adminpass|auth-string|seed|passkey|pass-phrase|password-encrypt|pwd|psk|ppsk|mpsk|ppk|secret|psksecret|authpasswd|privpasswd|pin|nthash|userpassword|plain-text-password-value)(?:[-_]?l?\d|-remote|-local|-value)?$`)

	// keyHeadRe is the same for shared keys. "key" on its own is not here: it introduces
	// a credential in some places and a key's NUMBER in others. See scanBareKey.
	keyHeadRe = mustPattern(`^(?:[\w.\-]*[-_.])?(?:key-string|keystring|key-octet-string|key-hexadecimal-string|(?:authentication|auth|message-digest|privacy|priv|encryption|enc|server|shared|pre-shared|preshared|presharedkey|secret|session|master|static|hex|wep|network|access|private|primary|secondary|sae|md5|sha1|group|integrity|decryption|signing|rest|admin|ppp|radius|tacacs|community|ddns|tsig|routing|integration|encrypted|localized|controller|fixed|client)[-_]?key|set-key|cak|pmk|sak|keytab|key-hmac)(?:[-_]\d)?$`)

	tokenHeadRe = mustPattern(`^(?:[\w.\-]*[-_.])?(?:api[-_]?key|token|apitoken|api[-_]?secret|bearer|auth-token|access-token|activation-code)(?:-part\d)?$`)

	// notHeads look like the above and are not.
	notHeads = wordSet(`nopassword no-password change-password set-password
		authentication-order password-authentication certificate-key`)

	// between is what may stand between a head and its value without being it.
	between = wordSet(`enc encrypted clear cleartext clear-text plain plaintext plain-text
		unencrypted ciphertext hashed encoded ascii ascii-text hex hexadecimal text string value type
		local remote is was = : key set-key key-string for-peer obfuscated reversible
		masked simple cipher irreversible-cipher rsa-encrypted cak`)

	// algorithms name how a value is made, never the value.
	algorithmRe = mustPattern(`^(?:ah-|hmac-|keyed-|ietf-|aes-?\d*-?)?(?:md5|sha|sha-?\d+(?:-\d+)?|sha2-\d+|sha512|sha256|scrypt|pbkdf2|bcrypt|des|3des|des-?ede3|aes|aes-?\d+(?:-\w+)*|aes-cbc|aes-gcm|aes-ctr|cmac|aes\d+cmac|hmac|null|cmac-aes-\d+|aes-\d+-cmac(?:-96)?)(?:-96)?$`)

	// noValue are words that, where a value would be, mean there is not one here.
	//
	// It matters most for "password encryption aes": masking the word "encryption"
	// would hide whether password encryption is switched on at all -- a security
	// control -- behind something that looks like protection.
	//
	// The exclusion can only ever unmask a word from this list. Somebody whose password
	// is literally "policy" would have it printed; that is accepted, because it is a
	// password that is already disclosed by being guessable, and the alternative is
	// hiding real controls on every device in the estate.
	noValue = wordSet(`encryption policy logging strength strength-check complexity
		lifetime expiry expire expires expiration reuse history min-length max-length
		minimum maximum minimum-length minimum-changes minimum-lower-cases length prompt
		required requirements none hidden timeout recovery retry lockout aging age
		encryption-type authentication-type restriction rollover secure-mode sequence
		change-interval change-type format minimum-numerics minimum-punctuations
		minimum-upper-cases minimum-character-changes minimum-reuse maximum-length
		key-chain keychain keyring chain chains config-key pubkey-chain generate zeroize
		hash common shared-secret public-key keyboard-interactive anti-replay controller
		size field ckn encryption-key export import mypubkey storage lookup attribute validation management profile
		profiles group-policy warning warntime display visible invisible
		maximum-lifetime minimum-lifetime iteration-count pseudorandom-function
		start-time options ao-attribute publickey keyboard configuration
		allow require auto-generate specify
		enable disable enabled disabled yes no on off true false default
		configured set-key-option change reset provisioning less-secure restriction use-dot1x permit deny
		fortinetpasswordmask
		{ } [ ] | ! ; ? \ <cr> <removed>`)

	// english is where a sentence about a credential goes next. In a command it is where a
	// passphrase of ordinary words begins, so it counts only where a sentence is possible.
	english = wordSet(`and or the a an your our their my this that these those to of with
		must may are be been can cannot could should shall will would has have had if in
		it its not when who whom whose which any all both each every for from by on was is`)

	// status is what a device goes on to say about a credential: "RADIUS shared secret
	// mismatch". It counts only in a message, and there because nothing brings back what
	// is masked in one.
	status = wordSet(`changed mismatch mismatched updated failed failure fails authentication auth
		attempts attempt incorrect installed invalid expired expiring missing rejected accepted denied
		verification error errors removed deleted added created modified received sent request
		requested ok successful success succeeded successfully does doesn't entered wrong bad update
		usage used matches match between via at using database unknown configured negotiation
		exchange lookup found cannot can't couldn't don't isn't wasn't so but because while after before
		during than then if no neither nor only too supplied provided specified presented attempted`)

	// trailer are words that may follow a value on the same line and are not part of it.
	// A value typed without an encoding can hold spaces -- "key-string my long phrase" --
	// so whatever follows one is masked too, unless it is one of these.
	trailer = wordSet(`role roles expire scrypt address hostname no-xauth authentication
		accounting authorization auth-port acct-port timeout retransmit port pac
		single-connection idle-time privilege view ro rw group use-acl use-ipv4acl
		use-ipv6acl hash realm identifier mode-list modelist vrf use-vrf level level-1
		level-2 level-1-2 level-1-only level-2-only authenticate snp validate hidden secret
		password priv auth localizedkey localizedv2key engineid access access-class
		udp-port transmit-key cryptographic-algorithm compatibility iscsi user username
		left-zero-padded display encrypt server-key priority key-id send-only rx tx
		context sshkey ssh-key interval description comment algorithm fallback
		maxpoll minpoll burst normal-sync routing-instance local-time required
		send-lifetime accept-lifetime lifetime source-interface source class ipv6 ipv4
		mask minimum usage expires receive-lifetime transmit-lifetime prefer iburst version { } [ ] | ! ; ` + "\\")

	// freeTextRe opens a line a person wrote for other people to read.
	freeTextRe = mustPattern(`(?i)^\s*(?:no\s+|set\s+|edit\s+)?(?:description|remark|comments?|alias|snmp-server\s+(?:contact|location)|contact|location|full-name|banner|message|!|#|/\*|\*|annotate|event-description)(?:\s|$|")`)

	hashRe      = mustPattern(`\$(?:0|1|2[abxy]?|3|4|5|6|7|8|9|10|14|y|sha\d+|scrypt|argon2\w*|pbkdf2[-\w]*)\$[^\s";]+`)
	urlRe       = mustPattern(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s/:"]*:([^\s"]+)@`)
	mailLoginRe = mustPattern(`(?:^|[\s":])([\w.@\-]+):([^\s@"/:]+)@[\w\[]`)
	queryRe     = mustPattern(`(?i)[?&](?:p|[\w\-]*(?:key|token|sig|signature|auth|passw(?:or)?d|pass|passcode|pwd|pw|secret|code))=([^\s&"']+)`)
	assignRe    = mustPattern(`(?i)(?:^|[\s"',;#\-])[\w.\-]*(?:passw(?:or)?d|passwd|passphrase|secret|token|(?:api|access|private|encryption|shared|master|secret|auth|authentication|md5|static)[_\-]?key|psk|pwd)[\w.\-]*=["']?([^\s"';&,]+)`)
	// bareQueryRe is an address whose whole query is a token, and a path segment that is
	// one: how dynamic DNS services tell their customers apart.
	bareQueryRe = mustPattern(`(?i)\bhttps?://\S*?(?:\?([a-z0-9+/_\-]{16,}=*)(?:[\s"]|$)|/([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})(?:[/\s"?]|$))`)
	// shortAssignRe is assignRe for the names too short to look for in the middle of one.
	shortAssignRe = mustPattern(`(?i)(?:^|[\s"',;])(?:-e[ =]?|--env[ =]|-{1,2})?(?:[\w.]*_)?(?:pass|pw|key|community|cred|credentials)=["']?([^\s"';&,]+)`)
	// jsonRe is a member of a JSON body, whose quotes are escaped where the body is itself
	// a quoted setting.
	jsonRe = mustPattern(`(?i)\\?["'][\w.\-]*(?:passw(?:or)?d|passwd|passphrase|secret|token|key|psk|pwd|community|\bpass|\bauth)[\w.\-]*\\?["']\s*:\s*(?:\\?"([^"\\]+)|\\?'([^'\\]+)|(\d{4,}))`)
	xmlRe  = mustPattern(`(?i)<(?:[\w\-]*(?:password|passwd|passphrase|secret|token|psk|pass|[a-z]-key|community-name)|key|community><name)>([^<]+)<`)
	// longHexRe is a path segment nobody chose: an integration key.
	longHexRe = mustPattern(`(?i)[\w\-]\.[a-z]{2,}/(?:[\w.\-]+/)*?([0-9a-f]{32,})(?:[/\s"?]|$)`)
	// hookRe is the address of an incoming webhook. Whoever has it can post, so the path
	// after the service's own is the credential.
	hookRe = mustPattern(`(?i)(?:\bhooks?\.[\w.\-]+/(?:services|workflows|triggers)|/webhooks?(?:b2)?)/([^\s"?]+)`)
	// TerminAttr's streaming flags: "-cvauth=key,<token>", "-cvopt DC1.auth=key,<token>".
	flagAuthRe = mustPattern(`(?i)[\w.]*auth=(?:key|token),([^\s"',;/][^\s"',;]*)`)
	loginArgRe = mustPattern(`(?:^|\s)(?:-[a-zA-Z]*u|--user|--proxy-user)[ =]?["']?[^\s:"]+:([^\s"]+)`)
	// pemRe is a private key written on one line, its line breaks spelled out.
	pemRe     = mustPattern(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(.+?)-----END`)
	envNameRe = mustPattern(`(?i)pass|pwd|pw$|secret|token|cred|(?:^|[^a-z]|api|enc|auth|private|shared|ssh)key|community|snmp_?r[ow]`)

	// declaredRe is Junos saying so itself: it writes the marker beside every value it
	// considers a secret, including the ones this product has never heard of.
	portRe = mustPattern(`^\d{1,5}[/?]`)
	// aboutRe is a setting about a credential, by the end of its name: "token_type",
	// "--token-ttl", "password_changed".
	aboutRe    = mustPattern(`(?i)[\-_.](?:ttl|type|age|source|path|file|filename|length|timeout|url|uri|endpoint|enabled|required|changed|expires|expiry|count|policy|days|size|state|name|interface)$`)
	providerRe = mustPattern(`(?i)\b(?:idp|entity-id|saml|oidc|sso|tenant)\b`)

	declaredRe = mustPattern(`(?:##|/\*)\s*SECRET-DATA`)

	// digitRe is the number a device prints to say how a value is encoded. EOS has "8a".
	digitRe   = mustPattern(`^\d[a-z]?$`)
	numberRe  = mustPattern(`^\d+$`)
	hexIDRe   = mustPattern(`^[0-9a-f]+$`)
	addressRe = mustPattern(`^(?:\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?|[0-9a-f]*:[0-9a-f:.]*(?:/\d+)?)$`)
	starsRe   = mustPattern(`^[*!x.]+$|^<[a-z* \-]*>$`)
	blobRe    = mustPattern(`^(?:0x)?[0-9A-Fa-f]{10,}$|^[A-Za-z0-9+/=]{20,}$`)
	publicRe  = mustPattern(`(?i)\b(?:fingerprint|key-hash|sshkey|ssh-key|ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2\S*|pubkey-chain|thumbprint|serial-number|certificate)\b`)
	strongRe  = mustPattern(`[0-9!@#$%^&*+=?]|[a-z][A-Z]`)
)

// scanForms counts the forms the scanner recognises: the words that introduce a value,
// the values recognisable by themselves, and the commands that give one by position.
const scanForms = 3 + 15 + 17 + 34

// scanner holds one line while it is being read.
type scanner struct {
	line  string
	low   folded
	words []word
	// first is the word the command begins with, past any "no" or "set".
	first int
	ctx   lineContext
	free  bool
	out   []span
	taken []bool
	// index is where each word is first used, and list which words are in a "[ ... ]".
	index map[string]int
	list  []bool
	// small is the first word with a small letter in it.
	small int
}

// scanLine returns the credentials on one line. ctx is what encloses it.
func scanLine(line string, ctx lineContext) []span {
	line = plainSpaces(line)
	if len(ctx.text) == len(line) {
		line = ctx.text
	}
	ctx.text = ""
	out := scanCommand(line, ctx)
	for _, p := range embedded(line, ctx) {
		if p.ctx.work = ctx.work; ctx.work.spent() {
			break
		}
		for _, sp := range scanLine(line[p.from:p.to], p.ctx) {
			out = append(out, sp.moved(p.from))
		}
	}
	return out
}

// moved is the span as it is n further along.
func (sp span) moved(n int) span {
	sp.start, sp.end = sp.start+n, sp.end+n
	return sp
}

func scanCommand(line string, ctx lineContext) []span {
	if !ctx.work.spend(len(line)) {
		return nil
	}
	s := &scanner{line: line, low: fold(line), words: splitWords(line), ctx: ctx}
	if len(s.words) == 0 {
		return nil
	}
	if s.at(0) == "set" && (s.at(1) == "signature" || s.at(1) == "pattern") {
		// What to look for in other people's traffic.
		return nil
	}
	// "neighbor 10.0.0.1 description ..." and "10 remark ...": from there to the end of
	// the line somebody is talking.
	if !ctx.freeText {
		if at := s.talkFrom(); at > 0 && at < len(line) {
			ctx.text = ""
			out := scanCommand(line[:at], ctx)
			for _, sp := range scanCommand(line[at:], lineContext{freeText: true, work: ctx.work}) {
				out = append(out, sp.moved(at))
			}
			return out
		}
	}
	if ctx.typed {
		spell(s.words)
	}
	for s.at(s.first) == "no" || s.at(s.first) == "set" || s.at(s.first) == "default" || s.at(s.first) == "delete" {
		s.first++
	}
	s.taken = make([]bool, len(s.words))
	s.survey()
	s.free = ctx.freeText || freeTextRe.MatchString(line)

	if ctx.wrapped && len(s.words) == 1 && len(s.words[0].text) >= 6 {
		s.mark(0, model.SecretKey)
	}
	s.patterns()
	s.positions()
	if !s.free {
		s.commands()
	} else {
		s.findAll(loginPairRe, 1, model.SecretPassword, func(m []int) bool {
			v := s.line[m[2]:m[3]]
			return strongRe.MatchString(v) && !mailRe.MatchString(v) && !addressRe.MatchString(strings.Trim(v, "[](),.;"))
		})
	}
	s.heads()
	if !s.free {
		s.encoded()
	}
	// After everything that knows what the value is for: where two find the same value,
	// the first one's class is the one shown.
	s.findAll(hashRe, 0, model.SecretHash, nil)
	s.nested()
	return s.out
}

// talkFrom returns where on a command line the text for people begins, and 0 if there is
// none or the whole line is.
func (s *scanner) talkFrom() int {
	if i := strings.Index(s.line, "^C"); i > 0 {
		return i + 2
	}
	if s.at(0) == "set" {
		// Junos takes one word there, or a quoted string, and then more settings.
		return 0
	}
	for i := 1; i+1 < len(s.words); i++ {
		if proseAhead[s.at(i)] && !s.words[i+1].quoted && s.at(i-1) != "username" {
			return s.words[i].start
		}
	}
	return 0
}

func (s *scanner) at(i int) string {
	if i < 0 || i >= len(s.words) || s.words[i].quoted {
		return ""
	}
	return s.words[i].low
}

// survey notes once what would otherwise be looked for again at every word.
func (s *scanner) survey() {
	s.index, s.list, s.small = make(map[string]int, len(s.words)), make([]bool, len(s.words)), len(s.words)
	open := false
	for i, w := range s.words {
		s.list[i] = open
		if w.quoted {
			continue
		}
		if _, seen := s.index[w.low]; !seen {
			s.index[w.low] = i
		}
		switch w.low {
		case "[":
			open = true
		case "]":
			open = false
		}
		if s.small == len(s.words) && w.text != strings.ToUpper(w.text) {
			s.small = i
		}
	}
}

func (s *scanner) has(w string) bool { return s.find(w) >= 0 }

func (s *scanner) find(w string) int {
	if i, ok := s.index[w]; ok {
		return i
	}
	return -1
}

func (s *scanner) mark(i int, class model.SecretClass) {
	if i < 0 || i >= len(s.words) || s.taken[i] {
		return
	}
	s.taken[i] = true
	w := s.words[i]
	if w.start == w.end || strings.HasPrefix(w.text, maskPrefix) {
		return
	}
	s.out = append(s.out, span{w.start, w.end, class, false})
}

// findAll marks one group of every match of re that ok accepts.
func (s *scanner) findAll(re *pattern, group int, class model.SecretClass, ok func(m []int) bool) {
	for _, m := range re.findAllIn(s.line, s.low, -1) {
		if ok == nil || ok(m) {
			s.out = append(s.out, span{m[2*group], m[2*group+1], class, false})
		}
	}
}

// patterns finds the forms that are recognisable by themselves, wherever they are.
func (s *scanner) patterns() {
	add := s.findAll
	add(pemRe, 1, model.SecretCert, nil)
	add(flagAuthRe, 1, model.SecretToken, nil)
	add(loginArgRe, 1, model.SecretPassword, nil)
	add(urlRe, 1, model.SecretPassword, func(m []int) bool {
		// "https://host:8443/login?mail=a@b" is a port and a path.
		if !portRe.MatchString(s.line[m[2]:m[3]]) {
			return true
		}
		scheme, host, _ := strings.Cut(strings.ToLower(s.line[m[0]:m[2]]), "://")
		return !strings.HasPrefix(scheme, "http") || !strings.Contains(host, ".") && host != "localhost:"
	})
	add(queryRe, 1, model.SecretToken, func(m []int) bool {
		// "?key=status" asks for something, where "?key=9f3b..." proves something.
		name, v := queryName(s.line[m[0]:m[2]]), s.line[m[2]:m[3]]
		if low := strings.ToLower(v); noValue[low] || english[low] {
			return false
		}
		return !(name == "key" || name == "code" || name == "p") || len(v) >= 10 || strongRe.MatchString(v)
	})
	for g := 1; g <= 3; g++ {
		add(jsonRe, g, model.SecretPassword, func(m []int) bool {
			if m[2*g] < 0 {
				return false
			}
			v := s.line[m[2*g]:m[2*g+1]]
			if aboutRe.MatchString(jsonName(s.line[m[0]:m[2*g]])) {
				return false
			}
			return !strings.HasPrefix(v, "%%") && (strongRe.MatchString(v) || !strings.Contains(strings.ToLower(s.line[m[0]:m[2*g]]), "key"))
		})
	}
	add(xmlRe, 1, model.SecretPassword, nil)
	add(longHexRe, 1, model.SecretToken, nil)
	add(hookRe, 1, model.SecretToken, func(m []int) bool {
		// ".../webhook/deploy" is a path and nothing more.
		return len(s.line[m[2]:m[3]]) >= 16 && strings.ContainsAny(s.line[m[2]:m[3]], "0123456789")
	})
	add(mailLoginRe, 2, model.SecretPassword, func(m []int) bool {
		switch strings.ToLower(s.line[m[2]:m[3]]) {
		case "user", "login", "session", "update", "start", "stop", "peer", "username", "account":
			// "VPN user:bob@example.net connected".
			if s.free {
				return false
			}
		}
		switch strings.ToLower(s.line[m[2]:m[3]]) {
		case "mailto", "sip", "sips", "tel", "email", "e-mail", "mail", "contact", "from", "to", "cc":
			return false
		}
		// NX-OS says where a change was made from: "update:10.0.0.1@pts/0:admin:...".
		rest := s.line[m[5]:]
		return !addressRe.MatchString(s.line[m[4]:m[5]]) && !strings.HasPrefix(rest, "@pts/") &&
			!strings.HasPrefix(rest, "@tty") && !strings.HasPrefix(rest, "@console") && !strings.HasPrefix(rest, "@ssh")
	})
	add(bareQueryRe, 1, model.SecretToken, func(m []int) bool { return m[2] >= 0 })
	add(bareQueryRe, 2, model.SecretToken, func(m []int) bool {
		// The address of an identity provider has the customer's number in it.
		return m[4] >= 0 && !providerRe.MatchString(s.line)
	})
	assigned := func(m []int) bool {
		v := s.line[m[2]:m[3]]
		if low := strings.ToLower(v); noValue[low] || english[low] || s.ctx.message && remark(low) {
			return false
		}
		// A path names where the credential is kept, which is worth seeing.
		return !strings.HasPrefix(v, "/") && !starsRe.MatchString(v) &&
			!aboutRe.MatchString(strings.Trim(s.line[m[0]:m[2]], " \t\"'=-"))
	}
	add(assignRe, 1, model.SecretToken, assigned)
	add(shortAssignRe, 1, model.SecretToken, assigned)

	if declaredRe.MatchString(s.line) {
		cut := declaredRe.FindStringIndex(s.line)[0]
		for i := len(s.words) - 1; i >= 0; i-- {
			w := s.words[i]
			if w.end > cut || w.low == "{" || w.low == "" || s.at(i-1) == "start-time" || w.low == "start-time" {
				continue
			}
			// A login without the right to see secrets is shown the marker where the
			// value would be, and a public key is marked although it is public.
			if _, isHead := s.head(i); isHead || strings.HasPrefix(w.low, "ssh-") ||
				strings.HasPrefix(w.low, "ecdsa-") {
				break
			}
			s.mark(i, s.classOf(i-1, model.SecretKey))
			break
		}
	}
	for i := range s.words {
		// FortiOS announces an encoded value with ENC, whatever the setting is called.
		if s.words[i].text == "ENC" && !s.words[i].quoted && i+1 < len(s.words) {
			// And it encrypts what it prints with a new salt each time, so the value differs
			// from one capture to the next while the password does not.
			before := len(s.out)
			if s.mark(i+1, s.classOf(i-1, model.SecretPassword)); len(s.out) > before {
				s.out[before].salted = true
			}
		}
	}
}

// classOf is the class the word at i introduces, for a value found by its marking rather
// than by its position.
func (s *scanner) classOf(i int, otherwise model.SecretClass) model.SecretClass {
	for ; i >= 0 && s.ctx.work.spend(1); i-- {
		if c, ok := s.head(i); ok {
			return c
		}
		if s.at(i) == "community" || s.at(i) == "community-name" {
			return model.SecretCommunity
		}
	}
	return otherwise
}

// head reports whether the word at i introduces a credential wherever it stands.
func (s *scanner) head(i int) (model.SecretClass, bool) {
	if i < 0 || i >= len(s.words) || s.words[i].quoted || s.words[i].closed {
		return "", false
	}
	w := strings.TrimLeft(s.words[i].low, "-(")
	option := strings.HasPrefix(s.words[i].low, "-") && i > 0
	if s.free || strings.HasSuffix(w, ":") {
		w = strings.TrimRight(w, ":=")
	}
	switch {
	case s.list[i], s.at(1) == "apply-to", s.isName(i):
		return "", false
	case w == "psk" && s.at(s.first) == "aaa":
		// The peers a method list is for.
		return "", false
	case w == "ppk" && (s.at(i+1) == "manual" || s.at(i+1) == "dynamic"):
		// "ppk manual id X key <key>", whose key is announced again.
		return "", false
	case option && w == "community", w == "community-name" && s.at(i+1) != "{":
		return model.SecretCommunity, true
	case option && w == "pass":
		return model.SecretPassword, true
	case s.free && w == "community":
		return model.SecretCommunity, true
	case s.free && (w == "pw" || w == "pass"):
		return model.SecretPassword, true
	case s.free && w == "key":
		return model.SecretKey, true
	case w == "" || notHeads[w]:
		return "", false
	case w == "encrypted-password":
		return model.SecretHash, true
	case w == "token" && s.at(i-1) == "pki":
		// A USB token, by name.
		return "", false
	case tokenHeadRe.MatchString(w):
		return model.SecretToken, true
	case strings.Contains(w, "psk") || strings.HasPrefix(w, "pre-shared") ||
		strings.HasPrefix(w, "preshared") || w == "set-key" || w == "pmk":
		if passwordHeadRe.MatchString(w) || keyHeadRe.MatchString(w) {
			return model.SecretPSK, true
		}
	case passwordHeadRe.MatchString(w):
		return model.SecretPassword, true
	case keyHeadRe.MatchString(w):
		return model.SecretKey, true
	}
	return "", false
}

// naming are the words that are followed by the name of something. Whoever names a thing
// may call it TOKEN, and what comes after the name is what the thing does.
var naming = wordSet(`term security-zone policer prefix-list application object-group vrf list
	route-map policy-statement policy pool profile class-map policy-map vlan name wlan
	rule rule-set filter`)

// nameAhead are followed by a name as well, but some of them by a credential's own word
// now and then. After one of these a word is a name if it was put together by somebody:
// "guest-psk", and not "psk".
var nameAhead = wordSet(`access-group class transform-set security from-zone to-zone gateway vpn
	proposal view applet rsakeypair label addrgroup device-alias session group address vlans
	routing-instances schedulers server-group connectivity-association ca-profile user
	neighbor role interface-set peer-group map`)

// ownWords are the ones of that shape that belong to the devices.
var ownWords = mustPattern(`^(?:pre-shared|authentication|auth|message-digest|server|session|shared|priv|privacy|encryption|enc|pmk|psk|set|key|user|auth|hello|plain|encrypted|cluster|group|peer|local|remote|primary|secondary|master|static|tcp|md5|bind|radius|tacacs|ldap|ppp|chap|pap|access|login|admin|new|old|bearer|refresh)[-_](?:key|key-string|secret|password|string|text-password|hexadecimal-string|octet-string|psk|pass|passwd|token)$|^api-(?:key|token)$|^key-(?:string|octet-string|hexadecimal-string)$`)

// isName reports whether the word at i names something rather than introducing a value.
func (s *scanner) isName(i int) bool {
	if s.free {
		return false
	}
	switch s.at(i - 2) {
	case "username", "user", "account":
		// "username pool password 0 ...": the word before is somebody's login.
	default:
		if t := s.at(i - 1); t == "username" && i-1 == s.first ||
			nameAhead[t] && i > 1 && i+1 < len(s.words) && strings.ContainsAny(s.words[i].low, "-_") && !ownWords.MatchString(s.words[i].low) {
			return true
		}
		if naming[s.at(i-1)] && i-1 > 0 || s.at(i-1) == "wlan" {
			return true
		}
	}
	if proseAhead[s.at(i-1)] && s.at(0) == "set" {
		return true
	}
	switch s.at(s.first) {
	case "aaa":
		if p := s.at(i - 1); i > s.first+2 && (p == "login" || p == "network" || p == "exec" || p == "dot1x" || p == "commands" || p == "ppp") {
			return true
		}
	case "neighbor":
		if i == s.first+1 {
			return true
		}
	case "crypto":
		if s.at(i-1) == "map" {
			return true
		}
	}
	// Devices print their own words in small letters, so one in capitals was chosen by
	// somebody: "DUO-TOKEN", "RSA-PIN". In text nobody has given to a device yet, only
	// one that is visibly made up of parts.
	t := s.words[i].text
	return namedInCapitals.MatchString(t) && (!s.ctx.typed || strings.ContainsAny(t, "-_") && s.inSmall(i)) &&
		!strings.HasSuffix(t, "=") && !strings.HasSuffix(t, ":")
}

// inSmall reports whether anything before the word at i is written in small letters. A
// device takes commands in capitals, and somebody who types one that way chose nothing.
func (s *scanner) inSmall(i int) bool { return s.small < i }

var namedInCapitals = mustPattern(`^[A-Z0-9]+(?:[\-_.][A-Z0-9]+)*$`)

// queryName and jsonName are the name of what a pattern matched as "name=" or "name":.
func queryName(s string) string {
	return strings.ToLower(strings.TrimRight(strings.TrimLeft(s, "?&"), "="))
}

func jsonName(s string) string {
	s = strings.TrimLeft(s, "\\\"' \t")
	if i := strings.IndexAny(s, "\\\"'"); i >= 0 {
		s = s[:i]
	}
	return s
}

// heads walks the line looking for words that introduce a credential.
func (s *scanner) heads() {
	for i := 0; i < len(s.words); i++ {
		if s.taken[i] {
			continue
		}
		if class, ok := s.head(i); ok {
			if !s.ctx.work.spend(len(s.words) - i) {
				return
			}
			if s.free {
				s.proseValue(i, class)
				continue
			}
			s.value(i+1, class, strings.HasSuffix(s.at(i), "key") || class == model.SecretPSK)
			continue
		}
		if s.at(i) == "key" && !s.free {
			if !s.ctx.work.spend(len(s.words) - i) {
				return
			}
			if s.isName(i) {
				continue
			}
			s.scanBareKey(i)
		}
	}
}

// value finds the credential at or after i and masks it. numbered says that a number may
// come first which is the key's id and not its encoding.
func (s *scanner) value(i int, class model.SecretClass, numbered bool) {
	if i == len(s.words)-1 && numberRe.MatchString(s.at(i)) && len(s.at(i)) <= 5 && !s.words[i].closed &&
		(s.at(i-1) == "message-digest-key" || s.at(i-1) == "authentication-key" && s.at(s.first) == "ntp") {
		// Taking key number 1 away. Setting one says how, and then what it is.
		return
	}
	typed, said := false, false
	for ; i < len(s.words); i++ {
		if s.taken[i] {
			return
		}
		w := s.words[i]
		last := i == len(s.words)-1
		if w.quoted {
			break
		}
		if junosNote(w.text) {
			return
		}
		if strings.HasPrefix(w.text, `"-----BEGIN`) {
			// A key on the lines that follow, which are masked as a block. This says what
			// kind of key it is.
			return
		}
		next := s.at(i + 1)
		followed := !last && !trailer[next]
		switch {
		case starsRe.MatchString(w.low) && w.low != "x":
			return
		case strings.HasPrefix(w.text, "{{") && followed:
			// "authentication-key 5 {{algorithm}} <key>".
			continue
		case w.low == "required" && followed:
			// "password required <password>", for an SXP peer.
			continue
		case w.low == "encryption" && numberRe.MatchString(next):
			// "static-wep-key encryption 40 ascii 0 <key> 1".
			i++
			continue
		case (w.low == "level" || w.low == "option" || w.low == "size") && !last && !s.words[i+1].closed:
			i++
			continue
		case w.low == "for" || w.low == "peer":
			if last {
				break
			}
			i++
			continue
		case w.low == "address" || w.low == "hostname" || w.low == "host" || w.low == "identity":
			// "pre-shared-key address 10.0.0.1 255.255.255.0 key <psk>": the key is
			// announced again after whatever it is for.
			if k := s.findFrom("key", i+1); k > 0 {
				i = k
				continue
			}
			i++
			for i+1 < len(s.words) && addressRe.MatchString(s.at(i+1)) {
				i++
			}
			continue
		case w.low == "fallback" && !last:
			continue
		case algorithmRe.MatchString(w.low):
			if last {
				return
			}
			if followed || digitRe.MatchString(next) {
				// The digit in "message-digest-key 1 md5 <key>" was the key's number. One
				// that says how the key is encoded comes after the algorithm.
				typed = false
				continue
			}
		case between[w.low]:
			if last {
				return
			}
			said = said || strings.HasPrefix(w.low, "ascii") || strings.HasPrefix(w.low, "hex")
			continue
		case w.low == "hash" && followed && blobRe.MatchString(s.words[i+1].text):
			continue
		case digitRe.MatchString(w.low) && starsRe.MatchString(next) && !last:
			// "password 5 !" is an account with no password.
			return
		case digitRe.MatchString(w.low) && followed:
			typed = w.low != "0"
			numbered = false
			continue
		case i == 1 && s.at(0) == "secret" && numberRe.MatchString(w.low) && len(w.low) <= 3 && digitRe.MatchString(next) && i+2 < len(s.words):
			// "secret 10 7 <secret>": which one of several.
			continue
		case numbered && !said && numberRe.MatchString(w.low) && followed:
			numbered = false
			continue
		case noValue[w.low], s.ctx.sentence && english[w.low], s.ctx.message && s.said(i):
			return
		}
		break
	}
	if i >= len(s.words) {
		return
	}
	if strings.HasPrefix(s.words[i].text, maskPrefix) {
		s.taken[i] = true
		return
	}
	quoted, closed := s.words[i].quoted, s.words[i].closed
	s.mark(i, class)
	if typed || quoted || closed {
		return
	}
	// The rest of a phrase with spaces in it -- or, where what was just masked turns out
	// to have been the name of the credential, the credential: "secret one 7 <value>".
	for k := i + 1; k < len(s.words); k++ {
		w := s.words[k]
		if s.taken[k] || (!w.quoted && trailer[w.low]) ||
			junosNote(w.text) {
			return
		}
		if !w.quoted && digitRe.MatchString(w.low) {
			continue
		}
		s.mark(k, class)
		if w.closed {
			return
		}
	}
}

// junosNote reports whether a word opens a comment, and not a password that begins with
// the same two characters.
func junosNote(w string) bool {
	return w == "##" || strings.HasPrefix(w, "/*") || strings.HasPrefix(w, "##SECRET")
}

// remark reports whether w is what a message says about a credential rather than one: a
// word of status, or the path of a file.
func remark(w string) bool {
	w = strings.TrimRight(strings.ToLower(w), ".,;:!?)")
	return english[w] || status[w] || noValue[w] || strings.HasPrefix(w, "/") && strings.Count(w, "/") > 1
}

// said is remark for the word at i, which may also be the name of the next field.
func (s *scanner) said(i int) bool {
	return i < len(s.words) && !s.words[i].quoted && (remark(s.words[i].text) || s.at(i+1) == "=")
}

func (s *scanner) findFrom(w string, i int) int {
	for ; i < len(s.words); i++ {
		if s.at(i) == w {
			return i
		}
	}
	return -1
}

// proseValue is value for a line written in English. "password reset kiosk" is a
// description; "pw changed, password: Summer24" is a disclosure. What separates them is
// whether the word is announced, or looks like something nobody writes by accident.
func (s *scanner) proseValue(i int, class model.SecretClass) {
	announced := strings.HasSuffix(s.words[i].text, ":") || strings.HasSuffix(s.words[i].text, "=")
	stated := false
	// "Password for guests is Summer24".
	for j := i + 1; !announced && j+1 < len(s.words) && j <= i+5; j++ {
		if v := strings.TrimRight(s.words[j+1].text, ".,;!?)"); s.at(j) == "is" && len(v) >= 6 &&
			strongRe.MatchString(v) && !addressRe.MatchString(v) {
			s.mark(j+1, class)
			return
		}
	}
	for j := i + 1; j < len(s.words) && j <= i+3; j++ {
		w := s.words[j]
		if s.taken[j] {
			return
		}
		switch w.low {
		case ":", "=", "->":
			announced = true
			continue
		case "is", "was", "-":
			stated = true
			continue
		}
		if digitRe.MatchString(w.low) {
			continue
		}
		bare, _, _ := strings.Cut(w.low, "^c")
		bare = strings.TrimRight(bare, ".,;:!?)")
		if noValue[bare] || english[bare] || s.ctx.message && remark(bare) || starsRe.MatchString(w.low) || addressRe.MatchString(strings.Trim(bare, "([")) || referenceRe.MatchString(bare) {
			return
		}
		// "Token: carry it with you" goes on; "pw: lantern" does not.
		if w.text == "" {
			return // password ""
		}
		plain := !strongRe.MatchString(bare) && !strings.HasPrefix(w.text, `"`)
		if plain && (stated || sentenceRe.MatchString(bare) || s.ctx.freeText && j+1 < len(s.words) && !strings.ContainsAny(w.text[len(w.text)-1:], ",;")) {
			return
		}
		pin := strings.HasSuffix(s.words[i].low, "pin") && numberRe.MatchString(bare) && len(bare) >= 4
		if announced || pin || (len(bare) >= 6 && strongRe.MatchString(strings.TrimRight(w.text, ".,;:!?)"))) {
			// The end of a banner is not part of the last word in it.
			if n := strings.Index(w.text, "^C"); n > 0 {
				s.words[j].end, s.words[j].text = w.start+n, w.text[:n]
			}
			s.mark(j, class)
		}
		return
	}
}

var (
	// referenceRe is a ticket or a date, or how long something is, where a value would be.
	referenceRe = mustPattern(`^(?:chg|inc|req|ritm|prb|task|case|ticket|cr)[\-#]?\d+$|^\d{4}-(?:q\d|\d{2}(?:-\d{2})?)$|^\d+-?(?:digits?|factor)$`)
	// sentenceRe is where a sentence goes after "Secret:" or "PIN -".
	sentenceRe = mustPattern(`^(?:see|ask|never|carry|call|digits?|partner|badge|held|via|stored|kept|contact|report|refer|only)$`)
)

// scanBareKey decides what follows the word "key" on its own.
//
// "key 1" inside a key chain is the number of a key; "key 4471" inside a RADIUS server
// is the key. Which one it is depends on what encloses the line, and where nothing says,
// a short number is a number and anything else is a credential.
func (s *scanner) scanBareKey(i int) {
	first, next := s.at(0), s.at(i+1)
	if i+1 >= len(s.words) || noValue[next] {
		if next == "config-key" {
			// "key config-key password-encrypt <master key>" is matched by its own head.
			return
		}
		return
	}
	if i > 0 && s.ctx.in(fortiPairContextRe) {
		// The name of a header.
		return
	}
	class := model.SecretKey
	if s.has("isakmp") || s.has("ike") || s.ctx.in(pskContextRe) {
		class = model.SecretPSK
	}
	if s.has("certificate") || s.ctx.in(certContextRe) {
		// "certificate web.crt key web.key": the names of two files.
		return
	}
	switch first {
	case "crypto", "ssh":
		if i == 1 {
			return
		}
	}
	switch next {
	case "rsa", "dsa", "ec", "ecdsa", "ed25519":
		return
	}

	if numberRe.MatchString(next) && s.ctx.in(tunnelContextRe) {
		// Of a GRE tunnel: which one, and not a secret.
		return
	}
	if s.words[i+1].closed {
		// Junos numbers a key with "key 1 {" and gives one with "key 713;".
		s.value(i+1, class, false)
		return
	}

	server := s.has("tacacs-server") || s.has("radius-server") || s.has("server-private") ||
		s.ctx.in(keyContextRe)
	timeServer := (s.at(s.first) == "server" || s.at(s.first) == "peer") && addressRe.MatchString(s.at(s.first+1))
	if i > s.first && numberRe.MatchString(next) && len(next) <= 5 && !server &&
		(s.has("ntp") || s.ctx.in(ntpContextRe) || timeServer) || s.at(i-1) == "tunnel" && numberRe.MatchString(next) {
		// "ntp server 10.0.0.1 key 10" names a key; "tunnel key" is a GRE identifier.
		return
	}
	// "no key 5" is about the same thing as "key 5".
	alone := i == 0 || i == 1 && s.at(0) == "no"
	if s.at(i-2) == "key-chain" && numberRe.MatchString(next) && len(next) <= 5 {
		// "authentication-key-chains key-chain KC key 1 secret ...".
		return
	}
	known := server || !alone
	single := i+2 >= len(s.words) || s.at(i+2) == "{"
	if alone && s.ctx.in(keyChainContextRe) {
		if single {
			return
		}
		known = false
	}
	if alone && !known {
		if single && numberRe.MatchString(next) && len(next) <= 3 {
			return
		}
		// "key 0a1b 7 <secret>": a MACsec key named by a hexadecimal id.
		if hexIDRe.MatchString(next) && digitRe.MatchString(s.at(i+2)) && i+3 < len(s.words) {
			s.value(i+2, class, false)
			return
		}
	}
	// "encryption key 1 size 40bit 7 <secret>", "provisioning key 1 0 <secret>".
	numbered := i > 0 && (s.has("encryption") || s.has("provisioning") || first == "ip" || first == "area")
	if numbered && numberRe.MatchString(next) && (s.at(i+2) == "size" || digitRe.MatchString(s.at(i+2))) {
		s.value(i+2, class, false)
		return
	}
	s.value(i+1, class, false)
}

var lineBreakRe = mustPattern(`(?i)%0a|\\n`)

// commands handles the forms whose value is found by its position in one particular
// command, because no word announces it.
func (s *scanner) commands() {
	first := s.first
	w0, w1 := s.at(first), s.at(first+1)

	switch {
	case strings.HasPrefix(w0, "snmp"):
		s.snmp(first)
	case s.find("snmp") > 0 && s.at(first) != "event" && !s.isName(s.find("snmp")):
		// "set snmp community X", and the same under "set groups <name>".
		s.snmp(s.find("snmp"))
	case s.ctx.in(snmpContextRe):
		s.snmp(first)
	case w0 == "community" && len(s.ctx.parents) == 0 && !s.has("members") &&
		(s.at(len(s.words)-1) == "{" || s.ctx.typed && first+1 < len(s.words) &&
			(s.words[first+1].closed || s.at(first+2) == "authorization" || s.at(first+2) == "clients")):
		// A Junos community with nothing around it to say which kind it is: an SNMP one is
		// a password, and a BGP one says "members".
		s.mark(first+1, model.SecretCommunity)
	case w0 == "trap-group" && len(s.ctx.parents) == 0:
		s.mark(first+1, model.SecretCommunity)
	case w0 == "value" && first > 0 && s.ctx.named != "" && envNameRe.MatchString(s.ctx.named) && !s.ctx.in(fortiPairContextRe):
		// A name and a value given as two settings.
		s.mark(first+1, model.SecretPassword)
	case s.ctx.in(macroContextRe) && envNameRe.MatchString(w0):
		s.mark(first+1, model.SecretPassword)
	case w0 == "replace" && w1 == "pattern" && s.at(first+3) == "with":
		// Rotating a credential by editing the text around it.
		for _, k := range []int{first + 2, first + 4} {
			if v := s.at(k); len(v) >= 6 && strongRe.MatchString(s.words[k].text) && !addressRe.MatchString(v) && !strings.Contains(v, "/") {
				s.mark(k, model.SecretPassword)
			}
		}
	case w0 == "name" && first > 0 && s.ctx.in(fortiCommunityContextRe):
		// FortiOS numbers its communities and calls the string itself the name.
		s.mark(first+1, model.SecretCommunity)
	case first > 0 && (w0 == "value" || w0 == "content") && s.ctx.in(fortiPairContextRe):
		// The value of a header or a form field. Which headers carry a credential is for
		// whoever wrote the service to decide, so only the ones that never do are shown.
		if !plainHeaders[s.ctx.named] {
			s.mark(first+1, model.SecretToken)
		}
	case w0 == "license" && s.ctx.in(licenceContextRe):
		s.mark(first+2, model.SecretToken)
	case w0 == "service" && w1 == "unsupported-transceiver":
		s.mark(first+3, model.SecretToken)
	case w0 == "event" && w1 == "manager" && s.at(first+2) == "environment" && first+4 < len(s.words):
		if envNameRe.MatchString(s.words[first+3].text) && !noValue[s.at(first+4)] && !strings.Contains(s.at(first+4), ":") && !aboutRe.MatchString(s.words[first+3].text) {
			for k := first + 4; k < len(s.words); k++ {
				s.mark(k, model.SecretPassword)
			}
		}
	case w0 == "mab" && s.has("attribute"):
		if i := s.find("attribute"); s.at(i+1) == "2" {
			s.value(i+2, model.SecretPassword, false)
		}
	}

	if s.ctx.answersPrompt {
		if i := s.find("command"); i >= 0 && i+1 < len(s.words) {
			s.mark(i+1, model.SecretPassword)
		}
	}

	// IPsec keys typed straight into a routing protocol or a manual crypto map.
	if i := s.find("spi"); i >= 0 && (s.has("ipsec") || s.has("esp") || s.has("ah")) {
		s.ipsec(i + 2)
	} else if i := s.find("session-key"); i >= 0 {
		s.taken[i] = true
		for k := i + 1; k < len(s.words); k++ {
			if numberRe.MatchString(s.at(k)) || strings.HasPrefix(s.words[k].text, "{{") {
				s.ipsec(k + 1)
				break
			}
		}
	}

	for i := range s.words {
		switch s.at(i) {
		case "authentication":
			s.authentication(i)
		case "hello-authentication":
			if strings.HasPrefix(s.at(i+1), "ah-") {
				s.value(i+2, model.SecretKey, false)
			}
		case "auth", "priv":
			// "auth sha <key> priv aes 128 <key>", in an SNMPv3 user.
			if a := s.at(i + 1); algorithmRe.MatchString(a) && a != "null" {
				j := i + 2
				if n := s.at(j); a == "aes" && (n == "128" || n == "192" || n == "256") {
					j++
				}
				s.value(j, model.SecretKey, false)
			} else if strings.HasPrefix(a, "{{") && s.has("user") && i+2 < len(s.words) {
				s.value(i+2, model.SecretKey, false)
			} else if s.at(i) == "priv" && s.has("user") && s.has("auth") {
				s.value(i+1, model.SecretKey, false)
			}
		case "salt":
			if strings.HasPrefix(s.at(i+1), "0x") {
				s.mark(i+1, model.SecretKey)
			}
		}
	}
}

var plainHeaders = wordSet(`content-type content-length content-encoding accept accept-encoding
	accept-language user-agent host cache-control connection`)

// snmp handles community strings, which are passwords on a protocol that has no other
// authentication, and which nearly every command that uses one gives by position.
func (s *scanner) snmp(first int) {
	for i := first; i < len(s.words); i++ {
		switch s.at(i) {
		case "snmp-community":
			// Under v3 this is the name of a table row, whose community is inside it.
			if s.has("v3") || s.ctx.in(snmpV3ContextRe) || s.at(i+2) == "{" || s.at(i+2) == "community-name" {
				i++
				continue
			}
			s.community(i + 1)
			return
		case "trap-group":
			// Junos sends the group's name as the community of the trap.
			s.mark(i+1, model.SecretCommunity)
			return
		case "community", "community-map", "community-name":
			j := i + 1
			if digitRe.MatchString(s.at(j)) && j+1 < len(s.words) {
				j++
			}
			s.community(j)
			// "rename snmp community <old> to community <new>".
			i = j
		case "host":
			if s.at(first) == "snmp-server" {
				s.trapDestination(i + 2)
				return
			}
		}
	}
}

// community marks the word at i unless it says that there is no community there: a brace,
// a wildcard, or the filter after "show snmp community".
func (s *scanner) community(i int) {
	for ; i < len(s.words); i++ {
		w, next := s.at(i), s.at(i+1)
		if s.ctx.message && (w == "name" || w == "string") {
			continue
		}
		if s.ctx.message && s.said(i) || (s.ctx.sentence || s.free) && (english[w] || noValue[w]) {
			return // "community not configured"
		}
		if w == "{" || w == "|" || starsRe.MatchString(w) && w != "x" {
			return
		}
		if (w == "accessmode" || w == "mode") && i+2 < len(s.words) {
			i++
			continue
		}
		if !communityLead[w] || i+1 >= len(s.words) || trailer[next] && next != "encrypted" {
			break
		}
		// Unless it is the community itself: "community read 10" is read by list 10.
		if numberRe.MatchString(next) {
			s.mark(i+1, model.SecretCommunity)
			break
		}
		if w == "ipaddr" {
			for addressRe.MatchString(s.at(i + 1)) {
				i++
			}
		}
	}
	s.mark(i, model.SecretCommunity)
}

// communityLead are what some commands put between "community" and the string: how it is
// written, or what it may do.
var communityLead = wordSet(`clear encrypted read write readonly readwrite simple cipher create
	enable disable ipaddr`)

// trapDestination reads "snmp-server host <addr> [options] <community>". Under version 3
// the word in that position is a user name, and masking it would hide which account is in
// use while protecting nothing.
func (s *scanner) trapDestination(i int) {
	v3 := false
	if k := s.findFrom("community", i); k > 0 && k+1 < len(s.words) {
		// "host inside 10.0.0.1 community X": announced after all.
		s.community(k + 1)
		return
	}
	for ; i < len(s.words); i++ {
		if addressRe.MatchString(s.at(i)) && i+1 < len(s.words) {
			// The word before was the interface it is reached through.
			continue
		}
		switch s.at(i) {
		case "vrf", "use-vrf", "use_vrf", "filter-vrf", "source-interface", "udp-port", "port":
			i++
		case "traps", "trap", "informs", "inform":
		case "version":
			i++
			v3 = strings.TrimPrefix(s.at(i), "v") == "3"
			if n := s.at(i + 1); (n == "clear" || n == "encrypted") && i+2 < len(s.words) {
				i++
			}
		case "v1", "v2c", "v3":
			v3 = v3 || s.at(i) == "v3"
			if i+1 >= len(s.words) && !v3 {
				s.mark(i, model.SecretCommunity)
			}
		case "auth", "noauth", "priv":
			if !v3 {
				s.mark(i, model.SecretCommunity)
				return
			}
		default:
			if !v3 {
				s.mark(i, model.SecretCommunity)
			}
			return
		}
	}
}

var ipsecWords = wordSet(`esp ah null authentication encryption authenticator cipher
	ipsec spi inbound outbound disable key-chain keychain`)

// ipsec masks everything after an SPI that is not one of the words of the command.
func (s *scanner) ipsec(i int) {
	for ; i < len(s.words); i++ {
		w := s.at(i)
		switch {
		case w == "key-chain" || w == "keychain":
			i++
		case ipsecWords[w] || algorithmRe.MatchString(w) || digitRe.MatchString(w):
		case w == "128" || w == "192" || w == "256":
		default:
			s.mark(i, model.SecretKey)
		}
	}
}

// authentication handles the protocols that take their password straight after the word:
// the gateway redundancy protocols, NHRP, and EIGRP's named mode.
func (s *scanner) authentication(i int) {
	next := s.at(i + 1)
	switch {
	case i+1 >= len(s.words):
		return
	case next == "text" && i+2 < len(s.words):
		s.value(i+2, model.SecretKey, false)
	case next == "mode" && strings.HasPrefix(s.at(i+2), "hmac-"):
		s.value(i+3, model.SecretKey, false)
	case next == "md5" || noValue[next] || algorithmRe.MatchString(next):
		return
	case s.ctx.in(redundancyContextRe) && i == s.first, s.at(i-1) == "nhrp", s.redundancyLine():
		if _, isHead := s.head(i + 1); isHead || next == "key" {
			return
		}
		s.value(i+1, model.SecretKey, false)
	}
}

func (s *scanner) redundancyLine() bool {
	switch s.at(s.first) {
	case "standby", "stand", "vrrp", "glbp", "hsrp":
		return true
	}
	return false
}

// encoded is the net under everything else: a type digit followed by something no person
// typed. The command is one this product does not know, and the device has just said that
// what follows is an encoded credential.
func (s *scanner) encoded() {
	if publicRe.MatchString(s.line) || s.at(s.first) == "wlan" {
		return
	}
	for i := 1; i+1 < len(s.words); i++ {
		if !digitRe.MatchString(s.at(i)) || s.at(i) == "0" || s.taken[i+1] {
			continue
		}
		if s.at(i-1) == "queue" {
			continue // "queue 5 BusinessCriticalTraffic"
		}
		if v := s.words[i+1].text; blobRe.MatchString(v) && !numberRe.MatchString(v) {
			s.mark(i+1, model.SecretKey)
		}
	}
}

var (
	// expressions are followed by something to match, not something to do.
	expressions = wordSet(`allow-commands deny-commands allow-configuration deny-configuration
		allow-commands-regexps deny-commands-regexps allow-configuration-regexps
		deny-configuration-regexps apply-path signature`)
	// proseAhead are followed by text for people as far as the line goes, and prose by a
	// quoted piece of it.
	proseAhead = wordSet(`description remark full-name msg`)
	prose      = wordSet(`description remark full-name msg message announcement subject body puts
		pattern match password-prompt username-prompt text title http-match reason comment comments contact-info location`)
	// scripts are the FortiOS settings whose value is itself commands.
	scripts = wordSet(`script command commands action run-command cli`)
)

// isProse reports whether the quoted string at i is written for people, or is a name.
func (s *scanner) isProse(i int) bool {
	if s.free || prose[s.at(i-1)] {
		return true
	}
	if s.at(0) == "edit" {
		return true
	}
	// "set member "Secret Server" "Key Vault"": FortiOS puts names in quotes, and names
	// have spaces in them.
	if s.at(0) == "set" && len(s.words) > 2 && s.words[2].quoted && !scripts[s.at(1)] {
		return !commandRe.MatchString(s.words[i].text) || objectNames[s.at(1)]
	}
	return false
}

var objectNames = wordSet(`member name dstaddr srcaddr service groups group ssid peer trigger interface`)

// nested reads the commands a configuration carries inside quotes: an event-manager
// action, a container's arguments, an alias.
func (s *scanner) nested() {
	for i, w := range s.words {
		if !w.quoted || s.taken[i] || !strings.ContainsAny(w.text, " \t") || expressions[s.at(i-1)] {
			continue
		}
		if s.isProse(i) {
			for _, sp := range scanLine(w.text, lineContext{freeText: true, work: s.ctx.work}) {
				s.out = append(s.out, sp.moved(w.start))
			}
			continue
		}
		if brk := lineBreakRe.FindAllStringIndex(w.text, -1); brk != nil && !s.free {
			// Several commands with their line breaks spelled out.
			lines, starts, from := []string{}, []int{}, 0
			for _, b := range append(brk, []int{len(w.text), len(w.text)}) {
				lines, starts = append(lines, w.text[from:b[0]]), append(starts, from)
				from = b[1]
			}
			track := newContextTracker()
			for k := range lines {
				ctx := track.next(lines, k)
				ctx.typed, ctx.work = true, s.ctx.work
				for _, sp := range scanLine(lines[k], ctx) {
					s.out = append(s.out, sp.moved(starts[k]+w.start))
				}
			}
			continue
		}
		for _, sp := range scanLine(w.text, lineContext{freeText: s.free, typed: !s.free, work: s.ctx.work}) {
			s.out = append(s.out, sp.moved(w.start))
		}
		if prev := s.at(i - 1); !s.free && (prev == "description" || strings.HasPrefix(prev, "comment") || prev == "alias") {
			for _, sp := range scanLine(w.text, lineContext{freeText: true, work: s.ctx.work}) {
				s.out = append(s.out, sp.moved(w.start))
			}
		}
	}
}
