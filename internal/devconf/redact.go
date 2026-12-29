// Package devconf retrieves, normalises, compares and stores device configurations.
//
// The subsystem answers the question that follows a configuration-change notification.
// The product can already tell an operator that somebody wrote the configuration at
// 09:14 and, from the syslog tag, who; this package tells them what was written.
//
// What it deliberately does NOT do is write a configuration back to a device. Restore
// is a separate decision with a separate blast radius -- the failure mode is pushing a
// stale config to a live core at 3am -- and it needs a confirmation path, a dry run and
// an audit trail of its own rather than a button next to "download".
package devconf

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"regexp"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// rule is one redaction. A line rule masks a capture group within a line; a block rule
// masks everything from an opening line to a closing one.
type rule struct {
	re    *regexp.Regexp
	end   *regexp.Regexp
	group int
	class model.SecretClass
}

// baseline is the cross-vendor redaction set.
//
// It lives in Go, not in a driver YAML, for one reason: a driver file is editable by
// an operator, and an edit that stops a password being masked has no symptom. The only
// evidence would be a credential sitting in a stored configuration, found by whoever
// reads it next. Drivers may ADD patterns -- a platform with a vendor-specific
// encoding needs to -- but nothing a driver does can take one away.
//
// Each pattern masks only its capture group, never the whole line. That is what keeps
// a diff useful: "username admin privilege 15 secret 9 [secret:hash:4f1ac8]" still
// shows a privilege level changing from 1 to 15, which is the change that matters, and
// still shows the hash changing without showing the hash.
var baseline = []struct {
	pattern  string
	blockEnd string
	group    int
	class    model.SecretClass
}{
	// --- SNMP ---------------------------------------------------------------
	// A community string is a password on a protocol that has no other
	// authentication, so it is a secret even though vendors print it in the clear.
	{pattern: `(?i)^\s*snmp-server\s+community\s+(\S+)`, class: model.SecretCommunity},
	// A trap destination carries the community it will use. Only the v1/v2c form is
	// masked: under v3 the token in this position is a username, and masking a
	// username hides which account is in use while protecting nothing.
	{pattern: `(?i)^\s*snmp-server\s+host\s+\S+(?:\s+vrf\s+\S+)?(?:\s+informs?|\s+traps?)?\s+version\s+(?:1|2c)\s+(\S+)`, class: model.SecretCommunity},
	{pattern: `(?i)\bauth\s+(?:md5|sha|sha-?\d+)\s+(\S+)`, class: model.SecretKey},
	{pattern: `(?i)\bpriv\s+(?:des|3des|aes(?:-?\d+)?)\s+(\S+)`, class: model.SecretKey},

	// --- Passwords and hashes -------------------------------------------------
	// The optional type token covers every encoding a vendor announces before the
	// value: IOS type numbers, Arista's sha512, FortiOS's ENC. Leaving ENC out of this
	// list is not a cosmetic bug -- the group would capture the word "ENC" and the
	// product would report a masked secret while printing the real one beside it.
	{pattern: `(?i)\b(?:secret|password|passwd)\s+(?:(?:\d+|ENC|sha512|sha256|sha1|md5)\s+)?(\S+)`, class: model.SecretPassword},
	{pattern: `(?i)\bencrypted-password\s+"?([^"\s]+)"?`, class: model.SecretHash},
	{pattern: `(?i)\bauthentication-password\s+(?:\d+\s+)?(\S+)`, class: model.SecretPassword},

	// --- Shared keys ----------------------------------------------------------
	// A bare "key" is not masked: "key chain OSPF" and "key 1" inside a key chain both
	// put a non-secret in that position, and masking them would hide which keys exist
	// while protecting nothing. An explicit encoding type, or one of the named
	// commands below, is what marks the value as material.
	{pattern: `(?i)\bkey-string\s+(?:\d+\s+)?(\S+)`, class: model.SecretKey},
	// (?:^|\s) rather than \b: a word boundary also holds after a hyphen, so \bkey
	// matched the tail of "message-digest-key 1 md5 7 <secret>" and masked the word
	// "md5", leaving the secret in place beside a token that said it had been masked.
	{pattern: `(?i)(?:^|\s)key\s+\d\s+(\S+)`, class: model.SecretKey},
	{pattern: `(?i)^\s*(?:tacacs|radius)(?:-server)?\b.*\bkey\s+(?:\d+\s+)?(\S+)`, class: model.SecretKey},
	{pattern: `(?i)\bauthentication-key\s+(?:\d+\s+)?(\S+)`, class: model.SecretKey},
	{pattern: `(?i)\bmessage-digest-key\s+\d+\s+md5\s+(?:\d+\s+)?(\S+)`, class: model.SecretKey},

	// --- Pre-shared keys ------------------------------------------------------
	{pattern: `(?i)\bpre-shared-key\s+(?:address\s+\S+\s+|hostname\s+\S+\s+)?(?:(?:ascii-text|hexadecimal|\d+)\s+)?"?([^"\s]+)"?`, class: model.SecretPSK},
	{pattern: `(?i)\bisakmp\s+key\s+(?:\d+\s+)?(\S+)`, class: model.SecretPSK},
	{pattern: `(?i)\bwpa-psk\s+(?:ascii|hex)\s+(?:\d+\s+)?(\S+)`, class: model.SecretPSK},

	// --- Tokens ---------------------------------------------------------------
	{pattern: `(?i)\b(?:api-key|apikey|token|bearer)\s+(?:\d+\s+)?(\S+)`, class: model.SecretToken},

	// --- Blocks ---------------------------------------------------------------
	// A private key is several hundred lines of base64 and no line rule can see it.
	{
		pattern:  `-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`,
		blockEnd: `-----END (?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`,
		class:    model.SecretCert,
	},
	{
		pattern:  `-----BEGIN CERTIFICATE-----`,
		blockEnd: `-----END CERTIFICATE-----`,
		class:    model.SecretCert,
	},
	// IOS stores certificates and keys as a hex blob terminated by "quit". The
	// certificate itself is public, but it is also several hundred lines of noise that
	// would dominate every diff, and it sits beside the private key in the same block
	// structure.
	{
		pattern:  `(?i)^\s*certificate\s+(?:self-signed|ca)?\s*[0-9A-Fa-f]*\s*$`,
		blockEnd: `(?i)^\s*quit\s*$`,
		class:    model.SecretCert,
	},
}

// keywordFollowers are tokens that appear where a value would, but are configuration
// keywords rather than material.
//
// Go's regexp is RE2 and has no negative lookahead, so this exclusion cannot live in
// the pattern. It matters most for "password encryption aes", where masking the word
// "encryption" would hide whether password encryption is switched on at all -- a
// security control -- behind something that looks like protection.
//
// The exclusion can only ever unmask a token from this list. Someone whose password is
// literally "aes" would have it printed; that is accepted, because it is a password
// that is already disclosed by being guessable, and the alternative is hiding real
// controls on every device in the estate.
var keywordFollowers = map[string]bool{
	"encryption": true, "policy": true, "logging": true, "strength": true,
	"complexity": true, "lifetime": true, "expiry": true, "reuse": true,
	"history": true, "min-length": true, "max-length": true, "prompt": true,
	"required": true, "aes": true, "none": true, "hidden": true, "server": true,
	"timeout": true, "level": true, "recovery": true, "encryption-type": true,
	"authentication": true, "retry": true, "lockout": true, "aging": true,
	// Algorithm names sit where a value would on several platforms. Masking one hides
	// which algorithm is in use -- "md5" versus "sha512" is a finding -- and protects
	// nothing, since the name is not the material.
	"md5": true, "sha": true, "sha1": true, "sha256": true, "sha512": true,
	"hmac-sha1-96": true, "ascii": true, "hex": true, "ascii-text": true,
	"hexadecimal": true, "cleartext": true, "encrypted": true, "localizedkey": true,
}

var compiledBaseline []rule

func init() {
	for _, b := range baseline {
		r := rule{
			re:    regexp.MustCompile(b.pattern),
			group: b.group,
			class: b.class,
		}
		if r.group == 0 {
			r.group = 1
		}
		if b.blockEnd != "" {
			r.end = regexp.MustCompile(b.blockEnd)
			// A block rule masks the whole block, so it has no capture group.
			r.group = 0
		}
		compiledBaseline = append(compiledBaseline, r)
	}
}

// BaselineRuleCount is how many redaction patterns no driver can remove. The API
// publishes it so an operator can see that the floor exists.
func BaselineRuleCount() int { return len(compiledBaseline) }

// Redactor masks secrets. It is cheap to construct and safe for concurrent use.
type Redactor struct {
	key   []byte
	rules []rule
}

// NewRedactor builds a redactor for one platform. key is the tenant's fingerprint key;
// extra are the driver's own patterns, appended after the baseline.
func NewRedactor(key []byte, extra []drivers.RedactSpec) *Redactor {
	rs := make([]rule, 0, len(compiledBaseline)+len(extra))
	rs = append(rs, compiledBaseline...)
	for i := range extra {
		e := &extra[i]
		if e.Compiled() == nil {
			continue
		}
		r := rule{re: e.Compiled(), end: e.CompiledEnd(), group: e.Group, class: model.SecretClass(e.Class)}
		if r.group == 0 {
			r.group = 1
		}
		if r.end != nil {
			r.group = 0
		}
		if r.class == "" {
			r.class = model.SecretPassword
		}
		rs = append(rs, r)
	}
	return &Redactor{key: key, rules: rs}
}

// CallerTextKey is the key for masking text that somebody SUPPLIED -- a push template, a
// snippet, the plan made from one -- as opposed to text read off a device.
//
// It must not be the tenant's own redaction key. A token is only opaque while nobody can
// choose the input: mask a caller's text under the key the configurations are masked
// under, show them the result, and one template of two thousand lines reading
// "snmp-server community <guess>" is two thousand guesses at every device in the estate
// at once, answered by comparing tokens on two screens. The keyed fingerprint exists
// precisely so that a dictionary does not work against it.
//
// Derived and not random, so that the same value reads the same on every device in one
// job. scope keeps two callers' texts apart, for the same reason: a template somebody
// else wrote holds secrets too.
func CallerTextKey(tenantKey []byte, scope string) []byte {
	mac := hmac.New(sha256.New, tenantKey)
	mac.Write([]byte("vantage/caller-text/v1\x00" + scope))
	return mac.Sum(nil)
}

// NewOneTimeRedactor masks under a key that is made here and kept nowhere. Equal secrets
// in one body still read as equal; nothing about the tokens means anything outside it.
func NewOneTimeRedactor(extra []drivers.RedactSpec) (*Redactor, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	return NewRedactor(key, extra), nil
}

// fingerprint is a keyed MAC of the secret, truncated. The implementation moved to
// model.SecretFingerprint when notification channels needed the identical answer for a
// sealed webhook URL; it is still called from here so this file reads as it did when it
// owned it, and so that a secret cannot fingerprint two ways in two screens.
func (r *Redactor) fingerprint(secret string) string {
	return model.SecretFingerprint(r.key, secret)
}

// token renders the replacement for one secret.
func (r *Redactor) token(class model.SecretClass, secret string) string {
	return model.SecretTokenFor(class, r.fingerprint(secret))
}

// Redact masks every secret in lines, returning the redacted copy and how many spans
// were masked. The input is not modified.
func (r *Redactor) Redact(lines []string) ([]string, int) {
	out := make([]string, 0, len(lines))
	count := 0

	for i := 0; i < len(lines); i++ {
		line := lines[i]

		// Block rules first: a private key's base64 body would otherwise be examined
		// by every line rule, which is both wasteful and a chance to mangle it.
		if blockRule, ok := r.matchBlock(line); ok {
			end := i
			for end+1 < len(lines) && !blockRule.end.MatchString(lines[end+1]) {
				end++
			}
			if end+1 < len(lines) {
				end++ // include the terminator
			}
			body := strings.Join(lines[i:end+1], "\n")
			// Keep the opening line so the diff still shows that a key exists and what
			// kind, then one token for the body. A reader needs to know a private key
			// is configured; they do not need its bytes.
			out = append(out, line, "  "+r.token(blockRule.class, body))
			if end > i {
				out = append(out, lines[end])
			}
			count++
			i = end
			continue
		}

		redacted, n := r.redactLine(line)
		out = append(out, redacted)
		count += n
	}
	return out, count
}

func (r *Redactor) matchBlock(line string) (rule, bool) {
	for _, rl := range r.rules {
		if rl.end != nil && rl.re.MatchString(line) {
			return rl, true
		}
	}
	return rule{}, false
}

// redactLine masks every secret in one line. Several rules can hit the same line -- an
// NX-OS snmp-server user line carries both an auth key and a priv key -- so every rule
// is applied, and each works on the output of the last.
func (r *Redactor) redactLine(line string) (string, int) {
	count := 0
	for _, rl := range r.rules {
		if rl.end != nil {
			continue
		}
		for {
			loc := rl.re.FindStringSubmatchIndex(line)
			if loc == nil {
				break
			}
			gi := 2 * rl.group
			if gi+1 >= len(loc) || loc[gi] < 0 {
				break
			}
			secret := line[loc[gi]:loc[gi+1]]
			if secret == "" || keywordFollowers[strings.ToLower(secret)] {
				break
			}
			// Already masked: a second rule matching the same span must not mask the
			// token and produce [secret:x:[secret:y:...]].
			if strings.HasPrefix(secret, "[secret:") {
				break
			}
			line = line[:loc[gi]] + r.token(rl.class, secret) + line[loc[gi+1]:]
			count++
		}
	}
	return line, count
}

// LineHasSecret reports whether a rendered line carries a masked span, which is how the
// diff marks the lines whose change it is declining to show.
func LineHasSecret(s string) bool { return strings.Contains(s, "[secret:") }
