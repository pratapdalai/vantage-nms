package devconf

import (
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Every fixture here is a line a real platform emits. A redaction test written against
// invented syntax proves the regex works on the regex author's idea of a config, which
// is the mistake that leaks credentials.

func newTestRedactor() *Redactor { return NewRedactor([]byte("verify-key-not-a-real-one"), nil) }

func TestEverySecretInAnIOSConfigIsMasked(t *testing.T) {
	lines := []string{
		"enable secret 5 $1$mERr$9cTjUIEqNGurQiFU.ZeCi1",
		"enable password 7 0822455D0A16",
		"username admin privilege 15 secret 9 $9$aBcDeFgHiJkLmN",
		"username ops password 7 110A1016141D",
		"snmp-server community public RO",
		"snmp-server community s3cr3tRW RW 99",
		"snmp-server host 10.1.1.1 version 2c trapcomm",
		"tacacs-server key 7 02050D480809",
		"crypto isakmp key MyPreSharedKey address 10.0.0.1",
		" ip ospf message-digest-key 1 md5 7 104D000A0618",
		" ip ospf authentication-key 7 00071A150754",
		"  key-string 7 00071A150754",
		" ppp chap password 7 02050D480809",
	}
	secrets := []string{
		"$1$mERr$9cTjUIEqNGurQiFU.ZeCi1", "0822455D0A16", "$9$aBcDeFgHiJkLmN",
		"110A1016141D", "public", "s3cr3tRW", "trapcomm", "02050D480809",
		"MyPreSharedKey", "104D000A0618", "00071A150754",
	}

	out, n := newTestRedactor().Redact(lines)
	joined := strings.Join(out, "\n")

	if n < len(lines) {
		t.Errorf("masked %d spans across %d lines carrying secrets", n, len(lines))
	}
	for _, s := range secrets {
		if strings.Contains(joined, s) {
			t.Errorf("secret %q survived redaction:\n%s", s, joined)
		}
	}
}

func TestTheStructureOfALineSurvivesRedaction(t *testing.T) {
	// The point of masking the capture group rather than the line: a privilege level
	// changing from 1 to 15 is the change worth seeing, and it sits on the same line as
	// the hash.
	out, _ := newTestRedactor().Redact([]string{
		"username admin privilege 15 secret 9 $9$aBcDeFgHiJkLmN",
	})
	got := out[0]
	if !strings.HasPrefix(got, "username admin privilege 15 secret 9 ") {
		t.Errorf("the line lost its structure: %q", got)
	}
	if !strings.Contains(got, "[secret:password:") {
		t.Errorf("no masked span in %q", got)
	}
}

func TestAnUnchangedSecretRendersIdenticallyAndARotatedOneDoesNot(t *testing.T) {
	// This is the property the whole redaction scheme exists for. Masking to a constant
	// would satisfy "no secret is shown" and make a key rotation invisible, which is
	// one of the few configuration changes an operator must not miss.
	r := newTestRedactor()
	a, _ := r.Redact([]string{"tacacs-server key 7 02050D480809"})
	b, _ := r.Redact([]string{"tacacs-server key 7 02050D480809"})
	c, _ := r.Redact([]string{"tacacs-server key 7 FFFFFFFFFFFF"})

	if a[0] != b[0] {
		t.Errorf("the same secret rendered two ways:\n%s\n%s", a[0], b[0])
	}
	if a[0] == c[0] {
		t.Errorf("a rotated secret rendered identically, so the rotation is invisible: %s", a[0])
	}
}

func TestTheFingerprintIsKeyed(t *testing.T) {
	// An unkeyed hash of "public" is recognisable to anyone who reads a redacted copy
	// and can run sha256 on a wordlist, which on a real estate is most of the
	// communities in it.
	one := NewRedactor([]byte("key-one"), nil)
	two := NewRedactor([]byte("key-two"), nil)
	a, _ := one.Redact([]string{"snmp-server community public RO"})
	b, _ := two.Redact([]string{"snmp-server community public RO"})
	if a[0] == b[0] {
		t.Errorf("two installs fingerprinted the same community identically: %s", a[0])
	}
}

func TestPasswordEncryptionIsNotMistakenForAPassword(t *testing.T) {
	// "password encryption aes" is a security control. Masking the word "encryption"
	// would hide whether it is switched on, behind something that looks like
	// protection -- which is worse than not masking, because it is misleading.
	out, n := newTestRedactor().Redact([]string{
		"password encryption aes",
		"service password-encryption",
	})
	if n != 0 {
		t.Errorf("masked %d spans in two lines that carry no secret: %v", n, out)
	}
	if out[0] != "password encryption aes" || out[1] != "service password-encryption" {
		t.Errorf("a control line was altered: %v", out)
	}
}

func TestAKeyChainKeepsItsStructure(t *testing.T) {
	// "key chain OSPF-KEYS" and a bare "key 1" put a non-secret where a value would be.
	// Masking them would hide which keys are configured while protecting nothing.
	out, _ := newTestRedactor().Redact([]string{
		"key chain OSPF-KEYS",
		" key 1",
		"  key-string 7 00071A150754",
	})
	if out[0] != "key chain OSPF-KEYS" {
		t.Errorf("the key chain name was masked: %q", out[0])
	}
	if out[1] != " key 1" {
		t.Errorf("the key id was masked: %q", out[1])
	}
	if strings.Contains(out[2], "00071A150754") {
		t.Errorf("the key string was not masked: %q", out[2])
	}
}

func TestFortiOSEncodingIsRecognised(t *testing.T) {
	// The reason ENC is in the type list: without it the capture group takes the word
	// "ENC" and the product reports a masked secret while printing the real one beside
	// it -- the worst of the three possible outcomes.
	out, _ := newTestRedactor().Redact([]string{
		`        set passwd ENC SH2aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789`,
	})
	if strings.Contains(out[0], "SH2aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789") {
		t.Errorf("a FortiOS encoded password survived: %q", out[0])
	}
	if strings.Contains(out[0], "[secret:password:") && strings.Contains(out[0], "ENC") {
		// ENC should still be visible as the encoding marker; only the value goes.
		return
	}
	t.Errorf("expected the encoding marker to remain and the value to go: %q", out[0])
}

func TestAPrivateKeyBlockIsMaskedWholeAndStillAnnounced(t *testing.T) {
	lines := []string{
		"crypto pki certificate chain TP-self-signed",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEAwJxK3mXvQ9r8nF2pL5tZ7hYbN4cV6dR1sT0uW8eG3jH9kM2nP",
		"Qr5sT7uV9wX1yZ3aB5cD7eF9gH1iJ3kL5mN7oP9qR1sT3uV5wX7yZ9aB1cD3eF5gH",
		"-----END RSA PRIVATE KEY-----",
		"!",
	}
	out, n := newTestRedactor().Redact(lines)
	joined := strings.Join(out, "\n")

	if n != 1 {
		t.Errorf("a key block should be one masked span, got %d", n)
	}
	if strings.Contains(joined, "MIIEowIBAAKCAQEA") {
		t.Errorf("key material survived:\n%s", joined)
	}
	if !strings.Contains(joined, "-----BEGIN RSA PRIVATE KEY-----") {
		t.Errorf("the block was removed entirely; a reader needs to know a key is configured:\n%s", joined)
	}
	if !strings.Contains(joined, "[secret:cert:") {
		t.Errorf("no cert token in:\n%s", joined)
	}
}

func TestMaskingIsNotAppliedToItsOwnOutput(t *testing.T) {
	// Several rules can match the same line. A second pass over an already-masked span
	// would produce [secret:key:[secret:password:...]] and, worse, would fingerprint a
	// fingerprint -- making the rotation signal meaningless.
	out, _ := newTestRedactor().Redact([]string{
		"radius-server host 10.0.0.1 key 7 02050D480809",
	})
	if strings.Count(out[0], "[secret:") != 1 {
		t.Errorf("expected exactly one masked span, got %q", out[0])
	}
}

func TestTwoSecretsOnOneLineAreBothMasked(t *testing.T) {
	// NX-OS puts the auth key and the privacy key on the same line. Masking only the
	// first is the kind of bug that looks like it works.
	out, n := newTestRedactor().Redact([]string{
		"snmp-server user svc network-admin auth md5 0x1a2b3c4d priv aes-128 0x9f8e7d6c localizedkey",
	})
	if n != 2 {
		t.Errorf("expected two masked spans, got %d: %q", n, out[0])
	}
	for _, s := range []string{"0x1a2b3c4d", "0x9f8e7d6c"} {
		if strings.Contains(out[0], s) {
			t.Errorf("%s survived: %q", s, out[0])
		}
	}
}

func TestV3TrapDestinationsKeepTheirUsername(t *testing.T) {
	// Under v3 the token after the address is a username, not a credential. Masking it
	// hides which account is in use and protects nothing.
	out, _ := newTestRedactor().Redact([]string{
		"snmp-server host 10.1.1.1 version 3 priv monitoring-user",
	})
	if !strings.Contains(out[0], "monitoring-user") {
		t.Errorf("a v3 username was masked as if it were a community: %q", out[0])
	}
}

func TestTheProductCanRecogniseItsOwnMasking(t *testing.T) {
	out, n := newTestRedactor().Redact([]string{
		"enable secret 5 $1$abc$defghijklmnop",
		"hostname core-sw-1",
	})
	if got := model.CountSecretTokens(strings.Join(out, "\n")); got != n {
		t.Errorf("counted %d tokens but reported %d masked spans", got, n)
	}
	if LineHasSecret(out[1]) {
		t.Errorf("a line with no secret was marked as holding one: %q", out[1])
	}
}

func TestEveryBaselineRuleHasItsCaptureGroup(t *testing.T) {
	// A line rule whose group does not exist masks the whole line, which looks like
	// redaction working and is in fact redaction destroying the configuration. The
	// driver loader refuses this in YAML; the baseline has to be checked too.
	for i, r := range compiledBaseline {
		if r.end != nil {
			continue
		}
		if r.re.NumSubexp() < r.group {
			t.Errorf("baseline rule %d (%s) has no group %d", i, r.re.String(), r.group)
		}
	}
	if BaselineRuleCount() < 15 {
		t.Errorf("the baseline has shrunk to %d rules", BaselineRuleCount())
	}
}

func TestEverySecretClassExplainsItself(t *testing.T) {
	for _, c := range model.AllSecretClasses() {
		if model.SecretTokenFor(c, "abc123") == "" || c.Describe() == "" {
			t.Errorf("class %q is not described", c)
		}
	}
}

func TestCallerTextIsMaskedUnderAKeyOfItsOwn(t *testing.T) {
	tenant := []byte("verify-key-not-a-real-one")
	line := []string{"snmp-server community Heron-Basalt-12 RO"}
	device, _ := NewRedactor(tenant, nil).Redact(line)
	job1, _ := NewRedactor(CallerTextKey(tenant, "push-job:1"), nil).Redact(line)
	again, _ := NewRedactor(CallerTextKey(tenant, "push-job:1"), nil).Redact(line)
	job2, _ := NewRedactor(CallerTextKey(tenant, "push-job:2"), nil).Redact(line)

	if job1[0] == device[0] {
		t.Error("a guess in a push body carries the same token as the device's own credential")
	}
	if job1[0] != again[0] {
		t.Error("one job masks the same value two ways, so its devices cannot be compared")
	}
	if job1[0] == job2[0] {
		t.Error("two jobs share a key, so one can be used to guess at the other")
	}
}
