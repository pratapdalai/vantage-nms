package model

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Device configuration backup.
//
// Three decisions shape everything in this file, and each of them is a decision the
// incumbents got wrong in a way their users complain about:
//
//  1. A configuration is credential material. A running config carries the enable
//     secret, every local user's password hash, SNMP communities, RADIUS and TACACS
//     keys, IPsec pre-shared keys and sometimes a private key in full. Backing up an
//     estate therefore concentrates every credential in it into one table. So the body
//     is sealed with the same envelope encryption as device credentials, and what the
//     product shows by default is a REDACTED rendering in which each secret is replaced
//     by a keyed fingerprint. Reading the real bytes is a separate, audited act.
//
//  2. A diff is worthless if it is noisy. Cisco writes "! Last configuration change at
//     09:14:33 UTC Sat Dec 27 2026 by admin" and "ntp clock-period 36029411" into the
//     running config, so a product that diffs raw text reports a change on every
//     device on every cycle, and within a week nobody reads the page. Volatile lines
//     are therefore stripped before anything is compared -- but the STORED artifact is
//     the raw config, because a backup you normalised is not a backup you can restore.
//
//  3. "Changed" has to mean changed. The content hash is taken over the normalised,
//     redacted text -- which is to say, over exactly the text a diff is computed from.
//     That makes "the hash differs" and "the diff is non-empty" the same statement. The
//     alternative, hashing the raw bytes, produces versions whose diff is empty, and a
//     change list with empty diffs in it teaches an operator to stop opening them.
//
// A fourth, smaller one: a secret that is masked to a constant is a secret whose
// rotation is invisible. The fingerprint is keyed per tenant, so two equal secrets
// render identically and a rotated key renders differently, without the value itself
// ever reaching the page.

// ConfigKind distinguishes the two configurations a device holds.
type ConfigKind string

const (
	// ConfigRunning is what the device is doing now.
	ConfigRunning ConfigKind = "running"
	// ConfigStartup is what it will do after a reload. The difference between the two
	// is unsaved work, which is a finding in its own right.
	ConfigStartup ConfigKind = "startup"
)

// Valid reports whether k is a kind this build stores.
func (k ConfigKind) Valid() bool { return k == ConfigRunning || k == ConfigStartup }

// SecretClass names what sort of secret a redacted span held. It is shown in place of
// the value, because "a community string changed here" is useful and the string itself
// is not.
type SecretClass string

const (
	SecretPassword  SecretClass = "password"
	SecretHash      SecretClass = "hash"
	SecretCommunity SecretClass = "community"
	SecretKey       SecretClass = "key"
	SecretPSK       SecretClass = "psk"
	SecretCert      SecretClass = "cert"
	SecretToken     SecretClass = "token"
)

// RedactRev is the revision of the masking rules built into this product.
//
// Raise it whenever a change to those rules would mask something they did not mask
// before. Every rendering already stored is then withheld until it has been made again
// from its sealed original, on every screen, without anybody having to ask. Forgetting to
// raise it is the mistake with no symptom, so a test pins the rules to the number.
const RedactRev = 1

// secretClassHelp is what the UI shows beside a masked span.
var secretClassHelp = map[SecretClass]string{
	SecretPassword:  "A password in clear text or a reversible vendor encoding.",
	SecretHash:      "A password hash. Weak on older platforms, so it is treated as a secret.",
	SecretCommunity: "An SNMP community string, which is a password on a protocol with no other authentication.",
	SecretKey:       "A shared key for RADIUS, TACACS+ or a routing protocol.",
	SecretPSK:       "An IPsec or wireless pre-shared key.",
	SecretCert:      "A private key or certificate body.",
	SecretToken:     "An API token or similar bearer credential.",
}

// Describe explains a class in one sentence.
func (c SecretClass) Describe() string {
	if s, ok := secretClassHelp[c]; ok {
		return s
	}
	return "A credential."
}

// AllSecretClasses lists the classes in a stable order, for the UI's legend.
func AllSecretClasses() []SecretClass {
	return []SecretClass{
		SecretPassword, SecretHash, SecretCommunity,
		SecretKey, SecretPSK, SecretCert, SecretToken,
	}
}

// Valid reports whether c is a class this build recognises. Compliance policies let an
// operator narrow a credential check to particular classes, so an unrecognised one has
// to be refused at save time rather than silently matching nothing.
func (c SecretClass) Valid() bool {
	for _, k := range AllSecretClasses() {
		if c == k {
			return true
		}
	}
	return false
}

// SecretToken renders a masked secret. The fingerprint is a keyed MAC of the value
// truncated to six hex characters: enough that a rotation is visible as a different
// token, not enough to confirm a guess, and keyed so that the common strings -- which
// on a real estate means "public" and "private" -- cannot be recognised by anyone who
// reads the redacted copy.
//
// Six characters admit collisions at around 4,000 distinct secrets by the birthday
// bound. That is acceptable here: the consequence of a collision is a diff that fails
// to show a change in one secret, not a disclosure, and the invariant that matters --
// equal secrets render equally -- is unaffected.
func SecretTokenFor(class SecretClass, fingerprint string) string {
	if class == "" {
		class = SecretPassword
	}
	if fingerprint == "" {
		fingerprint = "unknown"
	}
	return fmt.Sprintf("[secret:%s:%s]", class, fingerprint)
}

// secretTokenRe recognises the product's own masking in text, which is how the API
// proves to itself that a redacted body carries no unmasked secret.
//
// The capture groups were added when compliance checks needed to read the class and
// fingerprint back out rather than only count the spans. One regular expression and not
// two: a second pattern for "the same thing, with groups" is how the two drift until
// one of them stops recognising a token the other masks.
var secretTokenRe = regexp.MustCompile(`\[secret:([a-z]+):([0-9a-f]{6})\]`)

// CountSecretTokens reports how many masked spans a redacted body holds.
func CountSecretTokens(s string) int { return len(secretTokenRe.FindAllString(s, -1)) }

// SecretTokenRef is one masked span, parsed back out of redacted text.
type SecretTokenRef struct {
	Class       SecretClass
	Fingerprint string
}

// SecretTokensIn lists the masked spans on a line.
//
// This is what lets a compliance rule ask "is this credential one of the defaults"
// without the configuration ever being decrypted: the candidate is fingerprinted under
// the same tenant key and the two tokens are compared. See devconf.evaluateSecretRule.
func SecretTokensIn(s string) []SecretTokenRef {
	ms := secretTokenRe.FindAllStringSubmatch(s, -1)
	if len(ms) == 0 {
		return nil
	}
	out := make([]SecretTokenRef, 0, len(ms))
	for _, m := range ms {
		out = append(out, SecretTokenRef{Class: SecretClass(m[1]), Fingerprint: m[2]})
	}
	return out
}

// ConfigVersion is one stored configuration. The body is not here: it is read
// separately, because almost every screen needs the metadata and almost none needs the
// bytes, and because the two have different authorisation.
type ConfigVersion struct {
	ID        int64      `json:"id"`
	TenantID  int64      `json:"tenant_id"`
	DeviceID  int64      `json:"device_id"`
	Kind      ConfigKind `json:"kind"`
	VersionNo int        `json:"version_no"`

	// ContentHash is sha256 of the normalised, redacted text. See the file comment:
	// this is deliberately not a hash of the raw bytes.
	ContentHash string `json:"content_hash"`

	Lines  int `json:"lines"`
	Bytes  int `json:"bytes"`
	Blanks int `json:"-"`

	// SecretCount is how many spans were masked. A sudden drop to zero on a platform
	// that had secrets is a sign the redaction patterns stopped matching, which is the
	// one failure in this subsystem that is silent and serious.
	SecretCount int `json:"secret_count"`

	CapturedAt time.Time `json:"captured_at"`

	// Attribution, when an event claimed the change. Empty when nothing did: an
	// unattributed change is reported as unattributed, never as "system".
	ChangedBy     string `json:"changed_by,omitempty"`
	ChangedFrom   string `json:"changed_from,omitempty"`
	ChangeEventID *int64 `json:"change_event_id,omitempty"`

	// LinesAdded and LinesRemoved are relative to the previous version of the same
	// kind, computed once at capture so the change list does not have to diff every
	// pair of versions to be drawn.
	LinesAdded   int `json:"lines_added"`
	LinesRemoved int `json:"lines_removed"`

	// Device fields, joined for list views.
	Hostname string `json:"hostname,omitempty"`
	Platform string `json:"platform,omitempty"`
}

// Attributed reports whether anything claimed this change.
func (v ConfigVersion) Attributed() bool { return v.ChangedBy != "" }

// Summary is the one-line description of what changed.
func (v ConfigVersion) Summary() string {
	switch {
	case v.VersionNo == 1:
		return fmt.Sprintf("first backup, %d lines", v.Lines)
	case v.LinesAdded > 0 && v.LinesRemoved > 0:
		return fmt.Sprintf("%d added, %d removed", v.LinesAdded, v.LinesRemoved)
	case v.LinesAdded > 0:
		return fmt.Sprintf("%d added", v.LinesAdded)
	case v.LinesRemoved > 0:
		return fmt.Sprintf("%d removed", v.LinesRemoved)
	default:
		// Reachable when the only change is within lines that were rewritten in place
		// and the counts cancel; the diff still shows it.
		return "changed in place"
	}
}

// BackupOutcome is what happened on one attempt.
type BackupOutcome string

const (
	// BackupStored means a new version was written: something changed.
	BackupStored BackupOutcome = "stored"
	// BackupUnchanged means the device answered and matched the version already held.
	// This is the common case and it is recorded, because "we checked and it is the
	// same" and "we never checked" must not look alike on the page.
	BackupUnchanged BackupOutcome = "unchanged"
	// BackupFailed means the device was tried and did not yield a usable config.
	BackupFailed BackupOutcome = "failed"
	// BackupSkipped means it was never tried -- no SSH credential, not monitored, a
	// platform with no configuration commands. Distinct from failure on purpose: an
	// estate where 200 devices have no credential is a setup problem, and reporting it
	// as 200 failures hides that behind noise.
	BackupSkipped BackupOutcome = "skipped"
)

// Valid reports whether o is an outcome this build records.
func (o BackupOutcome) Valid() bool {
	switch o {
	case BackupStored, BackupUnchanged, BackupFailed, BackupSkipped:
		return true
	}
	return false
}

// BackupRun records one attempt against one device.
type BackupRun struct {
	ID       int64 `json:"id"`
	TenantID int64 `json:"tenant_id"`
	DeviceID int64 `json:"device_id"`

	StartedAt  time.Time     `json:"started_at"`
	FinishedAt time.Time     `json:"finished_at"`
	DurationMS int           `json:"duration_ms"`
	Outcome    BackupOutcome `json:"outcome"`

	// Trigger says why this ran: schedule, change (an event asked for it), manual.
	Trigger string `json:"trigger"`

	// Error is operator-facing and must never carry the credential or the config. The
	// transport is responsible for that; see devconf.SafeError.
	Error string `json:"error,omitempty"`

	RunningVersionID *int64 `json:"running_version_id,omitempty"`
	StartupVersionID *int64 `json:"startup_version_id,omitempty"`

	// Unsaved reports running != startup at the moment of capture, on platforms that
	// have both. Nil where the platform has no separate startup config, which is not
	// the same as "saved" and must not be rendered as it.
	Unsaved *bool `json:"unsaved,omitempty"`

	Hostname string `json:"hostname,omitempty"`
}

// Triggers for a backup.
const (
	TriggerSchedule = "schedule"
	TriggerChange   = "change"
	TriggerManual   = "manual"
)

// ValidTrigger reports whether t is a trigger this build records.
func ValidTrigger(t string) bool {
	return t == TriggerSchedule || t == TriggerChange || t == TriggerManual
}

// ConfigState is the per-device standing position: what we hold, when we last looked,
// and whether the device has unsaved work.
type ConfigState struct {
	DeviceID int64  `json:"device_id"`
	Hostname string `json:"hostname"`
	Platform string `json:"platform"`

	Enabled bool `json:"enabled"`

	LastCheckedAt  *time.Time `json:"last_checked_at,omitempty"`
	LastChangedAt  *time.Time `json:"last_changed_at,omitempty"`
	LastOutcome    string     `json:"last_outcome,omitempty"`
	LastError      string     `json:"last_error,omitempty"`
	ConsecFailures int        `json:"consec_failures"`

	RunningVersions int `json:"running_versions"`
	StartupVersions int `json:"startup_versions"`

	Unsaved *bool `json:"unsaved,omitempty"`

	// NextDueAt is when the scheduler will look again.
	NextDueAt *time.Time `json:"next_due_at,omitempty"`
}

// Health is a word for the device's backup position, for the estate list.
func (s ConfigState) Health() string {
	switch {
	case !s.Enabled:
		return "off"
	case s.LastCheckedAt == nil:
		return "never"
	case s.ConsecFailures >= 3:
		return "failing"
	case s.LastOutcome == string(BackupFailed):
		return "failed"
	case s.LastOutcome == string(BackupSkipped):
		return "skipped"
	case s.RunningVersions == 0:
		return "empty"
	default:
		return "ok"
	}
}

// DiffOp is one edit in a diff.
type DiffOp string

const (
	DiffEqual  DiffOp = "="
	DiffAdd    DiffOp = "+"
	DiffRemove DiffOp = "-"
)

// DiffLine is one line of a rendered diff.
type DiffLine struct {
	Op DiffOp `json:"op"`
	// OldNo and NewNo are 1-based line numbers, 0 where the line is absent from that
	// side. An operator reading a diff of a 9,000-line config needs the number: "line
	// 4,312" is how they find it on the device.
	OldNo int    `json:"old_no"`
	NewNo int    `json:"new_no"`
	Text  string `json:"text"`
	// Secret marks a line whose change is, or includes, a masked span. The UI labels
	// these, because "a line changed and we will not show you the change" is confusing
	// unless it says why.
	Secret bool `json:"secret,omitempty"`
}

// DiffHunk is a run of changes with its context.
type DiffHunk struct {
	OldStart int        `json:"old_start"`
	OldCount int        `json:"old_count"`
	NewStart int        `json:"new_start"`
	NewCount int        `json:"new_count"`
	Lines    []DiffLine `json:"lines"`
	// Section is the configuration block the hunk sits in -- "interface
	// GigabitEthernet1/0/3", "router bgp 65001". Indentation-based, so it works on any
	// platform that indents sub-commands, which is all of them except Junos, where the
	// braces do the same job.
	Section string `json:"section,omitempty"`
}

// ConfigDiff is the whole comparison.
type ConfigDiff struct {
	FromVersion int `json:"from_version"`
	ToVersion   int `json:"to_version"`

	FromID int64 `json:"from_id"`
	ToID   int64 `json:"to_id"`

	FromCapturedAt time.Time `json:"from_captured_at"`
	ToCapturedAt   time.Time `json:"to_captured_at"`

	Added   int `json:"added"`
	Removed int `json:"removed"`

	Hunks []DiffHunk `json:"hunks"`

	// Truncated is set when the diff was larger than the cap. A replaced config
	// produces tens of thousands of edits, and sending them all is how a change page
	// becomes a way to exhaust the browser.
	Truncated bool `json:"truncated,omitempty"`

	// SecretsChanged counts masked spans that differ. This is the number that answers
	// "did a credential rotate", which is otherwise unanswerable from a redacted diff.
	SecretsChanged int `json:"secrets_changed"`

	// Identical is true when there is nothing to show. Returned rather than an error,
	// because comparing a version with itself is a reasonable thing for a UI to do.
	Identical bool `json:"identical"`
}

// Caps. A configuration larger than MaxConfigBytes is refused rather than truncated:
// storing half a config as a version produces a diff claiming thousands of lines were
// removed, which is worse than having no backup, because it is a lie an operator may
// act on.
const (
	MaxConfigBytes  = 16 << 20
	MaxConfigLines  = 400_000
	MaxDiffHunks    = 400
	MaxDiffLines    = 20_000
	DiffContext     = 3
	MaxBackupErrLen = 500
)

// SectionOf returns the enclosing configuration block for a line index, by walking
// backwards to the nearest unindented line. Junos-style braces are handled by treating
// a line ending in "{" the same way.
func SectionOf(lines []string, idx int) string {
	if idx < 0 || idx >= len(lines) {
		return ""
	}
	if !isIndented(lines[idx]) {
		// The line is itself a section header; name the block it opens.
		return strings.TrimSpace(trimBrace(lines[idx]))
	}
	for i := idx - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		if !isIndented(lines[i]) {
			return strings.TrimSpace(trimBrace(lines[i]))
		}
	}
	return ""
}

func isIndented(s string) bool {
	return s != "" && (s[0] == ' ' || s[0] == '\t')
}

func trimBrace(s string) string {
	return strings.TrimRight(strings.TrimRight(s, " \t"), "{")
}

// SecretFingerprint is the keyed MAC this product uses wherever a secret has to be
// referred to without being disclosed: six hex characters of HMAC-SHA256 under a
// per-tenant key.
//
// Keyed rather than hashed, because the strings a real estate actually uses --
// "public", "private", "cisco" -- are recoverable from an unkeyed hash with a
// three-line script and a wordlist, and most of the communities on a real network are
// in that wordlist.
//
// Truncated to six characters because of what it is for. It is not an integrity check;
// it exists so that the same secret renders identically in two places and a DIFFERENT
// one renders differently, which is what makes a rotation visible. Six hex characters
// is enough for a person comparing two renderings by eye and short enough to read.
//
// It lives on the model rather than inside the redactor because two subsystems now need
// the identical answer: a configuration's masked secrets, and a notification channel's
// sealed target. Two implementations of "the fingerprint of a secret" would drift, and
// the symptom would be the same credential fingerprinting two different ways in two
// screens -- which reads as a rotation that did not happen.
func SecretFingerprint(key []byte, secret string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(secret))
	return hex.EncodeToString(mac.Sum(nil))[:6]
}
