package devconf

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/model"
)

// Errors a capture can fail with. These are distinguished because they mean different
// things to an operator: a refusal is a permissions problem on the device, a short
// read is usually a pager or a timeout, and an oversized config is a platform this
// build is not willing to store.
var (
	// ErrRefused means the device answered with an error rather than a configuration.
	// Storing that answer as a version would produce a diff claiming the entire
	// configuration had been deleted, which is a far worse outcome than no backup.
	ErrRefused = errors.New("the device refused the command")
	// ErrTooShort means the answer was not long enough to be a configuration.
	ErrTooShort = errors.New("the answer was too short to be a configuration")
	// ErrTooLarge means the answer exceeded the cap.
	ErrTooLarge = errors.New("the configuration is larger than this build will store")
)

// refusalMarkers are what a device says instead of a configuration. Every one of these
// is a line a CLI emits on an error, and every one of them would otherwise be stored.
var refusalMarkers = []*regexp.Regexp{
	regexp.MustCompile(`(?i)% invalid input`),
	regexp.MustCompile(`(?i)% incomplete command`),
	regexp.MustCompile(`(?i)% ambiguous command`),
	regexp.MustCompile(`(?i)% authorization failed`),
	regexp.MustCompile(`(?i)% permission denied`),
	regexp.MustCompile(`(?i)command authorization failed`),
	regexp.MustCompile(`(?i)^\s*\^\s*$`),
	regexp.MustCompile(`(?i)error: (?:unknown|syntax error)`),
	regexp.MustCompile(`(?i)^Command fail`),
	regexp.MustCompile(`(?i)permission denied`),
	regexp.MustCompile(`(?i)% no such`),
}

// MinConfigLines is the floor below which an answer is not treated as a configuration.
// Even a factory-default device returns more than this.
const MinConfigLines = 5

// ansiRe strips terminal control sequences. A device with colour enabled, or one that
// redraws its prompt, embeds these in the stream and they would otherwise appear in
// the stored configuration and in every diff.
var ansiRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)

// pagerRe removes the remains of a pager prompt. "terminal length 0" is sent first and
// usually prevents these, but a device that ignores it -- or one reached through a
// terminal server that adds its own -- leaves them mid-config.
//
// The horizontal whitespace either side is absorbed with the prompt. A device erases
// "--More--" by printing backspaces and spaces over it, so what is left in a raw
// capture is the prompt wrapped in padding; removing the prompt alone leaves that
// padding glued to the front of the next configuration line, which changes the line and
// therefore shows up as a change on every capture.
//
// A pager prompt is always emitted after a newline, never partway through a
// configuration line, which is what makes it safe to take the leading spaces: there is
// no real indentation in that position to lose.
var pagerRe = regexp.MustCompile(`(?i)[ \t]*(?:--+\s*more\s*--+|<--- More --->)[ \t]*`)

// backspaceRe removes an erase sequence: runs of backspaces, possibly with the spaces
// the device prints over the prompt between them.
//
// It must END on a backspace, which is what the repeated group enforces. An earlier
// version consumed trailing whitespace too, and since the erase sequence is emitted
// immediately before the next configuration line, that took the next line's
// indentation with it -- turning " switchport mode access" into "switchport mode
// access" and making every paged device look like it had changed.
var backspaceRe = regexp.MustCompile("[ \\t]*\x08+(?:[ \\t]*\x08+)*")

// Prepared is one captured configuration in both of the forms the product needs.
type Prepared struct {
	// Raw is what the device sent, with transport artefacts removed and line endings
	// normalised, and nothing else taken away. This is what gets sealed and stored,
	// because a backup you normalised is not a backup you can restore.
	Raw string

	// Lines is the comparable form: volatile lines dropped, secrets masked. Every
	// comparison, hash and diff in this subsystem is over this and only this.
	Lines []string

	// Text is Lines joined, which is what the API serves as the readable config.
	Text string

	// Hash is sha256 of Text. Hashing the comparable form rather than the raw bytes is
	// what makes "the hash changed" and "the diff is non-empty" the same statement --
	// see the comment at the top of model/devconf.go.
	Hash string

	Secrets  int
	Volatile int
	Blanks   int

	// found is what was masked. Held only so that the re-masker can tell whether the
	// copy stored before it had any of it in plain text.
	found []Secret
}

// Prepare turns a captured configuration into both forms.
func Prepare(raw string, d *drivers.Driver, r *Redactor) (Prepared, error) {
	var p Prepared

	if len(raw) > model.MaxConfigBytes {
		return p, fmt.Errorf("%w: %d bytes", ErrTooLarge, len(raw))
	}

	clean := cleanTransport(raw)
	lines := strings.Split(clean, "\n")
	if len(lines) > model.MaxConfigLines {
		return p, fmt.Errorf("%w: %d lines", ErrTooLarge, len(lines))
	}

	// The refusal check runs on the cleaned text before anything is stripped. A device
	// that answered "% Invalid input detected" has not given us a configuration, and
	// the one thing this subsystem must never do is store that as one.
	if err := checkRefusal(lines); err != nil {
		return p, err
	}

	// Volatile first, then redaction. Either order masks the same secrets; this one
	// does less work, and it means a redaction can never change a line so that a
	// volatile pattern stops matching it.
	kept := make([]string, 0, len(lines))
	volatile := 0
	blanks := 0
	for _, ln := range lines {
		if d != nil && d.IsVolatile(ln) {
			volatile++
			continue
		}
		if strings.TrimSpace(ln) == "" {
			blanks++
		}
		kept = append(kept, ln)
	}

	if countSubstantive(kept) < MinConfigLines {
		return p, fmt.Errorf("%w: %d usable lines", ErrTooShort, countSubstantive(kept))
	}

	if r != nil {
		kept, p.found = r.RedactSecrets(kept)
		p.Secrets = countSecrets(p.found)
	}

	p.Raw = clean
	p.Lines = kept
	p.Text = strings.Join(kept, "\n")
	p.Volatile = volatile
	p.Blanks = blanks
	p.Hash = hashText(p.Text)
	return p, nil
}

func hashText(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// cleanTransport removes what the session added rather than what the device
// configured: carriage returns, terminal escapes, pager remnants and trailing
// whitespace. Trailing whitespace matters more than it sounds: several platforms pad
// lines to a column, inconsistently between software versions, and a diff that reports
// 4,000 changed lines after an upgrade because the padding changed is a diff nobody
// will trust again.
func cleanTransport(s string) string {
	s = strings.TrimPrefix(s, "\ufeff")
	if strings.ContainsRune(s, '\x1b') {
		s = ansiRe.ReplaceAllString(s, "")
	}
	s = pagerRe.ReplaceAllString(s, "")
	if strings.ContainsRune(s, '\b') {
		s = backspaceRe.ReplaceAllString(s, "")
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")

	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = strings.TrimRight(lines[i], " \t")
	}
	// Leading and trailing blank lines are transport, not configuration.
	for len(lines) > 0 && strings.TrimSpace(lines[0]) == "" {
		lines = lines[1:]
	}
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	return strings.Join(lines, "\n")
}

func checkRefusal(lines []string) error {
	// Only the first and last few lines are examined. A configuration can legitimately
	// contain any of these strings in a banner, an ACL remark or a description, and
	// scanning the whole body would make a device undiffable because somebody wrote
	// "permission denied" in a login banner.
	probe := make([]string, 0, 12)
	probe = append(probe, head(lines, 6)...)
	probe = append(probe, tail(lines, 6)...)
	for _, ln := range probe {
		for _, re := range refusalMarkers {
			if re.MatchString(ln) {
				return fmt.Errorf("%w: %s", ErrRefused, strings.TrimSpace(ln))
			}
		}
	}
	return nil
}

func head(s []string, n int) []string {
	if len(s) < n {
		return s
	}
	return s[:n]
}

func tail(s []string, n int) []string {
	if len(s) < n {
		return s
	}
	return s[len(s)-n:]
}

// countSubstantive counts lines that are neither blank nor a bare comment marker, so
// that a platform which pads its output with a hundred "!" lines cannot pass the
// length floor on those alone.
func countSubstantive(lines []string) int {
	n := 0
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || t == "!" || t == "#" {
			continue
		}
		n++
	}
	return n
}

// SafeError renders an error for storage and display.
//
// Everything in this subsystem touches a credential, so the rule is that no error
// string leaves it without passing through here: an SSH library that includes the
// password it tried in a handshake error, or a device that echoes a command with a
// secret in it, would otherwise write that into a database column the whole read-only
// audience can see.
func SafeError(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, s := range secrets {
		if len(s) >= 3 {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	if len(msg) > model.MaxBackupErrLen {
		msg = msg[:model.MaxBackupErrLen] + "…"
	}
	return msg
}
