package devconf

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratapdalai/vantage-nms/internal/drivers"
)

// corpusEntry is a piece of configuration as a platform prints it, taken from that
// vendor's documentation or written to the grammar it documents, and the credentials in
// it. An entry with no secrets is a control: it looks like one with secrets and has none,
// so it must come through untouched. The values are invented.
type corpusEntry struct {
	What    string   `json:"what"`
	Lines   []string `json:"lines"`
	Secrets []string `json:"secrets"`
	Source  string   `json:"source"`

	// Platform is set in review.json, which holds what reviewers found afterwards, for
	// every platform. Typed marks what a person would type and no device would print.
	Platform string `json:"platform"`
	Typed    bool   `json:"typed"`

	// Exact says that nothing but the secrets may be masked. controls.json is made of
	// these: settings that were hidden along with, or instead of, a credential.
	Exact bool `json:"exact"`

	// Accepted are credentials that are still readable, and are known to be. Each needs
	// a form no device prints, and closing it would mask ordinary words on every device.
	Accepted []string `json:"accepted"`
}

func loadCorpus(t *testing.T) map[string][]corpusEntry {
	t.Helper()
	files, err := filepath.Glob("testdata/credentials/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no corpus: %v", err)
	}
	out := map[string][]corpusEntry{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var es []corpusEntry
		if err := json.Unmarshal(raw, &es); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		for _, e := range es {
			if e.Platform == "" {
				e.Platform = strings.TrimSuffix(filepath.Base(f), ".json")
			}
			out[e.Platform] = append(out[e.Platform], e)
		}
	}
	return out
}

func corpusRedactor(t *testing.T, platform string) *Redactor {
	t.Helper()
	reg, err := drivers.Load("")
	if err != nil {
		t.Fatal(err)
	}
	d := reg.Get(platform)
	if d == nil {
		t.Fatalf("no driver for %s", platform)
	}
	return NewRedactor([]byte("verify-key-not-a-real-one"), d.Config.Redact)
}

// as is the redactor an entry's text would meet: what somebody typed is read more
// freely than what a device printed.
func (e corpusEntry) as(r *Redactor) *Redactor {
	c := *r
	c.typed = e.Typed
	return &c
}

func TestEveryDocumentedCredentialIsMasked(t *testing.T) {
	for platform, entries := range loadCorpus(t) {
		t.Run(platform, func(t *testing.T) {
			red := corpusRedactor(t, platform)
			for _, e := range entries {
				out, _ := e.as(red).Redact(e.Lines)
				got := strings.Join(out, "\n")
				if e.Exact {
					want := strings.Join(e.Lines, "\n")
					for _, s := range e.Secrets {
						want = strings.ReplaceAll(want, s, "[*]")
					}
					if seen := secretSpanRe.ReplaceAllString(got, "[*]"); seen != want {
						t.Errorf("%s: a setting was altered:\n%s\n  became\n%s", e.What, want, seen)
					}
				} else if len(e.Secrets)+len(e.Accepted) == 0 {
					if want := strings.Join(e.Lines, "\n"); got != want && !strings.Contains(strings.ToLower(want), "certificate c") &&
						!strings.Contains(want, "BEGIN CERTIFICATE") {
						t.Errorf("%s: a line with no credential in it was altered:\n%s\n  became\n%s", e.What, want, got)
					}
					continue
				}
				for _, s := range e.Accepted {
					if !strings.Contains(got, s) {
						t.Errorf("%s: %q is masked now; move it to the secrets", e.What, s)
					}
				}
				for _, s := range e.Secrets {
					if strings.Contains(got, s) {
						t.Errorf("%s: %q is still readable:\n%s", e.What, s, got)
					}
				}
			}
		})
	}
}
