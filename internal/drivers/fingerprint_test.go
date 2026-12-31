package drivers

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFingerprint(t *testing.T) {
	with := func(body string) string {
		t.Helper()
		dir := ""
		if body != "" {
			dir = t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "acme.yaml"), []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		r, err := Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		f, err := r.Fingerprint()
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	const acme = "key: acme\nvendor: Acme\nmatch:\n  sysdescr_patterns: ['Acme']\nconfig:\n  running: show run\n  redact:\n    - {pattern: 'secret (\\S+)', group: 1, class: password}\n"
	plain, one := with(""), with(acme)
	if plain != with("") || one != with(acme) {
		t.Error("the same drivers do not have the same fingerprint")
	}
	if plain == one {
		t.Error("a further driver makes no difference")
	}
	if one != with("# Bought in March.\nvendor: Acme\n"+acme[:len("key: acme\n")]+acme[len("key: acme\nvendor: Acme\n"):]) {
		t.Error("a comment and the order of keys make a difference")
	}
	if one == with(acme+"  startup: show start\n") {
		t.Error("another command makes no difference")
	}
}
