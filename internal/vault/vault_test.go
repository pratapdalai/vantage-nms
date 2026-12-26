package vault

import "testing"

func TestSealOpenRoundTrip(t *testing.T) {
	kek, err := NewLocalKEK("0000000000000000000000000000000000000000000000000000000000000001")
	if err != nil {
		t.Fatalf("new kek: %v", err)
	}
	v := New(kek)

	in := Secret{Community: "s3cr3t-community", AuthPass: "authpw", PrivPass: "privpw"}
	blob, keyID, err := v.Seal(in)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if keyID != kek.KeyID() {
		t.Fatalf("key id mismatch: %q vs %q", keyID, kek.KeyID())
	}

	// The plaintext must not survive anywhere in the stored envelope.
	if containsBytes(blob, []byte("s3cr3t-community")) {
		t.Fatal("plaintext community found in sealed envelope")
	}

	out, err := v.Open(blob)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if out.Community != in.Community || out.AuthPass != in.AuthPass || out.PrivPass != in.PrivPass {
		t.Fatalf("round trip mismatch: %+v", out)
	}
}

func TestOpenWithWrongKeyFails(t *testing.T) {
	a, _ := NewLocalKEK("0000000000000000000000000000000000000000000000000000000000000001")
	b, _ := NewLocalKEK("0000000000000000000000000000000000000000000000000000000000000002")

	blob, _, err := New(a).Seal(Secret{Community: "public"})
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := New(b).Open(blob); err == nil {
		t.Fatal("expected open with a different key to fail")
	}
}

func TestSealedVaultRejects(t *testing.T) {
	if _, _, err := New(nil).Seal(Secret{}); err != ErrSealed {
		t.Fatalf("expected ErrSealed, got %v", err)
	}
}

func containsBytes(haystack, needle []byte) bool {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(haystack); i++ {
		match := true
		for j := range needle {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
