package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// LocalKEK wraps data keys with a key held in the server's configuration.
//
// This is the default so the product runs with no external dependency, including
// air-gapped. Production deployments should point at a KMS/HSM provider instead; the
// stored KeyID records which one sealed each secret so both can coexist during
// migration.
type LocalKEK struct {
	id  string
	key []byte
}

// NewLocalKEK builds a provider from a 32-byte key supplied as hex or base64.
func NewLocalKEK(material string) (*LocalKEK, error) {
	material = strings.TrimSpace(material)
	if material == "" {
		return nil, errors.New("empty key material")
	}
	var key []byte
	if b, err := hex.DecodeString(material); err == nil && len(b) == 32 {
		key = b
	} else if b, err := base64.StdEncoding.DecodeString(material); err == nil && len(b) == 32 {
		key = b
	} else {
		return nil, fmt.Errorf("key must be 32 bytes encoded as hex or base64 (got %d chars)", len(material))
	}

	// The id is a non-reversible fingerprint of the key, so logs and database rows
	// can reference which key sealed a secret without revealing anything about it.
	sum := sha256.Sum256(key)
	return &LocalKEK{id: "local:" + hex.EncodeToString(sum[:4]), key: key}, nil
}

// LoadOrCreateLocalKEK reads the key from path, generating one if absent.
func LoadOrCreateLocalKEK(path string) (*LocalKEK, bool, error) {
	if b, err := os.ReadFile(path); err == nil {
		k, err := NewLocalKEK(string(b))
		return k, false, err
	} else if !os.IsNotExist(err) {
		return nil, false, err
	}

	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, false, err
	}
	encoded := hex.EncodeToString(raw)
	// 0600: the key file must not be world-readable. On Windows this is advisory;
	// deployments there should rely on NTFS ACLs or a KMS provider.
	if err := os.WriteFile(path, []byte(encoded), 0o600); err != nil {
		return nil, false, fmt.Errorf("write key file: %w", err)
	}
	k, err := NewLocalKEK(encoded)
	return k, true, err
}

// KeyID returns the key fingerprint.
func (l *LocalKEK) KeyID() string { return l.id }

// Wrap encrypts a data key with the local KEK.
func (l *LocalKEK) Wrap(dataKey []byte) ([]byte, error) {
	block, err := aes.NewCipher(l.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return append(nonce, aead.Seal(nil, nonce, dataKey, nil)...), nil
}

// Unwrap decrypts a wrapped data key.
func (l *LocalKEK) Unwrap(keyID string, wrapped []byte) ([]byte, error) {
	if keyID != l.id {
		return nil, fmt.Errorf("credential was sealed with key %q but this server holds %q; "+
			"configure the original key to read it", keyID, l.id)
	}
	block, err := aes.NewCipher(l.key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(wrapped) < aead.NonceSize() {
		return nil, errors.New("wrapped key too short")
	}
	nonce, ct := wrapped[:aead.NonceSize()], wrapped[aead.NonceSize():]
	return aead.Open(nil, nonce, ct, nil)
}
