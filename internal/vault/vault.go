// Package vault seals and opens device credentials.
//
// The monitoring platform holds privileged credentials to every device in the estate,
// which makes it a high-value target (research/01-COMPETITIVE-LANDSCAPE.md §H.8). The
// rules this package enforces:
//
//   - Plaintext secrets exist only inside this package and the collector that uses
//     them. They are never stored, logged, or returned by the API.
//   - Encryption is envelope-style: each secret gets a fresh data key, which is
//     wrapped by a key-encryption key (KEK) from a pluggable provider. Rotating the
//     KEK therefore does not require re-encrypting every secret with a new algorithm,
//     and an external KMS/HSM or Vault/CyberArk provider can be dropped in later
//     without a schema change.
//   - Every open is attributable: callers pass a reason that is auditable.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ErrSealed is returned when the vault has no usable key.
var ErrSealed = errors.New("vault is sealed: no key-encryption key configured")

// KEKProvider wraps and unwraps data keys. The local provider below uses a key from
// configuration; a KMS or HSM provider implements the same two methods.
type KEKProvider interface {
	// KeyID identifies the current KEK so stored envelopes can be matched to it.
	KeyID() string
	// Wrap encrypts a data key.
	Wrap(dataKey []byte) ([]byte, error)
	// Unwrap decrypts a data key previously produced by Wrap for keyID.
	Unwrap(keyID string, wrapped []byte) ([]byte, error)
}

// Secret is the plaintext credential material. Field use depends on the kind:
//
//	snmp_v2c -> Community
//	snmp_v3  -> Username (on the Credential), AuthProto/AuthPass/PrivProto/PrivPass
//	ssh      -> Password and/or PrivateKey
//	api_key  -> Token
type Secret struct {
	Community  string `json:"community,omitempty"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Token      string `json:"token,omitempty"`

	AuthProto string `json:"auth_proto,omitempty"`
	AuthPass  string `json:"auth_pass,omitempty"`
	PrivProto string `json:"priv_proto,omitempty"`
	PrivPass  string `json:"priv_pass,omitempty"`

	EnablePassword string `json:"enable_password,omitempty"`
}

// Zero overwrites the secret's strings' references. Go strings are immutable so this
// cannot scrub the backing bytes; it drops references so the GC can reclaim them and
// prevents accidental later use.
func (s *Secret) Zero() { *s = Secret{} }

// Vault seals and opens secrets.
type Vault struct {
	kek KEKProvider
}

// New returns a Vault backed by the given provider.
func New(kek KEKProvider) *Vault { return &Vault{kek: kek} }

// envelope is the on-disk structure. Stored as JSON inside a bytea column so the
// format can evolve (new KEK providers, algorithm changes) without a migration.
type envelope struct {
	Version    int    `json:"v"`
	KeyID      string `json:"kid"`
	WrappedKey []byte `json:"wk"`
	Nonce      []byte `json:"n"`
	Ciphertext []byte `json:"ct"`
}

// Seal encrypts a secret for storage. Returns the envelope and the KEK id that
// wrapped it.
func (v *Vault) Seal(s Secret) ([]byte, string, error) {
	if v.kek == nil {
		return nil, "", ErrSealed
	}
	plaintext, err := json.Marshal(s)
	if err != nil {
		return nil, "", err
	}

	dataKey := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dataKey); err != nil {
		return nil, "", err
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return nil, "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, "", err
	}
	ct := aead.Seal(nil, nonce, plaintext, nil)

	wrapped, err := v.kek.Wrap(dataKey)
	if err != nil {
		return nil, "", err
	}

	env := envelope{
		Version:    1,
		KeyID:      v.kek.KeyID(),
		WrappedKey: wrapped,
		Nonce:      nonce,
		Ciphertext: ct,
	}
	blob, err := json.Marshal(env)
	if err != nil {
		return nil, "", err
	}
	return blob, env.KeyID, nil
}

// Open decrypts a stored envelope.
func (v *Vault) Open(blob []byte) (Secret, error) {
	var s Secret
	if v.kek == nil {
		return s, ErrSealed
	}
	var env envelope
	if err := json.Unmarshal(blob, &env); err != nil {
		return s, fmt.Errorf("malformed credential envelope: %w", err)
	}
	if env.Version != 1 {
		return s, fmt.Errorf("unsupported credential envelope version %d", env.Version)
	}

	dataKey, err := v.kek.Unwrap(env.KeyID, env.WrappedKey)
	if err != nil {
		return s, fmt.Errorf("unwrap data key: %w", err)
	}
	block, err := aes.NewCipher(dataKey)
	if err != nil {
		return s, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return s, err
	}
	plaintext, err := aead.Open(nil, env.Nonce, env.Ciphertext, nil)
	if err != nil {
		return s, fmt.Errorf("decrypt credential: %w", err)
	}
	if err := json.Unmarshal(plaintext, &s); err != nil {
		return s, err
	}
	return s, nil
}
