package cluster

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"maps"

	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/vault"
)

// Secrets is what has to be the same on every server.
type Secrets struct {
	Vault   *vault.Vault
	KeyID   string
	Session string
}

const (
	secretKey     = "key"     // sealed so that a key can be recognised by opening it
	secretSession = "session" // what sessions are signed with
)

// Unlock finds the key-encryption key and the secret sessions are signed with.
//
// The key lives in a file, and in a database it is only known by its fingerprint. A server
// that has another key than the one in use is refused: it would start, look healthy, and
// report every device as unreachable because it cannot read their credentials. One without a
// key file does not make itself a new one, unless there is nothing yet that a key is needed
// for. With newKey it does both, and what was sealed before is lost to it.
//
// The secret for sessions is kept in the database, sealed with the key, so that the key file
// is the only thing to copy to another server.
func Unlock(ctx context.Context, st *store.Store, keyFile, session string, newKey bool, log *slog.Logger) (Secrets, error) {
	var out Secrets
	legacy := keyFile + ".session"
	// Two servers started together on an empty database must not each settle on a key.
	err := st.WithSetupLock(ctx, func() error {
		used, err := keyInUse(ctx, st, keyFile, log)
		if err != nil {
			return err
		}
		path, _ := filepath.Abs(keyFile)
		if _, err := os.Stat(keyFile); os.IsNotExist(err) && used != "" && !newKey {
			return fmt.Errorf("there is no key file at %s, and what is stored in this database is sealed with a key (%s). "+
				"Copy the file from another server or from a backup. If it is lost, start once with VANTAGE_NEW_KEY=true: "+
				"every stored credential then has to be entered again", path, used)
		}
		kek, created, err := vault.LoadOrCreateLocalKEK(keyFile)
		if err != nil {
			return fmt.Errorf("credential key: %w", err)
		}
		if created {
			log.Warn("generated a new credential encryption key", "path", path,
				"action_required", "back this file up, and copy it to every other server; without it every stored credential is unreadable")
		}
		out.Vault, out.KeyID = vault.New(kek), kek.KeyID()

		if used != "" && used != out.KeyID {
			if !newKey {
				return fmt.Errorf("the key file at %s is not the one this database is used with (it is %s, and %s is needed). "+
					"Copy the right one from another server or from a backup. If that is lost, start once with VANTAGE_NEW_KEY=true: "+
					"every stored credential then has to be entered again", path, out.KeyID, used)
			}
			log.Warn("starting with another credential key than the one in use so far",
				"was", used, "now", out.KeyID, "consequence", "every credential stored before has to be entered again")
			// Before anything is given up: a key that was replaced and nobody knows when is what
			// the audit log is for.
			if err := auditNewKey(ctx, st, used, out.KeyID); err != nil {
				return fmt.Errorf("record the new credential key in the audit log: %w", err)
			}
			if err := st.ForgetClusterSecrets(ctx); err != nil {
				return err
			}
			// What the file has was in use before the key was lost, and whoever took the key may
			// have taken it as well.
			legacy = ""
		}
		// Secrets in configurations are compared by a key of their own. Sealed with one that is
		// lost, nothing with secrets in it could be stored any more. That is also so where the key
		// was lost before keys were recorded: the one here is then the one in use, and this is not.
		if foreign, err := st.ForeignRedactionKeys(ctx, out.KeyID); err != nil {
			return err
		} else if foreign > 0 && newKey {
			if err := st.ReplaceRedactionKeys(ctx, out.Vault); err != nil {
				return err
			}
			log.Warn("secrets in configurations are masked with a new key",
				"consequence", "each of them looks changed once in the next backup")
		} else if foreign > 0 {
			log.Error("configurations cannot be backed up and channels cannot be changed: the key that secrets are masked with was sealed with another credential key",
				"action_required", store.LostKeyRemedy)
		}

		if _, _, err := st.ClusterSecret(ctx, secretKey); errors.Is(err, store.ErrNotFound) {
			if err := put(ctx, st, out.Vault, secretKey, out.KeyID); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}

		out.Session, err = sessionSecret(ctx, st, out.Vault, legacy, session, log)
		return err
	})
	return out, err
}

func auditNewKey(ctx context.Context, st *store.Store, was, now string) error {
	tenant, err := st.DefaultTenantID(ctx)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	return st.Audit(ctx, store.AuditEntry{
		TenantID: tenant, Actor: "system", Action: model.AuditNewKey, ObjectKind: "credential",
		Detail: map[string]any{
			"host": host, "previous_key": was, "key": now,
			"consequence": "every credential stored before has to be entered again, and everybody has to sign in again",
		},
	})
}

// keyInUse is the fingerprint of the key that this database is used with, or empty.
func keyInUse(ctx context.Context, st *store.Store, keyFile string, log *slog.Logger) (string, error) {
	_, id, err := st.ClusterSecret(ctx, secretKey)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	// From before keys were recorded.
	by, err := st.SealedUnder(ctx)
	if err != nil {
		return "", err
	}
	// The key that is here is the right one if anything was sealed with it. There may be more
	// that was sealed with one that has long been lost, and that nobody has missed.
	if _, err := os.Stat(keyFile); err == nil {
		kek, _, err := vault.LoadOrCreateLocalKEK(keyFile)
		if err != nil {
			return "", fmt.Errorf("credential key: %w", err)
		}
		if id := kek.KeyID(); by[id] > 0 {
			if len(by) > 1 {
				log.Warn("some of what is stored was sealed with another credential key and cannot be read",
					"key", id, "sealed_by_key", by)
			}
			return id, nil
		}
	}
	// None is here that anything was sealed with. Most of it decides.
	ids := slices.Sorted(maps.Keys(by))
	best := ""
	for _, id := range ids {
		if best == "" || by[id] > by[best] {
			best = id
		}
	}
	return best, nil
}

func sessionSecret(ctx context.Context, st *store.Store, vlt *vault.Vault, file, configured string, log *slog.Logger) (string, error) {
	if configured != "" {
		return configured, nil
	}
	sealed, _, err := st.ClusterSecret(ctx, secretSession)
	if err == nil {
		s, err := vlt.Open(sealed)
		if err != nil {
			return "", fmt.Errorf("open the stored session secret: %w", err)
		}
		return s.Token, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	// Where it was kept before, so that an upgrade signs nobody out.
	secret := ""
	if file != "" {
		if b, err := os.ReadFile(file); err == nil {
			secret = strings.TrimSpace(string(b))
		}
	}
	if len(secret) < 32 {
		if secret, err = auth.GenerateSecret(); err != nil {
			return "", fmt.Errorf("generate session secret: %w", err)
		}
	} else {
		log.Warn("the session signing secret is now in the database, where every server finds it", "from", file,
			"action_required", "delete the file once this installation will not go back to the older version: whoever reads it can sign in as anybody")
	}
	return secret, put(ctx, st, vlt, secretSession, secret)
}

func put(ctx context.Context, st *store.Store, vlt *vault.Vault, name, value string) error {
	sealed, id, err := vlt.Seal(vault.Secret{Token: value})
	if err != nil {
		return err
	}
	return st.SetClusterSecret(ctx, name, sealed, id)
}
