package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"

	"github.com/pratapdalai/vantage-nms/internal/model"
)

// SaveCredential stores a credential. secretEnc must already be sealed by the vault;
// this layer never sees plaintext.
func (s *Store) SaveCredential(ctx context.Context, c model.Credential, secretEnc []byte, keyID string) (model.Credential, error) {
	if c.ID > 0 {
		row := s.pool.QueryRow(ctx, `
			UPDATE credentials SET name=$3, kind=$4, username=$5,
				secret_enc = CASE WHEN $6::bytea IS NULL OR length($6::bytea) = 0
				                  THEN secret_enc ELSE $6::bytea END,
				key_id=$7, updated_at=now()
			WHERE tenant_id=$1 AND id=$2
			RETURNING id, tenant_id, name, kind, username, created_at, updated_at, last_used_at`,
			c.TenantID, c.ID, c.Name, string(c.Kind), c.Username, secretEnc, keyID)
		var out model.Credential
		err := row.Scan(&out.ID, &out.TenantID, &out.Name, &out.Kind, &out.Username,
			&out.CreatedAt, &out.UpdatedAt, &out.LastUsedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return out, ErrNotFound
		}
		return out, err
	}

	row := s.pool.QueryRow(ctx, `
		INSERT INTO credentials (tenant_id, name, kind, username, secret_enc, key_id)
		VALUES ($1,$2,$3,$4,$5,$6)
		RETURNING id, tenant_id, name, kind, username, created_at, updated_at, last_used_at`,
		c.TenantID, c.Name, string(c.Kind), c.Username, secretEnc, keyID)
	var out model.Credential
	err := row.Scan(&out.ID, &out.TenantID, &out.Name, &out.Kind, &out.Username,
		&out.CreatedAt, &out.UpdatedAt, &out.LastUsedAt)
	return out, err
}

// ListCredentials returns credential metadata only — never secret material.
func (s *Store) ListCredentials(ctx context.Context, tenantID int64) ([]model.Credential, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, tenant_id, name, kind, username, created_at, updated_at, last_used_at
		FROM credentials WHERE tenant_id=$1 ORDER BY name`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.Credential
	for rows.Next() {
		var c model.Credential
		if err := rows.Scan(&c.ID, &c.TenantID, &c.Name, &c.Kind, &c.Username,
			&c.CreatedAt, &c.UpdatedAt, &c.LastUsedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SealedCredential is the encrypted envelope as stored.
type SealedCredential struct {
	ID        int64
	TenantID  int64
	Name      string
	Kind      model.CredentialKind
	Username  string
	SecretEnc []byte
	KeyID     string
}

// GetSealedCredential returns the encrypted envelope for the vault to open. Callers
// outside the vault package must not use this.
func (s *Store) GetSealedCredential(ctx context.Context, tenantID, id int64) (SealedCredential, error) {
	var sc SealedCredential
	err := s.pool.QueryRow(ctx, `
		SELECT id, tenant_id, name, kind, username, secret_enc, key_id
		FROM credentials WHERE tenant_id=$1 AND id=$2`, tenantID, id).
		Scan(&sc.ID, &sc.TenantID, &sc.Name, &sc.Kind, &sc.Username, &sc.SecretEnc, &sc.KeyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return sc, ErrNotFound
	}
	return sc, err
}

// ListSealedCredentials returns every envelope for a tenant, used by discovery when
// it must try several credentials against an unknown device.
func (s *Store) ListSealedCredentials(ctx context.Context, tenantID int64, ids []int64) ([]SealedCredential, error) {
	q := `SELECT id, tenant_id, name, kind, username, secret_enc, key_id
	      FROM credentials WHERE tenant_id=$1`
	args := []any{tenantID}
	if len(ids) > 0 {
		q += ` AND id = ANY($2)`
		args = append(args, ids)
	}
	q += ` ORDER BY id`

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []SealedCredential
	for rows.Next() {
		var sc SealedCredential
		if err := rows.Scan(&sc.ID, &sc.TenantID, &sc.Name, &sc.Kind,
			&sc.Username, &sc.SecretEnc, &sc.KeyID); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// DeleteCredential removes a credential.
func (s *Store) DeleteCredential(ctx context.Context, tenantID, id int64) error {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM credentials WHERE tenant_id=$1 AND id=$2`, tenantID, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
