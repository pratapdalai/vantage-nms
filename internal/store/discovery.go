package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// DiscoveryState is the lifecycle of a discovery job.
type DiscoveryState string

const (
	DiscoveryPending DiscoveryState = "pending"
	DiscoveryRunning DiscoveryState = "running"
	DiscoveryDone    DiscoveryState = "completed"
	DiscoveryFailed  DiscoveryState = "failed"
	DiscoveryCancel  DiscoveryState = "cancelled"
)

// DiscoveryProgress is reported live to the UI while a job runs.
type DiscoveryProgress struct {
	Phase          string `json:"phase"`
	TargetsTotal   int    `json:"targets_total"`
	TargetsProbed  int    `json:"targets_probed"`
	Responded      int    `json:"responded"`
	Identified     int    `json:"identified"`
	DevicesCreated int    `json:"devices_created"`
	DevicesUpdated int    `json:"devices_updated"`
	InterfacesSeen int    `json:"interfaces_seen"`
	NeighborsSeen  int    `json:"neighbors_seen"`
	LinksResolved  int    `json:"links_resolved"`
	CurrentDepth   int    `json:"current_depth"`
	Message        string `json:"message,omitempty"`
}

// DiscoveryJob is a discovery run.
type DiscoveryJob struct {
	ID            int64             `json:"id"`
	TenantID      int64             `json:"tenant_id"`
	Name          string            `json:"name"`
	Seeds         []string          `json:"seeds"`
	CredentialIDs []int64           `json:"credential_ids"`
	SiteID        *int64            `json:"site_id,omitempty"`
	MaxDepth      int               `json:"max_depth"`
	State         DiscoveryState    `json:"state"`
	Progress      DiscoveryProgress `json:"progress"`
	Error         string            `json:"error,omitempty"`
	CreatedBy     string            `json:"created_by,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	StartedAt     *time.Time        `json:"started_at,omitempty"`
	FinishedAt    *time.Time        `json:"finished_at,omitempty"`

	// ClaimedBy is the server that is working on it, or did.
	ClaimedBy string `json:"-"`
}

const jobCols = `id, tenant_id, name, seeds, credential_ids, site_id, max_depth,
	state, progress, error, created_by, created_at, started_at, finished_at`

func scanJob(row pgx.Row) (DiscoveryJob, error) {
	var j DiscoveryJob
	var prog []byte
	err := row.Scan(&j.ID, &j.TenantID, &j.Name, &j.Seeds, &j.CredentialIDs,
		&j.SiteID, &j.MaxDepth, &j.State, &prog, &j.Error, &j.CreatedBy,
		&j.CreatedAt, &j.StartedAt, &j.FinishedAt)
	if err != nil {
		return j, err
	}
	if len(prog) > 0 {
		_ = json.Unmarshal(prog, &j.Progress)
	}
	return j, nil
}

// CreateDiscoveryJob queues a discovery run.
func (s *Store) CreateDiscoveryJob(ctx context.Context, j DiscoveryJob) (DiscoveryJob, error) {
	if j.MaxDepth < 0 {
		j.MaxDepth = 0
	}
	if j.Seeds == nil {
		j.Seeds = []string{}
	}
	if j.CredentialIDs == nil {
		j.CredentialIDs = []int64{}
	}
	prog, _ := json.Marshal(j.Progress)
	row := s.pool.QueryRow(ctx, `
		INSERT INTO discovery_jobs (tenant_id, name, seeds, credential_ids, site_id,
			max_depth, state, progress, created_by)
		VALUES ($1,$2,$3,$4,$5,$6,'pending',$7,$8)
		RETURNING `+jobCols,
		j.TenantID, j.Name, j.Seeds, j.CredentialIDs, j.SiteID, j.MaxDepth,
		prog, j.CreatedBy)
	return scanJob(row)
}

// ReleaseOwnDiscovery gives up a job that this worker has claimed and is not working on: it
// could not record how it ended.
func (s *Store) ReleaseOwnDiscovery(ctx context.Context, worker string) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE discovery_jobs SET
			state = CASE WHEN claims >= $2 THEN 'failed' ELSE 'pending' END,
			finished_at = CASE WHEN claims >= $2 THEN now() END,
			error = CASE WHEN claims >= $2 THEN 'The outcome of this discovery could not be recorded.' ELSE '' END
		 WHERE state = 'running' AND claimed_by = $1`, worker, maxDiscoveryClaims)
	return err
}

// ClaimNextDiscoveryJob atomically takes the oldest pending job.
//
// SKIP LOCKED means several server replicas can run this concurrently without ever
// handing the same job to two workers.
func (s *Store) ClaimNextDiscoveryJob(ctx context.Context, worker string) (DiscoveryJob, error) {
	row := s.pool.QueryRow(ctx, `
		UPDATE discovery_jobs SET state='running', started_at=now(), claimed_by=$1, claims=claims+1
		WHERE id = (
			SELECT id FROM discovery_jobs WHERE state='pending'
			ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1
		)
		RETURNING `+jobCols, worker)
	j, err := scanJob(row)
	j.ClaimedBy = worker
	if errors.Is(err, pgx.ErrNoRows) {
		return j, ErrNotFound
	}
	return j, err
}

// UpdateDiscoveryProgress publishes live progress. A server the job has been taken from has
// nothing to say about it any more.
func (s *Store) UpdateDiscoveryProgress(ctx context.Context, j DiscoveryJob, p DiscoveryProgress) error {
	prog, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx,
		`UPDATE discovery_jobs SET progress=$2 WHERE id=$1 AND state='running' AND claimed_by=$3`, j.ID, prog, j.ClaimedBy)
	return err
}

// FinishDiscoveryJob records terminal state.
func (s *Store) FinishDiscoveryJob(ctx context.Context, j DiscoveryJob, state DiscoveryState, p DiscoveryProgress, errMsg string) error {
	prog, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
		UPDATE discovery_jobs SET state=$2, progress=$3, error=$4, finished_at=now()
		WHERE id=$1 AND state='running' AND claimed_by=$5`, j.ID, string(state), prog, errMsg, j.ClaimedBy)
	return err
}

// GetDiscoveryJob fetches one job.
func (s *Store) GetDiscoveryJob(ctx context.Context, tenantID, id int64) (DiscoveryJob, error) {
	row := s.pool.QueryRow(ctx,
		`SELECT `+jobCols+` FROM discovery_jobs WHERE tenant_id=$1 AND id=$2`, tenantID, id)
	j, err := scanJob(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return j, ErrNotFound
	}
	return j, err
}

// ListDiscoveryJobs returns recent jobs.
func (s *Store) ListDiscoveryJobs(ctx context.Context, tenantID int64, limit int) ([]DiscoveryJob, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+jobCols+` FROM discovery_jobs WHERE tenant_id=$1
		 ORDER BY created_at DESC LIMIT $2`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []DiscoveryJob
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}
