// Package store is the only package that talks to PostgreSQL. Every other subsystem
// reaches inventory, topology, metrics and alerts through the repositories here, which
// is how the "one inventory" rule is enforced in practice.
package store

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store owns the connection pool and exposes repository methods.
type Store struct {
	pool *pgxpool.Pool
	log  *slog.Logger

	// beat is for the heartbeat, which must not have to wait for a connection.
	beat *pgxpool.Pool
	// conns are the connections of pool. See DropConnections.
	conns *connections

	// timescale records whether the TimescaleDB extension is active. Nothing may
	// depend on it being true; it only unlocks compression and continuous aggregates.
	timescale bool

	// flowReading has a place for each question about traffic that may be worked on.
	flowReading chan struct{}

	// rebuilding is held by the one rebuild of the topology that may work on this server. See
	// WithTopologyLock.
	rebuilding chan struct{}

	// masking identifies the masking patterns this process loaded, and when. See
	// SetMaskingRules.
	masking struct {
		rules string
		since time.Time
	}
	// older are the connections of servers that do not know of others. See OlderServers.
	older struct {
		mu    sync.Mutex
		known map[string]bool
	}
	// eventMask masks event text. See SetEventMask.
	eventMask func(string) string
}

// Open connects to PostgreSQL and verifies reachability.
func Open(ctx context.Context, dsn string, log *slog.Logger) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse dsn: %w", err)
	}
	cfg.MaxConns = 16
	cfg.MinConns = 2
	cfg.MaxConnLifetime = time.Hour
	cfg.MaxConnIdleTime = 15 * time.Minute
	cfg.HealthCheckPeriod = 30 * time.Second
	if cfg.ConnConfig.ConnectTimeout == 0 {
		// Of several addresses the first may be of a machine that is gone, and trying the
		// next one must not wait for the operating system to be sure of it.
		cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	}
	cfg.ConnConfig.RuntimeParams["application_name"] = applicationName(cfg.ConnConfig.RuntimeParams["application_name"])
	beatCfg := cfg.Copy()
	beatCfg.MaxConns, beatCfg.MinConns = 2, 0
	conns := &connections{open: map[*trackedConn]struct{}{}}
	cfg.ConnConfig.DialFunc = conns.dial(cfg.ConnConfig.DialFunc)

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}
	beat, err := pgxpool.NewWithConfig(ctx, beatCfg)
	if err != nil {
		pool.Close()
		return nil, fmt.Errorf("connect: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		beat.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}

	return &Store{pool: pool, beat: beat, conns: conns, log: log, flowReading: make(chan struct{}, flowReaders),
		rebuilding: make(chan struct{}, 1)}, nil
}

// Close releases the connections.
func (s *Store) Close() {
	s.pool.Close()
	s.beat.Close()
}

// Ping asks whether the database answers at all.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// Pool exposes the underlying pool for the rare caller that needs it.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// HasTimescale reports whether TimescaleDB acceleration is available.
func (s *Store) HasTimescale() bool { return s.timescale }

// Migrate applies any unapplied migrations in lexical order inside a transaction each.
// Servers that are started together take turns, and the second finds nothing left to do.
func (s *Store) Migrate(ctx context.Context) error {
	return s.WithSetupLock(ctx, func() error { return s.migrate(ctx) })
}

func (s *Store) migrate(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version     TEXT PRIMARY KEY,
			applied_at  TIMESTAMPTZ NOT NULL DEFAULT now()
		)`)
	if err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	applied := map[string]bool{}
	rows, err := s.pool.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return fmt.Errorf("read schema_migrations: %w", err)
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		applied[v] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	unknown := maps.Clone(applied)
	for _, name := range names {
		delete(unknown, strings.TrimSuffix(name, ".sql"))
	}
	if len(unknown) > 0 {
		s.log.Warn("the database has been upgraded by a newer version of this server",
			"migrations_unknown_here", slices.Sorted(maps.Keys(unknown)),
			"fix", "run the same version everywhere")
	}

	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		if applied[version] {
			continue
		}
		body, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}

		err = s.InTx(ctx, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(body)); err != nil {
				return fmt.Errorf("apply %s: %w", name, err)
			}
			_, err := tx.Exec(ctx,
				`INSERT INTO schema_migrations (version) VALUES ($1)`, version)
			return err
		})
		if err != nil {
			return err
		}
		s.log.Info("migration applied", "version", version)
	}

	// Detect Timescale after migrations so 0002 has had its chance to enable it.
	_ = s.pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'timescaledb')
	`).Scan(&s.timescale)

	return nil
}

// InTx runs fn inside a transaction, rolling back on error.
func (s *Store) InTx(ctx context.Context, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// InTxRetry is InTx for what can meet somebody who holds what it needs and needs what it holds.
// PostgreSQL then refuses one of the two, which has changed nothing and can simply try again.
func (s *Store) InTxRetry(ctx context.Context, fn func(pgx.Tx) error) error {
	for attempt := 1; ; attempt++ {
		err := s.InTx(ctx, fn)
		var pe *pgconn.PgError
		if attempt == 5 || !errors.As(err, &pe) || pe.Code != "40P01" {
			return err
		}
	}
}

// EnsureMetricPartitions pre-creates daily partitions from today through +ahead days,
// so a write never lands on a missing range.
func (s *Store) EnsureMetricPartitions(ctx context.Context, ahead int) error {
	today := time.Now().UTC().Truncate(24 * time.Hour)
	for i := 0; i <= ahead; i++ {
		day := today.AddDate(0, 0, i)
		if _, err := s.pool.Exec(ctx,
			`SELECT ensure_metrics_partition($1::date)`, day); err != nil {
			return fmt.Errorf("ensure partition %s: %w", day.Format("2006-01-02"), err)
		}
	}
	return nil
}

// DropMetricPartitionsBefore removes partitions wholly older than the cutoff. Dropping
// a partition is O(1) and is why retention does not need a DELETE sweep.
func (s *Store) DropMetricPartitionsBefore(ctx context.Context, cutoff time.Time) (int, error) {
	return s.dropPartitionsBefore(ctx, "metrics", cutoff)
}

// DefaultTenantID returns the id of the bootstrap tenant.
func (s *Store) DefaultTenantID(ctx context.Context) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx,
		`SELECT id FROM tenants WHERE slug = 'default'`).Scan(&id)
	return id, err
}

// TenantIDs returns every tenant, for the background workers that have to act on all of
// them rather than on whichever one a request arrived for.
//
// Most of this product reaches a tenant through a request. A scheduler has no request:
// it wakes up and has to find the work. Using the default tenant there would mean a
// second tenant's scheduled reports silently never ran -- which is the kind of
// multi-tenancy bug that is invisible until the day there is a second tenant.
func (s *Store) TenantIDs(ctx context.Context) ([]int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM tenants ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
