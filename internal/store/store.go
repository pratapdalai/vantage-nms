// Package store is the only package that talks to PostgreSQL. Every other subsystem
// reaches inventory, topology, metrics and alerts through the repositories here, which
// is how the "one inventory" rule is enforced in practice.
package store

import (
	"context"
	"embed"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// Store owns the connection pool and exposes repository methods.
type Store struct {
	pool *pgxpool.Pool
	log  *slog.Logger

	// timescale records whether the TimescaleDB extension is active. Nothing may
	// depend on it being true; it only unlocks compression and continuous aggregates.
	timescale bool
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

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}

	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping: %w", err)
	}

	return &Store{pool: pool, log: log}, nil
}

// Close releases the pool.
func (s *Store) Close() { s.pool.Close() }

// Pool exposes the underlying pool for the rare caller that needs it.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// HasTimescale reports whether TimescaleDB acceleration is available.
func (s *Store) HasTimescale() bool { return s.timescale }

// Migrate applies any unapplied migrations in lexical order inside a transaction each.
func (s *Store) Migrate(ctx context.Context) error {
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
	rows, err := s.pool.Query(ctx, `
		SELECT c.relname
		FROM pg_class c
		JOIN pg_inherits i ON i.inhrelid = c.oid
		JOIN pg_class p ON p.oid = i.inhparent
		WHERE p.relname = 'metrics' AND c.relname ~ '^metrics_[0-9]{8}$'`)
	if err != nil {
		return 0, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return 0, err
		}
		names = append(names, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}

	dropped := 0
	cut := cutoff.UTC().Format("20060102")
	for _, n := range names {
		stamp := strings.TrimPrefix(n, "metrics_")
		if stamp >= cut {
			continue
		}
		if _, err := s.pool.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %q", n)); err != nil {
			return dropped, err
		}
		dropped++
	}
	return dropped, nil
}

// DefaultTenantID returns the id of the bootstrap tenant.
func (s *Store) DefaultTenantID(ctx context.Context) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx,
		`SELECT id FROM tenants WHERE slug = 'default'`).Scan(&id)
	return id, err
}
