// Command vantaged is the Vantage server: API, UI, poller, discovery and alerting.
//
// Everything runs in one process by default so a first install is one binary plus a
// PostgreSQL connection string. The subsystems can each be disabled by configuration,
// which is how a deployment scales out later: API-only replicas behind a load
// balancer, with polling concentrated on dedicated collectors.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/alerting"
	"github.com/pratapdalai/vantage-nms/internal/api"
	"github.com/pratapdalai/vantage-nms/internal/auth"
	"github.com/pratapdalai/vantage-nms/internal/config"
	"github.com/pratapdalai/vantage-nms/internal/discovery"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/icmpx"
	"github.com/pratapdalai/vantage-nms/internal/pathtrace"
	"github.com/pratapdalai/vantage-nms/internal/poller"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/topology"
	"github.com/pratapdalai/vantage-nms/internal/vault"
	"github.com/pratapdalai/vantage-nms/web"
)

// version is overridden at build time with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "vantaged: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		configPath  = flag.String("config", "", "path to a YAML configuration file")
		showVer     = flag.Bool("version", false, "print the version and exit")
		migrateOnly = flag.Bool("migrate-only", false, "apply database migrations and exit")
		driverDir   = flag.String("driver-dir", "", "directory of additional device driver YAML files")
	)
	flag.Parse()

	if *showVer {
		fmt.Println("vantaged", version)
		return nil
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}

	log := newLogger(cfg)
	// Make this the default too, so the few places that cannot be handed a logger --
	// free functions in the API error path, chiefly -- still log somewhere real rather
	// than to stderr in a different format.
	slog.SetDefault(log)
	startedAt := time.Now()
	log.Info("starting", "version", version, "pid", os.Getpid())

	ctx, stop := signal.NotifyContext(context.Background(),
		os.Interrupt, syscall.SIGTERM)
	defer stop()

	// --- Storage ------------------------------------------------------------
	st, err := store.Open(ctx, cfg.DatabaseURL, log)
	if err != nil {
		return fmt.Errorf("database: %w", err)
	}
	defer st.Close()

	if err := st.Migrate(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	if st.HasTimescale() {
		log.Info("TimescaleDB detected; compression and continuous aggregates available")
	} else {
		log.Info("running on native PostgreSQL partitioning (TimescaleDB not present)")
	}

	if err := st.EnsureMetricPartitions(ctx, cfg.Retention.PartitionsAhead); err != nil {
		return fmt.Errorf("create metric partitions: %w", err)
	}
	if *migrateOnly {
		log.Info("migrations applied; exiting as requested")
		return nil
	}

	tenantID, err := st.DefaultTenantID(ctx)
	if err != nil {
		return fmt.Errorf("resolve default tenant: %w", err)
	}

	// --- Credential vault ----------------------------------------------------
	kek, created, err := vault.LoadOrCreateLocalKEK(cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("credential key: %w", err)
	}
	if created {
		abs, _ := filepath.Abs(cfg.KeyFile)
		log.Warn("generated a new credential encryption key",
			"path", abs,
			"action_required", "back this file up; without it every stored credential is unreadable")
	}
	vlt := vault.New(kek)

	// --- Sessions ------------------------------------------------------------
	secret := cfg.SessionSecret
	if secret == "" {
		secretPath := cfg.KeyFile + ".session"
		if b, err := os.ReadFile(secretPath); err == nil {
			secret = strings.TrimSpace(string(b))
		} else {
			generated, err := auth.GenerateSecret()
			if err != nil {
				return fmt.Errorf("generate session secret: %w", err)
			}
			if err := os.WriteFile(secretPath, []byte(generated), 0o600); err != nil {
				return fmt.Errorf("write session secret: %w", err)
			}
			secret = generated
			log.Info("generated a session signing secret", "path", secretPath)
		}
	}
	signer, err := auth.NewSigner([]byte(secret))
	if err != nil {
		return fmt.Errorf("session signer: %w", err)
	}

	// --- Device drivers ------------------------------------------------------
	reg, err := drivers.Load(*driverDir)
	if err != nil {
		return fmt.Errorf("load device drivers: %w", err)
	}
	log.Info("device drivers loaded", "count", reg.Len())

	// --- Bootstrap admin -----------------------------------------------------
	if err := bootstrapAdmin(ctx, st, tenantID, cfg, log); err != nil {
		return err
	}

	// --- Subsystems ----------------------------------------------------------
	ping := icmpx.New(icmpx.DefaultOptions())
	topoBuilder := topology.New(st, reg, log.With("subsystem", "topology"))
	tracer := pathtrace.New(st)
	pollerSvc := poller.New(st, vlt, reg, ping, cfg.Poller, log.With("subsystem", "poller"))
	alertSvc := alerting.New(st, cfg.Alerting, log.With("subsystem", "alerting"))
	discoverySvc := discovery.New(st, vlt, reg, topoBuilder, cfg.Discovery,
		log.With("subsystem", "discovery"))

	if cfg.Poller.Enabled {
		go pollerSvc.Run(ctx)
	} else {
		log.Warn("poller is disabled; no metrics will be collected")
	}
	if cfg.Alerting.Enabled {
		go alertSvc.Run(ctx)
	} else {
		log.Warn("alerting is disabled; no alerts will be raised")
	}
	if cfg.Discovery.Enabled {
		go runDiscoveryWorker(ctx, st, discoverySvc, log.With("subsystem", "discovery"))
	}
	go runMaintenanceWorker(ctx, st, cfg, log.With("subsystem", "maintenance"))

	// --- HTTP ----------------------------------------------------------------
	if cfg.WebRoot == "" && !web.Built() {
		log.Warn("the UI bundle is not built; only the API is available",
			"fix", "run: cd web && npm install && npm run build, then rebuild the binary")
	}

	srv := api.NewServer(api.Deps{
		Store: st, Vault: vlt, Drivers: reg, Topology: topoBuilder,
		Tracer: tracer, Poller: pollerSvc, Alerting: alertSvc, Signer: signer,
		Log:                    log.With("subsystem", "api"),
		WebFS:                  web.Handler(cfg.WebRoot),
		MaxDiscoveryTargets:    cfg.Discovery.MaxTargets,
		AllowLoopbackDiscovery: cfg.Discovery.AllowLoopback,
		Version:                version, StartedAt: startedAt,
	})

	httpSrv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Info("listening", "addr", cfg.Listen)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	case <-ctx.Done():
		log.Info("shutting down")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		log.Warn("graceful shutdown incomplete", "error", err)
	}
	log.Info("stopped")
	return nil
}

// runDiscoveryWorker claims and executes queued discovery jobs.
func runDiscoveryWorker(ctx context.Context, st *store.Store, eng *discovery.Engine, log *slog.Logger) {
	// A job left running by a crashed server would otherwise never be retried.
	if n, err := st.RequeueStaleDiscoveryJobs(ctx, 1*time.Hour); err == nil && n > 0 {
		log.Warn("requeued discovery jobs orphaned by a restart", "count", n)
	}

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			job, err := st.ClaimNextDiscoveryJob(ctx)
			if err == store.ErrNotFound {
				continue
			}
			if err != nil {
				log.Error("cannot claim discovery job", "error", err)
				continue
			}
			log.Info("running discovery job", "id", job.ID, "name", job.Name)
			if err := eng.RunJob(ctx, job); err != nil {
				log.Error("discovery job failed", "id", job.ID, "error", err)
			}
		}
	}
}

// runMaintenanceWorker keeps partitions and retention in order.
func runMaintenanceWorker(ctx context.Context, st *store.Store, cfg config.Config, log *slog.Logger) {
	// Partitions must exist before writes land in them, so do this on startup and
	// then hourly rather than waiting for a daily boundary to pass.
	tick := time.NewTicker(1 * time.Hour)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			if err := st.EnsureMetricPartitions(ctx, cfg.Retention.PartitionsAhead); err != nil {
				log.Error("cannot create metric partitions", "error", err)
			}
			if cfg.Retention.RawDays > 0 {
				cutoff := time.Now().AddDate(0, 0, -cfg.Retention.RawDays)
				// Dropping a partition is O(1); a DELETE sweep over the same data
				// would be hours of I/O and bloat.
				if n, err := st.DropMetricPartitionsBefore(ctx, cutoff); err != nil {
					log.Error("retention cleanup failed", "error", err)
				} else if n > 0 {
					log.Info("dropped expired metric partitions",
						"count", n, "retention_days", cfg.Retention.RawDays)
				}
			}
		}
	}
}

// bootstrapAdmin creates the first administrator on an empty install.
func bootstrapAdmin(ctx context.Context, st *store.Store, tenantID int64, cfg config.Config, log *slog.Logger) error {
	n, err := st.CountUsers(ctx, tenantID)
	if err != nil {
		return fmt.Errorf("count users: %w", err)
	}
	if n > 0 {
		return nil
	}

	email := cfg.BootstrapEmail
	password := cfg.BootstrapPassword
	if email == "" || password == "" {
		log.Warn("no users exist and no bootstrap account is configured",
			"fix", "set VANTAGE_BOOTSTRAP_EMAIL and VANTAGE_BOOTSTRAP_PASSWORD, then restart")
		return nil
	}

	hash, err := auth.HashPassword(password)
	if err != nil {
		return fmt.Errorf("bootstrap password: %w", err)
	}
	user, err := st.EnsureUser(ctx, store.User{
		TenantID: tenantID, Email: email, DisplayName: "Administrator",
		Role: store.RoleAdmin,
		// The first account is break-glass: it must keep working when an identity
		// provider is later configured and then becomes unreachable.
		BreakGlass: true,
	}, hash)
	if err != nil {
		return fmt.Errorf("create bootstrap admin: %w", err)
	}
	log.Info("created bootstrap administrator", "email", user.Email)
	return nil
}

func newLogger(cfg config.Config) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(cfg.LogLevel) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}

	opts := &slog.HandlerOptions{Level: level}
	var h slog.Handler
	if strings.EqualFold(cfg.LogFormat, "json") {
		h = slog.NewJSONHandler(os.Stdout, opts)
	} else {
		h = slog.NewTextHandler(os.Stdout, opts)
	}
	return slog.New(h)
}
