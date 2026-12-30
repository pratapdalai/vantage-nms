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
	"github.com/pratapdalai/vantage-nms/internal/devconf"
	"github.com/pratapdalai/vantage-nms/internal/discovery"
	"github.com/pratapdalai/vantage-nms/internal/drivers"
	"github.com/pratapdalai/vantage-nms/internal/flow"
	"github.com/pratapdalai/vantage-nms/internal/icmpx"
	"github.com/pratapdalai/vantage-nms/internal/ingest"
	"github.com/pratapdalai/vantage-nms/internal/notify"
	"github.com/pratapdalai/vantage-nms/internal/pathtrace"
	"github.com/pratapdalai/vantage-nms/internal/poller"
	"github.com/pratapdalai/vantage-nms/internal/reporting"
	"github.com/pratapdalai/vantage-nms/internal/store"
	"github.com/pratapdalai/vantage-nms/internal/syslogd"
	"github.com/pratapdalai/vantage-nms/internal/topology"
	"github.com/pratapdalai/vantage-nms/internal/trapd"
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
	if err := st.EnsureEventPartitions(ctx, cfg.Retention.PartitionsAhead); err != nil {
		return fmt.Errorf("create event partitions: %w", err)
	}
	if err := st.EnsureFlowPartitions(ctx, cfg.Retention.PartitionsAhead); err != nil {
		return fmt.Errorf("create flow partitions: %w", err)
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

	// Before anything that stores or reads text a device sent.
	if err := st.SetMaskingRules(ctx, devconf.MaskingRules(reg)); err != nil {
		return fmt.Errorf("record the masking patterns in use: %w", err)
	}
	messages, err := devconf.NewMessageMasker(reg)
	if err != nil {
		return fmt.Errorf("prepare to mask event text: %w", err)
	}
	st.SetEventMask(messages.Mask)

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

	// --- Configuration backup -----------------------------------------------
	//
	// What is already stored is brought up to date with the masking rules first, on every
	// node and whether or not backups run: it is history that people can still open. Until
	// a row has been done it is withheld, so this decides how soon it can be read again
	// and never whether it is safe to.
	masks := devconf.NewRemasker(st, vlt, reg, log.With("subsystem", "masking"))
	masks.SetReload(func() (*drivers.Registry, error) { return drivers.Load(*driverDir) })
	backupSvc := devconf.New(st, vlt, reg, tenantID, cfg.Backup,
		log.With("subsystem", "backup"))
	backupSvc.SetRemasker(masks)
	if cfg.Backup.Enabled {
		go backupSvc.Run(ctx)
	} else {
		log.Info("configuration backup is off",
			"enable", "set backup.enabled and attach an ssh credential to each device")
	}

	// --- Notifications -------------------------------------------------------
	//
	// Built whether or not delivery is enabled, because the enqueuer is attached to the
	// alerting engine either way: with delivery off, obligations are still recorded, so
	// turning it on later delivers what is owed rather than starting from silence. The
	// dispatcher is what the flag gates.
	notifyEnq := notify.NewEnqueuer(st, cfg.Notify, log.With("subsystem", "notify"))
	notifySvc := notify.NewDispatcher(st, vlt, notifyEnq, tenantID, cfg.Notify,
		log.With("subsystem", "notify"))
	alertSvc.SetNotifier(notifyEnq)
	var notifyForAPI *notify.Dispatcher
	if cfg.Notify.Enabled {
		notifyForAPI = notifySvc
		go notifySvc.Run(ctx)
	} else {
		log.Info("notification delivery is off",
			"enable", "set notify.enabled, then add a channel and a route",
			"note", "alerts are still recorded; nothing is sent anywhere")
	}

	// --- Reporting -----------------------------------------------------------
	//
	// Built on every node, because a report has always been something an operator asks
	// for by hand; cfg.Reporting.Enabled only decides whether the schedule runs itself.
	// The announcer is attached whether or not delivery is on, for the same reason it
	// is attached to alerting: with delivery off the obligation is still recorded.
	reportSvc := reporting.New(st, cfg.Reporting, log.With("subsystem", "reporting"))
	reportSvc.SetAnnouncer(notifyEnq)
	reportSvc.SetSLAAnnouncer(notifyEnq)
	if cfg.Reporting.Enabled {
		go reportSvc.Run(ctx)
		// Service level objectives evaluate on their own loop, at their own much
		// shorter cadence. They share the reporting service because they share its
		// measurement -- an objective and an availability report over one scope must
		// not be able to produce two numbers -- but they do not share its schedule: a
		// report is evidence and runs monthly, while an error budget is only useful
		// while there is still some of it left.
		go reportSvc.RunSLA(ctx)
	} else {
		log.Info("scheduled reports are off",
			"enable", "set reporting.enabled",
			"note", "reports can still be run by hand from the UI or the API")
		log.Info("service level objectives are not being evaluated",
			"enable", "set reporting.enabled",
			"note", "objectives can still be saved and evaluated by hand from the UI or the API")
	}

	// --- Configuration push --------------------------------------------------
	//
	// Built on every node, like the backup service and for a related reason: PLANNING a
	// change reads devices and alters nothing, and an operator evaluating this
	// subsystem should be able to see exactly what it would send before granting
	// anything the power to send it. cfg.Push.Enabled gates APPLYING, and the apply
	// endpoint refuses with that explanation rather than silently accepting a request
	// nothing will act on.
	//
	// It reuses cfg.Backup.SSH for the transport. One host-key policy, one set of
	// credentials, one place to get it wrong -- a second SSH configuration block for
	// the write path would be a second place to leave host-key checking off.
	pushSvc := devconf.NewPush(st, vlt, reg, backupSvc, cfg.Push, cfg.Backup.SSH,
		log.With("subsystem", "push"))
	pushSvc.SetAnnouncer(notifyEnq)
	if cfg.Push.Enabled {
		go pushSvc.Run(ctx)
	} else {
		log.Info("configuration push is off",
			"enable", "set push.enabled",
			"note", "changes can still be planned and reviewed; applying one is refused")
	}

	// --- Compliance ----------------------------------------------------------
	//
	// Built on every node, and for the plainest reason of any service here: it reads
	// nothing but the database. cfg.Compliance.Enabled decides whether policies are
	// evaluated on a timer; saving a policy, asking for an evaluation and previewing a
	// draft work either way.
	//
	// It is told whenever the backup service stores a configuration that differs from
	// the last one, so that a device reconfigured at 09:14 is judged at 09:14 and not at
	// the next sweep. The backup service does not know who is listening.
	complianceSvc := devconf.NewComplianceService(st, vlt, reg, cfg.Compliance,
		log.With("subsystem", "compliance"))
	complianceSvc.SetAnnouncer(notifyEnq)
	complianceSvc.SetRemasker(masks)
	backupSvc.OnStored(complianceSvc.ConfigChanged)
	masks.OnChange(complianceSvc.ConfigChanged)
	go masks.Run(ctx)
	if cfg.Compliance.Enabled {
		go complianceSvc.Run(ctx)
	} else {
		log.Info("the compliance sweep is off",
			"enable", "set compliance.enabled",
			"note", "policies can still be saved, previewed and evaluated by hand")
	}

	// --- Event ingestion ---------------------------------------------------
	pipeline := startEventIngestion(ctx, st, tenantID, cfg, log)

	// --- Flow collection -----------------------------------------------------
	//
	// Off by default, like the listeners above and for the same reason. What it has stored
	// can be read either way.
	var flows *flow.Collector
	flowsDone := make(chan struct{})
	if cfg.Flow.Enabled {
		flows = flow.New(st, tenantID, cfg.Flow, log.With("subsystem", "flow"))
		go func() {
			defer close(flowsDone)
			if err := flows.Run(ctx); err != nil {
				log.Error("flow collector cannot listen everywhere it should", "error", err,
					"consequence", "flow data sent there is not received")
			}
		}()
	} else {
		close(flowsDone)
		log.Info("flow collection is off", "enable", "set flow.enabled, and point the devices here")
	}

	// Whether or not it is on: what was stored last still has to be added up.
	go flow.SumHours(ctx, st, tenantID, cfg.Flow.KeepPerHour, log.With("subsystem", "flow"))

	// --- HTTP ----------------------------------------------------------------
	if cfg.WebRoot == "" && !web.Built() {
		log.Warn("the UI bundle is not built; only the API is available",
			"fix", "run: cd web && npm install && npm run build, then rebuild the binary")
	}

	srv := api.NewServer(api.Deps{
		Store: st, Vault: vlt, Drivers: reg, Topology: topoBuilder,
		Tracer: tracer, Poller: pollerSvc, Alerting: alertSvc, Signer: signer,
		Ingest:                 pipeline,
		Backup:                 backupSvc,
		Notify:                 notifyForAPI,
		Reports:                reportSvc,
		Push:                   pushSvc,
		Compliance:             complianceSvc,
		Masks:                  masks,
		Flows:                  flows,
		FlowDays:               cfg.Retention.FlowDays,
		FlowHourDays:           cfg.Retention.FlowHourDays,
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
	// What it has added up since its last write is still in memory.
	select {
	case <-flowsDone:
	case <-shutdownCtx.Done():
		log.Warn("the last flow data was not written in time")
	}
	log.Info("stopped")
	return nil
}

// startEventIngestion brings up the push listeners and the pipeline behind them.
//
// Returns nil when both listeners are disabled, which is the default. Binding 514 and
// 162 is a decision with security consequences -- they are unauthenticated UDP ports
// that write into the event store -- and a product that opens them because it was
// installed has taken that decision away from the operator.
func startEventIngestion(ctx context.Context, st *store.Store, tenantID int64,
	cfg config.Config, log *slog.Logger) *ingest.Pipeline {

	if !cfg.Syslog.Enabled && !cfg.Trap.Enabled {
		return nil
	}

	pipeline := ingest.New(st, tenantID, cfg.Ingest, log.With("subsystem", "ingest"))
	go pipeline.Run(ctx)

	var (
		syslogStats *syslogd.Stats
		trapStats   *trapd.Stats
	)

	if cfg.Syslog.Enabled {
		srv := syslogd.NewServer(cfg.Syslog, log.With("subsystem", "syslog"), pipeline.Syslog)
		syslogStats = srv.Stats()
		go func() {
			if err := srv.Run(ctx.Done()); err != nil {
				// A bind failure is fatal to the listener but not to the server: an
				// operator who cannot bind 514 still wants their polling to work, and
				// the alternative is a product that refuses to start over a feature
				// they may not be using yet.
				log.Error("syslog listener stopped", "error", err,
					"consequence", "no syslog events will be received")
			}
		}()
	}

	if cfg.Trap.Enabled {
		rx := trapd.New(cfg.Trap, log.With("subsystem", "trap"), pipeline.Trap)
		trapStats = rx.Stats()
		go func() {
			if err := rx.Run(ctx.Done()); err != nil {
				log.Error("trap listener stopped", "error", err,
					"consequence", "no SNMP notifications will be received")
			}
		}()
	}

	go runListenerStatsFlusher(ctx, st, tenantID, pipeline, syslogStats, trapStats,
		log.With("subsystem", "ingest"))

	return pipeline
}

// runListenerStatsFlusher persists the listeners' counters.
//
// These counters are the only evidence a UDP listener leaves behind. There is no
// sender to return an error to, so a refused or discarded datagram is otherwise
// indistinguishable from one that was never sent -- and an event stream that silently
// thins out under load is worse than no event stream, because the quiet screen reads
// as a quiet network.
func runListenerStatsFlusher(ctx context.Context, st *store.Store, tenantID int64,
	pipeline *ingest.Pipeline, sys *syslogd.Stats, trap *trapd.Stats, log *slog.Logger) {

	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()

	// Counters are read as deltas and added to the stored totals, so each flush must
	// consume what it reports or the totals multiply.
	var lastSys, lastTrap store.ListenerStats

	flush := func(ctx context.Context) {
		pipe := pipeline.Counters()

		if sys != nil {
			cur := store.ListenerStats{
				Listener:     "syslog",
				Received:     sys.Received.Load(),
				QueueDropped: sys.QueueDropped.Load(),
				Unparseable:  sys.Malformed.Load(),
			}
			delta := store.ListenerStats{
				Listener:     "syslog",
				Received:     cur.Received - lastSys.Received,
				QueueDropped: cur.QueueDropped - lastSys.QueueDropped,
				Unparseable:  cur.Unparseable - lastSys.Unparseable,
				// The pipeline's counters are not per-listener, so they are attributed
				// to syslog when it is the only listener and otherwise reported under
				// the pipeline's own row below.
			}
			lastSys = cur
			if trap == nil {
				delta.Stored = pipe.Stored
				delta.RateLimited = pipe.RateLimited
				delta.QueueDropped += pipe.QueueDropped
				delta.Unparseable += pipe.Unparseable
				pipe = store.ListenerStats{}
			}
			if err := st.AddListenerStats(ctx, tenantID, delta); err != nil {
				log.Error("could not record syslog listener stats", "error", err)
			}
		}

		if trap != nil {
			cur := store.ListenerStats{
				Listener:     "trap",
				Received:     trap.Received.Load(),
				Unauthorised: trap.Unauthorised.Load(),
				Unparseable:  trap.Malformed.Load(),
			}
			delta := store.ListenerStats{
				Listener:     "trap",
				Received:     cur.Received - lastTrap.Received,
				Unauthorised: cur.Unauthorised - lastTrap.Unauthorised,
				Unparseable:  cur.Unparseable - lastTrap.Unparseable,
			}
			lastTrap = cur
			if err := st.AddListenerStats(ctx, tenantID, delta); err != nil {
				log.Error("could not record trap listener stats", "error", err)
			}
		}

		// Whatever the pipeline counted that was not attributed above goes to its own
		// row, so nothing is lost when both listeners are running.
		if pipe.Stored != 0 || pipe.RateLimited != 0 || pipe.QueueDropped != 0 || pipe.Unparseable != 0 {
			pipe.Listener = "pipeline"
			if err := st.AddListenerStats(ctx, tenantID, pipe); err != nil {
				log.Error("could not record pipeline stats", "error", err)
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			// One last flush, on a context that is not already cancelled -- a
			// cancelled one would fail the write and lose the final interval's
			// counts, which are the counts from the shutdown itself.
			shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			flush(shutdown)
			cancel()
			return
		case <-tick.C:
			flush(ctx)
		}
	}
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
			if err := st.EnsureEventPartitions(ctx, cfg.Retention.PartitionsAhead); err != nil {
				log.Error("cannot create event partitions", "error", err)
			}
			if err := st.EnsureFlowPartitions(ctx, cfg.Retention.PartitionsAhead); err != nil {
				log.Error("cannot create flow partitions", "error", err)
			}
			if n, err := st.DropFlowPartitionsBefore(ctx, daysAgo(cfg.Retention.FlowDays), daysAgo(cfg.Retention.FlowHourDays),
				store.FlowKeep{PerDevice: cfg.Flow.KeepPerHour}); err != nil {
				log.Error("flow retention cleanup failed", "error", err)
			} else if n > 0 {
				log.Info("dropped expired flow partitions", "count", n)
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
			if cfg.Retention.EventDays > 0 {
				cutoff := time.Now().AddDate(0, 0, -cfg.Retention.EventDays)
				if n, err := st.DropEventPartitionsBefore(ctx, cutoff); err != nil {
					log.Error("event retention cleanup failed", "error", err)
				} else if n > 0 {
					log.Info("dropped expired event partitions",
						"count", n, "retention_days", cfg.Retention.EventDays)
				}
			}
			// Configurations are not partitioned: they are small, they are read by
			// device rather than by time, and the sweep has to keep the newest of each
			// whatever its age, which a partition drop cannot express.
			if cfg.Retention.ConfigVersions > 0 {
				age := time.Duration(cfg.Retention.ConfigDays) * 24 * time.Hour
				if n, err := st.PruneConfigVersions(ctx, cfg.Retention.ConfigVersions, age); err != nil {
					log.Error("configuration retention cleanup failed", "error", err)
				} else if n > 0 {
					log.Info("pruned old configuration versions",
						"count", n, "keep_per_device", cfg.Retention.ConfigVersions)
				}
			}
			if cfg.Retention.BackupRunDays > 0 {
				age := time.Duration(cfg.Retention.BackupRunDays) * 24 * time.Hour
				if n, err := st.PruneBackupRuns(ctx, age); err != nil {
					log.Error("backup-run cleanup failed", "error", err)
				} else if n > 0 {
					log.Info("pruned old backup attempt records", "count", n)
				}
			}
			if cfg.Retention.NotifyDays > 0 {
				age := time.Duration(cfg.Retention.NotifyDays) * 24 * time.Hour
				if n, err := st.PruneNotifications(ctx, age); err != nil {
					log.Error("notification cleanup failed", "error", err)
				} else if n > 0 {
					log.Info("pruned delivered notifications and attempt records", "count", n)
				}
			}
			if cfg.Retention.ReportDays > 0 {
				age := time.Duration(cfg.Retention.ReportDays) * 24 * time.Hour
				if n, err := st.PruneReportRuns(ctx, age); err != nil {
					log.Error("report cleanup failed", "error", err)
				} else if n > 0 {
					log.Info("pruned expired report runs", "count", n)
				}
			}
			if cfg.Retention.PushDays > 0 {
				age := time.Duration(cfg.Retention.PushDays) * 24 * time.Hour
				if n, err := st.PrunePushJobs(ctx, age); err != nil {
					log.Error("configuration change cleanup failed", "error", err)
				} else if n > 0 {
					log.Info("pruned expired configuration change records", "count", n)
				}
			}
			if cfg.Retention.ComplianceRunDays > 0 {
				age := time.Duration(cfg.Retention.ComplianceRunDays) * 24 * time.Hour
				if n, err := st.PruneComplianceRuns(ctx, age); err != nil {
					log.Error("compliance sweep log cleanup failed", "error", err)
				} else if n > 0 {
					log.Info("pruned old compliance sweep records", "count", n)
				}
			}
		}
	}
}

// daysAgo is a retention cutoff, zero for one that keeps everything.
func daysAgo(days int) time.Time {
	if days <= 0 {
		return time.Time{}
	}
	// By UTC, like the days that are dropped: where the clocks change, a day can have 23 hours.
	return time.Now().UTC().AddDate(0, 0, -days)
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
