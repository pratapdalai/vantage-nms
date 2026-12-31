// Package reporting turns the measurement history into figures somebody can defend.
//
// Three things make this different from a dashboard query, and all three are in the
// service rather than in the maths:
//
// A RUN IS EVIDENCE. Every other screen in this product recomputes from current state.
// A report does not: the moment a figure is quoted in a contract, at a review or to a
// customer, it has to still read the same six months later, after the device has been
// renamed, its poll interval changed, a maintenance window added retrospectively and
// retention has dropped the samples it was built from. So a run stores its window, its
// scope, its options, its figures and the names of its subjects as they were at the
// time, and nothing recomputes it.
//
// A RUN IS RECORDED BEFORE IT SUCCEEDS. The row is inserted in state running and
// completed afterwards, which costs one extra write and buys the only thing that makes
// a schedule trustworthy: a scheduled report that failed, or that was interrupted
// halfway through by a restart, is visible as a failure rather than as an absence.
// Nothing is harder to notice than a monthly report that silently stopped happening.
//
// A RUN IS BOUNDED. A report over a year of a large estate is a genuinely expensive
// query, and it is started by a person pressing a button. It gets a timeout and a
// refusal to run twice concurrently, because the failure mode of reporting subsystems
// is that somebody opens the page, nothing appears to happen, and they press the button
// four more times.
package reporting

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/pratapdalai/vantage-nms/internal/model"
	"github.com/pratapdalai/vantage-nms/internal/store"
)

// Config is the reporting subsystem's settings.
type Config struct {
	// Enabled turns the scheduler on. Reports can always be run by hand; this is only
	// about whether they run themselves.
	Enabled bool `yaml:"enabled"`

	// Tick is how often the scheduler looks for a report whose time has come. It does
	// not need to be short: the finest schedule is daily, and a report that starts
	// within a few minutes of its hour is on time by any standard anybody applies to a
	// report.
	Tick time.Duration `yaml:"tick"`

	// Timeout bounds one run. A report that has been computing for an hour is not
	// going to finish; it is a query that needs an index or a window that needs
	// narrowing, and the operator needs to be told that rather than left watching a
	// spinner.
	Timeout time.Duration `yaml:"timeout"`

	// MaxRows caps the rows one run may store. A capacity report across a large estate
	// with no top-N set would otherwise write a row per interface per run, which is
	// how a reporting table outgrows the metrics it reports on.
	MaxRows int `yaml:"max_rows"`

	// SLATick is how often service level objectives are re-evaluated, and it is
	// deliberately much shorter than a report's schedule. A report's output is
	// evidence, which does not go stale; an objective's output is an error budget,
	// which is only useful while there is still some of it left. Five minutes keeps the
	// page within one cycle of the samples at a cost of one availability query set per
	// objective -- over a scope that is usually a fraction of the estate.
	SLATick time.Duration `yaml:"sla_tick"`
}

// DefaultConfig is off, like every subsystem that does work nobody asked for yet.
func DefaultConfig() Config {
	return Config{
		Enabled: false,
		Tick:    5 * time.Minute,
		Timeout: 10 * time.Minute,
		MaxRows: 20000,
		SLATick: 5 * time.Minute,
	}
}

// Announcer delivers the news that a report has finished.
//
// Declared here as an interface so this package does not import the notification
// subsystem: a report is a thing that can be announced, not a thing that knows how to
// announce itself, and the two subsystems having no compile-time relationship is what
// keeps either of them replaceable.
type Announcer interface {
	AnnounceReport(ctx context.Context, channelID int64, run model.ReportRun) error
}

// Service computes and stores reports.
type Service struct {
	st        *store.Store
	cfg       Config
	log       *slog.Logger
	announcer Announcer
	// sla is the breach/warning announcer, separate from announcer because the payload
	// is a period rather than a run. See SLAAnnouncer.
	sla SLAAnnouncer
	// node is the server this runs on, for the record of who was computing what.
	node string
	// again is how long to wait before asking a database that does not answer once more.
	again time.Duration
}

// SetNode says which server this is. Called before the service is started.
func (s *Service) SetNode(id string) { s.node = id }

// New builds the service.
func New(st *store.Store, cfg Config, log *slog.Logger) *Service {
	if cfg.Tick <= 0 {
		cfg.Tick = 5 * time.Minute
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 10 * time.Minute
	}
	if cfg.MaxRows <= 0 {
		cfg.MaxRows = 20000
	}
	if cfg.SLATick <= 0 {
		cfg.SLATick = 5 * time.Minute
	}
	return &Service{st: st, cfg: cfg, log: log, again: 5 * time.Second}
}

// SetAnnouncer wires delivery in. Optional: with no announcer a scheduled report still
// runs and is still kept, it is just not announced.
func (s *Service) SetAnnouncer(a Announcer) { s.announcer = a }

// Enabled reports whether the scheduler is running, which the API publishes so a page
// can tell "nothing is scheduled" from "nothing is running the schedule".
func (s *Service) Enabled() bool { return s.cfg.Enabled }

// ErrTooManyRows is returned when a run would store more rows than the cap allows.
var ErrTooManyRows = errors.New("this report would produce more rows than the limit allows")

// RunRequest is one execution of a definition.
type RunRequest struct {
	TenantID int64
	Def      model.ReportDef
	// Window overrides the definition's period. Used for an ad-hoc run over an
	// arbitrary stretch -- the incident review case, which is the one time somebody
	// wants a window that is not one of the presets.
	Window  *Interval
	Trigger string
	Actor   string
}

// Start records a run and computes it in the background.
//
// The run row exists before this returns, so the caller can answer the request with
// something a page can poll. The computation gets a context detached from the request:
// a report that takes forty seconds must not be cancelled because the browser that
// asked for it navigated away, or the only trace left is a row stuck in state running.
func (s *Service) Start(ctx context.Context, req RunRequest) (model.ReportRun, error) {
	run, err := s.begin(ctx, req)
	if err != nil {
		return run, err
	}
	go func() {
		if err := s.execute(context.WithoutCancel(ctx), req, run); err != nil {
			s.log.Warn("report run failed",
				"subsystem", "reporting", "run_id", run.ID, "report", req.Def.Name, "error", err)
		}
	}()
	return run, nil
}

// RunNow computes a report and waits for it. The scheduler uses this; the API does not.
func (s *Service) RunNow(ctx context.Context, req RunRequest) (model.ReportRun, error) {
	run, err := s.begin(ctx, req)
	if err != nil {
		return run, err
	}
	if err := s.execute(ctx, req, run); err != nil {
		return run, err
	}
	return s.st.GetReportRun(ctx, req.TenantID, run.ID)
}

func (s *Service) begin(ctx context.Context, req RunRequest) (model.ReportRun, error) {
	start, end := req.Def.Period.Resolve(time.Now())
	if req.Window != nil {
		start, end = req.Window.Start, req.Window.End
	}
	if !end.After(start) {
		return model.ReportRun{}, errors.New("the reporting period ends before it starts")
	}

	trigger := req.Trigger
	if trigger == "" {
		trigger = "manual"
	}
	var defID *int64
	if req.Def.ID != 0 {
		id := req.Def.ID
		defID = &id
	}
	return s.st.StartReportRun(ctx, model.ReportRun{
		TenantID:    req.TenantID,
		DefID:       defID,
		Name:        req.Def.Name,
		Kind:        req.Def.Kind,
		Selector:    req.Def.Selector,
		Options:     req.Def.Options,
		PeriodStart: start.UTC(),
		PeriodEnd:   end.UTC(),
		Trigger:     trigger,
		CreatedBy:   req.Actor,
	}, s.node)
}

// execute does the measurement, within the time a report may take, and completes the run,
// whatever happens.
//
// ctx ends when this server stops, and also when it loses the lease the schedule is run under,
// which takes no more than a database that does not answer for some seconds. What is then
// written down about the run is written regardless of ctx: nobody else would do it while this
// server is alive, and until it is done the report counts as running and is refused.
func (s *Service) execute(ctx context.Context, req RunRequest, run model.ReportRun) error {
	work, cancel := context.WithTimeout(ctx, s.cfg.Timeout)
	defer cancel()

	rows, summary, err := s.compute(work, req.TenantID, run)
	if err == nil {
		for i := range rows {
			rows[i].RunID = run.ID
		}
		_, err = s.st.WriteReportRows(work, req.TenantID, rows)
	}
	switch {
	case err == nil:
	case ctx.Err() != nil:
		return s.interrupted(ctx, req, run, "The report was interrupted: the server computing it was stopped, or could not reach the database for a while.", err)
	case work.Err() != nil:
		// Said in words that name the setting. The error itself is about whichever query was
		// waiting at that moment.
		err = fmt.Errorf("the report was not finished within %s, which is as long as one may take: "+
			"give it a shorter period or fewer devices, or raise reporting.timeout", s.cfg.Timeout)
		return s.failed(ctx, req, run, err)
	case store.Broken(err):
		return s.interrupted(ctx, req, run, "The report was interrupted, because the database stopped answering while it was being computed.", err)
	default:
		return s.failed(ctx, req, run, err)
	}

	if err := s.record(ctx, run, func(c context.Context) error {
		return s.st.FinishReportRun(c, req.TenantID, run.ID, summary, len(rows), nil)
	}, func(c context.Context) error {
		s.log.Info("report complete",
			"subsystem", "reporting", "run_id", run.ID, "report", run.Name,
			"kind", string(run.Kind), "rows", len(rows))
		return s.announce(c, req, run.ID)
	}); err != nil {
		return fmt.Errorf("record that the report is complete: %w", err)
	}
	return nil
}

// failed records a run against which something is to be said. A report that failed has to be
// visible where the report is looked for, not only to whoever reads the server log.
func (s *Service) failed(ctx context.Context, req RunRequest, run model.ReportRun, why error) error {
	return errors.Join(why, s.record(ctx, run, func(c context.Context) error {
		return s.st.FinishReportRun(c, req.TenantID, run.ID, map[string]any{}, 0, why)
	}))
}

// interrupted records a run that is nobody's fault, and has a scheduled one run once more.
func (s *Service) interrupted(ctx context.Context, req RunRequest, run model.ReportRun, why string, err error) error {
	if run.Trigger == "schedule" {
		why += " It is run once more, unless that has been tried already."
	}
	return errors.Join(err, s.record(ctx, run, func(c context.Context) error {
		return s.st.InterruptReportRun(c, req.TenantID, run.ID, why)
	}))
}

// record writes down what became of a run, one step after the other, and does not give up
// while the database is away. It waits for that no longer than ctx lasts, since the lease on
// the schedule is only given back when the scheduler has returned, and goes on by itself after
// that. If this server stops first, or it takes longer than a run is believed to be running,
// Recover ends the run.
func (s *Service) record(ctx context.Context, run model.ReportRun, steps ...func(context.Context) error) error {
	own := context.WithoutCancel(ctx)
	until := time.Now().Add(max(time.Hour, 2*s.cfg.Timeout))
	done := make(chan error, 1)
	go func() {
		for _, step := range steps {
			for {
				c, cancel := context.WithTimeout(own, 30*time.Second)
				err := step(c)
				cancel()
				if err == nil {
					break
				}
				if !store.Broken(err) || time.Now().After(until) {
					s.log.Error("could not record what became of a report run",
						"subsystem", "reporting", "run_id", run.ID, "report", run.Name, "error", err)
					done <- err
					return
				}
				s.log.Warn("the database does not answer, so what became of a report is recorded later",
					"subsystem", "reporting", "run_id", run.ID, "report", run.Name, "error", err)
				time.Sleep(s.again)
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	// It has usually been written by now, or is about to be.
	select {
	case err := <-done:
		return err
	case <-time.After(time.Second):
		return ctx.Err()
	}
}

// announce tells the channel of a report that it has finished. It may be asked again.
func (s *Service) announce(ctx context.Context, req RunRequest, runID int64) error {
	if s.announcer == nil || req.Def.ChannelID == nil {
		return nil
	}
	run, err := s.st.GetReportRun(ctx, req.TenantID, runID)
	if err == nil {
		err = s.announcer.AnnounceReport(ctx, *req.Def.ChannelID, run)
	}
	if err != nil && !store.Broken(err) {
		// A report that could not be announced is still a report. The failure belongs
		// in the log and in the notification subsystem's own delivery record, not in
		// the run's error field -- marking the run failed would say the figures are
		// wrong, which they are not.
		s.log.Warn("could not announce a finished report",
			"subsystem", "reporting", "run_id", runID, "error", err)
		return nil
	}
	return err
}

// compute dispatches on the kind and returns the rows and the headline.
func (s *Service) compute(ctx context.Context, tenantID int64, run model.ReportRun) ([]model.ReportRow, map[string]any, error) {
	devices, sites, err := s.scope(ctx, tenantID, run.Selector)
	if err != nil {
		return nil, nil, err
	}
	if len(devices) == 0 {
		// Not an error: a scope that matches nothing is a configuration mistake, and
		// the report that says "0 devices matched" is how somebody finds out. Failing
		// instead would make a mistyped site name look like a broken product.
		return nil, map[string]any{"devices": 0, "matched_nothing": true}, nil
	}

	window := Interval{Start: run.PeriodStart, End: run.PeriodEnd}
	switch run.Kind {
	case model.ReportAvailability:
		return s.availability(ctx, tenantID, run, devices, sites, window)
	case model.ReportCapacity:
		return s.capacity(ctx, tenantID, run, devices, sites, window)
	case model.ReportInventory:
		return s.inventory(ctx, tenantID, run, devices, sites, window)
	}
	return nil, nil, store.Refusal(fmt.Sprintf("unknown report kind %q", run.Kind))
}

// scope expands a selector into the devices it matches.
//
// Matched in Go against the same Selector.Matches the alert rules and maintenance
// windows use, rather than translated into SQL. One implementation of what "the London
// access layer" means is worth more than the round trips saved: a report that covered a
// different set of devices from the rule that alerts on them would be the kind of
// discrepancy nobody finds until it matters.
func (s *Service) scope(ctx context.Context, tenantID int64, sel model.Selector) ([]model.Device, map[int64]string, error) {
	sites, err := s.st.SiteNames(ctx, tenantID)
	if err != nil {
		return nil, nil, err
	}
	var devices []model.Device
	err = s.st.EachDevice(ctx, tenantID, func(d model.Device) error {
		if sel.IsEmpty() || sel.Matches(d) {
			devices = append(devices, d)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	sort.Slice(devices, func(i, j int) bool { return devices[i].Hostname < devices[j].Hostname })
	return devices, sites, nil
}

func deviceIDs(devices []model.Device) []int64 {
	out := make([]int64, 0, len(devices))
	for _, d := range devices {
		out = append(out, d.ID)
	}
	return out
}

// ---------------------------------------------------------------------------
// Availability
// ---------------------------------------------------------------------------

func (s *Service) availability(ctx context.Context, tenantID int64, run model.ReportRun,
	devices []model.Device, sites map[int64]string, window Interval) ([]model.ReportRow, map[string]any, error) {

	m, err := s.measure(ctx, tenantID, devices, window)
	if err != nil {
		return nil, nil, err
	}

	rows := make([]model.ReportRow, 0, len(devices))
	figures := make([]Availability, 0, len(devices))
	for _, d := range devices {
		a := ComputeAvailability(m.inputFor(d, window, run.Options))
		figures = append(figures, a)
		rows = append(rows, a.Row(d, sites[siteOf(d)]))
	}

	summary := AvailabilitySummary(figures, run.Options)
	summary["period_days"] = int(window.Duration().Hours() / 24)
	return s.trim(rows, run.Options), summary, nil
}

// measurements is everything ComputeAvailability needs about a set of devices over a
// window, gathered once.
//
// This is extracted rather than inlined into the availability report because the service
// level evaluator needs exactly the same four things over exactly the same window, and
// two gatherings of the same measurements is how an SLA page and an availability report
// come to disagree about the same month. There is one query set, so there is one answer.
type measurements struct {
	counts      map[int64]store.ReachabilityCount
	outages     map[int64][]Interval
	dependency  map[int64][]Interval
	rootCauses  map[int64][]string
	maintenance map[int64][]Interval
}

// inputFor assembles one device's input. The options come from the caller, because an
// objective and a report may legitimately apply different exclusions to the same
// measurements -- what they may not do is measure differently.
func (m measurements) inputFor(d model.Device, window Interval, opts model.ReportOptions) AvailabilityInput {
	c := m.counts[d.ID]
	return AvailabilityInput{
		Device:          d,
		Window:          window,
		PollIntervalSec: c.PollIntervalSec,
		SeenBuckets:     c.SeenBuckets,
		Outages:         m.outages[d.ID],
		Maintenance:     m.maintenance[d.ID],
		Dependency:      m.dependency[d.ID],
		RootCauses:      m.rootCauses[d.ID],
		Options:         opts,
	}
}

// measure gathers the four measurements for a set of devices over a window.
func (s *Service) measure(ctx context.Context, tenantID int64,
	devices []model.Device, window Interval) (measurements, error) {

	m := measurements{
		counts:      map[int64]store.ReachabilityCount{},
		outages:     map[int64][]Interval{},
		dependency:  map[int64][]Interval{},
		rootCauses:  map[int64][]string{},
		maintenance: map[int64][]Interval{},
	}
	ids := deviceIDs(devices)

	counts, err := s.st.ReachabilityCounts(ctx, tenantID, ids, window.Start, window.End)
	if err != nil {
		return m, fmt.Errorf("counting poll cycles: %w", err)
	}
	outages, err := s.st.ReachabilityOutages(ctx, tenantID, ids, window.Start, window.End)
	if err != nil {
		return m, fmt.Errorf("reading outages: %w", err)
	}
	suppressed, err := s.st.DependencySuppressed(ctx, tenantID, ids, window.Start, window.End)
	if err != nil {
		return m, fmt.Errorf("reading attributed downtime: %w", err)
	}
	maintenance, err := s.maintenanceByDevice(ctx, tenantID, devices, window)
	if err != nil {
		return m, fmt.Errorf("reading maintenance windows: %w", err)
	}

	for _, c := range counts {
		m.counts[c.DeviceID] = c
	}
	for _, o := range outages {
		m.outages[o.DeviceID] = append(m.outages[o.DeviceID],
			Interval{Start: o.Start, End: o.End})
	}
	for _, iv := range suppressed {
		m.dependency[iv.DeviceID] = append(m.dependency[iv.DeviceID],
			Interval{Start: iv.Start, End: iv.End})
		if iv.RootCause != "" {
			m.rootCauses[iv.DeviceID] = append(m.rootCauses[iv.DeviceID], iv.RootCause)
		}
	}
	m.maintenance = maintenance
	return m, nil
}

// maintenanceByDevice resolves which declared windows covered which devices.
//
// The windows carry selectors, so this is the same Go matching used to scope the report
// itself -- and it has to be, because a maintenance window scoped to a role must cover
// exactly the devices the suppression engine covered at the time, or the report
// disagrees with the alerts it is describing.
func (s *Service) maintenanceByDevice(ctx context.Context, tenantID int64,
	devices []model.Device, window Interval) (map[int64][]Interval, error) {

	windows, _, err := s.st.ListMaintenance(ctx, tenantID, store.MaintenanceFilter{
		State: "all", Limit: 2000,
	})
	if err != nil {
		return nil, err
	}
	out := map[int64][]Interval{}
	for _, mw := range windows {
		iv, ok := Interval{Start: mw.StartsAt, End: mw.EndsAt}.Clip(window.Start, window.End)
		if !ok {
			continue
		}
		for _, d := range devices {
			if mw.Selector.IsEmpty() || mw.Selector.Matches(d) {
				out[d.ID] = append(out[d.ID], iv)
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Capacity
// ---------------------------------------------------------------------------

func (s *Service) capacity(ctx context.Context, tenantID int64, run model.ReportRun,
	devices []model.Device, sites map[int64]string, window Interval) ([]model.ReportRow, map[string]any, error) {

	metric := run.Options.Metric
	if metric == "" {
		metric = model.MetricIfUtilOutPct
	}
	byID := map[int64]model.Device{}
	for _, d := range devices {
		byID[d.ID] = d
	}

	var (
		stats  []store.CapacityStat
		ifaces = map[int64]model.Interface{}
		err    error
	)

	if model.IsInterfaceMetric(metric) {
		var ifIDs []int64
		err = s.st.EachInterface(ctx, tenantID, func(i model.Interface) error {
			if _, ok := byID[i.DeviceID]; !ok {
				return nil
			}
			if run.Options.PhysicalOnly && !i.IsPhysical() {
				return nil
			}
			if !run.Selector.MatchesInterface(i) {
				return nil
			}
			ifaces[i.ID] = i
			ifIDs = append(ifIDs, i.ID)
			return nil
		})
		if err != nil {
			return nil, nil, fmt.Errorf("listing interfaces: %w", err)
		}
		if len(ifIDs) == 0 {
			return nil, map[string]any{"subjects": 0, "matched_nothing": true, "metric": metric}, nil
		}
		stats, err = s.st.InterfaceCapacity(ctx, tenantID, metric, ifIDs, window.Start, window.End)
	} else {
		stats, err = s.st.DeviceCapacity(ctx, tenantID, metric, deviceIDs(devices), window.Start, window.End)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("reading utilisation: %w", err)
	}

	rows := make([]model.ReportRow, 0, len(stats))
	figures := make([]Capacity, 0, len(stats))
	for _, st := range stats {
		dev, ok := byID[st.DeviceID]
		if !ok {
			continue
		}
		var iface *model.Interface
		var speed uint64
		if st.IfID != 0 {
			if i, ok := ifaces[st.IfID]; ok {
				iface = &i
				speed = i.SpeedBps
			}
		}
		c := ComputeCapacity(st, speed, run.Options)
		figures = append(figures, c)
		rows = append(rows, c.Row(dev, iface, sites[siteOf(dev)]))
	}

	summary := CapacitySummary(figures, run.Options)
	summary["metric"] = metric
	summary["period_days"] = int(window.Duration().Hours() / 24)
	if run.Options.TopN > 0 && len(rows) > run.Options.TopN {
		// The summary counts every subject measured; the rows keep the worst N. Said
		// explicitly in the summary, because a report whose headline covers four
		// thousand interfaces and whose table shows fifty has to say so or the two read
		// as contradicting each other.
		summary["rows_truncated_to"] = run.Options.TopN
	}
	return s.trim(rows, run.Options), summary, nil
}

// ---------------------------------------------------------------------------
// Inventory
// ---------------------------------------------------------------------------

func (s *Service) inventory(ctx context.Context, tenantID int64, run model.ReportRun,
	devices []model.Device, sites map[int64]string, window Interval) ([]model.ReportRow, map[string]any, error) {

	ids := deviceIDs(devices)
	lastSample, err := s.st.LastSampleAt(ctx, tenantID, ids, window.Start, window.End)
	if err != nil {
		return nil, nil, fmt.Errorf("reading last samples: %w", err)
	}
	ifCounts, err := s.st.InterfaceCountsByDevice(ctx, tenantID, ids)
	if err != nil {
		return nil, nil, fmt.Errorf("counting interfaces: %w", err)
	}

	rows := make([]model.ReportRow, 0, len(devices))
	silent, interfaces := 0, 0
	for _, d := range devices {
		row, inv := InventoryRow(InventoryInput{
			Device:     d,
			Interfaces: ifCounts[d.ID],
			LastSample: lastSample[d.ID],
			Window:     window,
		}, sites[siteOf(d)])
		if inv.Silent {
			silent++
		}
		interfaces += ifCounts[d.ID]
		rows = append(rows, row)
	}

	summary := InventorySummary(devices, silent, interfaces)
	summary["period_days"] = int(window.Duration().Hours() / 24)
	return s.trim(rows, run.Options), summary, nil
}

// ---------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------

// trim applies the row cap and the top-N, in report order.
func (s *Service) trim(rows []model.ReportRow, opts model.ReportOptions) []model.ReportRow {
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].SortKey != rows[j].SortKey {
			return rows[i].SortKey < rows[j].SortKey
		}
		return rows[i].Subject < rows[j].Subject
	})
	if opts.TopN > 0 && len(rows) > opts.TopN {
		rows = rows[:opts.TopN]
	}
	if len(rows) > s.cfg.MaxRows {
		rows = rows[:s.cfg.MaxRows]
	}
	return rows
}

func siteOf(d model.Device) int64 {
	if d.SiteID == nil {
		return 0
	}
	return *d.SiteID
}
