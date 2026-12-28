-- Reporting: availability and capacity over a period, as evidence rather than a view.
--
-- Three decisions are built into these tables, and all three are about honesty rather
-- than about storage.
--
-- 1. A RUN IS KEPT, NOT RECOMPUTED. Everything else in this product is a live query
--    over current state. A report is not: the moment a figure like "99.93% availability
--    in November" is quoted to a customer, in a contract or at a review, it has to be
--    reproducible by whoever is asked about it six months later. Recomputing it would
--    silently change it -- a device renamed, a poll interval edited, a maintenance
--    window added after the fact, retention having dropped the samples it was built
--    from. So a run stores its window, its scope, its options, its figures AND the
--    names of its subjects as they were. report_rows.subject is a snapshot for exactly
--    this reason: a report that reads "device 4812" after the switch was replaced is
--    not evidence of anything.
--
-- 2. THE DENOMINATOR IS STORED ALONGSIDE THE NUMBER. An availability figure without
--    the time it was computed over, the time that was excluded, and the time nobody
--    measured is not a measurement; it is a claim. Most products print one percentage
--    and fold every inconvenience into it: a collector that was down counts as the
--    device being up, planned work counts as an outage or silently does not, and a
--    device that was unreachable because its upstream failed is charged with the
--    upstream's outage. Every one of those is recorded separately here, and the UI and
--    the CSV both carry them, because an operator who cannot see the denominator
--    cannot defend the number.
--
-- 3. A PROJECTION MAY REFUSE TO PROJECT. The capacity report fits a trend and converts
--    it into "days until this link reaches its threshold". That arithmetic is willing
--    to produce a confident number from pure noise, and a confident wrong date is worse
--    than no date: somebody budgets against it. The fit quality is stored with the
--    projection so the report can decline to show one, and the reason is in the row.

-- ---------------------------------------------------------------------------
-- Definitions
-- ---------------------------------------------------------------------------

-- A saved report: what to measure, over whom, for how long, and whether to run itself.
CREATE TABLE IF NOT EXISTS report_defs (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL,
    kind        TEXT        NOT NULL,
    enabled     BOOLEAN     NOT NULL DEFAULT TRUE,

    -- The same selector the alert rules and maintenance windows use. Reusing it means
    -- "the London access layer" is one idea in this product rather than three, and a
    -- report scoped the same way as a rule covers the same devices by construction.
    selector    JSONB       NOT NULL DEFAULT '{}'::jsonb,

    -- The window, as an intention rather than as two timestamps. A saved report means
    -- "the last 30 days" or "last calendar month", and storing the resolved dates would
    -- make a monthly report run against November for ever. There is deliberately no
    -- second column holding a day count beside it: two fields that can disagree about
    -- the same window is a state nobody can read, and the one question it would answer
    -- -- an arbitrary window for an incident review -- is answered by passing explicit
    -- dates to a single ad-hoc run, which is where that need actually arises.
    period      TEXT        NOT NULL DEFAULT 'last_30d',

    -- Per-kind knobs: the SLA target to compare against, the utilisation threshold a
    -- projection aims at, the fit quality below which it declines to project.
    options     JSONB       NOT NULL DEFAULT '{}'::jsonb,

    -- Running itself. A report nobody runs is the most common way reporting fails in
    -- this market: it exists, it is correct, and it is opened once during the
    -- evaluation and never again.
    schedule      TEXT      NOT NULL DEFAULT 'off',
    schedule_hour INT       NOT NULL DEFAULT 6,
    next_run_at   TIMESTAMPTZ,

    -- Where the finished report is announced. Deliberately a channel and not a route:
    -- a route exists to decide which of many faults reach a destination, and a report
    -- is addressed rather than matched -- "the monthly availability report goes to the
    -- NOC channel" is the whole of the routing decision. A paging channel is refused at
    -- save time; waking somebody at 06:00 for a report that says everything is fine is
    -- how a paging integration gets muted, and then the real page is missed too.
    channel_id  BIGINT      REFERENCES notify_channels(id) ON DELETE SET NULL,

    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by  TEXT        NOT NULL DEFAULT '',

    CONSTRAINT report_defs_kind_chk
        CHECK (kind IN ('availability', 'capacity', 'inventory')),
    CONSTRAINT report_defs_period_chk
        CHECK (period IN ('last_7d', 'last_30d', 'last_90d', 'last_month', 'last_quarter')),
    CONSTRAINT report_defs_schedule_chk
        CHECK (schedule IN ('off', 'daily', 'weekly', 'monthly')),
    CONSTRAINT report_defs_hour_chk
        CHECK (schedule_hour >= 0 AND schedule_hour <= 23)
);

CREATE UNIQUE INDEX IF NOT EXISTS report_defs_tenant_name_idx
    ON report_defs (tenant_id, lower(name));

-- What the scheduler claims. Partial, so the index is the size of the schedule rather
-- than the size of the catalogue.
CREATE INDEX IF NOT EXISTS report_defs_due_idx
    ON report_defs (next_run_at)
    WHERE enabled AND schedule <> 'off';

-- ---------------------------------------------------------------------------
-- Runs
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS report_runs (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,

    -- SET NULL rather than CASCADE: deleting the definition must not delete the
    -- evidence. A figure that was quoted outlives the saved query that produced it,
    -- and somebody deleting a report they no longer want is not saying the numbers
    -- they already published were wrong.
    def_id      BIGINT      REFERENCES report_defs(id) ON DELETE SET NULL,

    -- Snapshots, for the same reason.
    name        TEXT        NOT NULL,
    kind        TEXT        NOT NULL,
    selector    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    options     JSONB       NOT NULL DEFAULT '{}'::jsonb,

    -- The resolved window. Half-open [start, end): a sample at exactly the boundary
    -- belongs to one period, not to both, or two adjacent monthly reports disagree
    -- with their own sum.
    period_start TIMESTAMPTZ NOT NULL,
    period_end   TIMESTAMPTZ NOT NULL,

    state       TEXT        NOT NULL DEFAULT 'running',
    trigger     TEXT        NOT NULL DEFAULT 'manual',

    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    duration_ms INT,
    error       TEXT        NOT NULL DEFAULT '',

    -- The headline figures, and -- as importantly -- the coverage they were computed
    -- from. See the file header.
    summary     JSONB       NOT NULL DEFAULT '{}'::jsonb,
    row_count   INT         NOT NULL DEFAULT 0,

    created_by  TEXT        NOT NULL DEFAULT '',

    CONSTRAINT report_runs_state_chk
        CHECK (state IN ('running', 'complete', 'failed')),
    CONSTRAINT report_runs_trigger_chk
        CHECK (trigger IN ('manual', 'schedule')),
    -- A window that ends before it starts would produce a negative denominator and a
    -- percentage above a hundred, which is the kind of number that destroys trust in
    -- every other number on the page.
    CONSTRAINT report_runs_window_chk
        CHECK (period_end > period_start)
);

CREATE INDEX IF NOT EXISTS report_runs_tenant_idx
    ON report_runs (tenant_id, started_at DESC);
CREATE INDEX IF NOT EXISTS report_runs_def_idx
    ON report_runs (def_id, started_at DESC) WHERE def_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Rows
-- ---------------------------------------------------------------------------

-- One row per subject per run: a device for availability and inventory, an interface
-- for capacity.
CREATE TABLE IF NOT EXISTS report_rows (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    run_id      BIGINT      NOT NULL REFERENCES report_runs(id) ON DELETE CASCADE,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,

    -- Kept so the UI can link back to a device that still exists, nulled when it does
    -- not. The row stays readable either way, which is the point of the snapshots.
    device_id   BIGINT      REFERENCES devices(id) ON DELETE SET NULL,
    if_id       BIGINT      REFERENCES interfaces(id) ON DELETE SET NULL,

    subject     TEXT        NOT NULL,
    detail      TEXT        NOT NULL DEFAULT '',
    site_name   TEXT        NOT NULL DEFAULT '',
    role        TEXT        NOT NULL DEFAULT '',

    -- The figure the report is ordered by -- worst availability first, highest
    -- utilisation first. A column rather than a JSONB expression because ordering a
    -- thousand rows by a key the database cannot index is how a report page becomes
    -- slow in exactly the estates that need it most.
    sort_key    DOUBLE PRECISION NOT NULL DEFAULT 0,

    metrics     JSONB       NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX IF NOT EXISTS report_rows_run_idx ON report_rows (run_id, sort_key);

-- ---------------------------------------------------------------------------
-- Announcing a finished report
-- ---------------------------------------------------------------------------

-- The notification subsystem learns one more kind of subject. A report is not a fault:
-- it is never paged, it is never grouped with alerts, and it carries no severity worth
-- escalating. What it shares with an alert is the part worth sharing -- the outbox, the
-- retry policy, the delivery log and the guard on where a channel may point -- so it
-- travels the same road rather than growing a second sender with its own bugs.
ALTER TABLE notify_outbox
    ADD COLUMN IF NOT EXISTS report_run_id BIGINT REFERENCES report_runs(id) ON DELETE SET NULL;

ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_kind_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_kind_chk CHECK (kind IN (
    'alert.fire', 'alert.resolve', 'alert.ack',
    'incident.open', 'incident.resolve', 'report.ready', 'test'));

-- A report is addressed to a channel, not matched by a route, so -- like a test -- it
-- has no route to name.
ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_route_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_route_chk
    CHECK (kind IN ('test', 'report.ready') OR route_id IS NOT NULL);

CREATE OR REPLACE FUNCTION notify_outbox_subject_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.kind = 'report.ready' THEN
        IF NEW.report_run_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind report.ready names no report run'
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.kind <> 'test'
       AND NEW.alert_id IS NULL
       AND NEW.incident_id IS NULL THEN
        RAISE EXCEPTION
            'notify_outbox row of kind % names neither an alert nor an incident', NEW.kind
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- One announcement per run per channel, whatever retries or restarts happen in
-- between. Partial and unique for the same reason the alert equivalents are: making
-- the second enqueue a no-op in the database is the only version of this that holds
-- when two collectors wake up at the same time.
CREATE UNIQUE INDEX IF NOT EXISTS notify_outbox_report_idx
    ON notify_outbox (channel_id, report_run_id)
    WHERE report_run_id IS NOT NULL;
