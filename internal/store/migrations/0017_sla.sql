-- Service level objectives: a commitment tracked while it can still be kept.
--
-- The availability report that 0015 introduced answers "what was it last month". This
-- answers "are we going to miss, and how much room is left", and the difference between
-- those two questions is the difference between evidence and operations. Four decisions
-- are built into these tables.
--
-- 1. THE OBJECTIVE AND THE PERIOD ARE SEPARATE ROWS, AND THE PERIOD SNAPSHOTS THE
--    OBJECTIVE. An objective is edited: a target is renegotiated, a scope grows, an
--    exclusion is added. A period is evidence, and evidence that changes when somebody
--    edits a setting is not evidence. So every period carries its own copy of the name,
--    window, aggregation and target that produced it. A page showing "November: met
--    99.93% against 99.9%" is still true next March after the target was moved to
--    99.95%, and the reason the figures look different between two months is visible in
--    the rows rather than hidden in an edit nobody can see.
--
-- 2. A CLOSED PERIOD IS NEVER RECOMPUTED. While a period is open its figures are
--    to-date and move with every evaluation. When it ends it is evaluated once more and
--    then frozen, because the samples it was computed from are on a retention clock and
--    will be gone long before the contract review is. Recomputing a closed period after
--    the raw samples have been pruned does not produce a better figure; it produces a
--    different and worse one, from whatever happens to be left. The state column is
--    what makes that rule enforceable rather than a convention.
--
-- 3. THE BUDGET IS STORED AS THREE SECONDS COLUMNS, NOT AS A PERCENTAGE. An error
--    budget is spent in minutes and planned against in minutes. Storing only the
--    attainment percentage and re-deriving the budget for display would mean the figure
--    on the page depends on the period length used to derive it, and a leap-day month
--    would quietly disagree with itself. budget_sec, consumed_sec and remaining_sec are
--    written together from one computation so that consumed + remaining = budget always
--    holds, including in the breached case where remaining is zero and consumed exceeds
--    the budget.
--
-- 4. ATTAINMENT IS NULLABLE AND THAT IS LOAD-BEARING. Zero per cent available and "we
--    have no idea" are opposite findings. A device nobody polled, a period in which the
--    collector was down, a scope that matched nothing -- all of these produce no
--    attainment, and a product that renders them as 0% invents an outage, while one
--    that renders them as 100% invents a healthy month. Null, plus the coverage figure
--    beside it, is the only honest answer, and the compliance column says
--    'uncertified' or 'no_data' rather than passing a verdict the evidence cannot
--    support.

-- ---------------------------------------------------------------------------
-- Objectives
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sla_objectives (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL,
    description TEXT        NOT NULL DEFAULT '',
    enabled     BOOLEAN     NOT NULL DEFAULT TRUE,

    -- The same selector the alert rules, maintenance windows and reports use. An
    -- objective scoped "the London access layer" covers exactly the devices a rule
    -- scoped the same way covers, by construction rather than by coincidence.
    selector    JSONB       NOT NULL DEFAULT '{}'::jsonb,

    -- calendar_month | calendar_quarter | rolling_30d, resolved in UTC. Stored as the
    -- intention rather than as dates for the same reason report_defs.period is: an
    -- objective means "every calendar month", and storing resolved boundaries would
    -- pin it to one of them for ever.
    window_kind TEXT        NOT NULL DEFAULT 'calendar_month',

    -- fleet | per_device. Which one is in force changes the headline by orders of
    -- magnitude on a large estate, so it is stored per objective and printed next to
    -- every figure it produced.
    aggregate   TEXT        NOT NULL DEFAULT 'fleet',

    target_pct  DOUBLE PRECISION NOT NULL DEFAULT 99.9,

    -- The exclusions, with the same meanings as the availability report's options of
    -- the same names -- and passed to the same Go computation, so an objective and a
    -- report over one scope and window cannot produce two different numbers.
    exclude_maintenance    BOOLEAN NOT NULL DEFAULT TRUE,
    attribute_dependencies BOOLEAN NOT NULL DEFAULT TRUE,

    -- The share of a period that must have been measured before attainment becomes a
    -- verdict rather than a figure. This is the knob that stops a month in which the
    -- collector was down for a week from being certified as a good month.
    min_coverage_pct DOUBLE PRECISION NOT NULL DEFAULT 95,

    -- Where a breach, or a budget on course to be exhausted, is announced. Nullable:
    -- an objective with no channel is still evaluated and still shown, it just waits
    -- to be looked at. ON DELETE SET NULL rather than CASCADE, because deleting a chat
    -- integration must not delete the commitment it happened to announce to.
    channel_id  BIGINT      REFERENCES notify_channels(id) ON DELETE SET NULL,

    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by  TEXT        NOT NULL DEFAULT '',

    CONSTRAINT sla_objectives_name_unique UNIQUE (tenant_id, name),
    CONSTRAINT sla_objectives_target_sane CHECK (target_pct > 0 AND target_pct < 100),
    CONSTRAINT sla_objectives_coverage_sane CHECK (min_coverage_pct >= 0 AND min_coverage_pct <= 100),
    CONSTRAINT sla_objectives_window_known CHECK (
        window_kind IN ('calendar_month', 'calendar_quarter', 'rolling_30d')),
    CONSTRAINT sla_objectives_aggregate_known CHECK (
        aggregate IN ('fleet', 'per_device'))
);

CREATE INDEX IF NOT EXISTS sla_objectives_tenant_idx
    ON sla_objectives (tenant_id, enabled, name);

-- ---------------------------------------------------------------------------
-- Periods
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS sla_periods (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id    BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    objective_id BIGINT      NOT NULL REFERENCES sla_objectives(id) ON DELETE CASCADE,

    -- The objective as it stood when this period was computed. See decision 1.
    name         TEXT        NOT NULL,
    window_kind  TEXT        NOT NULL,
    aggregate    TEXT        NOT NULL,
    target_pct   DOUBLE PRECISION NOT NULL,

    -- End is exclusive, so consecutive periods tile exactly and no second is counted
    -- twice or missed.
    period_start TIMESTAMPTZ NOT NULL,
    period_end   TIMESTAMPTZ NOT NULL,
    state        TEXT        NOT NULL DEFAULT 'open',

    -- Nullable on purpose. See decision 4.
    attained_pct DOUBLE PRECISION,
    coverage_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
    compliance   TEXT        NOT NULL DEFAULT 'no_data',

    budget_sec    BIGINT     NOT NULL DEFAULT 0,
    consumed_sec  BIGINT     NOT NULL DEFAULT 0,
    remaining_sec BIGINT     NOT NULL DEFAULT 0,

    -- Nullable because a period too young to extrapolate from has no honest rate, and
    -- a closed one has no use for a prediction.
    burn_rate    DOUBLE PRECISION,
    exhausts_at  TIMESTAMPTZ,

    -- The downtime split the same four ways the availability report splits it, so that
    -- the denominator travels with the number.
    down_sec        BIGINT  NOT NULL DEFAULT 0,
    dependency_sec  BIGINT  NOT NULL DEFAULT 0,
    maintenance_sec BIGINT  NOT NULL DEFAULT 0,
    unknown_sec     BIGINT  NOT NULL DEFAULT 0,

    devices          INTEGER NOT NULL DEFAULT 0,
    devices_measured INTEGER NOT NULL DEFAULT 0,
    devices_missing  INTEGER NOT NULL DEFAULT 0,
    outages          INTEGER NOT NULL DEFAULT 0,

    -- Whatever the aggregation, the worst device is reported. Under fleet weighting it
    -- is the thing the headline hides; it is always the first thing anybody asks.
    worst_device TEXT        NOT NULL DEFAULT '',
    worst_pct    DOUBLE PRECISION,

    -- So that an announcement happens once. A breach that re-announces on every
    -- evaluation tick is a breach nobody reads, and the second copy is the one that
    -- gets the channel muted.
    breached_at      TIMESTAMPTZ,
    risk_notified_at TIMESTAMPTZ,

    evaluated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    note         TEXT        NOT NULL DEFAULT '',

    -- One row per objective per period. This is what makes evaluation idempotent: two
    -- collectors evaluating the same open period race to the same upsert rather than
    -- producing two conflicting accounts of the same month.
    CONSTRAINT sla_periods_unique UNIQUE (objective_id, period_start),
    CONSTRAINT sla_periods_state_known CHECK (state IN ('open', 'closed')),
    CONSTRAINT sla_periods_window_sane CHECK (period_end > period_start),
    CONSTRAINT sla_periods_compliance_known CHECK (
        compliance IN ('meeting', 'at_risk', 'breached', 'uncertified', 'no_data'))
);

-- The catalogue reads the current period for every objective on one page, and the
-- history reads a tenant's periods newest-first.
CREATE INDEX IF NOT EXISTS sla_periods_objective_idx
    ON sla_periods (objective_id, period_start DESC);
CREATE INDEX IF NOT EXISTS sla_periods_tenant_idx
    ON sla_periods (tenant_id, period_start DESC);
CREATE INDEX IF NOT EXISTS sla_periods_open_idx
    ON sla_periods (tenant_id, state) WHERE state = 'open';

-- ---------------------------------------------------------------------------
-- Device contributions
-- ---------------------------------------------------------------------------

-- Which devices made the number what it is.
--
-- A headline figure with no way to get from it to the devices that produced it is a
-- figure that gets disputed and cannot be defended. These rows are the answer to "which
-- devices spent the budget", and they are written per evaluation for the open period and
-- frozen with it when it closes.
--
-- Deliberately not every device in scope on a large estate: the row cap is applied at
-- write time, worst-first, because an objective over four thousand devices does not need
-- four thousand rows per period to answer the only question anybody asks of it. The
-- device count on the period row says how many there were, so the truncation is visible
-- rather than implied.
CREATE TABLE IF NOT EXISTS sla_device_periods (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id  BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    period_id  BIGINT      NOT NULL REFERENCES sla_periods(id) ON DELETE CASCADE,

    -- Nullable, and the hostname beside it is a snapshot. A device deleted from
    -- monitoring after a bad month must not take the evidence of that month with it --
    -- that would make deleting a device a way to improve last quarter's figures.
    device_id  BIGINT      REFERENCES devices(id) ON DELETE SET NULL,
    hostname   TEXT        NOT NULL,
    site_name  TEXT        NOT NULL DEFAULT '',
    role       TEXT        NOT NULL DEFAULT '',

    up_pct       DOUBLE PRECISION,
    coverage_pct DOUBLE PRECISION NOT NULL DEFAULT 0,
    met          BOOLEAN,

    down_sec        BIGINT  NOT NULL DEFAULT 0,
    dependency_sec  BIGINT  NOT NULL DEFAULT 0,
    maintenance_sec BIGINT  NOT NULL DEFAULT 0,
    unknown_sec     BIGINT  NOT NULL DEFAULT 0,

    outages      INTEGER NOT NULL DEFAULT 0,
    longest_sec  BIGINT  NOT NULL DEFAULT 0,
    mttr_sec     BIGINT  NOT NULL DEFAULT 0,

    -- The devices the correlation engine blamed instead of this one, named at the time.
    root_causes  TEXT    NOT NULL DEFAULT '',

    CONSTRAINT sla_device_periods_unique UNIQUE (period_id, hostname)
);

CREATE INDEX IF NOT EXISTS sla_device_periods_period_idx
    ON sla_device_periods (period_id, up_pct NULLS FIRST);

-- ---------------------------------------------------------------------------
-- Notifications
-- ---------------------------------------------------------------------------

-- A breach is announced through the same outbox, with the same retry and the same
-- delivery record, as everything else this product sends. A second notification path
-- would be a second thing to get wrong on the day it matters -- so what follows is the
-- minimum needed to let an existing path carry two more kinds, and nothing else.
ALTER TABLE notify_outbox
    ADD COLUMN IF NOT EXISTS sla_period_id BIGINT REFERENCES sla_periods(id) ON DELETE SET NULL;

ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_kind_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_kind_chk CHECK (kind IN (
    'alert.fire', 'alert.resolve', 'alert.ack',
    'incident.open', 'incident.resolve', 'report.ready', 'push.finished',
    'sla.breach', 'sla.at_risk', 'test'));

-- Like a report and a push, an SLA message is addressed to the channel its objective
-- names rather than matched by a route. A route exists to decide which of many faults
-- reach a destination, and a breach is not one of many faults -- it is the accounting.
ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_route_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_route_chk
    CHECK (kind IN ('test', 'report.ready', 'push.finished', 'sla.breach', 'sla.at_risk')
           OR route_id IS NOT NULL);

-- The subject guarantee, extended. A row that cannot say which period it is about is a
-- row nobody can explain when they are asked why it was sent, and the guarantee is
-- wanted at insert -- which is why it is a trigger rather than a CHECK. See 0014 for the
-- full argument: the subject links are nulled rather than cascaded so that the record of
-- what was sent outlives the thing it was about, and PostgreSQL re-evaluates a CHECK
-- during that SET NULL, which would turn "delete an objective" into a constraint
-- violation against history that is supposed to survive it.
CREATE OR REPLACE FUNCTION notify_outbox_subject_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.kind = 'report.ready' THEN
        IF NEW.report_run_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind report.ready names no report run'
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.kind = 'push.finished' THEN
        IF NEW.push_job_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind push.finished names no push job'
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.kind IN ('sla.breach', 'sla.at_risk') THEN
        IF NEW.sla_period_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind % names no service level period', NEW.kind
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

-- One announcement per period per kind per channel, enforced where it cannot be raced.
--
-- The evaluator also records breached_at and risk_notified_at and checks them before
-- enqueuing, but that check and the insert are not one atomic act: two collectors
-- evaluating the same open period can both read a null and both decide to announce. The
-- timestamps make the common case cheap and readable; this index makes the duplicate
-- impossible. Both are wanted, because a breach announced twice is the message that gets
-- the channel muted, and a muted channel is how the next one goes unread.
--
-- The kind is part of the key because one period legitimately produces two messages: the
-- warning while there was still time to act, and the breach when there was not.
CREATE UNIQUE INDEX IF NOT EXISTS notify_outbox_sla_idx
    ON notify_outbox (channel_id, sla_period_id, kind)
    WHERE sla_period_id IS NOT NULL;
