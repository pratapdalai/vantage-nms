-- 0016: configuration push and restore.
--
-- The first schema in this product that records changes the product MADE, rather than
-- observations it collected. Everything else here can be recomputed from the network;
-- none of this can, because the network it described has already been changed.
--
-- That difference drives three decisions:
--
--   1. A job snapshots its subject. The template's name, the source version's label,
--      the device's hostname and platform, the options and the selector are copied in
--      at planning time. A job that ran in March must still read correctly in
--      September, after the template has been edited, the device renamed, and the
--      source version pruned by retention. This is the same discipline the reporting
--      tables settled on, for the same reason, and here it matters more: a report that
--      has gone stale is misleading, and a change record that has gone stale is
--      evidence nobody can rely on.
--
--   2. The plan is stored twice, sealed and redacted, exactly as a configuration
--      version is. The sealed copy is what would be sent; the redacted copy is what is
--      served, approved and read six months later. A product that stored only the
--      redacted form could not execute it -- it would push the literal string
--      "[secret:password:a1b2c3]" into a device as somebody's password -- and one that
--      stored only the sealed form could not show anybody what they were approving.
--
--   3. Nothing cascades away the evidence. A deleted template leaves its jobs; a pruned
--      source version leaves the jobs that restored from it. Both are ON DELETE SET
--      NULL against a snapshotted name, so the record survives its source.

-- --- Templates ---------------------------------------------------------------
--
-- A reusable body of configuration. Sealed, because the moment somebody saves a
-- template that sets an SNMP community, a TACACS key or a local password, a plain text
-- column has become a second credential store with none of the protections of the
-- first.
CREATE TABLE IF NOT EXISTS config_templates (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL,
    notes       TEXT        NOT NULL DEFAULT '',

    -- Empty means any platform. A template of "no shutdown" is portable; one of
    -- "set system host-name" is not, and the field is how the product declines to
    -- offer the second to a Cisco.
    platform    TEXT        NOT NULL DEFAULT '',

    body_enc    BYTEA       NOT NULL,
    body_key_id TEXT        NOT NULL,
    -- The redacted rendering, which is what every screen shows.
    body        TEXT        NOT NULL,

    lines        INT        NOT NULL DEFAULT 0,
    secret_count INT        NOT NULL DEFAULT 0,

    -- Classified when saved, so the list of templates can be read for the dangerous
    -- ones without opening each.
    risk        TEXT        NOT NULL DEFAULT 'safe',

    -- The placeholders the body uses, discovered on save.
    variables   JSONB       NOT NULL DEFAULT '[]'::jsonb,

    created_by  TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT config_templates_name_chk CHECK (name <> ''),
    CONSTRAINT config_templates_body_chk CHECK (length(body_enc) > 0 AND body <> ''),
    CONSTRAINT config_templates_risk_chk
        CHECK (risk IN ('safe', 'sensitive', 'dangerous', 'refused'))
);

-- One name per tenant, case-insensitively. Two templates called "Standard SNMP" and
-- "standard snmp" is a trap: somebody will push the wrong one.
CREATE UNIQUE INDEX IF NOT EXISTS config_templates_name_idx
    ON config_templates (tenant_id, lower(name));

-- --- Jobs ---------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS config_push_jobs (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL,
    kind        TEXT        NOT NULL,
    state       TEXT        NOT NULL DEFAULT 'planning',

    -- A snippet job comes from a template or carries its own body; a restore job names
    -- a stored version. Both references survive their target's deletion, because the
    -- snapshot beside them is what the record is made of.
    template_id       BIGINT REFERENCES config_templates(id) ON DELETE SET NULL,
    source_version_id BIGINT REFERENCES config_versions(id)  ON DELETE SET NULL,

    template_name TEXT NOT NULL DEFAULT '',
    source_label  TEXT NOT NULL DEFAULT '',

    -- An inline snippet: lines an operator pasted without saving a template. Sealed for
    -- the same reason a template is.
    body_enc     BYTEA,
    body_key_id  TEXT NOT NULL DEFAULT '',
    body         TEXT NOT NULL DEFAULT '',

    selector    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    options     JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- Operator-supplied values for the template's placeholders, redacted. The sealed
    -- copy rides with the body.
    variables   JSONB       NOT NULL DEFAULT '{}'::jsonb,

    requested_by TEXT        NOT NULL DEFAULT '',
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    planned_at   TIMESTAMPTZ,

    -- Who pressed apply, which is deliberately a different column from who asked. The
    -- product can be told to require that they differ; four eyes on a change to
    -- production, built out of the two roles that already exist.
    approved_by  TEXT        NOT NULL DEFAULT '',
    approved_at  TIMESTAMPTZ,

    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ,

    risk        TEXT        NOT NULL DEFAULT 'safe',

    devices_total     INT NOT NULL DEFAULT 0,
    devices_changed   INT NOT NULL DEFAULT 0,
    devices_no_change INT NOT NULL DEFAULT 0,
    devices_failed    INT NOT NULL DEFAULT 0,
    devices_blocked   INT NOT NULL DEFAULT 0,
    devices_skipped   INT NOT NULL DEFAULT 0,

    error       TEXT        NOT NULL DEFAULT '',

    -- Claimed by whichever collector is working on it, so two nodes cannot apply the
    -- same job to the same estate.
    claimed_by  TEXT,
    claimed_at  TIMESTAMPTZ,

    CONSTRAINT config_push_jobs_name_chk CHECK (name <> ''),
    CONSTRAINT config_push_jobs_kind_chk CHECK (kind IN ('snippet', 'restore')),
    CONSTRAINT config_push_jobs_state_chk CHECK (state IN (
        'planning', 'planned', 'applying', 'paused',
        'applied', 'partial', 'failed', 'cancelled')),
    CONSTRAINT config_push_jobs_risk_chk
        CHECK (risk IN ('safe', 'sensitive', 'dangerous', 'refused')),
    -- The shape of a job, enforced rather than assumed. A restore with a template
    -- attached, or a snippet with neither a template nor a body, is a bug in the
    -- caller, and a row that reached the table would be a job nothing could plan.
    CONSTRAINT config_push_jobs_source_chk CHECK (
        (kind = 'restore' AND source_version_id IS NOT NULL
             AND template_id IS NULL AND body_enc IS NULL)
        OR
        (kind = 'snippet' AND source_version_id IS NULL
             AND (template_id IS NOT NULL OR body_enc IS NOT NULL))
    ),
    CONSTRAINT config_push_jobs_approval_chk CHECK (
        (approved_by = '' AND approved_at IS NULL)
        OR (approved_by <> '' AND approved_at IS NOT NULL)
    )
);

CREATE INDEX IF NOT EXISTS config_push_jobs_recent_idx
    ON config_push_jobs (tenant_id, requested_at DESC);

-- The work queue: a job that needs a collector to pick it up. Partial, because the
-- states that need work are a small minority of the rows and the index should be a
-- small minority of the table.
CREATE INDEX IF NOT EXISTS config_push_jobs_claim_idx
    ON config_push_jobs (state, requested_at)
    WHERE state IN ('planning', 'applying');

CREATE INDEX IF NOT EXISTS config_push_jobs_pending_idx
    ON config_push_jobs (tenant_id, state)
    WHERE state IN ('planned', 'paused');

-- --- Tasks ---------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS config_push_tasks (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id      BIGINT      NOT NULL REFERENCES config_push_jobs(id) ON DELETE CASCADE,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    -- A device removed from monitoring leaves its tasks: what was done to it is still
    -- what was done, and the hostname beside this column is what names it afterwards.
    device_id   BIGINT      REFERENCES devices(id) ON DELETE SET NULL,

    hostname    TEXT        NOT NULL DEFAULT '',
    platform    TEXT        NOT NULL DEFAULT '',

    seq         INT         NOT NULL DEFAULT 0,
    state       TEXT        NOT NULL DEFAULT 'pending',

    -- How this device would be written to, and whether it can undo it by itself. Both
    -- are properties of the driver at planning time, recorded because a driver file
    -- can be edited and the record must still say what was actually done.
    strategy     TEXT NOT NULL DEFAULT '',
    confirm_mode TEXT NOT NULL DEFAULT 'none',

    plan_enc      BYTEA,
    plan_key_id   TEXT  NOT NULL DEFAULT '',
    -- The redacted plan, as JSON: the lines, their risk, their notes, their refusals.
    plan          JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- The comparable hash of the capture the plan was computed against. Re-read at
    -- apply time; a mismatch makes the task stale rather than applying a plan to a
    -- device it no longer describes.
    plan_base_hash TEXT NOT NULL DEFAULT '',

    rollback_enc    BYTEA,
    rollback_key_id TEXT  NOT NULL DEFAULT '',
    rollback        JSONB NOT NULL DEFAULT '{}'::jsonb,

    -- The configuration captured immediately before the change. A precondition, not a
    -- record: a device whose configuration cannot be read cannot be rolled back, and so
    -- is not written to.
    pre_version_id  BIGINT REFERENCES config_versions(id) ON DELETE SET NULL,
    post_version_id BIGINT REFERENCES config_versions(id) ON DELETE SET NULL,

    -- Set when a revert timer is armed, cleared when it is confirmed. A collector that
    -- dies in between leaves a row saying a device is about to put its own
    -- configuration back, which is exactly what the next operator needs to know.
    confirm_armed_at TIMESTAMPTZ,
    confirmed_at     TIMESTAMPTZ,

    verification JSONB NOT NULL DEFAULT '{}'::jsonb,
    transcript   TEXT  NOT NULL DEFAULT '',

    started_at  TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,

    error       TEXT        NOT NULL DEFAULT '',
    reason      TEXT        NOT NULL DEFAULT '',

    CONSTRAINT config_push_tasks_state_chk CHECK (state IN (
        'pending', 'planning', 'planned', 'no_change', 'blocked', 'applying',
        'applied', 'unverified', 'drifted', 'reverted', 'failed', 'stale',
        'skipped', 'cancelled')),
    CONSTRAINT config_push_tasks_confirm_chk CHECK (confirm_mode IN ('native', 'none')),
    -- A plan that is sealed must be readable, and one that is readable must be sealed.
    -- A task holding one without the other is a task that could be approved and not
    -- sent, or sent and not shown.
    CONSTRAINT config_push_tasks_plan_chk CHECK (
        (plan_enc IS NULL AND plan_key_id = '')
        OR (length(plan_enc) > 0 AND plan_key_id <> '')
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS config_push_tasks_seq_idx
    ON config_push_tasks (job_id, seq);

CREATE INDEX IF NOT EXISTS config_push_tasks_device_idx
    ON config_push_tasks (device_id, id DESC);

-- Every device that is sitting with a revert timer running, across every job. The
-- query behind the warning banner: a collector that stopped between arming and
-- confirming has left changes that are about to undo themselves, and nothing else in
-- the product would notice.
CREATE INDEX IF NOT EXISTS config_push_tasks_armed_idx
    ON config_push_tasks (tenant_id, confirm_armed_at)
    WHERE confirm_armed_at IS NOT NULL AND confirmed_at IS NULL;

-- --- Announcing a change ----------------------------------------------------
--
-- A change to production tells the team. The outbox already carries reports; a finished
-- push job is at least as worth hearing about, and for a rather sharper reason: a report
-- nobody reads is a wasted query, and a change nobody heard about is the one that gets
-- blamed on the network at 3am.
ALTER TABLE notify_outbox
    ADD COLUMN IF NOT EXISTS push_job_id BIGINT REFERENCES config_push_jobs(id) ON DELETE SET NULL;

ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_kind_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_kind_chk CHECK (kind IN (
    'alert.fire', 'alert.resolve', 'alert.ack',
    'incident.open', 'incident.resolve', 'report.ready', 'push.finished', 'test'));

-- Like a report, a push is addressed to a channel rather than matched by a route.
ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_route_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_route_chk
    CHECK (kind IN ('test', 'report.ready', 'push.finished') OR route_id IS NOT NULL);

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

CREATE UNIQUE INDEX IF NOT EXISTS notify_outbox_push_idx
    ON notify_outbox (channel_id, push_job_id)
    WHERE push_job_id IS NOT NULL;
