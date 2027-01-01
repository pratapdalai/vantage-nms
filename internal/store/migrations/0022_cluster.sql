-- Several servers on one database.
--
-- The database is the only thing the servers share, so it is also the only thing they
-- agree through: which servers are alive, which one of them evaluates alerts, and whose
-- unfinished work is up for taking. Every time in these tables is the database's. The
-- clocks of two servers are never compared, except to say that they differ.

CREATE TABLE IF NOT EXISTS cluster_nodes (
    -- One run of the server: its name and a random part. A restarted server is a new row,
    -- so that work the old process left behind is not mistaken for the new one's.
    id               TEXT        PRIMARY KEY,
    name             TEXT        NOT NULL,
    hostname         TEXT        NOT NULL DEFAULT '',
    listen           TEXT        NOT NULL DEFAULT '',
    version          TEXT        NOT NULL DEFAULT '',
    pid              INT         NOT NULL DEFAULT 0,
    -- What this server has been allowed to do: poller, alerting, notify and so on.
    roles            TEXT[]      NOT NULL DEFAULT '{}',

    started_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Unseen for this long, it counts as gone. Kept per server, because each has its own
    -- configuration file.
    dead_after       INTERVAL    NOT NULL,
    -- Set by a server that shut down in good order. NULL and unseen means it was lost.
    stopped_at       TIMESTAMPTZ,

    -- What has to be the same everywhere. Fingerprints; nothing can be recovered from them.
    key_id           TEXT        NOT NULL DEFAULT '',
    session_id       TEXT        NOT NULL DEFAULT '',
    -- One for the device drivers, and one for each group of settings on which it depends what
    -- comes out, by the name of the group.
    fingerprints     JSONB       NOT NULL DEFAULT '{}'::jsonb,
    -- How far this server's clock is ahead of the database's.
    clock_offset_ms  INT         NOT NULL DEFAULT 0,

    -- Until when it leaves polling to the others, having lost sight of most devices at once.
    polling_off_until  TIMESTAMPTZ,
    polling_off_reason TEXT      NOT NULL DEFAULT '',

    -- What it last said about its own work, for the page that shows the servers.
    status           JSONB       NOT NULL DEFAULT '{}'::jsonb,

    lost_noticed_at  TIMESTAMPTZ,
    back_noticed_at  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS cluster_nodes_seen_idx
    ON cluster_nodes (last_seen_at) WHERE stopped_at IS NULL;

-- Work that one server does for all of them. Whoever holds the row does it, for as long as
-- it keeps renewing.
CREATE TABLE IF NOT EXISTS cluster_leases (
    name         TEXT        PRIMARY KEY,
    holder       TEXT        NOT NULL,
    -- Goes up each time the work changes hands. What is written under an old number is
    -- refused, which is what stops a server that was suspended and wakes up believing
    -- nothing has happened.
    epoch        BIGINT      NOT NULL DEFAULT 1,
    acquired_at  TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL
);

-- When something that is done now and then was last done, whoever did it.
CREATE TABLE IF NOT EXISTS cluster_chores (
    name         TEXT        PRIMARY KEY,
    last_run_at  TIMESTAMPTZ NOT NULL
);
INSERT INTO cluster_chores (name, last_run_at) VALUES ('housekeeping', now())
ON CONFLICT DO NOTHING;

-- Refuses a statement whose sender no longer holds the lease it was started under. The
-- clock is read now and not taken from the start of the transaction.
CREATE OR REPLACE FUNCTION require_lease(lease TEXT, who TEXT, its_epoch BIGINT)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM cluster_leases
         WHERE name = lease AND holder = who AND epoch = its_epoch
           AND expires_at > clock_timestamp()) THEN
        RAISE EXCEPTION 'the % lease is no longer held by %', lease, who
            USING ERRCODE = 'VN001';
    END IF;
END;
$$;

-- Whether the server that claimed something is gone. NULL for one that is not in the
-- table, which is what a server from before this table leaves behind.
CREATE OR REPLACE FUNCTION node_gone(who TEXT, grace INTERVAL)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT stopped_at IS NOT NULL OR last_seen_at < now() - GREATEST(dead_after, grace)
      FROM cluster_nodes WHERE id = who;
$$;

-- What every server needs the same copy of, sealed with the key-encryption key: so far, what
-- sessions are signed with. The key file is then the one thing to carry from server to server.
CREATE TABLE IF NOT EXISTS cluster_secrets (
    name        TEXT        PRIMARY KEY,
    secret_enc  BYTEA       NOT NULL,
    key_id      TEXT        NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Whose work it is
-- ---------------------------------------------------------------------------

ALTER TABLE discovery_jobs ADD COLUMN IF NOT EXISTS claimed_by TEXT NOT NULL DEFAULT '';
-- How often it has been started. A job that keeps taking its server down with it must not be
-- handed to the next one for ever.
ALTER TABLE discovery_jobs ADD COLUMN IF NOT EXISTS claims INT NOT NULL DEFAULT 0;

ALTER TABLE report_runs ADD COLUMN IF NOT EXISTS node TEXT NOT NULL DEFAULT '';
-- Set where the server computing it stopped first.
ALTER TABLE report_runs ADD COLUMN IF NOT EXISTS abandoned BOOLEAN NOT NULL DEFAULT FALSE;

-- ---------------------------------------------------------------------------
-- Telling somebody
-- ---------------------------------------------------------------------------

ALTER TABLE notify_outbox ADD COLUMN IF NOT EXISTS node_id TEXT;

-- A mail server can take a message for some recipients and ask to be tried again later for
-- others. These are the others. NULL means that nobody has it, and it is owed to all.
ALTER TABLE notify_outbox ADD COLUMN IF NOT EXISTS retry_to TEXT[];

ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_kind_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_kind_chk CHECK (kind IN (
    'alert.fire', 'alert.withheld', 'alert.resolve', 'alert.ack',
    'incident.open', 'incident.resolve', 'report.ready', 'push.finished',
    'sla.breach', 'sla.at_risk', 'compliance.violation',
    'node.lost', 'node.back', 'test'));

ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_route_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_route_chk
    CHECK (kind IN ('test', 'report.ready', 'push.finished', 'sla.breach', 'sla.at_risk',
                    'compliance.violation', 'node.lost', 'node.back')
           OR route_id IS NOT NULL);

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
    ELSIF NEW.kind = 'compliance.violation' THEN
        IF NEW.compliance_policy_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind compliance.violation names no policy'
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.kind IN ('node.lost', 'node.back') THEN
        IF NEW.node_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind % names no server', NEW.kind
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

-- Somebody has looked at the first devices of a change and let it go on. Without this, a server
-- that takes the change over cannot tell whether it still has to stop there.
ALTER TABLE config_push_jobs ADD COLUMN IF NOT EXISTS canary_passed BOOLEAN NOT NULL DEFAULT FALSE;

-- A change that pauses after its first devices is announced then and when it has ended. With
-- one announcement for each change, the pause left no room for how it ended.
DROP INDEX IF EXISTS notify_outbox_push_idx;
CREATE UNIQUE INDEX IF NOT EXISTS notify_outbox_push_dedup_idx
    ON notify_outbox (channel_id, push_job_id, dedup_key) WHERE push_job_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS notify_outbox_node_dedup_idx
    ON notify_outbox (channel_id, kind, node_id) WHERE node_id IS NOT NULL;

-- When an alert last changed to firing. fired_at is the first time, and an alert can be withheld
-- for hours after that and fire again. The sweep that looks for alerts nobody was told of needs
-- to know that this one is news.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS firing_since TIMESTAMPTZ;

-- For the sweep that finds what ended without anybody being told. It runs every few seconds
-- and is about the last two hours, whatever else these tables have collected in years.
CREATE INDEX IF NOT EXISTS alerts_resolved_idx
    ON alerts (tenant_id, resolved_at) WHERE resolved_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS incidents_resolved_idx
    ON incidents (tenant_id, resolved_at) WHERE resolved_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS notify_outbox_announced_idx
    ON notify_outbox (tenant_id, sent_at)
    WHERE sent_at IS NOT NULL AND kind IN ('alert.fire', 'alert.withheld', 'incident.open');

-- closed_by is set where a person closed an alert, and by nothing else: what they have dealt with
-- must not raise the same alert again. ended_because says why an alert ended although its
-- condition was not seen to end.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS closed_by TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS ended_because TEXT NOT NULL DEFAULT '';

-- The evaluation reads the open alerts of each rule in every cycle, and which of them were
-- closed by hand. Neither may take longer because of all the alerts there have been.
CREATE INDEX IF NOT EXISTS alerts_open_rule_idx
    ON alerts (rule_id) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS alerts_closed_idx
    ON alerts (rule_id, resolved_at) WHERE closed_by IS NOT NULL;

-- Deleting a rule or a device deletes its alerts, and for each of them PostgreSQL looks for what
-- refers to it. Without these it read both tables from end to end every time, and the
-- evaluation waited for as long: 40 seconds for a rule with 25,000 alerts behind it.
CREATE INDEX IF NOT EXISTS notify_outbox_alert_idx
    ON notify_outbox (alert_id) WHERE alert_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS alerts_suppressed_by_idx
    ON alerts (suppressed_by) WHERE suppressed_by IS NOT NULL;

-- The same for a device and each of its interfaces: 17 seconds for a chassis with 500 ports and
-- 116,000 alerts.
CREATE INDEX IF NOT EXISTS alerts_if_idx
    ON alerts (if_id) WHERE if_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS alerts_root_cause_idx
    ON alerts (root_cause_device_id) WHERE root_cause_device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS notify_outbox_device_idx
    ON notify_outbox (device_id) WHERE device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS report_rows_device_idx
    ON report_rows (device_id) WHERE device_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS report_rows_if_idx
    ON report_rows (if_id) WHERE if_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS sla_device_periods_device_idx
    ON sla_device_periods (device_id) WHERE device_id IS NOT NULL;

-- The sweeps look up which routes have been told of an alert or an incident: by the index on
-- alert_id above, and this one.
CREATE INDEX IF NOT EXISTS notify_outbox_incident_idx
    ON notify_outbox (incident_id) WHERE incident_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Configuration changes
-- ---------------------------------------------------------------------------

-- When somebody last did something about a change that was approved, as long as that was in
-- time: its approval does not hold for ever, and a result that comes in after it has lapsed
-- must not bring it back to life. Empty for a change that a server from before this column has
-- been working on, and then the times on its devices tell.
ALTER TABLE config_push_jobs ADD COLUMN IF NOT EXISTS worked_on TIMESTAMPTZ;

-- Until when a device is waiting to be told to keep a change. confirm_armed_at and this are
-- written before the device is told to start its timer, so they are there when the server is
-- lost a moment later. Empty where only the end of it was ever recorded: that timer is over.
ALTER TABLE config_push_tasks ADD COLUMN IF NOT EXISTS confirm_until TIMESTAMPTZ;

-- A change outlives what it was made from: its name and label are kept beside the reference,
-- and the reference is emptied when the template or the stored configuration goes. The rule
-- that there must be one was applied to that as well, so a template that had been used, a
-- device that had been restored from, and every old configuration of every device could not be
-- deleted for as long as the change was kept. That there is one when a change is asked for is
-- checked where it is written.
ALTER TABLE config_push_jobs DROP CONSTRAINT IF EXISTS config_push_jobs_source_chk;
ALTER TABLE config_push_jobs ADD CONSTRAINT config_push_jobs_source_chk CHECK (
    CASE kind WHEN 'restore' THEN template_id IS NULL AND body_enc IS NULL
              ELSE source_version_id IS NULL END);

-- Every configuration that is deleted, because it is old or its device goes, is looked for in
-- what refers to it. Without these that read the tables from end to end, for each: 55 ms at
-- 1,200 devices, and an hour for the versions that could not be deleted until now.
CREATE INDEX IF NOT EXISTS config_push_jobs_source_version_idx
    ON config_push_jobs (source_version_id) WHERE source_version_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS config_push_tasks_pre_version_idx
    ON config_push_tasks (pre_version_id) WHERE pre_version_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS config_push_tasks_post_version_idx
    ON config_push_tasks (post_version_id) WHERE post_version_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS config_backup_runs_running_version_idx
    ON config_backup_runs (running_version_id) WHERE running_version_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS config_backup_runs_startup_version_idx
    ON config_backup_runs (startup_version_id) WHERE startup_version_id IS NOT NULL;

-- One change at a time on a device. Two that were planned from the same configuration would
-- both find it as they expect it, and both be sent.
--
-- What is marked as being changed and is not: devices of a change that has ended or is waiting,
-- whose result was lost, and those that are marked more than once, of which the newest stays.
WITH marked AS (
    SELECT t.id,
           NOT (j.state = 'applying' OR j.state = 'cancelled' AND j.finished_at IS NULL) AS over,
           row_number() OVER (PARTITION BY t.device_id,
                                           j.state = 'applying' OR j.state = 'cancelled' AND j.finished_at IS NULL
                                  ORDER BY t.started_at DESC NULLS LAST, t.id DESC) AS nth,
           t.device_id
      FROM config_push_tasks t JOIN config_push_jobs j ON j.id = t.job_id
     WHERE t.state = 'applying')
UPDATE config_push_tasks t
   SET state = 'unverified', finished_at = COALESCE(t.finished_at, now()), redact_seq = t.redact_seq + 1,
       reason = 'what became of this device was not recorded, so nobody can say what state it is in. Look at the device.',
       verification = '{"checked": false, "matches": false, "residual_adds": 0, "residual_removes": 0, "reason": "what became of this device was not recorded, so nobody can say what state it is in. Look at the device."}'
  FROM marked m
 WHERE t.id = m.id AND (m.over OR m.device_id IS NOT NULL AND m.nth > 1);

CREATE UNIQUE INDEX IF NOT EXISTS config_push_tasks_one_change_idx
    ON config_push_tasks (device_id) WHERE state = 'applying';

-- A device that is left out because of a command that is never sent was counted as a risk of the
-- whole change, which could then not be applied to the others.
UPDATE config_push_jobs j
   SET risk = (SELECT (ARRAY['safe', 'sensitive', 'dangerous'])[COALESCE(max(array_position(
                          ARRAY['safe', 'sensitive', 'dangerous'], t.plan->>'risk')), 1)]
                 FROM config_push_tasks t WHERE t.job_id = j.id AND t.state <> 'blocked')
 WHERE j.risk = 'refused'
   AND EXISTS (SELECT 1 FROM config_push_tasks t WHERE t.job_id = j.id AND t.state <> 'blocked');

-- The devices of a change were counted when it had ended, and not while somebody was deciding
-- about it.
UPDATE config_push_jobs j
   SET devices_total = c.total, devices_changed = c.changed, devices_no_change = c.no_change,
       devices_failed = c.failed, devices_blocked = c.blocked, devices_skipped = c.skipped
  FROM (SELECT job_id, count(*) AS total,
               count(*) FILTER (WHERE state IN ('applied', 'unverified', 'drifted', 'reverted')) AS changed,
               count(*) FILTER (WHERE state = 'no_change') AS no_change,
               count(*) FILTER (WHERE state IN ('failed', 'stale')) AS failed,
               count(*) FILTER (WHERE state = 'blocked') AS blocked,
               count(*) FILTER (WHERE state IN ('skipped', 'cancelled')) AS skipped
          FROM config_push_tasks GROUP BY job_id) c
 WHERE c.job_id = j.id
   AND (j.devices_total, j.devices_changed, j.devices_no_change, j.devices_failed, j.devices_blocked, j.devices_skipped)
       IS DISTINCT FROM (c.total, c.changed, c.no_change, c.failed, c.blocked, c.skipped);
