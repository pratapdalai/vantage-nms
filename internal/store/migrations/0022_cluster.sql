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

ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_kind_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_kind_chk CHECK (kind IN (
    'alert.fire', 'alert.resolve', 'alert.ack',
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

-- For the sweep that finds what ended without anybody being told. It runs every few seconds
-- and is about the last two hours, whatever else these tables have collected in years.
CREATE INDEX IF NOT EXISTS alerts_resolved_idx
    ON alerts (tenant_id, resolved_at) WHERE resolved_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS incidents_resolved_idx
    ON incidents (tenant_id, resolved_at) WHERE resolved_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS notify_outbox_announced_idx
    ON notify_outbox (tenant_id, sent_at)
    WHERE state = 'sent' AND kind IN ('alert.fire', 'incident.open');
