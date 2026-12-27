-- Device configuration backup, versioning and diff.
--
-- The shape here follows from one fact: a configuration is credential material. A
-- single running config carries the enable secret, every local account's hash, the SNMP
-- communities, the RADIUS and TACACS keys and sometimes a private key in full -- so an
-- estate's worth of them, in one table, is the most valuable object this product will
-- ever hold. Three things follow.
--
-- The body is sealed, with the same envelope encryption as device credentials. A
-- replica, a pg_dump or a stolen backup file therefore yields nothing without the KEK.
--
-- Beside it sits a redacted rendering, in plain text, in which every secret has been
-- replaced by a keyed fingerprint. That is what the product serves, searches and diffs.
-- It is plain text on purpose: a product that cannot answer "which devices still have
-- `ip http server` enabled" has given up the main reason to hold configurations at all,
-- and answering it over sealed blobs means decrypting the estate to run a LIKE.
--
-- And the hash is taken over the redacted, normalised text rather than the raw bytes,
-- which makes "the hash changed" and "the diff is non-empty" the same statement. The
-- alternative produces stored versions whose diff is empty -- because the device
-- rewrote a timestamp -- and an operator who opens two of those stops opening them.

-- The per-tenant key that fingerprints secrets inside a redacted configuration.
--
-- A keyed MAC rather than a bare hash, because an unkeyed hash of "public" is
-- recognisable to anyone who reads a redacted copy and can run sha256 over a wordlist,
-- and on a real estate that is most of the communities in it. One key per tenant and
-- not one per version: the whole point is that the same secret renders identically
-- across versions, which is what makes a rotation visible.
CREATE TABLE IF NOT EXISTS config_redaction_keys (
    tenant_id   BIGINT      PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    key_enc     BYTEA       NOT NULL,
    key_id      TEXT        NOT NULL DEFAULT 'local',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- What a device presented as its SSH host key.
--
-- Trust on first use, then refuse a change. A changed host key is either a device that
-- was replaced or reimaged, or somebody sitting between the collector and the device
-- harvesting the credential to every device in the estate; the product cannot tell
-- those apart and only one of them is safe to assume. Clearing a record is a deliberate,
-- audited act -- which is the whole difference from the incumbents, who ship with host
-- key checking switched off and call it compatibility.
CREATE TABLE IF NOT EXISTS device_host_keys (
    device_id    BIGINT      PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id    BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    fingerprint  TEXT        NOT NULL,
    key_type     TEXT        NOT NULL DEFAULT '',
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Set when a connection was refused because the key differed, so the device page
    -- can show what was offered without the product having trusted it.
    rejected_fingerprint TEXT        NOT NULL DEFAULT '',
    rejected_at          TIMESTAMPTZ
);

-- One stored configuration.
CREATE TABLE IF NOT EXISTS config_versions (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id     BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id     BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    kind          TEXT        NOT NULL,
    version_no    INT         NOT NULL,

    -- sha256 of the redacted, normalised text. See the header.
    content_hash  TEXT        NOT NULL,

    -- The sealed raw configuration: exactly what the device sent, because a backup you
    -- normalised is not a backup you can restore.
    body_enc      BYTEA       NOT NULL,
    key_id        TEXT        NOT NULL DEFAULT 'local',

    -- The redacted, normalised rendering. Served, searched and diffed.
    redacted      TEXT        NOT NULL,

    lines         INT         NOT NULL DEFAULT 0,
    bytes         INT         NOT NULL DEFAULT 0,
    -- How many spans were masked. A platform that had secrets and suddenly reports
    -- zero is the one silent failure in this subsystem that matters: it means the
    -- redaction patterns stopped matching, and the evidence would otherwise be a
    -- credential sitting in `redacted` for whoever reads it next.
    secret_count  INT         NOT NULL DEFAULT 0,
    -- How many volatile lines the driver stripped, which is how an operator sees that
    -- normalisation is doing anything at all.
    volatile_count INT        NOT NULL DEFAULT 0,

    captured_at   TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Attribution, from the configuration-change notification the device sent. Empty
    -- when nothing claimed it: an unattributed change is shown as unattributed, never
    -- as "system", because "system" is an assertion and this is an absence.
    changed_by      TEXT   NOT NULL DEFAULT '',
    changed_from    TEXT   NOT NULL DEFAULT '',
    change_event_id BIGINT,

    -- Counted once at capture against the previous version of the same kind, so that
    -- drawing a change list does not require diffing every pair in it.
    lines_added   INT         NOT NULL DEFAULT 0,
    lines_removed INT         NOT NULL DEFAULT 0,

    CONSTRAINT config_versions_kind_chk CHECK (kind IN ('running', 'startup')),
    CONSTRAINT config_versions_version_chk CHECK (version_no >= 1),
    CONSTRAINT config_versions_hash_chk CHECK (content_hash <> ''),
    -- A version with an empty body is a bug that presents as a device whose entire
    -- configuration was deleted. Refuse it at the schema, where no code path can get
    -- round it.
    CONSTRAINT config_versions_body_chk CHECK (length(body_enc) > 0 AND redacted <> ''),
    UNIQUE (device_id, kind, version_no)
);

-- The question every screen asks: the latest version for this device and kind.
CREATE INDEX IF NOT EXISTS config_versions_device_idx
    ON config_versions (device_id, kind, version_no DESC);
-- The change list: what changed across the estate, most recent first.
CREATE INDEX IF NOT EXISTS config_versions_recent_idx
    ON config_versions (tenant_id, captured_at DESC);
-- Deduplication looks up the newest hash for a device and kind; the index above
-- serves it. This one serves "has this exact configuration been seen anywhere",
-- which is how a golden-config comparison is answered later.
CREATE INDEX IF NOT EXISTS config_versions_hash_idx
    ON config_versions (tenant_id, content_hash);

-- One attempt against one device.
--
-- Kept separately from the versions because the common outcome produces no version:
-- the device answered and nothing had changed. "We checked and it is the same" and "we
-- have never checked" must not look alike on the page, and with only a versions table
-- they would.
CREATE TABLE IF NOT EXISTS config_backup_runs (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id   BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,

    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms INT         NOT NULL DEFAULT 0,

    outcome     TEXT        NOT NULL,
    trigger     TEXT        NOT NULL DEFAULT 'schedule',
    error       TEXT        NOT NULL DEFAULT '',

    running_version_id BIGINT REFERENCES config_versions(id) ON DELETE SET NULL,
    startup_version_id BIGINT REFERENCES config_versions(id) ON DELETE SET NULL,

    -- NULL on a platform with no separate startup configuration. Distinct from false:
    -- reporting a Juniper device as "saved" is an invention, and reporting it as
    -- "unsaved" is a false alarm on every device of that make in the estate.
    unsaved     BOOLEAN,

    CONSTRAINT config_runs_outcome_chk CHECK (outcome IN ('stored', 'unchanged', 'failed', 'skipped')),
    CONSTRAINT config_runs_trigger_chk CHECK (trigger IN ('schedule', 'change', 'manual'))
);

CREATE INDEX IF NOT EXISTS config_runs_device_idx
    ON config_backup_runs (device_id, started_at DESC);
CREATE INDEX IF NOT EXISTS config_runs_recent_idx
    ON config_backup_runs (tenant_id, started_at DESC);
-- "What is failing" has to be answerable without scanning the history.
CREATE INDEX IF NOT EXISTS config_runs_outcome_idx
    ON config_backup_runs (tenant_id, outcome, started_at DESC)
    WHERE outcome IN ('failed', 'skipped');

-- The per-device standing position. One row per device, maintained by the worker.
--
-- This is denormalised from the two tables above on purpose. The estate list has to
-- answer "which devices have no backup, which are failing, which have unsaved changes"
-- for ten thousand devices in one query, and deriving each of those from the history
-- is three correlated subqueries per row -- the shape that put a ceiling on the
-- topology build before it was fixed.
CREATE TABLE IF NOT EXISTS config_state (
    device_id       BIGINT      PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id       BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,

    enabled         BOOLEAN     NOT NULL DEFAULT TRUE,
    interval_sec    INT         NOT NULL DEFAULT 86400,

    last_checked_at TIMESTAMPTZ,
    last_changed_at TIMESTAMPTZ,
    last_outcome    TEXT        NOT NULL DEFAULT '',
    last_error      TEXT        NOT NULL DEFAULT '',
    consec_failures INT         NOT NULL DEFAULT 0,

    unsaved         BOOLEAN,

    -- next_due_at NULL means "due now", which is how a newly added device is picked up
    -- without the scheduler having to special-case it.
    next_due_at     TIMESTAMPTZ,
    -- Claimed by a worker, in the same FOR UPDATE SKIP LOCKED pattern as discovery
    -- jobs, so replicas never double-claim and a stale claim can be requeued.
    claimed_at      TIMESTAMPTZ,
    claimed_by      TEXT        NOT NULL DEFAULT '',

    CONSTRAINT config_state_interval_chk CHECK (interval_sec BETWEEN 300 AND 2592000)
);

CREATE INDEX IF NOT EXISTS config_state_due_idx
    ON config_state (next_due_at NULLS FIRST)
    WHERE enabled AND claimed_at IS NULL;
CREATE INDEX IF NOT EXISTS config_state_tenant_idx ON config_state (tenant_id);
-- "Which devices have unsaved changes" is a question an operator asks before a
-- maintenance window, so it is indexed rather than scanned.
CREATE INDEX IF NOT EXISTS config_state_unsaved_idx
    ON config_state (tenant_id) WHERE unsaved;

-- Every monitored device gets a state row, so that "no backup yet" is a visible
-- position rather than an absent one. A device with no SSH credential will be recorded
-- as skipped on its first attempt, which is the answer an operator needs -- not silence.
INSERT INTO config_state (device_id, tenant_id, enabled, interval_sec)
SELECT d.id, d.tenant_id, TRUE, 86400
  FROM devices d
 WHERE NOT EXISTS (SELECT 1 FROM config_state s WHERE s.device_id = d.id);
