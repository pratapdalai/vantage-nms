-- Events: syslog messages and SNMP traps.
--
-- Partitioned by event time on the same daily boundary as metrics, for the same two
-- reasons: retention becomes a DROP rather than a DELETE sweep, and the common query
-- ("the last hour, this tenant") touches one partition instead of the whole history.
--
-- The partition key is `time`, the sender's repaired timestamp, not `received_at`.
-- That is the axis an operator reasons in -- "what happened at 03:14" means what the
-- network says happened then -- and it is the axis a correlation against a metric
-- sample has to share, since the sample is stamped with when the value was true. The
-- cost is that a device with a broken clock writes into an older partition than the
-- one being filled, which is why model.EventClock bounds how far wrong a claim may be
-- before it is abandoned: without that bound, one misconfigured switch could demand a
-- partition for 2001 and then another for 2002.
CREATE TABLE IF NOT EXISTS events (
    id             BIGINT      GENERATED ALWAYS AS IDENTITY,
    time           TIMESTAMPTZ NOT NULL,
    received_at    TIMESTAMPTZ NOT NULL,
    -- received_at - time, in seconds. Kept rather than derived so that "find me the
    -- devices whose clocks are wrong" is an indexable question about a column instead
    -- of a computation over every row.
    clock_skew_sec INT         NOT NULL DEFAULT 0,

    tenant_id      BIGINT      NOT NULL,
    kind           TEXT        NOT NULL,

    -- The datagram's source address: the one identity claim in an event that was
    -- observed rather than asserted by the sender.
    source_ip      INET        NOT NULL,
    -- NULL when no device in inventory claims source_ip. The event is still stored;
    -- see the event_sources table below for why.
    device_id      BIGINT      REFERENCES devices(id) ON DELETE SET NULL,
    -- What the sender called itself. Unverified, so advisory only.
    hostname       TEXT        NOT NULL DEFAULT '',

    -- -1 for a trap, which has no facility.
    facility       SMALLINT    NOT NULL DEFAULT -1,
    -- The syslog scale, 0 (emergency) to 7 (debug). Lower is worse, which is the
    -- opposite of the product's severity ranking, so both are stored: this one to
    -- filter on, the mapped one to display and to sort alongside alerts.
    severity_num   SMALLINT    NOT NULL,
    severity       TEXT        NOT NULL,

    app_name       TEXT        NOT NULL DEFAULT '',
    proc_id        TEXT        NOT NULL DEFAULT '',
    msg_id         TEXT        NOT NULL DEFAULT '',

    message        TEXT        NOT NULL DEFAULT '',
    truncated      BOOLEAN     NOT NULL DEFAULT FALSE,

    trap_oid       TEXT        NOT NULL DEFAULT '',
    trap_name      TEXT        NOT NULL DEFAULT '',
    varbinds       JSONB       NOT NULL DEFAULT '{}'::jsonb,

    -- A partitioned table's primary key must contain the partition key. (time, id)
    -- also happens to be the keyset-pagination order the list view needs.
    PRIMARY KEY (time, id)
) PARTITION BY RANGE (time);

CREATE OR REPLACE FUNCTION ensure_events_partition(day DATE)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    part_name TEXT := format('events_%s', to_char(day, 'YYYYMMDD'));
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = part_name) THEN
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF events FOR VALUES FROM (%L) TO (%L)',
            part_name, day, day + 1);
    END IF;
END;
$$;

-- The list view, newest first, with the tiebreak carried so a page boundary cannot
-- fall inside a group of events sharing a timestamp. A flood arrives with hundreds of
-- events on the same second, so that is the normal case here, not the edge case.
CREATE INDEX IF NOT EXISTS events_tenant_keyset_idx
    ON events (tenant_id, time DESC, id DESC);

-- "Everything this device said", which is the device detail page and the first thing
-- anyone asks during an incident.
CREATE INDEX IF NOT EXISTS events_device_time_idx
    ON events (device_id, time DESC)
    WHERE device_id IS NOT NULL;

-- "Show me errors and worse." Note the severity filter is <=, because the syslog scale
-- is inverted; the index serves it either way.
CREATE INDEX IF NOT EXISTS events_tenant_severity_time_idx
    ON events (tenant_id, severity_num, time DESC);

-- Trap-type filtering, and the only route to "has this OID ever arrived here".
CREATE INDEX IF NOT EXISTS events_tenant_trap_time_idx
    ON events (tenant_id, trap_oid, time DESC)
    WHERE trap_oid <> '';

-- Unresolved senders: the review queue. Partial, because on a healthy estate this is
-- a handful of rows out of millions.
CREATE INDEX IF NOT EXISTS events_unresolved_idx
    ON events (tenant_id, time DESC)
    WHERE device_id IS NULL;

-- Message search is a substring match, which no btree can serve. pg_trgm is standard
-- contrib, but the deployment target includes air-gapped sites where contrib may not
-- be installed and the role may not be superuser -- so this is opportunistic, exactly
-- as 0002 treats Timescale and 0007 treats this same extension. Without it the search
-- still works, bounded by the time window the UI always sends.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') THEN
        CREATE INDEX IF NOT EXISTS events_message_trgm_idx
            ON events USING gin (message gin_trgm_ops);
    ELSE
        RAISE NOTICE 'pg_trgm unavailable; event message search will scan the time window';
    END IF;
END $$;

-- ---------------------------------------------------------------------------
-- Senders
-- ---------------------------------------------------------------------------
--
-- An event from an address no device claims is the awkward case, and both easy
-- answers are wrong. Dropping it loses the evidence that a device is sending but not
-- yet monitored -- which is the normal state of affairs at a new site, where logging
-- is configured before the device is added here. Creating a device for it is worse:
-- it would let anyone who can reach the listener write rows into the inventory that
-- every other subsystem trusts.
--
-- So the event is stored with no device and the address is recorded here, for a human
-- to adopt onto a device or mark ignored. This table is also the only place that can
-- answer "are we still hearing from X", because an absence of rows in `events` cannot
-- distinguish a silent device from one whose events we are refusing.
CREATE TABLE IF NOT EXISTS event_sources (
    tenant_id        BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_ip        INET        NOT NULL,
    state            TEXT        NOT NULL DEFAULT 'unknown',

    device_id        BIGINT      REFERENCES devices(id) ON DELETE SET NULL,
    claimed_hostname TEXT        NOT NULL DEFAULT '',

    first_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen        TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Accepted and refused are counted separately. "We are not receiving from X" and
    -- "we are discarding everything X sends" look identical from the event table
    -- alone, and they call for opposite actions.
    event_count      BIGINT      NOT NULL DEFAULT 0,
    dropped_count    BIGINT      NOT NULL DEFAULT 0,

    PRIMARY KEY (tenant_id, source_ip)
);

CREATE INDEX IF NOT EXISTS event_sources_state_idx
    ON event_sources (tenant_id, state, last_seen DESC);

-- ---------------------------------------------------------------------------
-- Listener health
-- ---------------------------------------------------------------------------
--
-- A UDP listener's failures are invisible by construction: there is no sender to
-- return an error to, and a dropped datagram leaves no trace anywhere. A monitoring
-- product that silently loses events is worse than one that has none, because the
-- empty screen reads as a quiet network. So the listeners keep counters and flush
-- them here, and the API serves them -- including the counts of what was refused and
-- why.
CREATE TABLE IF NOT EXISTS event_listener_stats (
    tenant_id      BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    listener       TEXT        NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    received       BIGINT      NOT NULL DEFAULT 0,
    stored         BIGINT      NOT NULL DEFAULT 0,
    unparseable    BIGINT      NOT NULL DEFAULT 0,
    rate_limited   BIGINT      NOT NULL DEFAULT 0,
    unauthorised   BIGINT      NOT NULL DEFAULT 0,
    queue_dropped  BIGINT      NOT NULL DEFAULT 0,

    PRIMARY KEY (tenant_id, listener)
);
