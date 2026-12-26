-- 0001_init.sql — core inventory, topology, alerting and time-series schema.
--
-- Runs on stock PostgreSQL 14+. TimescaleDB is OPTIONAL: if the extension is present
-- the metrics table is additionally converted to a hypertable by 0002. Native
-- declarative partitioning is used regardless so the product deploys anywhere,
-- including air-gapped sites with no extension availability.

-- ---------------------------------------------------------------------------
-- Tenancy
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS tenants (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name        TEXT        NOT NULL,
    slug        TEXT        NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sites (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL,
    code        TEXT        NOT NULL,
    region      TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, code)
);

-- Collectors are the distributed pollers. Devices are assigned to one.
CREATE TABLE IF NOT EXISTS collectors (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id     BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name          TEXT        NOT NULL,
    site_id       BIGINT      REFERENCES sites(id) ON DELETE SET NULL,
    -- Shared secret hash used by the collector to authenticate to the server.
    token_hash    BYTEA       NOT NULL,
    version       TEXT        NOT NULL DEFAULT '',
    last_seen_at  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

-- ---------------------------------------------------------------------------
-- Credential vault
--
-- Secret material is stored encrypted (AES-256-GCM) with a data key that is itself
-- wrapped by the configured KEK provider. The plaintext never leaves the vault
-- package and is never returned by the API (strategy Gap 6).
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS credentials (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id     BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name          TEXT        NOT NULL,
    kind          TEXT        NOT NULL,
    username      TEXT        NOT NULL DEFAULT '',
    -- Opaque AEAD envelope: nonce || ciphertext.
    secret_enc    BYTEA       NOT NULL,
    -- Identifies which KEK wrapped the data key, for rotation.
    key_id        TEXT        NOT NULL DEFAULT 'local',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ,
    UNIQUE (tenant_id, name)
);

-- ---------------------------------------------------------------------------
-- Inventory
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS devices (
    id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id          BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    site_id            BIGINT      REFERENCES sites(id) ON DELETE SET NULL,
    collector_id       BIGINT      REFERENCES collectors(id) ON DELETE SET NULL,
    credential_id      BIGINT      REFERENCES credentials(id) ON DELETE SET NULL,

    hostname           TEXT        NOT NULL,
    mgmt_ip            INET        NOT NULL,

    platform           TEXT        NOT NULL DEFAULT 'generic',
    vendor             TEXT        NOT NULL DEFAULT '',
    model              TEXT        NOT NULL DEFAULT '',
    os_version         TEXT        NOT NULL DEFAULT '',
    serial_number      TEXT        NOT NULL DEFAULT '',

    sys_object_id      TEXT        NOT NULL DEFAULT '',
    sys_descr          TEXT        NOT NULL DEFAULT '',
    sys_name           TEXT        NOT NULL DEFAULT '',
    sys_location       TEXT        NOT NULL DEFAULT '',

    role               TEXT        NOT NULL DEFAULT 'unknown',
    status             TEXT        NOT NULL DEFAULT 'unknown',

    poll_interval_sec  INT         NOT NULL DEFAULT 60,
    monitored          BOOLEAN     NOT NULL DEFAULT TRUE,

    first_seen         TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen          TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_polled        TIMESTAMPTZ,
    last_changed       TIMESTAMPTZ,

    labels             JSONB       NOT NULL DEFAULT '{}'::jsonb,

    UNIQUE (tenant_id, mgmt_ip)
);

CREATE INDEX IF NOT EXISTS devices_tenant_status_idx ON devices (tenant_id, status);
CREATE INDEX IF NOT EXISTS devices_tenant_platform_idx ON devices (tenant_id, platform);
CREATE INDEX IF NOT EXISTS devices_site_idx ON devices (site_id);
CREATE INDEX IF NOT EXISTS devices_poll_idx ON devices (monitored, last_polled)
    WHERE monitored;
CREATE INDEX IF NOT EXISTS devices_labels_idx ON devices USING GIN (labels);

CREATE TABLE IF NOT EXISTS interfaces (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device_id     BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id     BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,

    ifindex       INT         NOT NULL,
    name          TEXT        NOT NULL,
    alias         TEXT        NOT NULL DEFAULT '',
    description   TEXT        NOT NULL DEFAULT '',

    iftype        INT         NOT NULL DEFAULT 0,
    phys_addr     TEXT        NOT NULL DEFAULT '',
    speed_bps     BIGINT      NOT NULL DEFAULT 0,
    mtu           INT         NOT NULL DEFAULT 0,

    admin_status  TEXT        NOT NULL DEFAULT 'unknown',
    oper_status   TEXT        NOT NULL DEFAULT 'unknown',

    vrf           TEXT        NOT NULL DEFAULT '',
    monitored     BOOLEAN     NOT NULL DEFAULT TRUE,

    last_changed  TIMESTAMPTZ,
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    UNIQUE (device_id, ifindex)
);

CREATE INDEX IF NOT EXISTS interfaces_tenant_idx ON interfaces (tenant_id);
CREATE INDEX IF NOT EXISTS interfaces_device_idx ON interfaces (device_id);
CREATE INDEX IF NOT EXISTS interfaces_oper_idx ON interfaces (tenant_id, oper_status);

-- Interface L3 addresses, used by the L3 topology builder and path tracer.
CREATE TABLE IF NOT EXISTS interface_addresses (
    interface_id  BIGINT NOT NULL REFERENCES interfaces(id) ON DELETE CASCADE,
    device_id     BIGINT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id     BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    addr          INET   NOT NULL,
    PRIMARY KEY (interface_id, addr)
);

-- Index on the network portion so "who else is on this subnet" is a fast lookup.
CREATE INDEX IF NOT EXISTS interface_addresses_net_idx
    ON interface_addresses (tenant_id, network(addr));

-- ---------------------------------------------------------------------------
-- Topology
-- ---------------------------------------------------------------------------

-- Raw adjacency sightings from LLDP/CDP, retained so link resolution is auditable.
CREATE TABLE IF NOT EXISTS neighbors (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id           BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id           BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    local_ifindex       INT         NOT NULL,
    local_if_name       TEXT        NOT NULL DEFAULT '',
    source              TEXT        NOT NULL,
    remote_chassis_id   TEXT        NOT NULL DEFAULT '',
    remote_sys_name     TEXT        NOT NULL DEFAULT '',
    remote_port_id      TEXT        NOT NULL DEFAULT '',
    remote_port_descr   TEXT        NOT NULL DEFAULT '',
    remote_mgmt_addr    TEXT        NOT NULL DEFAULT '',
    remote_platform     TEXT        NOT NULL DEFAULT '',
    seen_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, local_ifindex, source, remote_chassis_id, remote_port_id)
);

CREATE INDEX IF NOT EXISTS neighbors_tenant_idx ON neighbors (tenant_id);

CREATE TABLE IF NOT EXISTS links (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id     BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    a_device_id   BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    a_if_id       BIGINT      REFERENCES interfaces(id) ON DELETE SET NULL,
    b_device_id   BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    b_if_id       BIGINT      REFERENCES interfaces(id) ON DELETE SET NULL,
    layer         TEXT        NOT NULL DEFAULT 'l2',
    source        TEXT        NOT NULL,
    confidence    DOUBLE PRECISION NOT NULL DEFAULT 1.0,
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- A/B are normalised (a_device_id <= b_device_id) by the builder so a
    -- bidirectional sighting collapses to a single row.
    CONSTRAINT links_normalised CHECK (a_device_id <= b_device_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS links_unique_idx
    ON links (a_device_id, COALESCE(a_if_id, 0), b_device_id, COALESCE(b_if_id, 0), layer);
CREATE INDEX IF NOT EXISTS links_tenant_idx ON links (tenant_id);
CREATE INDEX IF NOT EXISTS links_a_idx ON links (a_device_id);
CREATE INDEX IF NOT EXISTS links_b_idx ON links (b_device_id);

-- Forwarding tables, for packet-free path tracing.
CREATE TABLE IF NOT EXISTS routes (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id      BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id      BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    vrf            TEXT        NOT NULL DEFAULT 'default',
    prefix         CIDR        NOT NULL,
    next_hop       INET,
    out_ifindex    INT         NOT NULL DEFAULT 0,
    out_if_name    TEXT        NOT NULL DEFAULT '',
    protocol       TEXT        NOT NULL DEFAULT '',
    metric         INT         NOT NULL DEFAULT 0,
    admin_distance INT         NOT NULL DEFAULT 0,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (device_id, vrf, prefix, next_hop)
);

CREATE INDEX IF NOT EXISTS routes_lookup_idx ON routes (device_id, vrf);
-- Longest-prefix-match support: find all routes on a device containing an address.
CREATE INDEX IF NOT EXISTS routes_prefix_idx ON routes USING GIST (prefix inet_ops);

-- ---------------------------------------------------------------------------
-- Metrics (native range partitioning; TimescaleDB optional)
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS metrics (
    time       TIMESTAMPTZ      NOT NULL,
    tenant_id  BIGINT           NOT NULL,
    device_id  BIGINT           NOT NULL,
    if_id      BIGINT,
    metric     TEXT             NOT NULL,
    value      DOUBLE PRECISION NOT NULL
) PARTITION BY RANGE (time);

CREATE INDEX IF NOT EXISTS metrics_device_metric_time_idx
    ON metrics (device_id, metric, time DESC);
CREATE INDEX IF NOT EXISTS metrics_if_metric_time_idx
    ON metrics (if_id, metric, time DESC) WHERE if_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS metrics_tenant_time_idx ON metrics (tenant_id, time DESC);

-- Creates the daily partition covering `day`, if absent. Called ahead of time by the
-- server's partition maintainer so writes never hit a missing range.
CREATE OR REPLACE FUNCTION ensure_metrics_partition(day DATE)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    part_name TEXT := format('metrics_%s', to_char(day, 'YYYYMMDD'));
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = part_name) THEN
        EXECUTE format(
            'CREATE TABLE %I PARTITION OF metrics FOR VALUES FROM (%L) TO (%L)',
            part_name, day, day + 1);
    END IF;
END;
$$;

-- ---------------------------------------------------------------------------
-- Alerting
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS alert_rules (
    id                 BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id          BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name               TEXT        NOT NULL,
    description        TEXT        NOT NULL DEFAULT '',
    enabled            BOOLEAN     NOT NULL DEFAULT TRUE,
    target_kind        TEXT        NOT NULL,
    metric             TEXT        NOT NULL,
    comparison         TEXT        NOT NULL,
    threshold          DOUBLE PRECISION NOT NULL,
    for_duration_sec   INT         NOT NULL DEFAULT 0,
    clear_duration_sec INT         NOT NULL DEFAULT 0,
    severity           TEXT        NOT NULL DEFAULT 'warning',
    selector           JSONB       NOT NULL DEFAULT '{}'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS incidents (
    id                   BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id            BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    title                TEXT        NOT NULL,
    severity             TEXT        NOT NULL,
    state                TEXT        NOT NULL DEFAULT 'firing',
    root_cause_device_id BIGINT      REFERENCES devices(id) ON DELETE SET NULL,
    root_cause_alert_id  BIGINT,
    alert_count          INT         NOT NULL DEFAULT 0,
    suppressed_count     INT         NOT NULL DEFAULT 0,
    starts_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at          TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS incidents_open_idx ON incidents (tenant_id, state)
    WHERE resolved_at IS NULL;

CREATE TABLE IF NOT EXISTS alerts (
    id                   BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id            BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    rule_id              BIGINT      NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    device_id            BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    if_id                BIGINT      REFERENCES interfaces(id) ON DELETE CASCADE,
    incident_id          BIGINT      REFERENCES incidents(id) ON DELETE SET NULL,

    fingerprint          TEXT        NOT NULL,
    severity             TEXT        NOT NULL,
    state                TEXT        NOT NULL,

    metric               TEXT        NOT NULL DEFAULT '',
    value                DOUBLE PRECISION NOT NULL DEFAULT 0,
    threshold            DOUBLE PRECISION NOT NULL DEFAULT 0,
    summary              TEXT        NOT NULL DEFAULT '',

    suppress_reason      TEXT        NOT NULL DEFAULT '',
    suppressed_by        BIGINT      REFERENCES alerts(id) ON DELETE SET NULL,
    root_cause_device_id BIGINT      REFERENCES devices(id) ON DELETE SET NULL,

    count                INT         NOT NULL DEFAULT 1,

    starts_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    fired_at             TIMESTAMPTZ,
    resolved_at          TIMESTAMPTZ,

    acked_by             TEXT,
    acked_at             TIMESTAMPTZ,
    actioned             BOOLEAN,

    enrichment           JSONB       NOT NULL DEFAULT '{}'::jsonb
);

-- One open alert per (rule, target). This is what makes dedup structural rather than
-- a post-processing step.
CREATE UNIQUE INDEX IF NOT EXISTS alerts_open_fingerprint_idx
    ON alerts (tenant_id, fingerprint) WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS alerts_open_idx ON alerts (tenant_id, state)
    WHERE resolved_at IS NULL;
CREATE INDEX IF NOT EXISTS alerts_device_idx ON alerts (device_id);
CREATE INDEX IF NOT EXISTS alerts_incident_idx ON alerts (incident_id);
CREATE INDEX IF NOT EXISTS alerts_rule_actioned_idx ON alerts (rule_id, actioned);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT        NOT NULL,
    selector    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    starts_at   TIMESTAMPTZ NOT NULL,
    ends_at     TIMESTAMPTZ NOT NULL,
    created_by  TEXT        NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS maintenance_active_idx
    ON maintenance_windows (tenant_id, starts_at, ends_at);

-- ---------------------------------------------------------------------------
-- Identity, RBAC and audit
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS users (
    id             BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id      BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email          TEXT        NOT NULL,
    display_name   TEXT        NOT NULL DEFAULT '',
    -- Argon2id. NULL for SSO-only accounts.
    password_hash  TEXT,
    role           TEXT        NOT NULL DEFAULT 'viewer',
    -- Break-glass local accounts stay usable when the IdP is unreachable.
    break_glass    BOOLEAN     NOT NULL DEFAULT FALSE,
    disabled       BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at  TIMESTAMPTZ,
    UNIQUE (tenant_id, email)
);

-- Append-only audit of every privileged action and device interaction.
CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor       TEXT        NOT NULL,
    action      TEXT        NOT NULL,
    object_kind TEXT        NOT NULL DEFAULT '',
    object_id   TEXT        NOT NULL DEFAULT '',
    detail      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    source_ip   INET
);

CREATE INDEX IF NOT EXISTS audit_log_tenant_at_idx ON audit_log (tenant_id, at DESC);
CREATE INDEX IF NOT EXISTS audit_log_object_idx ON audit_log (object_kind, object_id);

-- ---------------------------------------------------------------------------
-- Discovery
-- ---------------------------------------------------------------------------

CREATE TABLE IF NOT EXISTS discovery_jobs (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id        BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name             TEXT        NOT NULL DEFAULT '',
    -- Seed targets: CIDRs and/or single addresses.
    seeds            TEXT[]      NOT NULL DEFAULT '{}',
    credential_ids   BIGINT[]    NOT NULL DEFAULT '{}',
    site_id          BIGINT      REFERENCES sites(id) ON DELETE SET NULL,
    -- Crawl neighbours discovered via LLDP/CDP up to this depth. 0 = seeds only.
    max_depth        INT         NOT NULL DEFAULT 2,
    state            TEXT        NOT NULL DEFAULT 'pending',
    progress         JSONB       NOT NULL DEFAULT '{}'::jsonb,
    error            TEXT        NOT NULL DEFAULT '',
    created_by       TEXT        NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at       TIMESTAMPTZ,
    finished_at      TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS discovery_jobs_state_idx ON discovery_jobs (tenant_id, state);
