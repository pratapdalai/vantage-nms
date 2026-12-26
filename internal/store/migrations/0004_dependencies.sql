-- 0004_dependencies.sql — materialised reachability dependency tree.
--
-- This table is what makes topology-aware alert suppression cheap at evaluation time.
-- The topology builder performs a breadth-first walk from the designated root devices
-- (those nearest the collector) across known links, and records for every device its
-- parent on the path back to the root, its depth, and how many devices sit behind it.
--
-- The alerting engine then answers "is this device merely a victim of something
-- upstream?" with a single indexed lookup plus a recursive ancestor walk, instead of
-- re-deriving graph state on every rule evaluation.

CREATE TABLE IF NOT EXISTS device_dependencies (
    tenant_id        BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id        BIGINT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    -- NULL parent means this device is a root (directly reachable by the collector).
    parent_device_id BIGINT REFERENCES devices(id) ON DELETE CASCADE,
    root_device_id   BIGINT REFERENCES devices(id) ON DELETE SET NULL,
    depth            INT    NOT NULL DEFAULT 0,
    -- How many devices are reachable only through this one. Drives both suppression
    -- weighting and the "N devices affected" figure shown on an incident.
    downstream_count INT    NOT NULL DEFAULT 0,
    computed_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id)
);

CREATE INDEX IF NOT EXISTS device_dependencies_parent_idx
    ON device_dependencies (parent_device_id);
CREATE INDEX IF NOT EXISTS device_dependencies_tenant_idx
    ON device_dependencies (tenant_id);

-- Explicitly designated topology roots. If none are set the builder infers them
-- (core-role devices, else highest-degree devices).
CREATE TABLE IF NOT EXISTS topology_roots (
    tenant_id  BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    device_id  BIGINT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    PRIMARY KEY (tenant_id, device_id)
);
