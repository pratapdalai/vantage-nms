-- Make the audit trail searchable rather than merely recent.
--
-- The trail is append-only and never pruned, so it is the one table guaranteed to
-- outgrow every access pattern designed for it. Until now it had a single index on
-- (tenant_id, at DESC), which serves "the newest hundred rows" and nothing else -- and
-- the newest hundred rows are the only part of an audit log nobody needs, because
-- whoever is reading it is reading it about something that already happened.

-- Keyset pagination orders by (at, id) so a page boundary cannot fall inside a group
-- of rows sharing a timestamp. The index has to carry the tiebreak or every page after
-- the first re-sorts the window it scanned.
CREATE INDEX IF NOT EXISTS idx_audit_tenant_keyset
    ON audit_log (tenant_id, at DESC, id DESC);

-- "What did this action do over time" -- the category and action filters.
CREATE INDEX IF NOT EXISTS idx_audit_tenant_action_at
    ON audit_log (tenant_id, action, at DESC);

-- "Everything that happened to this device." The 0001 index on (object_kind, object_id)
-- omits the tenant, so on a multi-tenant deployment it finds one tenant's rows by
-- scanning every tenant's; and it cannot order, so an object with a long history sorts
-- on read.
CREATE INDEX IF NOT EXISTS idx_audit_tenant_object
    ON audit_log (tenant_id, object_kind, object_id, at DESC)
    WHERE object_kind <> '';

-- Actor and free-text search are substring matches, which no btree can serve. pg_trgm
-- is standard contrib rather than a third-party extension, but the deployment target
-- includes air-gapped sites where contrib may not be installed and the role may not be
-- superuser -- so this is opportunistic, exactly like Timescale in 0002. Without it the
-- same searches still work, bounded by the time window the UI always sends.
DO $$
BEGIN
    CREATE EXTENSION IF NOT EXISTS pg_trgm;
EXCEPTION WHEN OTHERS THEN
    RAISE NOTICE 'pg_trgm unavailable (%); audit substring search will scan the time window', SQLERRM;
END $$;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') THEN
        CREATE INDEX IF NOT EXISTS idx_audit_actor_trgm
            ON audit_log USING gin (actor gin_trgm_ops);
    END IF;
END $$;
