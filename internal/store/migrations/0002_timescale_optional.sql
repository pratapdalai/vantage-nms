-- 0002_timescale_optional.sql — opportunistically enable TimescaleDB.
--
-- If the extension is unavailable (the common case on Windows, and on any air-gapped
-- or managed Postgres without it) this migration is a no-op and the product continues
-- on native declarative partitioning. Nothing downstream may assume a hypertable.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'timescaledb') THEN
        BEGIN
            CREATE EXTENSION IF NOT EXISTS timescaledb;
            RAISE NOTICE 'vantage: TimescaleDB enabled; compression available';
        EXCEPTION WHEN OTHERS THEN
            RAISE NOTICE 'vantage: TimescaleDB present but not loadable (%); using native partitioning', SQLERRM;
        END;
    ELSE
        RAISE NOTICE 'vantage: TimescaleDB not available; using native range partitioning';
    END IF;
END;
$$;
