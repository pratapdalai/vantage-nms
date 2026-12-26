-- An index for "which metrics has this estate actually produced?"
--
-- The rule editor asks it on every open, to tell two situations apart that look
-- identical on screen: a metric that is not in the catalog (the rule cannot work at
-- all) and a metric that is in the catalog but which nothing here reports (the rule
-- saves, enables, and then sits silent forever, which looks exactly like a healthy
-- network). The second is the more dangerous of the two.
--
-- The query is a loose index scan: a recursive walk that skips to the next distinct
-- metric name rather than reading every row for each one. That is only cheap with an
-- index whose leading columns are (tenant_id, metric) -- without one, each of the
-- twenty-odd steps degrades into a sequential scan of every partition, and asking a
-- harmless question costs a full table read.
--
-- time is carried as a third column so the same index also answers the "and was it
-- seen recently" half, and so the preview's per-metric latest-value lookups stop
-- filtering a whole time window down to one metric.
CREATE INDEX IF NOT EXISTS metrics_tenant_metric_time_idx
    ON metrics (tenant_id, metric, time DESC);
