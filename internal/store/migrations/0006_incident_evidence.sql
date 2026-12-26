-- The evidence an incident was raised on belongs on the incident.
--
-- Correlation is a claim: "these twelve alerts are one event, and here is why". A
-- claim an operator cannot inspect is indistinguishable from a bug, and until now the
-- evidence lived only on the member alerts' enrichment -- so the incident view would
-- have had to reconstruct the reasoning from a sample of what it suppressed, and an
-- incident whose alerts had aged out could no longer say why it existed at all.
ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS enrichment JSONB NOT NULL DEFAULT '{}'::jsonb;

-- The incident view's two queries: the list, and the alerts belonging to one incident.
-- alerts.incident_id has existed since 0001 and was never populated; it is now, so it
-- needs to be indexed like the foreign key it is.
CREATE INDEX IF NOT EXISTS idx_incidents_tenant_open
    ON incidents (tenant_id, starts_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_incident
    ON alerts (incident_id) WHERE incident_id IS NOT NULL;
