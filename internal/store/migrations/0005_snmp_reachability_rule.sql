-- 0005_snmp_reachability_rule.sql — alert when a device stops answering SNMP.
--
-- Until this rule existed, a device that answered ICMP but not SNMP produced no
-- alert at all. The poller correctly marked it "degraded" and correctly kept
-- treating it as alive -- an estate that filters ICMP to management interfaces must
-- not be declared down -- but nothing was alertable, so the failure showed up only as
-- a status on the inventory page. Every metric the device had been producing simply
-- stopped, and a chart with no new points looks much like a quiet device.
--
-- That is the failure this product is supposed to be better at: losing sight of a
-- device is itself an incident, and a silent one is worse than a noisy one.
--
-- Severity is warning, not critical. The device is alive; what is broken is our view
-- of it. The usual causes -- an agent that died, a management ACL, rotated
-- credentials, a control plane too busy to answer -- are real but rarely a
-- service-affecting outage on their own, and this rule fires on every device behind a
-- dead collector path. Dependency suppression applies to it like any other
-- device-level alert, so a whole site losing SNMP is still attributed upstream.
--
-- The ten-minute hold-down is deliberately long: a single timed-out poll is ordinary
-- and self-corrects, so it must not page.

INSERT INTO alert_rules
    (tenant_id, name, description, target_kind, metric, comparison, threshold,
     for_duration_sec, clear_duration_sec, severity, selector)
SELECT t.id,
       'SNMP agent not responding',
       'The device answers ping but SNMP collection is failing, so it is alive but unmonitored. Check the agent, management ACLs and credentials.',
       'device', 'snmp.reachable', 'lt', 1, 600, 300, 'warning', '{}'::jsonb
FROM tenants t
WHERE t.slug = 'default'
ON CONFLICT (tenant_id, name) DO NOTHING;
