-- 0003_seed.sql — default tenant and a starter rule set.
--
-- The defaults deliberately encode noise-reduction practice rather than raw
-- thresholds: every rule has a for_duration so one bad sample cannot page anyone,
-- and interface rules are scoped to physical ports only.

INSERT INTO tenants (name, slug)
VALUES ('Default', 'default')
ON CONFLICT (slug) DO NOTHING;

INSERT INTO alert_rules
    (tenant_id, name, description, target_kind, metric, comparison, threshold,
     for_duration_sec, clear_duration_sec, severity, selector)
SELECT t.id, v.name, v.description, v.target_kind, v.metric, v.comparison, v.threshold,
       v.for_dur, v.clear_dur, v.severity, v.selector::jsonb
FROM tenants t
CROSS JOIN (VALUES
    ('Device unreachable',
     'ICMP reachability lost. Dependency analysis decides whether this device is the cause or a victim.',
     'device', 'icmp.reachable', 'lt', 1, 120, 120, 'critical', '{}'),

    ('Device packet loss',
     'Sustained ICMP loss short of total failure — the classic early warning of a degrading link.',
     'device', 'icmp.loss_pct', 'gte', 20, 300, 300, 'major', '{}'),

    ('Device latency elevated',
     'Round-trip time well above normal for a managed device.',
     'device', 'icmp.rtt_ms', 'gt', 250, 300, 300, 'warning', '{}'),

    ('CPU sustained high',
     'CPU above 90% for five minutes. Short spikes are normal and deliberately excluded.',
     'device', 'cpu.util_pct', 'gt', 90, 300, 180, 'major', '{}'),

    ('Memory sustained high',
     'Memory utilisation above 90% for five minutes.',
     'device', 'mem.util_pct', 'gt', 90, 300, 180, 'major', '{}'),

    ('Device restarted',
     'System uptime reset, indicating an unplanned reload.',
     'device', 'sys.uptime_sec', 'lt', 300, 0, 600, 'major', '{}'),

    ('Interface down',
     'A physical port that is administratively up has gone operationally down.',
     'interface', 'if.oper_status', 'lt', 1, 90, 90, 'major',
     '{"physical_only":true}'),

    ('Interface saturated inbound',
     'Inbound utilisation above 90% sustained — capacity problem, not a blip.',
     'interface', 'if.util_in_pct', 'gt', 90, 600, 300, 'warning',
     '{"physical_only":true}'),

    ('Interface saturated outbound',
     'Outbound utilisation above 90% sustained.',
     'interface', 'if.util_out_pct', 'gt', 90, 600, 300, 'warning',
     '{"physical_only":true}'),

    -- A rate, not the raw counter: if.in_errors is a lifetime total, so a threshold
    -- against it latches on and can never clear.
    ('Interface errors rising',
     'Input errors arriving steadily — usually optics, cabling or duplex.',
     'interface', 'if.in_errors_per_s', 'gt', 1, 600, 600, 'minor',
     '{"physical_only":true}')
) AS v(name, description, target_kind, metric, comparison, threshold,
       for_dur, clear_dur, severity, selector)
WHERE t.slug = 'default'
ON CONFLICT (tenant_id, name) DO NOTHING;
