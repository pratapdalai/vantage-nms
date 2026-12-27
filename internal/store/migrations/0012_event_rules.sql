-- Event rules: fire an alert on what a device pushed.
--
-- These go in alert_rules rather than in a table of their own, and the decision is
-- worth stating because it looks like the lazy one and is not.
--
-- An event rule compares a number against a threshold: how many matching events
-- arrived inside its window, against the occurrence target. That is the same
-- comparison the metric rules already make, over a different series. Giving it its
-- own table would have meant alerts.rule_id losing its NOT NULL and its foreign key,
-- a second alert state machine, a second suppression path, a second notion of
-- "enabled", and two Alert rules pages for an operator who thinks in terms of what
-- they get woken for and not in terms of which subsystem produced it. Rule names also
-- have to be unique across both kinds -- two rules called "Core link down", one of
-- each kind, is a trap -- and a single table is what makes that free.
--
-- So: one discriminator column, one window, one clearing mode, and the match criteria
-- as JSONB. The existing columns keep their existing meanings.

ALTER TABLE alert_rules
    -- 'metric' or 'event'. Defaulted, so every rule that already exists keeps
    -- meaning exactly what it meant before this migration ran.
    ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'metric',

    -- What the rule matches, and what clears it. Empty for a metric rule.
    ADD COLUMN IF NOT EXISTS event_match JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS clear_match JSONB NOT NULL DEFAULT '{}'::jsonb,

    -- The span the occurrences are counted over. Zero for a metric rule, which has
    -- no window: it looks at the latest sample.
    ADD COLUMN IF NOT EXISTS window_sec INT NOT NULL DEFAULT 0,

    -- 'window', 'match' or 'manual'. Empty for a metric rule, which resolves because
    -- a later sample said the condition was false -- the thing an event can never do.
    ADD COLUMN IF NOT EXISTS clear_mode TEXT NOT NULL DEFAULT '';

-- The invariants, in the database rather than only in Go. A rule is a standing
-- instruction to interrupt somebody, so a malformed one should be impossible to
-- store, not merely impossible to create through the UI that happens to validate.
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alert_rules_kind_chk') THEN
        ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_kind_chk
            CHECK (kind IN ('metric', 'event'));
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'alert_rules_event_shape_chk') THEN
        ALTER TABLE alert_rules ADD CONSTRAINT alert_rules_event_shape_chk CHECK (
            (kind = 'metric' AND window_sec = 0 AND clear_mode = '')
            OR
            (kind = 'event'
                -- A window at least as long as one alerting cycle, and no longer than
                -- a day. Below the cycle a rule fires on scheduling jitter; above a
                -- day it rescans a month of partitions to answer a question nobody
                -- asked that way.
                AND window_sec BETWEEN 60 AND 86400
                AND clear_mode IN ('window', 'match', 'manual')
                -- An empty match selects every event the product receives, so a rule
                -- with one fires on the first datagram and never stops.
                AND event_match <> '{}'::jsonb
                -- The occurrence target is the threshold, and a count is a whole
                -- number of at least one.
                AND threshold >= 1
                -- An event rule has no hold-down. Occurrences-within-window already
                -- is one, and two hold-downs on one rule is a rule whose behaviour
                -- nobody can predict.
                AND for_duration_sec = 0
                AND clear_duration_sec = 0
                -- Clearing on a match needs something to match. Without it the alert
                -- would never close.
                AND (clear_mode <> 'match' OR clear_match <> '{}'::jsonb)
            )
        );
    END IF;
END $$;

-- Rules are read every alerting cycle and the enabled ones are what the engine walks,
-- so the kind split is worth an index once both kinds are present in quantity.
CREATE INDEX IF NOT EXISTS alert_rules_kind_idx ON alert_rules (tenant_id, kind)
    WHERE enabled;

-- ---------------------------------------------------------------------------
-- Starter rules
-- ---------------------------------------------------------------------------
--
-- Shipped enabled, like the eleven metric rules. They cost nothing until a listener
-- is turned on, because a rule over an empty event stream matches nothing, and they
-- are the five an operator would otherwise write by hand on the first afternoon.
--
-- Each one's clearing mode is chosen from what the equipment actually sends, which is
-- the whole argument for having three modes:
--
--   * Link flap clears on the window. A flapping port is a rate, and what ends is the
--     flapping -- so the alert should end when the flapping does.
--   * BGP and link-down-per-port clear on a match, because the equipment sends the
--     paired event and that is evidence rather than silence.
--   * Configuration written, and a device rebooting, clear manually. Nothing will
--     ever arrive to say a configuration is no longer changed.

INSERT INTO alert_rules (
    tenant_id, name, description, enabled, kind, target_kind, metric, comparison,
    threshold, for_duration_sec, clear_duration_sec, severity, selector,
    event_match, clear_match, window_sec, clear_mode
)
SELECT t.id, v.name, v.description, TRUE, 'event', v.target_kind, 'event.count', 'gte',
       v.threshold, 0, 0, v.severity, '{}'::jsonb,
       v.event_match::jsonb, v.clear_match::jsonb, v.window_sec, v.clear_mode
FROM tenants t
CROSS JOIN (VALUES
    (
        'Interface flapping (trap)',
        'A port whose link transitioned repeatedly in a short window. Counted per interface: one flapping port is one alert, not one per transition.',
        'interface', 3::double precision, 600, 'window', 'warning',
        '{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}',
        '{}'
    ),
    (
        'Interface down (trap)',
        'A single linkDown, held open until the matching linkUp arrives for the same port. This is the one rule in the set that closes on evidence rather than on silence.',
        'interface', 1::double precision, 300, 'match', 'major',
        '{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.3"]}',
        '{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.4"]}'
    ),
    (
        'BGP adjacency lost',
        'A BGP session went down. Cleared by the session coming back up, so the alert tracks the adjacency rather than the trap.',
        'device', 1::double precision, 300, 'match', 'major',
        '{"kinds":["trap"],"trap_oids":["1.3.6.1.2.1.15.7.2"]}',
        '{"kinds":["trap"],"trap_oids":["1.3.6.1.2.1.15.7.1"]}'
    ),
    (
        -- Matched on the tag, not on the message text. A Cisco mnemonic is the tag:
        -- the parser puts %SYS-5-CONFIG_I in app_name and the message begins after
        -- it, so a pattern written over the message can never see the mnemonic. This
        -- rule shipped with exactly that mistake and could not have fired on any IOS
        -- device in the world; matching the tag is both correct and an equality test
        -- rather than a regular expression over every row in the window.
        'Configuration written (IOS)',
        'Somebody saved a configuration on an IOS-family device. Closed by hand, because nothing will ever arrive to say a configuration is no longer changed -- and because the question this answers is usually asked after an outage, about a change nobody announced.',
        'device', 1::double precision, 3600, 'manual', 'minor',
        '{"kinds":["syslog"],"app_names":["%SYS-5-CONFIG_I","%SYS-6-CONFIG_I"]}',
        '{}'
    ),
    (
        -- Junos puts the event name in the message, after the mgd[pid] tag, so here
        -- the pattern is the right instrument. Two rules rather than one because a
        -- match ANDs its fields: "this tag OR that message" is not something one
        -- match can say, and pretending otherwise would ship a rule that needs both.
        'Configuration committed (Junos)',
        'A configuration was committed on a Junos device. Closed by hand, for the same reason as its IOS counterpart.',
        'device', 1::double precision, 3600, 'manual', 'minor',
        '{"kinds":["syslog"],"pattern":"UI_COMMIT_COMPLETED|commit complete"}',
        '{}'
    ),
    (
        'Device reported a restart',
        'A coldStart or warmStart notification. Polling sees a reboot as an uptime that went backwards, minutes later and only if the poll landed; the device says so immediately.',
        'device', 1::double precision, 1800, 'manual', 'major',
        '{"kinds":["trap"],"trap_oids":["1.3.6.1.6.3.1.1.5.1","1.3.6.1.6.3.1.1.5.2"]}',
        '{}'
    )
) AS v(name, description, target_kind, threshold, window_sec, clear_mode, severity,
       event_match, clear_match)
WHERE NOT EXISTS (
    SELECT 1 FROM alert_rules r WHERE r.tenant_id = t.id AND r.name = v.name
);
