-- Configuration compliance: standing policy evaluated against stored configurations.
--
-- Four tables, and the shape of each follows from what the thing is for.
--
-- A POLICY is what an operator wrote down. A RESULT is the product's current position on
-- one device against one policy, which is derived and can be recomputed at any time. A
-- WAIVER is a decision somebody made and signed, which is evidence and cannot. A SNAPSHOT
-- is the estate's posture on one day, kept because "are we getting better" is asked over
-- months and the results table only ever knows about now.
--
-- LOAD-BEARING, and the reason this file is not simply four CREATE TABLEs:
--
-- A result does not hold configuration text. It holds line NUMBERS, and the text is read
-- from config_versions.redacted when the result is displayed, under the same permission
-- as the configuration itself. The redacted rendering is the output of a list of
-- patterns and is exactly as complete as that list; a line shape the list does not know
-- leaves a credential in the text. If this table copied every cited line, whatever the
-- redactor missed on the day of a sweep would be frozen into rows that no later fix to
-- the redactor could reach, in a table whose whole purpose is to be exported and mailed
-- to an auditor. So the schema below REFUSES a finding that carries text -- see
-- compliance_results_findings_chk -- rather than trusting every future code path to
-- remember not to put any there.

-- ---------------------------------------------------------------------------
-- Policies
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS compliance_policies (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,

    name        TEXT        NOT NULL,
    -- The external clause this implements, as free text. The product has no business
    -- holding an authoritative list of benchmark sections, and an auditor asking "which
    -- control is this" wants the citation, not a paraphrase of it.
    standard    TEXT        NOT NULL DEFAULT '',
    description TEXT        NOT NULL DEFAULT '',
    severity    TEXT        NOT NULL DEFAULT 'medium',

    -- Which stored configuration to read. A policy about what the device is doing reads
    -- 'running'; one about what it will do after a reload reads 'startup', and those
    -- differ on precisely the devices somebody forgot to save.
    kind        TEXT        NOT NULL DEFAULT 'running',

    selector    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    rules       JSONB       NOT NULL DEFAULT '[]'::jsonb,
    enabled     BOOLEAN     NOT NULL DEFAULT TRUE,

    -- Where a new violation is announced. SET NULL: deleting a channel must not delete
    -- the policies that used it, only stop them announcing.
    channel_id  BIGINT      REFERENCES notify_channels(id) ON DELETE SET NULL,

    -- Incremented whenever what the policy CHECKS changes: its rules, its scope, or
    -- which configuration it reads. A result records the revision it was reached under,
    -- which is how the sweep knows a verdict is current without re-reading ten thousand
    -- configurations to find out, and how a renamed policy avoids being re-evaluated at
    -- all. Bumped in the store, in the same statement as the edit.
    revision    INT         NOT NULL DEFAULT 1,

    -- Set when somebody asks for an evaluation; cleared by the sweep that performs it.
    -- A column and not an in-memory queue because the request has to survive the
    -- process that received it: with two collectors, the one that took the HTTP request
    -- is not necessarily the one holding the sweep lock.
    evaluate_requested_at TIMESTAMPTZ,
    -- Why: 'manual' for a person who asked, 'policy' for an edit that made it necessary.
    -- The log of sweeps says which, and the sweep that serves the request may be run by a
    -- process that saw neither.
    evaluate_reason TEXT NOT NULL DEFAULT '',

    -- When a sweep last went over every device in scope and found each verdict still
    -- current or replaced it. Kept once here, and not by stamping every result: a quiet
    -- sweep of ten thousand devices under fifty policies has nothing to say about any of
    -- them, and saying it row by row is half a million rewrites every ten minutes.
    swept_at    TIMESTAMPTZ,
    -- The revision that sweep went over, and how many devices in scope still have no
    -- verdict at all. Without these a sweep that was cut short looks finished: the rows it
    -- wrote are the only rows there are, and "100% compliant" would be a hundred per cent
    -- of the devices it happened to reach first.
    swept_revision INT      NOT NULL DEFAULT 0,
    awaiting    INT         NOT NULL DEFAULT 0,

    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by  TEXT        NOT NULL DEFAULT '',

    CONSTRAINT compliance_policies_name_chk CHECK (btrim(name) <> '' AND length(name) <= 200),
    CONSTRAINT compliance_policies_severity_chk
        CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    CONSTRAINT compliance_policies_kind_chk CHECK (kind IN ('running', 'startup')),
    CONSTRAINT compliance_policies_reason_chk CHECK (evaluate_reason IN ('', 'manual', 'policy')),
    -- A policy with no rules would report every device in scope as compliant without
    -- having checked anything. Refused here as well as in the model, because this is the
    -- one mistake in the subsystem whose symptom is good news.
    CONSTRAINT compliance_policies_rules_chk
        CHECK (jsonb_typeof(rules) = 'array' AND jsonb_array_length(rules) BETWEEN 1 AND 50),
    CONSTRAINT compliance_policies_selector_chk CHECK (jsonb_typeof(selector) = 'object'),
    CONSTRAINT compliance_policies_revision_chk CHECK (revision >= 1),
    CONSTRAINT compliance_policies_swept_chk
        CHECK (awaiting >= 0 AND swept_revision BETWEEN 0 AND revision)
);

-- Case-insensitive, so "PCI baseline" and "PCI Baseline" cannot both exist and be
-- confused for each other in a report.
CREATE UNIQUE INDEX IF NOT EXISTS compliance_policies_name_idx
    ON compliance_policies (tenant_id, lower(name));
CREATE INDEX IF NOT EXISTS compliance_policies_requested_idx
    ON compliance_policies (tenant_id) WHERE evaluate_requested_at IS NOT NULL;

-- When a capture last succeeded, whether or not it found a change. config_state recorded
-- the last ATTEMPT, and config_versions the last CHANGE; a device whose backups broke in
-- March and one that nobody has touched since March look the same in both. A verdict of
-- "compliant" is about the device now, so it needs to know which.
--
-- Startup separately, because a capture succeeds without one: a device whose startup
-- configuration has been erased refuses the command, and its running configuration is
-- stored all the same. `unsaved` is known exactly when both were read.
ALTER TABLE config_state ADD COLUMN IF NOT EXISTS last_ok_at TIMESTAMPTZ;
ALTER TABLE config_state ADD COLUMN IF NOT EXISTS startup_ok_at TIMESTAMPTZ;
UPDATE config_state s
   SET last_ok_at = CASE WHEN s.last_outcome IN ('stored', 'unchanged') THEN s.last_checked_at
                         ELSE (SELECT max(r.finished_at) FROM config_backup_runs r
                                WHERE r.device_id = s.device_id AND r.outcome IN ('stored', 'unchanged')) END,
       startup_ok_at = CASE WHEN s.last_outcome IN ('stored', 'unchanged') AND s.unsaved IS NOT NULL
                            THEN s.last_checked_at
                            ELSE (SELECT max(r.finished_at) FROM config_backup_runs r
                                   WHERE r.device_id = s.device_id AND r.unsaved IS NOT NULL
                                     AND r.outcome IN ('stored', 'unchanged')) END
 WHERE last_ok_at IS NULL;

-- ---------------------------------------------------------------------------
-- Waivers
-- ---------------------------------------------------------------------------
-- An accepted exception. Every column answers a question an auditor asks about one:
-- which control, on which device, why, who decided, and when the decision lapses.
--
-- Rows are ended, never deleted. A waiver that was revoked in June still excused the
-- device in May, and a register from which revoked entries disappear cannot explain
-- May's report.
CREATE TABLE IF NOT EXISTS compliance_waivers (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    policy_id   BIGINT      NOT NULL REFERENCES compliance_policies(id) ON DELETE CASCADE,
    device_id   BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,

    reason      TEXT        NOT NULL,
    created_by  TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- NOT NULL, and bounded. This is the single structural difference between an
    -- exception register and a list of things everybody stopped looking at: an exception
    -- with no end date is not a decision, and one that outlives an audit cycle never
    -- comes back to be made again.
    expires_at  TIMESTAMPTZ NOT NULL,

    ended_at    TIMESTAMPTZ,
    ended_by    TEXT        NOT NULL DEFAULT '',
    -- 'revoked' when a person withdrew it early; 'renewed' when a later waiver for the
    -- same device and policy replaced it. Distinguished because they mean opposite
    -- things about the exception: one says it stopped being acceptable, the other that
    -- it still is.
    ended_why   TEXT        NOT NULL DEFAULT '',

    -- "ok" and "-" are what a mandatory field collects when nobody means to fill it in,
    -- and in an audit a waiver justified by "-" is indistinguishable from one with no
    -- justification at all.
    CONSTRAINT compliance_waivers_reason_chk CHECK (length(btrim(reason)) >= 12),
    CONSTRAINT compliance_waivers_term_chk
        CHECK (expires_at > created_at AND expires_at <= created_at + INTERVAL '366 days'),
    CONSTRAINT compliance_waivers_ended_chk
        CHECK ((ended_at IS NULL AND ended_why = '')
            OR (ended_at IS NOT NULL AND ended_why IN ('revoked', 'renewed')))
);

-- At most one waiver in force per device and policy. "In force" cannot be written as an
-- index predicate, because it depends on the clock, so the predicate is "not ended" and
-- the store ends the previous waiver in the same transaction that creates its renewal.
CREATE UNIQUE INDEX IF NOT EXISTS compliance_waivers_live_idx
    ON compliance_waivers (policy_id, device_id) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS compliance_waivers_tenant_idx
    ON compliance_waivers (tenant_id, expires_at);
-- For the cascade when a device is deleted.
CREATE INDEX IF NOT EXISTS compliance_waivers_device_idx
    ON compliance_waivers (device_id);

-- ---------------------------------------------------------------------------
-- Results
-- ---------------------------------------------------------------------------
-- The product's current position on one device against one policy. One row per pair,
-- overwritten by each sweep: this is a standing position, and the history of the
-- estate's posture is kept in compliance_snapshots at a grain that can be kept for
-- years.
CREATE TABLE IF NOT EXISTS compliance_results (
    policy_id   BIGINT      NOT NULL REFERENCES compliance_policies(id) ON DELETE CASCADE,
    device_id   BIGINT      NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,

    verdict     TEXT        NOT NULL,
    -- Counts of RULES: how many applied to this platform, how many of those failed, and
    -- how many were skipped as not applicable.
    checked     INT         NOT NULL DEFAULT 0,
    failed      INT         NOT NULL DEFAULT 0,
    skipped     INT         NOT NULL DEFAULT 0,

    findings    JSONB       NOT NULL DEFAULT '[]'::jsonb,

    -- The configuration the verdict was reached on. SET NULL rather than CASCADE: when
    -- an old version is pruned the verdict is stale, not void, and the next sweep
    -- replaces it; deleting the row instead would turn a pruning run into a spike of
    -- "not assessed" across the estate.
    config_version_id  BIGINT REFERENCES config_versions(id) ON DELETE SET NULL,
    -- The content hash of the rendering that was read. Line numbers mean something only
    -- against the exact text they were counted in, so a result can be quoted only while
    -- this still matches the stored version.
    config_hash        TEXT        NOT NULL DEFAULT '',
    config_captured_at TIMESTAMPTZ,
    policy_revision    INT         NOT NULL DEFAULT 0,
    -- The platform the device was judged as. It decides which rules apply, so a device
    -- discovered as "generic" and identified an hour later has a verdict that is wrong
    -- with nothing else about it having changed.
    platform           TEXT        NOT NULL DEFAULT '',
    -- The revision of the evaluation code that reached the verdict. A verdict is
    -- carried forward only while the policy, the configuration AND the code that judged
    -- them are all unchanged; without this a release that fixed the evaluator would
    -- leave every verdict on a stable estate standing on the old behaviour for ever.
    engine_rev         INT         NOT NULL DEFAULT 0,

    waiver_id   BIGINT REFERENCES compliance_waivers(id) ON DELETE SET NULL,
    error       TEXT        NOT NULL DEFAULT '',

    -- When the verdict was last REACHED. It may have been confirmed since: see
    -- compliance_policies.swept_at, and read the later of the two.
    evaluated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- When the verdict last CHANGED, as opposed to when it was last confirmed. "Failing
    -- since March" and "checked a minute ago" are both true of the same row and a page
    -- that shows only the second makes a nine-month-old violation look new.
    verdict_since TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- While the verdict is `error`, the one it interrupted and since when. A check that
    -- could not run has found nothing out, so when it next runs and says what it said
    -- before, that is the same violation and not a new one: it is not announced again, and
    -- it has still been failing since March.
    paused_verdict TEXT       NOT NULL DEFAULT '',
    paused_since  TIMESTAMPTZ,
    -- The verdict_since of the violation that has been announced. A failing row is owed
    -- an announcement exactly while this differs from verdict_since, and claiming it is
    -- one UPDATE that sets the two equal -- so "which violations has nobody been told
    -- about" is a question the table answers, not one a sweep has to remember the answer
    -- to. See the outbox section at the end of this file.
    announced_since TIMESTAMPTZ,
    -- The outbox row that announced it. If that message is dropped undelivered, because
    -- its channel was switched off or deleted while it waited, the violations it carried
    -- have been told to nobody and are owed again. Not a foreign key: delivered messages
    -- are pruned, and that must not touch this.
    announced_in BIGINT,

    PRIMARY KEY (policy_id, device_id),

    CONSTRAINT compliance_results_verdict_chk
        CHECK (verdict IN ('pass', 'fail', 'waived', 'not_applicable', 'unknown', 'error')),
    CONSTRAINT compliance_results_counts_chk
        CHECK (checked >= 0 AND failed >= 0 AND skipped >= 0 AND failed <= checked),
    -- A waived result with no waiver behind it is an exception nobody granted.
    CONSTRAINT compliance_results_waiver_chk
        CHECK (verdict <> 'waived' OR waiver_id IS NOT NULL),

    -- See the header. A finding may name its rule, say what kind of check it was, give
    -- a verdict, count its matches, carry a sentence the ENGINE wrote, and list line
    -- numbers. It may not carry anything else, and in particular nothing that could hold
    -- a line of configuration: no "text", no "section", no "evidence" objects. The list
    -- of permitted keys is closed on purpose -- an open one would be defeated by the
    -- first well-meaning field somebody added for convenience. The types are closed too:
    -- without that, "matches" could hold a string and "detail" an object with a whole
    -- stanza in it, under names that are on the list.
    CONSTRAINT compliance_results_findings_chk CHECK (
        jsonb_typeof(findings) = 'array'
        AND NOT jsonb_path_exists(findings, 'strict $[*] ? (@.type() != "object")')
        -- strict throughout: the default lax mode quietly unwraps an array before
        -- looking at it, so ["a line of configuration"] would pass for a string.
        AND NOT jsonb_path_exists(findings, 'strict $[*].keyvalue() ? (!(
                (@.key == "matches" && @.value.type() == "number")
             || (@.key == "lines"   && @.value.type() == "array")
             || ((@.key == "rule" || @.key == "kind" || @.key == "verdict" || @.key == "detail")
                 && @.value.type() == "string")))')
        AND NOT jsonb_path_exists(findings,
            'strict $[*].keyvalue() ? (@.key == "lines").value[*] ? (@.type() != "number")')
    )
);

-- The policy page: every device's position on one policy, worst first.
CREATE INDEX IF NOT EXISTS compliance_results_policy_idx
    ON compliance_results (policy_id, verdict);
-- The device page: one device's position on every policy.
CREATE INDEX IF NOT EXISTS compliance_results_device_idx
    ON compliance_results (device_id);
-- "What is in violation across the estate" without scanning the passes, which on a
-- healthy estate are nearly every row.
CREATE INDEX IF NOT EXISTS compliance_results_bad_idx
    ON compliance_results (tenant_id, policy_id) WHERE verdict IN ('fail', 'error');
-- Not for any query here: for the ON DELETE SET NULL above. Without it, every stored
-- configuration that retention removes scans this whole table.
CREATE INDEX IF NOT EXISTS compliance_results_version_idx
    ON compliance_results (config_version_id) WHERE config_version_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS compliance_results_waiver_idx
    ON compliance_results (waiver_id) WHERE waiver_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- Sweeps
-- ---------------------------------------------------------------------------
-- One evaluation pass. Kept so that "nothing changed" is a visible fact rather than an
-- absence: a compliance page that has not moved in a week is either a stable estate or
-- an evaluator that stopped, and only this table can say which.
CREATE TABLE IF NOT EXISTS compliance_runs (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    trigger     TEXT        NOT NULL DEFAULT 'schedule',

    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at TIMESTAMPTZ,
    duration_ms INT         NOT NULL DEFAULT 0,

    policies    INT         NOT NULL DEFAULT 0,
    devices     INT         NOT NULL DEFAULT 0,
    -- Verdicts actually re-derived from configuration text, as opposed to carried
    -- forward because neither the policy nor the configuration had changed. On a quiet
    -- estate this is zero, and that is the number that shows the cache is working.
    evaluated   INT         NOT NULL DEFAULT 0,
    -- Verdicts that came out different from last time.
    changed     INT         NOT NULL DEFAULT 0,

    pass           INT NOT NULL DEFAULT 0,
    fail           INT NOT NULL DEFAULT 0,
    waived         INT NOT NULL DEFAULT 0,
    not_applicable INT NOT NULL DEFAULT 0,
    unknown        INT NOT NULL DEFAULT 0,
    errored        INT NOT NULL DEFAULT 0,

    error       TEXT        NOT NULL DEFAULT '',

    CONSTRAINT compliance_runs_trigger_chk
        CHECK (trigger IN ('schedule', 'change', 'manual', 'policy'))
);

CREATE INDEX IF NOT EXISTS compliance_runs_recent_idx
    ON compliance_runs (tenant_id, started_at DESC);

-- ---------------------------------------------------------------------------
-- Posture history
-- ---------------------------------------------------------------------------
-- One row per policy per day. Daily and not per sweep, because the question this
-- answers is asked over months, and a row per sweep would store the same answer a
-- hundred times a day in order to draw the same line.
CREATE TABLE IF NOT EXISTS compliance_snapshots (
    policy_id   BIGINT NOT NULL REFERENCES compliance_policies(id) ON DELETE CASCADE,
    tenant_id   BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    day         DATE   NOT NULL,

    pass           INT NOT NULL DEFAULT 0,
    fail           INT NOT NULL DEFAULT 0,
    waived         INT NOT NULL DEFAULT 0,
    not_applicable INT NOT NULL DEFAULT 0,
    unknown        INT NOT NULL DEFAULT 0,
    errored        INT NOT NULL DEFAULT 0,

    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (policy_id, day)
);

CREATE INDEX IF NOT EXISTS compliance_snapshots_tenant_idx
    ON compliance_snapshots (tenant_id, day DESC);

-- ---------------------------------------------------------------------------
-- Announcing a violation
-- ---------------------------------------------------------------------------
-- One more addressed kind in the outbox: "these devices now violate this policy".
--
-- Addressed to the channel the policy names, like a report, a push and an SLA breach,
-- and for the same reason: a route exists to decide which of many faults reach a
-- destination, and a compliance violation is not a fault. Nothing is broken. A device is
-- configured in a way somebody decided it should not be, and it will be exactly as
-- misconfigured after lunch.
ALTER TABLE notify_outbox
    ADD COLUMN IF NOT EXISTS compliance_policy_id BIGINT
        REFERENCES compliance_policies(id) ON DELETE SET NULL;

ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_kind_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_kind_chk CHECK (kind IN (
    'alert.fire', 'alert.resolve', 'alert.ack',
    'incident.open', 'incident.resolve', 'report.ready', 'push.finished',
    'sla.breach', 'sla.at_risk', 'compliance.violation', 'test'));

ALTER TABLE notify_outbox DROP CONSTRAINT IF EXISTS notify_outbox_route_chk;
ALTER TABLE notify_outbox ADD CONSTRAINT notify_outbox_route_chk
    CHECK (kind IN ('test', 'report.ready', 'push.finished', 'sla.breach', 'sla.at_risk',
                    'compliance.violation')
           OR route_id IS NOT NULL);

-- The subject guarantee, extended once more. See 0014 for why this is a trigger and not
-- a CHECK: the subject links are nulled when their subject is deleted, so that the
-- record of what was sent outlives the thing it was about, and a CHECK would be
-- re-evaluated by that SET NULL and refuse the delete.
CREATE OR REPLACE FUNCTION notify_outbox_subject_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.kind = 'report.ready' THEN
        IF NEW.report_run_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind report.ready names no report run'
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.kind = 'push.finished' THEN
        IF NEW.push_job_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind push.finished names no push job'
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.kind IN ('sla.breach', 'sla.at_risk') THEN
        IF NEW.sla_period_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind % names no service level period', NEW.kind
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.kind = 'compliance.violation' THEN
        IF NEW.compliance_policy_id IS NULL THEN
            RAISE EXCEPTION 'notify_outbox row of kind compliance.violation names no policy'
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.kind <> 'test'
       AND NEW.alert_id IS NULL
       AND NEW.incident_id IS NULL THEN
        RAISE EXCEPTION
            'notify_outbox row of kind % names neither an alert nor an incident', NEW.kind
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

-- There is deliberately NO unique index here, where every other addressed kind has one,
-- and the difference is worth stating because it looks like an omission.
--
-- A report, a push and an SLA period each have an id, so "one message per subject" can be
-- an index on that id. A set of devices that started violating a policy has no id: it is
-- whatever a sweep found, and two collectors sweeping a moment apart find different sets.
-- Any key derived from the set would let the two announce overlapping sets under
-- different keys.
--
-- So the duplicate is prevented one level down, on the rows themselves. Announcing is an
-- UPDATE that claims every failing result whose announced_since is behind its
-- verdict_since, and the INSERT here happens in the same transaction as that claim. Two
-- collectors cannot claim the same row -- the second waits on the first's row lock and
-- then finds nothing left to claim -- so each violation is announced exactly once however
-- the sweeps interleave, and a collector that dies between the two statements has done
-- neither.
CREATE INDEX IF NOT EXISTS notify_outbox_compliance_idx
    ON notify_outbox (compliance_policy_id, created_at DESC)
    WHERE compliance_policy_id IS NOT NULL;
-- The claim itself reads "failing rows of one policy", which compliance_results_policy_idx
-- (policy_id, verdict) already answers; it needs no index of its own.
