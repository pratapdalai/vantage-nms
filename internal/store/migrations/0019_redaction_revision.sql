-- Which masking rules a stored rendering was made under.
--
-- Everything this product shows of a configuration is a rendering with the credentials
-- masked, made once, when the text was stored. That was fine while the masking rules
-- were assumed to be complete. They were not: forms of credential that no rule
-- recognised were stored in the readable column in plain text, and improving the rules
-- does nothing for text that has already been written.
--
-- So each rendering now records the revision of the rules that made it. A row below the
-- running build's revision is not served to anybody until it has been re-made from the
-- sealed original. The default is 0, which is "before revisions existed" -- and, as
-- important, what a binary older than this migration writes, so a collector somebody
-- forgot to upgrade cannot put a rendering in front of a reader either.
ALTER TABLE config_versions   ADD COLUMN IF NOT EXISTS redact_rev INT NOT NULL DEFAULT 0;
ALTER TABLE config_templates  ADD COLUMN IF NOT EXISTS redact_rev INT NOT NULL DEFAULT 0;
ALTER TABLE config_push_jobs  ADD COLUMN IF NOT EXISTS redact_rev INT NOT NULL DEFAULT 0;
ALTER TABLE config_push_tasks ADD COLUMN IF NOT EXISTS redact_rev INT NOT NULL DEFAULT 0;

-- "Is anything still waiting" is asked on every pass of the re-masker and, nearly
-- always, the answer is no. These make that answer cost nothing.
CREATE INDEX IF NOT EXISTS config_versions_redact_idx   ON config_versions   (redact_rev);
CREATE INDEX IF NOT EXISTS config_templates_redact_idx  ON config_templates  (redact_rev);
CREATE INDEX IF NOT EXISTS config_push_jobs_redact_idx  ON config_push_jobs  (redact_rev);
CREATE INDEX IF NOT EXISTS config_push_tasks_redact_idx ON config_push_tasks (redact_rev);

-- The values an operator typed for a template's placeholders. "snmp-server community
-- {{community}} RO" makes one of them a credential, and until now they were kept, and
-- served, exactly as typed. The values are sealed here; the variables column keeps a
-- rendering of them in which a value that lands where a credential goes is masked.
ALTER TABLE config_push_jobs ADD COLUMN IF NOT EXISTS variables_enc    BYTEA;
ALTER TABLE config_push_jobs ADD COLUMN IF NOT EXISTS variables_key_id TEXT NOT NULL DEFAULT '';

-- A template, a job and a task are written more than once, and by whichever node has the
-- work. While an estate is being upgraded a task can be created by a new node, marked
-- current, and then planned or finished by an old one -- which masks by its old rules,
-- knows nothing of the revision, and so leaves the row claiming to be current for ever.
--
-- So a writer that knows about revisions says so by raising redact_seq in the same
-- statement. Text that changes without that is marked as waiting. Forgetting to raise it
-- in some later statement is therefore harmless: the row is masked once more than it
-- needed to be.
ALTER TABLE config_templates  ADD COLUMN IF NOT EXISTS redact_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE config_push_jobs  ADD COLUMN IF NOT EXISTS redact_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE config_push_tasks ADD COLUMN IF NOT EXISTS redact_seq BIGINT NOT NULL DEFAULT 0;

CREATE OR REPLACE FUNCTION config_masking_undeclared() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.redact_rev := 0;
    RETURN NEW;
END $$;

DROP TRIGGER IF EXISTS config_templates_masking ON config_templates;
CREATE TRIGGER config_templates_masking BEFORE UPDATE ON config_templates
    FOR EACH ROW WHEN (NEW.redact_seq = OLD.redact_seq AND NEW.body IS DISTINCT FROM OLD.body)
    EXECUTE FUNCTION config_masking_undeclared();

DROP TRIGGER IF EXISTS config_push_jobs_masking ON config_push_jobs;
CREATE TRIGGER config_push_jobs_masking BEFORE UPDATE ON config_push_jobs
    FOR EACH ROW WHEN (NEW.redact_seq = OLD.redact_seq AND
        (NEW.body, NEW.variables, NEW.error) IS DISTINCT FROM (OLD.body, OLD.variables, OLD.error))
    EXECUTE FUNCTION config_masking_undeclared();

DROP TRIGGER IF EXISTS config_push_tasks_masking ON config_push_tasks;
CREATE TRIGGER config_push_tasks_masking BEFORE UPDATE ON config_push_tasks
    FOR EACH ROW WHEN (NEW.redact_seq = OLD.redact_seq AND
        (NEW.plan, NEW.rollback, NEW.verification, NEW.transcript, NEW.error, NEW.reason)
        IS DISTINCT FROM
        (OLD.plan, OLD.rollback, OLD.verification, OLD.transcript, OLD.error, OLD.reason))
    EXECUTE FUNCTION config_masking_undeclared();

-- The rendering of a job's values has a column of its own, and variables is left empty
-- once they are sealed. A collector that predates this reads variables and nothing else:
-- given the rendering it would send "[secret:password:4f1ac8]" to a device as if it were
-- the credential, and given nothing it refuses the job for want of a value.
ALTER TABLE config_push_jobs ADD COLUMN IF NOT EXISTS variables_shown JSONB NOT NULL DEFAULT '{}';

-- An operator who adds a masking pattern to a driver file asks for everything stored to
-- be masked again. Any collector may do the work, and one that has not been restarted
-- since the file changed would do it without the new pattern and mark it done.
--
-- So the request records which patterns it was made with. A collector whose own differ,
-- and which was already running when the request was made, cannot mark anything current:
-- whatever it writes for that tenant is left waiting for one that can. One started later
-- has read the files as they are now, whatever they say, and so a request never outlives
-- the next restart.
CREATE TABLE IF NOT EXISTS config_masking_requests (
    tenant_id    BIGINT PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    rules        TEXT NOT NULL,
    requested_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION config_masking_rev(p_tenant BIGINT, p_rev INT, p_rules TEXT, p_since TIMESTAMPTZ)
RETURNS INT LANGUAGE sql STABLE AS $$
    SELECT CASE WHEN EXISTS (
        SELECT 1 FROM config_masking_requests r
         WHERE r.tenant_id = p_tenant AND r.rules <> p_rules AND r.requested_at > p_since)
    THEN 0 ELSE p_rev END
$$;

-- Event text has no sealed original: it is masked as it arrives, and what was stored
-- before that has to be masked where it is. This remembers how far that has got -- every
-- event up to through_id has been masked under revision rev -- so that each later look
-- costs only what has arrived since, which on an upgraded estate is nothing, and while
-- an older collector is still writing is what it wrote.
CREATE TABLE IF NOT EXISTS event_masking (
    only_row   BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (only_row),
    rev        INT    NOT NULL DEFAULT 0,
    through_id BIGINT NOT NULL DEFAULT 0,
    -- Counts the times an operator has asked for everything to be masked again, so that
    -- one who asks while a look is under way is not answered by that look.
    asked      INT    NOT NULL DEFAULT 0,
    -- When that look began. The next one need go no further back in time than this, less
    -- what a device's clock may be out by; "a week ago" would miss what an older build
    -- wrote if this one was away for longer.
    looked_at  TIMESTAMPTZ
);
INSERT INTO event_masking DEFAULT VALUES ON CONFLICT DO NOTHING;

-- Whether an event was masked as it was written. One that was not can still be read, as
-- the text is masked again on its way out; what must not be done with it is search,
-- since "is there a match for this" answers a guess at what the mask hides.
ALTER TABLE events ADD COLUMN IF NOT EXISTS redact_rev INT NOT NULL DEFAULT 0;

-- Which platform a configuration was captured as. A driver file may hold a masking
-- pattern of its own, and a device can be found to be something else later on; masking
-- its history with the patterns of what it is now would bring back what the others hid.
-- Empty for what was captured before this was kept.
ALTER TABLE config_versions ADD COLUMN IF NOT EXISTS platform TEXT NOT NULL DEFAULT '';

-- The devices whose stored text had shown a credential, until the audit log names them.
-- Written with the row that is masked, because afterwards nothing remembers what the row
-- used to say: a collector stopped half way would otherwise take the list with it.
-- An empty hostname counts templates and changes, which belong to no one device.
CREATE TABLE IF NOT EXISTS config_exposures (
    tenant_id   BIGINT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    hostname    TEXT   NOT NULL,
    credentials INT    NOT NULL,
    PRIMARY KEY (tenant_id, hostname)
);

-- How many devices a change covers was never written, so every one so far says none.
UPDATE config_push_jobs j
   SET devices_total = (SELECT count(*) FROM config_push_tasks t WHERE t.job_id = j.id)
 WHERE j.devices_total = 0;
