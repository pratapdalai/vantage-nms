-- Notification channels: telling a human, without undoing the work of deciding whether to.
--
-- The alerting engine exists to answer "is this worth waking someone for", and four
-- mechanisms in it -- deduplication, sustain and hysteresis, dependency suppression and
-- flap damping -- exist to make the answer usually "no". A notification layer that
-- faithfully relays every state transition hands all of that back: the estate still
-- generates one alert per outage, and the on-call engineer still gets four hundred
-- messages. So the rules below are structural, not configuration.
--
-- Only a firing alert is ever delivered. A pending alert has not met its sustain
-- duration and a suppressed one was withheld on purpose; neither has an outbox row at
-- all, rather than having one that is filtered later, because a row that exists is a
-- row some future code path can decide to send.
--
-- Delivery is an outbox, not a call from the evaluator. An inline POST means a slow
-- endpoint stalls rule evaluation for every other device, a crash between storing the
-- alert and sending the message loses the page with no record that it was owed, and
-- nothing is retried. Here the evaluator records intent and returns; a dispatcher
-- delivers, retries with backoff, and logs what the far end said.
--
-- And a channel's target is credential material. A Slack webhook URL is not a location
-- that happens to need a password -- it IS the password, and anyone holding it can post
-- as the monitoring system forever. The same is true of a PagerDuty routing key and an
-- SMTP password. So the target is sealed with the same envelope encryption as device
-- credentials and configuration bodies, and what the API serves back is a display
-- rendering plus a keyed fingerprint: enough to tell two channels apart and to see that
-- a key was rotated, never enough to post.

-- ---------------------------------------------------------------------------
-- Channels: where a message can go.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notify_channels (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,

    name        TEXT        NOT NULL,
    kind        TEXT        NOT NULL,
    enabled     BOOLEAN     NOT NULL DEFAULT TRUE,

    -- Everything that is not secret: the HTTP method, the from address, the recipient
    -- list, the Slack channel override. Separated from the sealed half so that the
    -- page can show how a channel is configured without opening the envelope -- an
    -- operator debugging a misdirected notification should not have to perform the
    -- most sensitive read in the product to see which address it was sent to.
    config      JSONB       NOT NULL DEFAULT '{}'::jsonb,

    -- The sealed half: the webhook URL, the routing key, the SMTP password, the bearer
    -- token. NULL only for a channel kind that genuinely has no secret.
    secret_enc  BYTEA,
    key_id      TEXT        NOT NULL DEFAULT 'local',

    -- A display rendering computed at save time: "hooks.slack.com/services/T04QX...",
    -- "smtp.example.com:587", "events.pagerduty.com". This is what every screen shows.
    endpoint    TEXT        NOT NULL DEFAULT '',
    -- A keyed fingerprint of the secret, six hex characters, from the same per-tenant
    -- key that fingerprints secrets inside a redacted configuration. Keyed for the same
    -- reason it is there: an unkeyed hash is recoverable from a wordlist for anything
    -- short. It exists so that "the key was rotated" is visible -- a constant mask
    -- renders a rotation and a no-op identically, and then nobody can confirm a
    -- rotation actually took.
    secret_fp   TEXT        NOT NULL DEFAULT '',

    -- Standing health. Denormalised from the delivery log on purpose: "which channels
    -- are broken" is the question the page opens with, and deriving it per channel from
    -- the attempt history is a correlated subquery per row.
    last_attempt_at TIMESTAMPTZ,
    last_success_at TIMESTAMPTZ,
    last_error      TEXT        NOT NULL DEFAULT '',
    consec_failures INT         NOT NULL DEFAULT 0,

    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by  TEXT        NOT NULL DEFAULT '',

    CONSTRAINT notify_channels_kind_chk
        CHECK (kind IN ('webhook', 'slack', 'email', 'pagerduty')),
    CONSTRAINT notify_channels_name_chk CHECK (name <> ''),
    UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS notify_channels_tenant_idx
    ON notify_channels (tenant_id, name);
-- "What is broken" without scanning the estate's delivery history.
CREATE INDEX IF NOT EXISTS notify_channels_failing_idx
    ON notify_channels (tenant_id) WHERE consec_failures > 0;

-- ---------------------------------------------------------------------------
-- Routes: which alerts reach which channel.
-- ---------------------------------------------------------------------------
--
-- Kept separate from the channel because the two answer different questions and change
-- at different rates. A channel is "the network team's Slack room", configured once. A
-- route is "critical and major faults at the datacentre sites, resolves included",
-- which is re-tuned every time the team's idea of what is worth interrupting them for
-- changes. Folding routing into the channel would mean a team that wants two different
-- severities in two different rooms needs two copies of the same webhook URL, and then
-- a rotation has to find both.
CREATE TABLE IF NOT EXISTS notify_routes (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    channel_id  BIGINT      NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,

    name        TEXT        NOT NULL,
    enabled     BOOLEAN     NOT NULL DEFAULT TRUE,

    -- The floor, by rank, not by name: a route set to 'major' also delivers 'critical'.
    min_severity TEXT       NOT NULL DEFAULT 'warning',

    -- Which devices are in scope. Empty matches the estate, the same reading the
    -- alerting engine and the maintenance preview give it.
    selector    JSONB       NOT NULL DEFAULT '{}'::jsonb,

    -- What is worth a message. on_fire defaults true because a route that delivers
    -- nothing on fire is not a route; on_resolve defaults true because an operator who
    -- is told a link went down and never told it came back has to go and look, which
    -- is the thing the product is for. on_ack defaults FALSE: an acknowledgement is
    -- most useful to a paging channel that can stop escalating, and is noise in a chat
    -- room where the person acknowledging is usually the person reading.
    on_fire     BOOLEAN     NOT NULL DEFAULT TRUE,
    on_resolve  BOOLEAN     NOT NULL DEFAULT TRUE,
    on_ack      BOOLEAN     NOT NULL DEFAULT FALSE,

    -- Whether an incident -- the collapsed, correlated thing -- is delivered instead of
    -- the alerts inside it. On by default for the same reason the incident view exists:
    -- one core switch failing should arrive as one message naming the switch, not four
    -- hundred naming its victims.
    on_incident BOOLEAN     NOT NULL DEFAULT TRUE,

    -- Deliberately available, deliberately off. A suppressed alert was withheld by a
    -- mechanism that records its reason; some teams want to see what was withheld
    -- during a trial period, to satisfy themselves the suppression is right. That is a
    -- legitimate thing to want and a catastrophic default, because it restores exactly
    -- the volume the suppression removed.
    include_suppressed BOOLEAN NOT NULL DEFAULT FALSE,

    -- How long an outbox row waits before it becomes eligible, so that a burst
    -- arriving inside the window leaves as one digest instead of N messages. Zero means
    -- send immediately, which is right for a paging channel and wrong for a chat room.
    group_window_sec INT    NOT NULL DEFAULT 60,
    -- The ceiling that applies even when the window is zero. A channel does not need
    -- protecting from an operator's choice of window; it needs protecting from two
    -- thousand ports going down at once, which is the case where the window was set
    -- small on purpose and the flood arrives anyway.
    max_per_message  INT    NOT NULL DEFAULT 20,

    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by  TEXT        NOT NULL DEFAULT '',

    CONSTRAINT notify_routes_sev_chk
        CHECK (min_severity IN ('info', 'warning', 'minor', 'major', 'critical')),
    CONSTRAINT notify_routes_name_chk CHECK (name <> ''),
    CONSTRAINT notify_routes_window_chk CHECK (group_window_sec BETWEEN 0 AND 3600),
    CONSTRAINT notify_routes_max_chk CHECK (max_per_message BETWEEN 1 AND 200),
    UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS notify_routes_channel_idx ON notify_routes (channel_id);
-- The evaluator asks for every enabled route on every transition, so this is the
-- hottest read in the subsystem.
CREATE INDEX IF NOT EXISTS notify_routes_active_idx
    ON notify_routes (tenant_id) WHERE enabled;

-- ---------------------------------------------------------------------------
-- The outbox: what is owed, and to whom.
-- ---------------------------------------------------------------------------
--
-- One row per (route, event). The row is created by the evaluator in the same cycle
-- that moved the alert, and cleared by the dispatcher once the far end has accepted it.
-- Between those two moments the obligation is durable: the collector can be restarted,
-- the endpoint can be down for an hour, and the message is still owed.
--
-- The payload is frozen at enqueue rather than rendered at send. This matters more than
-- it looks. If the message were rendered when it leaves, an alert that resolved during
-- a webhook outage would be described in the past tense by a message announcing it as
-- firing -- or worse, a message that says "3 devices down" would be built from a query
-- that now returns two, and the operator would be reading a report of a moment that
-- never existed. A notification is a statement about a time; it has to carry that time's
-- facts.
CREATE TABLE IF NOT EXISTS notify_outbox (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    channel_id  BIGINT      NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,
    -- Nullable, for exactly one case: a test. An operator creates a channel and the
    -- very next thing they want is to prove it works -- before any route exists, which
    -- is the natural order and the order the page encourages. Requiring a route first
    -- would make the test button refuse at the one moment it is most wanted, and the
    -- lesson taught would be that the button does not work.
    route_id    BIGINT      REFERENCES notify_routes(id) ON DELETE CASCADE,

    kind        TEXT        NOT NULL,

    -- What the far end uses to tie follow-ups to the thing they are about. For
    -- PagerDuty this is sent verbatim as dedup_key, which is what makes a resolve
    -- close the incident the fire opened rather than open a second one. It is keyed on
    -- the alert's id and not on its fingerprint: an alert that resolves and breaches
    -- again is a new alert here, and PagerDuty opens a new incident for a trigger whose
    -- key it has already resolved -- so keying on the fingerprint would make the second
    -- fault re-open the conversation about the first.
    dedup_key   TEXT        NOT NULL DEFAULT '',

    alert_id    BIGINT      REFERENCES alerts(id) ON DELETE SET NULL,
    incident_id BIGINT      REFERENCES incidents(id) ON DELETE SET NULL,
    device_id   BIGINT      REFERENCES devices(id) ON DELETE SET NULL,
    severity    TEXT        NOT NULL DEFAULT 'info',

    -- The frozen message. See the header.
    payload     JSONB       NOT NULL,

    state       TEXT        NOT NULL DEFAULT 'pending',
    attempts    INT         NOT NULL DEFAULT 0,
    -- Doubles as the grouping window: set to now() + the route's window at enqueue, so
    -- a burst inside the window is claimed together and leaves as one digest. Expressing
    -- the window as a due time rather than a separate mechanism means the retry path and
    -- the grouping path are the same code, and a row cannot be stuck in a group that
    -- never flushes.
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error  TEXT        NOT NULL DEFAULT '',

    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    sent_at     TIMESTAMPTZ,

    claimed_at  TIMESTAMPTZ,
    claimed_by  TEXT        NOT NULL DEFAULT '',

    CONSTRAINT notify_outbox_kind_chk CHECK (kind IN (
        'alert.fire', 'alert.resolve', 'alert.ack',
        'incident.open', 'incident.resolve', 'test')),
    CONSTRAINT notify_outbox_state_chk
        CHECK (state IN ('pending', 'sent', 'failed', 'dropped')),
    -- A row that names neither an alert, an incident nor a test is a row nothing can
    -- explain, and it is refused -- but by the trigger below rather than by a CHECK
    -- here, which is not a stylistic choice. The subject links are nulled rather than
    -- cascaded when an alert is deleted, so the history of what was sent outlives the
    -- alert it was about; PostgreSQL re-evaluates a CHECK during that SET NULL update,
    -- so a CHECK requiring a subject turns "delete an alert" into a constraint
    -- violation. The guarantee is wanted at insert, which is where the trigger puts it.
    -- Everything that is not a test was routed, and a row that cannot say which route
    -- chose it cannot be explained to the operator who asks why it was sent.
    CONSTRAINT notify_outbox_route_chk
        CHECK (kind = 'test' OR route_id IS NOT NULL)
);

-- The subject guarantee, at the moment it is worth having.
--
-- A BEFORE INSERT trigger rather than a CHECK, so that nulling the links when an alert
-- is pruned does not re-run it; see the note on the constraint above. It raises rather
-- than silently fixing anything, because a caller that enqueues a notification about
-- nothing has a bug that a default would hide.
CREATE OR REPLACE FUNCTION notify_outbox_subject_guard() RETURNS trigger AS $$
BEGIN
    IF NEW.kind <> 'test'
       AND NEW.alert_id IS NULL
       AND NEW.incident_id IS NULL THEN
        RAISE EXCEPTION
            'notify_outbox row of kind % names neither an alert nor an incident', NEW.kind
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS notify_outbox_subject_trg ON notify_outbox;
CREATE TRIGGER notify_outbox_subject_trg
    BEFORE INSERT ON notify_outbox
    FOR EACH ROW EXECUTE FUNCTION notify_outbox_subject_guard();

-- What the dispatcher claims: due, unclaimed, still owed. Partial so the index stays
-- the size of the backlog rather than the size of everything ever delivered.
CREATE INDEX IF NOT EXISTS notify_outbox_due_idx
    ON notify_outbox (next_attempt_at)
    WHERE state = 'pending' AND claimed_at IS NULL;
-- Grouping claims by channel, so the claim orders within a channel.
CREATE INDEX IF NOT EXISTS notify_outbox_channel_due_idx
    ON notify_outbox (channel_id, next_attempt_at)
    WHERE state = 'pending';
-- The reconciling sweep asks "does this alert already have a row on this route".
CREATE UNIQUE INDEX IF NOT EXISTS notify_outbox_dedup_idx
    ON notify_outbox (route_id, kind, alert_id)
    WHERE alert_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS notify_outbox_incident_dedup_idx
    ON notify_outbox (route_id, kind, incident_id)
    WHERE incident_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS notify_outbox_recent_idx
    ON notify_outbox (tenant_id, created_at DESC);

-- ---------------------------------------------------------------------------
-- Deliveries: what was actually attempted, and what the far end said.
-- ---------------------------------------------------------------------------
--
-- Separate from the outbox for the same reason backup attempts are separate from stored
-- configurations: the common outcome leaves the subject unchanged. An endpoint that
-- 500s four times and succeeds on the fifth produces one sent message and five facts,
-- and the four failures are the interesting ones -- they are the evidence for "the
-- webhook was down last night", which is the first thing asked after an outage nobody
-- heard about.
--
-- The far end's response body is kept, truncated. A 400 from PagerDuty says which field
-- was wrong, and without it the operator is left with "it did not work".
CREATE TABLE IF NOT EXISTS notify_deliveries (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    outbox_id   BIGINT      REFERENCES notify_outbox(id) ON DELETE SET NULL,
    channel_id  BIGINT      NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,

    attempt     INT         NOT NULL DEFAULT 1,
    -- How many notifications left in this one delivery. Greater than one is a digest,
    -- and the number is how an operator sees the grouping working rather than being
    -- told it does.
    batched     INT         NOT NULL DEFAULT 1,

    started_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    duration_ms INT         NOT NULL DEFAULT 0,

    outcome     TEXT        NOT NULL,
    status_code INT         NOT NULL DEFAULT 0,
    error       TEXT        NOT NULL DEFAULT '',
    response    TEXT        NOT NULL DEFAULT '',

    CONSTRAINT notify_deliveries_outcome_chk
        CHECK (outcome IN ('sent', 'retrying', 'failed', 'dropped', 'blocked'))
);

CREATE INDEX IF NOT EXISTS notify_deliveries_channel_idx
    ON notify_deliveries (channel_id, started_at DESC);
CREATE INDEX IF NOT EXISTS notify_deliveries_recent_idx
    ON notify_deliveries (tenant_id, started_at DESC);
-- "What failed" has to be answerable without reading what succeeded.
CREATE INDEX IF NOT EXISTS notify_deliveries_bad_idx
    ON notify_deliveries (tenant_id, started_at DESC)
    WHERE outcome IN ('failed', 'retrying', 'blocked');
CREATE INDEX IF NOT EXISTS notify_deliveries_outbox_idx
    ON notify_deliveries (outbox_id);
