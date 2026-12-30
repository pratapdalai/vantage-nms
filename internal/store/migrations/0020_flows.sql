-- Flows: who used which link.
--
-- Three decisions are built into these tables.
--
-- 1. TWO RESOLUTIONS, NOT ONE. A conversation to the minute answers "what filled this
--    link at 14:20" and is far too much to keep: a busy border router has more
--    conversations in a day than an estate has metric samples in a month. By the hour,
--    with the small ones added together, it answers "what has this link been used for
--    since spring" and costs little. Both are partitioned by day, like metrics, so that
--    expiry is a DROP.
--
-- 2. WHAT IS TOO SMALL TO KEEP IS ADDED UP, NOT THROWN AWAY. A port scan is a hundred
--    thousand conversations of one packet. Rows with folded = TRUE hold the traffic of
--    everything that did not earn a row of its own, by interface, protocol and
--    application. So totals are always complete, whatever the limits are set to, and the
--    share nobody can be named for is a figure on the screen rather than a gap.
--
-- 3. EVERY OBSERVATION IS KEPT, AND COUNTING ONCE IS DONE WHEN READING. The same
--    conversation is reported by every router it crosses, and by one router twice if it
--    accounts for packets both coming in and going out. Within a device, one of the two
--    sides is taken for each pair of interfaces, by the sums in flow_pairs. Across the
--    estate, one device is taken for each conversation, and of what was added together
--    the share that this left the device of the rest. The hourly table cannot work the
--    second out any more, because it no longer has the ports that tell two conversations
--    apart, so it carries the answers: bytes is what was observed, device_bytes what
--    counts when one device is looked at, estate_bytes what counts when all are.

-- ---------------------------------------------------------------------------
-- Exporters
-- ---------------------------------------------------------------------------
--
-- Known by the address their datagrams come from, like the senders of events: it is the
-- only thing about a datagram that was observed and not claimed. Data from an address no
-- device has is counted here and not stored. An event from a stranger is one row; flow
-- data from a stranger is as many as they like, on a port without authentication.
CREATE TABLE IF NOT EXISTS flow_exporters (
    tenant_id         BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_ip         INET        NOT NULL,
    -- resolved | unknown | ignored
    state             TEXT        NOT NULL DEFAULT 'unknown',
    -- The device it was found to be, or, if decided, that somebody said it is.
    device_id         BIGINT      REFERENCES devices(id) ON DELETE SET NULL,
    decided           BOOLEAN     NOT NULL DEFAULT FALSE,

    format            TEXT        NOT NULL DEFAULT '',
    -- What an sFlow agent calls itself, where that is another address.
    agent_ip          INET,

    -- One packet in how many, as last seen. 0: the exporter does not say.
    sampling          BIGINT      NOT NULL DEFAULT 0,
    -- Set by an operator, and believed over anything the exporter says. 0: not set.
    sampling_override BIGINT      NOT NULL DEFAULT 0,
    -- Received minus exported. Flows are not placed by the exporter's clock, so a wrong
    -- one does no harm here; it does everywhere else that device writes a time.
    clock_skew_sec    BIGINT      NOT NULL DEFAULT 0,
    -- Sets waiting for the template or sampler that describes them.
    held              BIGINT      NOT NULL DEFAULT 0,
    -- How it lays out its records and at what rate it samples, as it has said itself. It
    -- repeats that only every so often, and a server that has just started would have to
    -- wait for it. See internal/flow/described.go.
    described         JSONB,

    first_seen        TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen         TIMESTAMPTZ NOT NULL DEFAULT now(),

    PRIMARY KEY (tenant_id, source_ip)
);
CREATE INDEX IF NOT EXISTS flow_exporters_device_idx ON flow_exporters (device_id) WHERE device_id IS NOT NULL;

-- What each exporter sent and what became of it, by the hour. Totals since the
-- installation would hide this morning's loss behind a good year.
CREATE TABLE IF NOT EXISTS flow_exporter_hours (
    tenant_id   BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    source_ip   INET        NOT NULL,
    hour        TIMESTAMPTZ NOT NULL,

    datagrams   BIGINT      NOT NULL DEFAULT 0,
    records     BIGINT      NOT NULL DEFAULT 0,
    -- By the sequence numbers: how many of what they count arrived, and how many did not.
    sequenced   BIGINT      NOT NULL DEFAULT 0,
    lost        BIGINT      NOT NULL DEFAULT 0,
    -- Datagrams not read: nobody claims the sender, or it is ignored.
    refused     BIGINT      NOT NULL DEFAULT 0,
    -- Datagrams over the sender's budget, and ones the queue had no room for.
    limited     BIGINT      NOT NULL DEFAULT 0,
    dropped     BIGINT      NOT NULL DEFAULT 0,
    malformed   BIGINT      NOT NULL DEFAULT 0,
    -- Sets given up on because nothing ever described them.
    undescribed BIGINT      NOT NULL DEFAULT 0,
    -- Records whose sampler is unknown, so that their figures are too small.
    unscaled    BIGINT      NOT NULL DEFAULT 0,

    PRIMARY KEY (tenant_id, source_ip, hour)
);

-- ---------------------------------------------------------------------------
-- Traffic
-- ---------------------------------------------------------------------------
--
-- device_id has no foreign key, as in metrics: checking one for every row of a bulk write
-- costs more than the write, and one device deleted at the wrong moment would lose
-- everybody's.
CREATE TABLE IF NOT EXISTS flow_minutes (
    time      TIMESTAMPTZ NOT NULL,
    tenant_id BIGINT      NOT NULL,
    device_id BIGINT      NOT NULL,
    in_if     BIGINT      NOT NULL,
    out_if    BIGINT      NOT NULL,
    -- Observed as it went out rather than as it came in.
    egress    BOOLEAN     NOT NULL,
    folded    BOOLEAN     NOT NULL,

    -- Stands for the addresses, ports and protocol together, so that the reports of
    -- several devices about one conversation can be found without comparing all of those.
    conv      BIGINT      NOT NULL,
    src       INET        NOT NULL,
    dst       INET        NOT NULL,
    src_port  INT         NOT NULL,
    dst_port  INT         NOT NULL,
    proto     SMALLINT    NOT NULL,
    -- The port of the two that says what the conversation is.
    app_port  INT         NOT NULL,
    tos       SMALLINT    NOT NULL,
    tcp_flags SMALLINT    NOT NULL,
    src_as    BIGINT      NOT NULL,
    dst_as    BIGINT      NOT NULL,

    bytes     BIGINT      NOT NULL,
    packets   BIGINT      NOT NULL,
    flows     BIGINT      NOT NULL
) PARTITION BY RANGE (time);
CREATE INDEX IF NOT EXISTS flow_minutes_tenant_idx ON flow_minutes (tenant_id, time);
CREATE INDEX IF NOT EXISTS flow_minutes_device_idx ON flow_minutes (device_id, time);

CREATE TABLE IF NOT EXISTS flow_hours (
    time           TIMESTAMPTZ NOT NULL,
    tenant_id      BIGINT      NOT NULL,
    device_id      BIGINT      NOT NULL,
    in_if          BIGINT      NOT NULL,
    out_if         BIGINT      NOT NULL,
    egress         BOOLEAN     NOT NULL,
    folded         BOOLEAN     NOT NULL,

    src            INET        NOT NULL,
    dst            INET        NOT NULL,
    proto          SMALLINT    NOT NULL,
    app_port       INT         NOT NULL,
    tos            SMALLINT    NOT NULL,
    src_as         BIGINT      NOT NULL,
    dst_as         BIGINT      NOT NULL,

    bytes          BIGINT      NOT NULL,
    packets        BIGINT      NOT NULL,
    flows          BIGINT      NOT NULL,
    device_bytes   BIGINT      NOT NULL,
    device_packets BIGINT      NOT NULL,
    device_flows   BIGINT      NOT NULL,
    estate_bytes   BIGINT      NOT NULL,
    estate_packets BIGINT      NOT NULL,
    estate_flows   BIGINT      NOT NULL
) PARTITION BY RANGE (time);
CREATE INDEX IF NOT EXISTS flow_hours_tenant_idx ON flow_hours (tenant_id, time);
CREATE INDEX IF NOT EXISTS flow_hours_device_idx ON flow_hours (device_id, time);

-- How much each device saw going from one interface to another in each hour, at each side.
--
-- Traffic through a device is seen where it comes in, where it goes out, or at both. The
-- side that saw more of what went between two interfaces is the one to count. That is
-- decided for all of it together and not for each conversation, because a device that
-- samples sees another few packets at each side: of a short conversation it may catch one
-- packet at one side only, and taking whichever side caught something would count nearly
-- everything twice.
CREATE TABLE IF NOT EXISTS flow_pairs (
    tenant_id BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    hour      TIMESTAMPTZ NOT NULL,
    device_id BIGINT      NOT NULL,
    in_if     BIGINT      NOT NULL,
    out_if    BIGINT      NOT NULL,
    egress    BOOLEAN     NOT NULL,
    bytes     BIGINT      NOT NULL,
    packets   BIGINT      NOT NULL,
    -- One in how many packets was looked at, the most of them if that changed. It is kept
    -- here because it says how far to believe a device about that hour, and the exporter's
    -- own row only knows what is so today.
    rate      BIGINT      NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, hour, device_id, in_if, out_if, egress)
);

CREATE OR REPLACE FUNCTION ensure_flow_partition(day DATE)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    parent    TEXT;
    part_name TEXT;
BEGIN
    FOREACH parent IN ARRAY ARRAY['flow_minutes', 'flow_hours'] LOOP
        part_name := format('%s_%s', parent, to_char(day, 'YYYYMMDD'));
        IF NOT EXISTS (SELECT 1 FROM pg_class WHERE relname = part_name) THEN
            EXECUTE format(
                'CREATE TABLE IF NOT EXISTS %I PARTITION OF %I FOR VALUES FROM (%L) TO (%L)',
                part_name, parent, day::timestamp AT TIME ZONE 'UTC', (day + 1)::timestamp AT TIME ZONE 'UTC');
        END IF;
    END LOOP;
END;
$$;

-- Batches that have been written, for a day. If the connection breaks after a batch was
-- committed and before the server hears of it, it writes the batch again, and this is how
-- the second time is told from the first.
CREATE TABLE IF NOT EXISTS flow_batches (
    id         TEXT        PRIMARY KEY,
    written_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- Which hours have been added up
-- ---------------------------------------------------------------------------
--
-- A flow is reported when it ends, or half an hour into it, and is counted in the minutes
-- it took place in. So an hour can still grow after it is over, and one that was added up
-- can have to be added up again. Every write raises the number of the hours it touched, in
-- the same transaction. The sum records the number it was made from, in a table of its
-- own, so that neither has to wait for the other. An hour whose two numbers differ is read
-- from the minutes.
CREATE TABLE IF NOT EXISTS flow_hour_writes (
    tenant_id BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    hour      TIMESTAMPTZ NOT NULL,
    writes    BIGINT      NOT NULL DEFAULT 1,
    PRIMARY KEY (tenant_id, hour)
);
CREATE TABLE IF NOT EXISTS flow_hour_sums (
    tenant_id BIGINT      NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    hour      TIMESTAMPTZ NOT NULL,
    writes    BIGINT      NOT NULL,
    summed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, hour)
);
