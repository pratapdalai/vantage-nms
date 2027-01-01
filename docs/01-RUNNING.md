# Running Vantage

One binary, one database. The UI is compiled into the binary, so there is no second
service to deploy and nothing to reverse-proxy together.

## 1. Create the database

```sql
CREATE ROLE vantage LOGIN PASSWORD 'choose-something';
CREATE DATABASE vantage OWNER vantage;
```

TimescaleDB is used if the extension is available and plain PostgreSQL declarative
partitioning if it is not. Nothing in the schema, the queries or the retention logic
differs between the two — this was deliberate, because a hard extension dependency
breaks the air-gapped and locked-down-estate deployments the product targets.

Minimum supported PostgreSQL: 14 (range partitioning, `gen_random_uuid`, GiST on
`inet`). Tested against 18.

## 2. Configure

Copy `deploy/vantage.example.yaml` and edit, or set environment variables only —
every key has a `VANTAGE_*` override and environment always wins. The name follows from the
key: `poller.batch_size` is `VANTAGE_POLLER_BATCH_SIZE`, and a list is written with commas
between its entries. The one exception is `trap.v3_users`, which only the file can hold. A
value that cannot be read keeps the server from starting; a variable or a key that is not a
setting does nothing, and the log names it at the start.

The three that matter on a first run:

```
VANTAGE_DATABASE_URL=postgres://vantage:...@localhost:5432/vantage?sslmode=disable
VANTAGE_BOOTSTRAP_EMAIL=you@example.com   # these two create the first administrator, once
VANTAGE_BOOTSTRAP_PASSWORD=...
```

## 3. Start

```bash
vantaged -config /etc/vantage/vantage.yaml
```

On start it will:

1. Apply migrations transactionally, tracking them in `schema_migrations`.
2. Pre-create the daily partitions for metrics, events and flow data, whether or not the
   listeners are enabled.
3. Generate a key-encryption key at `key_file` if none exists — **back this file up**.
   Without it every stored device credential is unreadable and every device has to
   be re-credentialled by hand. It logs loudly when it generates one. If the database
   already holds something sealed with a key and the file is missing or a different one, it
   refuses to start instead.
4. Create the bootstrap admin if the users table is empty.
5. Start the poller, the alerting engine, the discovery worker, the HTTP server, and
   the syslog, trap and flow listeners if they are enabled — they are not, by default.
6. Start the configuration backup scheduler if it is enabled — it is not, by default.
   When it is, it logs the host-key policy it is running under, and warns loudly if
   that policy is `insecure` or the legacy SSH algorithms are on.

Then open `http://localhost:8080`.

To apply migrations and exit without starting anything — the usual pattern in a
deploy pipeline — use `vantaged -migrate-only`.

## 4. First five minutes in the UI

1. **Settings → Add credential.** SNMP v2c or v3. Discovery cannot identify a device
   without one. Secrets are sealed with a per-secret AES-256-GCM data key wrapped by
   the KEK; nothing reads them back, including the API.
2. **Discovery → New job.** Give a seed (`10.0.0.1`, `10.0.0.0/24`, or
   `10.0.0.10-50`) and a neighbour depth. Progress is live.
3. **Topology.** Devices are laid out by dependency depth. If the collector sits
   somewhere unusual, pin the right device as root — suppression reasons from that
   anchor, and getting it wrong blames the wrong device.
4. **Alerts.** Eleven starter rules ship enabled, all with a hold-down and a clear delay.
   **Alert rules** is where you write your own, and it will not let you write one
   blind. The metric list comes from the server, so it offers only what the collector
   can actually record — including whatever the loaded device drivers add — and marks
   the metrics this estate has not reported lately, since a rule against one of those
   saves, enables and then sits silent, which looks exactly like a healthy network.
   As you type, a panel beside the form says how many devices or interfaces the scope
   matches, how many are reporting the metric, and how many are **already past the
   threshold** — that last number is how many alerts pressing Save will open. Two
   things are refused outright: a metric nothing in this build records, and a
   threshold on a lifetime SNMP counter such as `if.in_errors`, which only ever rises,
   so once the rule fires it can never clear. Everything else is advice you can
   override. Ask for a replay and it will tell you how many times the rule would have
   fired over the last day, week or month — counting episodes, not samples, because a
   seven-hour outage polled every thirty seconds is one alert and 840 bad readings.
5. **Incidents.** When several alerts turn out to be one event, the incident is where
   that claim is made and checked: what was concluded, the evidence behind it, and
   every alert it absorbed. The sidebar count is open incidents; the Alerts count is
   deliberately only what still needs a person.
6. **Maintenance.** Schedule a window before planned work and the alerts it causes are
   withheld with a reason rather than ignored. Pick the scope by role, platform or
   named device; the page shows exactly which devices it covers before you save, and
   refuses an open-ended or estate-wide window unless you say so explicitly.
7. **Path trace.** Enter a source and destination to see the forwarding path computed
   from collected routing tables, with the age of each route.
8. **Accounts** (administrators only). Add people, set a role, disable, reset a
   password. The first password is generated for you and shown once after saving —
   there is no mail delivery, so you pass it on yourself. Two refusals are built in and
   enforced at the API: the product will not let itself be left without an
   administrator who can sign in, and nobody may disable or delete their own account.
   Everyone, at every role, can change their own password under Settings.
9. **Audit log** (administrators only). Every privileged action, append-only, filtered
   by period, area, action, who, or a free-text match that reaches into each entry's
   detail — so a maintenance window is findable by the name its operator gave it. Two
   shortcuts matter more than the rest: *actions that hid a fault* lists everything
   that reduced what the product reports, which is the question asked after a quiet
   night; and *sign-ins and credentials* lists everything touching access. Export
   writes what is on screen, not the whole table.
10. **Events.** Empty until you enable a listener, and the page says which of the three
    reasons applies rather than showing a bare "no results": no listener is running, a
    listener is running and nothing has arrived, or your filter excludes everything.
    Events from an address no device claims are kept and listed separately as unknown
    senders, with the hostname the sender claimed for itself; adopting one attaches it
    to a device you name, and ignoring one stops storing it. Both decisions are audited.

## 5. Listening for what devices push

Polling asks every thirty seconds. A device that drops a BGP session says so in one
datagram, immediately, and then never mentions it again — so the listeners are where
the fast, one-shot facts arrive. Both are **off by default**, because each is an
unauthenticated UDP port and turning one on is a decision, not a default.

```yaml
syslog:
  enabled: true
  listen: ":514"            # UDP
  listen_tcp: ":514"        # "" disables TCP; RFC 6587 framing, both forms
trap:
  enabled: true
  listen: ":162"
  communities: ["choose-something"]   # v1/v2c; empty accepts no v1/v2c trap at all
```

Ports below 1024 need `cap_net_bind_service`, the same grant as `cap_net_raw` for ICMP.
If you would rather not grant it, listen on `:5514`/`:1162` and redirect with nftables.

Four things are worth knowing before you point an estate at them:

- **`communities: []` is not "accept anything".** An empty allow-list refuses every v1
  and v2c trap, because `gosnmp` does not check the community itself — if this build
  did not, anyone who could reach port 162 could manufacture a `linkDown` for your core.
  Refusals are counted and the rejected community is never written to the log, since a
  log line holding a failed community holds a working one as soon as somebody mistypes
  a character. v3 users are configured separately under `trap.v3_users` and are
  authenticated properly. There is a `trap.accept_any_community` escape hatch for the
  first hour against unfamiliar equipment, when you have to see what is arriving before
  you can know what to allow; it warns on every start and marks what it admits as
  unauthenticated, and it is not somewhere to leave a production install.
- **One noisy sender cannot spend the estate's budget.** Each source address gets its
  own token bucket — `ingest.per_source_rate` a second with a burst of
  `ingest.per_source_burst` — so a switch in a reboot loop loses its own events and
  nobody else's. What was dropped is counted per sender and shown on the page, because
  a drop that leaves no trace is indistinguishable from silence.
- **The timestamp a device claims is believed, within reason.** RFC 3164 carries no
  year, so a message sent on 31 December and received on 1 January is filed a year
  back rather than a year ahead. A claim more than 48 hours out is abandoned in favour
  of the receipt time, but the skew is recorded and shown next to the event — a device
  whose clock is wrong is itself a finding.
- **An event can raise an alert, but only an attributed one.** Events from an address
  no device claims are still stored and still listed — they are how you find the device
  somebody forgot to add — but a rule will not fire on them, because otherwise anybody
  who could reach the port could manufacture an alert. See section 6.

Retention is `retention.event_days` (180 by default) and drops whole partitions, like
metrics. Plan disk from the volume on the page: a chatty estate at `debug` can produce
more rows in a day than polling produces in a month, which is itself an argument for
configuring the devices to send `informational` and above.

## 6. Turning an event into an alert

Alert rules → **New event rule**. An event rule lives beside the metric rules and has
the same scope, severity, suppression and maintenance behaviour; what differs is that
there is nothing to compare. A metric rule asks *is the latest value above 80?* An event
has no latest value, so an event rule asks *did this happen N times in a window?* — and
the count is the whole condition.

Six starter rules ship already written, per tenant: interface flapping, interface down,
BGP adjacency lost, configuration written on IOS, configuration committed on Junos, and
a device reporting a restart. They are enabled, like the metric rules, and cost nothing
until a listener is on — with no syslog and no trap port there are no events to count.
Open one before writing your own; they are there to be read.

Three decisions that have no default worth guessing:

- **How it clears.** An event never says it is over — the absence of a `linkDown` is not
  a `linkUp`. *Paired event* closes the alert when the matching clearing event arrives,
  and is the only mode that closes on evidence; prefer it wherever the device sends one.
  *Window* closes when the matching events simply stop arriving, which is the noise
  stopping and not the fault being fixed. *Manual* closes only when a person closes it,
  from the alert itself, and that close is written to the audit trail under
  `alert.close`. An alert that was withheld goes out when the reason is over and the
  fault is not, however long ago the event was. The exception is one that only a person
  closes, about something that happened during a maintenance window, such as a restart:
  that was announced, and stays withheld.
- **What it groups by.** *Per device* raises one alert for the device. *Per interface*
  raises one per port, taken from the `if_index` varbind on a trap or from a capture
  group in the message pattern on syslog. If the port is not in inventory the alert is
  still raised against the device with the key recorded — a trap for a port nobody
  discovered is a finding, not something to discard.
- **How wide the window is.** Between one minute and twenty-four hours. Counting is in
  *event* time, not in collector cycles, so a slow or restarted collector does not change
  the verdict.

**Preview before you save.** The editor replays the window you chose over the events
already stored and tells you how many times the rule would have fired and on which
devices, with the matching messages. It warns rather than refuses when a draft looks
wrong — a pattern that looks like a Cisco mnemonic (`%SYS-5-CONFIG_I`) is matched
against the message body, where the mnemonic never appears; it is the syslog tag, and
belongs in the tag field instead. An operator writing a deliberately unusual rule is
usually right about their own network, so the editor says so and gets out of the way.

One thing the preview cannot tell you: if the relevant listener is off, there are no
events to count and the rule will sit at zero forever. It says that too.

## 7. Keeping the configurations

Configuration backup is **off by default**, and for a sharper reason than the listeners
above: turning it on makes the collector log in to every device with a privileged
account and store what it reads. One running configuration carries the enable secret,
every local account's hash, the SNMP communities and the RADIUS and TACACS keys, so an
estate's worth of them in one table is the most valuable object this product will ever
hold. Creating it is the operator's decision.

```
VANTAGE_BACKUP_ENABLED=1
VANTAGE_BACKUP_INTERVAL=24h          # per device; the floor is 5m and the server refuses less
VANTAGE_BACKUP_HOST_KEY_POLICY=tofu  # tofu | strict | insecure
```

Then attach an **SSH credential** — Settings → Credentials, kind `ssh`, with a username
and either a password or a private key, plus an enable password where the platform needs
one — and set it on the devices. A device with no SSH credential is reported as
**skipped**, never as failed. That distinction runs through the whole subsystem: an
estate where two hundred devices have no credential is a setup problem, and reporting it
as two hundred failures buries the three devices that are actually broken. The same is
true of a platform this build has no configuration commands for; it is a gap in the
product, and it says so.

What is stored, and what you are shown, are deliberately not the same thing:

- **The stored artifact is the device's raw configuration**, sealed with the same
  envelope encryption as the credentials themselves. A backup you normalised is not a
  backup you can restore.
- **Every screen serves a redacted rendering**, in which each secret is replaced by a
  keyed fingerprint — `[secret:password:a19f3c]`. It is keyed, per tenant, so that the
  common strings cannot be recognised from a wordlist, and it is a fingerprint rather
  than a constant mask so that a *rotation is still visible*: an unchanged secret renders
  identically between two versions and a rotated one does not, without the value ever
  reaching the page. Configuration search runs over this copy too, so searching for a
  community string finds the mask and never the value. What the masking covers, and what
  to do when it misses something, is [below](#what-is-masked-and-when-it-misses-something).
- **The real bytes are an administrator-only download**, from the version viewer on the
  device page. The audit row is written *before* the body is read, and the read is
  refused if that write fails.

Three behaviours worth knowing before the first capture:

- **Volatile lines are stripped before anything is compared.** Cisco rewrites
  `! Last configuration change at …`, the byte count and `ntp clock-period`
  continuously; a product that compared raw text would report a change on every device
  on every cycle, and within a week nobody would open the page. The content hash is
  taken over the normalised, redacted text — exactly what a diff is computed from — so
  "the hash differs" and "the diff is non-empty" are one statement, never two.
- **Running versus startup is a finding.** Where a platform has both, a mismatch is
  reported as unsaved work, because the difference is what a reload will throw away. On
  a platform with no separate startup configuration it is reported as *nothing to
  compare* rather than as saved.
- **The SSH host key is recorded on first contact and pinned after that.** Under `tofu`
  a device that later presents a different key has its backup refused until an
  administrator clears the record from the device page, and the refusal names both
  fingerprints. That is what a replaced switch looks like — and also what an
  interception looks like, which is why the product will not guess. `strict` refuses
  first contact too, for an estate that provisions keys in advance.

With `follow_change_events` on, a device that logs a configuration change (the
`%SYS-5-CONFIG_I` the syslog listener is already receiving) is captured shortly
afterwards instead of at its next interval, and the author named in that message is
what the change list attributes the version to. Where no message arrives the change is
recorded with **nobody named** rather than with the product's own name, because a trail
that invents an author is worse than one that admits a gap.

### What is masked, and when it misses something

Credentials are recognised by the command they are in, by the block they are in and by
what they look like: a private key, a password hash, `password` followed by a value. That
covers the platforms listed under Settings, and it errs on the side of masking. Much of
what other platforms write is recognised too, but not all of it: Huawei, MikroTik,
Extreme, Dell and F5 each have forms that are missed. It is
pattern matching over text whose grammar belongs to somebody else, so **look through a few
of your own configurations before you give people accounts**. The search box takes a
regular expression; `(?i)(password|secret|community|key)\s+[^\[\s]` is a reasonable first
question.

If something of yours is not covered, add a pattern to that platform's driver file:

```yaml
config:
  redact:
    - pattern: '^widget unlock (\S+)'   # the first group is what is masked
      class: password
```

Put the same file on every collector, restart them all, and then press **Mask everything
again** at the foot of the Configuration page. Everything stored is withheld until it has
been masked again from its sealed original, newest first. A collector that is still
running with the old patterns refuses the button rather than undo your change.

A new release that recognises more does this by itself when it starts. Two things follow:

- **Upgrade every collector together.** One left on an older release goes on storing text
  masked by the older rules. The newer ones will not show it until they have masked it
  again, but while both run they also disagree about what a configuration's text is, and
  an unchanged device can gain a version.
- **Masking again does not take back what was read.** If the older rules missed a
  credential, anybody who could sign in could see it, and it may be in a database backup,
  a notification that was sent or a report that was exported. The audit log entry
  `config.remask` names the devices whose stored text had shown one. Change those
  credentials.

Devices also log their own configuration commands, credentials included. **Syslog
messages, traps and the alerts made from them are masked as they arrive**, with the same
rules and with your own patterns, whichever platform those were written for. There is no
sealed original of a message, so what is masked in one is gone; if you need them word
for word, send them to a log server as well. Messages stored by an earlier release are
masked in place the first time this one starts. Until that has reached a message, it is
listed with its credentials masked and left out of searches and rule previews, because
finding it would confirm a guess at what is hidden.

Three things look odd until you know why:

- **FortiOS passwords all have the same mask.** A FortiGate encrypts them afresh each time
  it prints its configuration, so the text differs between two captures of a device nobody
  has touched. One mask for all of them keeps that from being reported as a change. The
  price is that changing such a password is not reported either.
- **A whole line masked, or `[message withheld: ...]`.** Reading a line costs time, and a
  message can come from anybody who can reach the listener. One built to take minutes to
  read is hidden whole instead. No configuration line we know of comes near the limit.
- **A word that is not a credential masked in a message.** It happens when a device puts a
  sentence where a command would be. In a configuration the original is still there and a
  corrected release brings the word back; in a message it is gone.

## 8. Telling somebody

Notification delivery is **off by default**. With it off the obligations are still
recorded, so turning it on later delivers what was owed rather than starting from
silence.

```
VANTAGE_NOTIFY_ENABLED=1
VANTAGE_NOTIFY_BASE_URL=https://vantage.example.net   # what the links in a message point at
VANTAGE_NOTIFY_TICK=15s
```

Set `base_url` to what an operator types into a browser, not to the collector's own
listen address. A deep link into a host only the collector can reach is worse than no
link, because it looks like one.

A **channel** is where messages go — a webhook, a Slack incoming webhook, a mailbox or a
PagerDuty integration — and only an administrator can create one, because a channel is a
way out of the network and whoever can add one can choose where the product talks. A
**route** decides which faults reach which channel, and an operator can write those:
choosing which alerts are worth sending is the same judgement as writing an alert rule.
Both are on Notifications in the UI.

Four things are worth understanding before the first channel:

- **The target is treated as a credential.** A Slack webhook URL *is* the password; so
  is a PagerDuty routing key and an SMTP password. They are sealed with the same
  envelope encryption as device credentials and never come back out of the API. What
  the page shows instead is the endpoint without its secret part and a short keyed
  fingerprint, so a rotation is visible as a rotation — a constant mask would render a
  rotation and a no-op identically.
- **Where a channel may point is restricted.** This product sits in a management VLAN
  that reaches every device's control plane, so an operator-supplied URL is a
  request-forgery primitive aimed at the most privileged position in the estate.
  Loopback, link-local (including `169.254.169.254`) and multicast are refused; RFC 1918,
  CGNAT and `fc00::/7` are refused unless `notify.allow_private_targets` is on, which is the
  right answer for an on-premises Mattermost or a company relay. `notify.allow_hosts` names
  single hosts instead. None of these limits holds for a host on that list, so name only
  those whose address in the DNS you control. Redirects are refused outright for them.
- **A route can withhold as well as deliver.** It has a severity floor, an optional
  scope (sites, roles, device ids), and switches for fires, resolves, acknowledgements
  and incidents. Suppressed alerts are not delivered at all unless the route opts in —
  which is legitimate while a team satisfies itself the suppression is right, and
  catastrophic as a standing setting, because it restores exactly the volume the
  suppression removed.
- **A burst arrives as one message.** `group_window_sec` holds a route's notifications
  briefly so that forty ports going down leave as one digest carrying forty, rather
  than forty messages. Paging channels ignore the window on purpose: ten faults are ten
  incidents to a vendor whose whole job is tracking which of them are still open.

Use **Test** on a channel (Notifications, Channels) before relying on it. It goes through the real delivery
path — the real guard, the real sender, the real delivery log — rather than a code path
that exists only for tests, and a channel that has never been tested says so on the page.
Every attempt, including the failures, is on the Activity tab with its status, duration
and how many notifications it carried, because "the webhook was down last night" is the
first thing asked after an outage nobody heard about.

**When an endpoint does not answer**, only its own channel waits, and at worst other channels
of the same kind (`notify.workers` is for each kind). Pages never wait for mail or chat. A
message is tried again
after 30 seconds, a minute, two and so on, eight times within three quarters of an hour
(`notify.max_attempts`, `base_backoff`, `max_backoff`). An endpoint that cannot be reached at
all is tried once for everything that is waiting for it, and that counts as an attempt for each
message. Mail that a server refuses only for the moment, as with greylisting, is tried again as
well. If a mail server puts off only some of the recipients, only those are tried again, and the
others do not get the message twice. It may take five minutes to accept a message that has been
handed over. What the far end refuses for good, such as a wrong password or an address it does
not know, is not tried again.

"Resolved" and "Acknowledged" go only to a channel that was told about the alert in the first
place, or to a route that asks for nothing but those. A pager gets the resolve even if the
announcement seemed to fail, since it may have arrived. A route that asks for incidents alone
is not sent the end of single alerts.

**When a channel is switched off**, what is waiting for it about alerts and incidents is
discarded, except an announcement that may have arrived although the far end did not say so. Once it is on again it is told of the alerts that are still firing, and of the end of
those it had announced, as far back as `notify.reconcile_window`. Incidents older than that have
to be closed at the pager by hand.

One trap, and it belongs to PagerDuty rather than to this product: **rotating a routing
key while incidents are open strands them open for ever.** An acknowledge or a resolve
carrying a key other than the one that triggered the incident is dropped silently — no
error, nothing closed, and nothing anywhere saying the two did not line up. Close what is
open before rotating. The audit row for the change says so too.

## 9. Reporting on a period

Every other screen in the product recomputes from current state. A report does not: it
is evidence. Once "99.93% in November" has been quoted in a service review or a contract
argument, it has to read the same in six months — after the device has been renamed, its
poll interval changed, a maintenance window added retrospectively, and `retention.raw_days`
has dropped the samples it was computed from. So a run stores its window, its scope, its
options, its figures, and the names of its subjects as they were.

**Reports > New report.** Three kinds:

- **Availability** — was it up, and if not, whose fault was it. One row per device.
- **Capacity** — what is filling up, and when it runs out. One row per interface, or per
  device for CPU and memory.
- **Inventory** — what is actually out there, and what is monitoring it.

Pick a period (`last_7d` through `last_quarter`), a scope, and press **Run now**. The
window always ends at the most recent UTC midnight, so consecutive runs tile exactly and
"last 30 days" means thirty complete days rather than twenty-nine and a bit of today. A
run is asynchronous: the button answers immediately with a row to watch, and the figures
appear under **Runs** when it finishes.

Three things on the availability report are worth understanding before the first one is
sent to anybody.

**"Not measured" is its own column, and it is never counted as up.** The industry
shortcut is to treat unsampled time as healthy, because an absence of evidence of failure
reads as an absence of failure. That makes an estate whose monitoring has quietly broken
report perfectly — which is the one failure mode a monitoring product must not have. Here,
time nobody sampled is reported separately and kept out of the denominator, and a device
that produced nothing at all has **no availability figure**: not 100%, not 0%, and no
verdict against the target. Read the *Measured* column beside the percentage. 100%
available over 4% of a month is not an availability figure; it is a gap.

**Upstream failures are attributed, not charged.** With *attribute dependencies* on, time
a device could not be seen because something it depends on had failed is reported in its
own column and named to the device at fault — read from the judgement the alerting engine
recorded at the time, not re-derived from a topology that has since changed. Without it,
one core failure makes forty access switches look unreliable, which is the most common
way an availability report lies.

**Maintenance outranks a dependency, and only where it overlapped.** A window declared
over a period the device stayed up changes nothing. Only its overlap with real downtime
leaves the denominator, which is the conservative direction: the alternative lets a
standing weekly window excuse an outage it did not cover.

On the capacity report, the figure is the 95th percentile — the billing convention, the
level exceeded 5% of the time — and the trend is a least-squares fit over daily means,
not over raw samples, because a fit over a month of one-minute samples is dominated by
the shape of a day. **A projection may be refused.** Four tests have to pass: enough
samples, at least three daily means, a slope that is actually rising, and a fit above
`min_fit`. When one fails the *Projection* column says which — "not enough data", "no
clear trend", "flat" — and the slope is still printed beside it, because a direction was
measured even where a date was not. The run's summary publishes how many times it
declined; that number is what makes the dates it did give worth reading.

**Scheduling.** `reporting.enabled` turns the scheduler on. It gates only whether reports
run themselves — running one by hand always works, on every server. It can be on for all of
several servers, since one of them at a time does it. Weekly runs
on a Monday and monthly on the 1st, at the hour set on the report, in UTC. **A missed
window is not caught up**: a monthly report whose night the server spent down is simply
not produced, because computing November's report in the middle of December and sending
it as if it were on time is worse than not sending it.

A scheduled report is **addressed, not routed**: it goes to the one channel named in its
definition and no route is consulted, because a report is a document sent to the people
who asked for it rather than an event matched against who should hear about it. **Paging
channels are refused at save time.** A report arriving on a pager at 06:00 is the fastest
way to have that pager muted, and the page that then goes unheard is the one that
mattered.

**Exporting.** Every finished run exports as CSV, and any signed-in reader may take a
copy: everything in it has already passed the suppression, redaction and scoping rules of
the subsystems it was built from — there are no credentials in a utilisation percentile —
and a report nobody below operator can read is a report that gets screenshotted into an
email instead. Each row carries the report's name and the window. That is redundant in a
spreadsheet and deliberate: the file will be opened by somebody who did not run it, three
months later, with the filename changed, next to four others. An absent figure is an
empty cell and never a zero. Taking a copy is audited before the first byte is written.

`retention.report_days` defaults to **730** — longer than the samples, which is the whole
point. Past `raw_days`, the figures in a stored run cannot be recomputed from anything, so
shortening this throws away numbers that cannot be got back. A run still computing is
never pruned.

## 10. Changing a configuration

Everything above this point reads the network. This writes to it, and it is off by
default.

With `push.enabled` false a change can still be prepared, planned against the live
devices, and reviewed line by line; only the act of sending is refused, and the refusal
says so in those words. **That is the intended posture for most of a deployment's life.**
The plan is the valuable part — an engineer who can see the exact commands, in order,
with the risky ones named, has most of the benefit and none of the risk. Turn sending on
when somebody is ready to be accountable for it.

It requires `backup.enabled`, and the loader refuses to start otherwise. Not a
convenience: a change is planned against the device's configuration read **fresh**, and
verified by reading it **again** afterwards. Without the backup subsystem there is
nothing to plan against and nothing to verify with, and a push that cannot verify is a
push that reports "accepted" and means nothing.

**Change > Prepare a change.** Two kinds:

- **Apply configuration lines** — a snippet you write or a saved template, sent as
  written. Indent a line to put it inside the block above it, exactly as at the console.
- **Restore a stored version** — make a device match a stored configuration again.

### Why a restore is not a paste

This is the single most important thing to understand about this subsystem. A
configuration CLI is **additive**. Re-sending last month's running config does not remove
the lines added since; it merges with them, and the device ends in a state matching
neither the stored version nor what it had. A product that calls that a restore is
telling you something untrue at the worst possible moment.

So a restore here is one of two things, and the product tells you which per platform
under **What this build can do to each platform**:

- **Exact.** Junos has a real whole-configuration replace (`load override terminal`), so
  the device ends up holding precisely the stored version.
- **Derived.** On IOS, IOS-XE, NX-OS and EOS there is no such operation, so the product
  diffs what the device has **now** against the target and writes negations for what has
  to go. The result is correct, but it is the product's reasoning rather than a copy.
  **Read the plan.** Two things it cannot put right are found when the configuration is
  read back, and reported: entries of an access list without sequence numbers, or servers
  of a group, that end up in another order, and settings a platform drops as a side effect of another command.
- **Refused.** FortiOS is pushable and gets no generated restore at all. Its
  block-structured configuration defeats a line-oriented diff, and a plausible wrong plan
  is worse than no plan, because somebody would approve it.

### What it will not do, however you type it

`reload`, `write erase`, `format`, `boot system`, `configure replace`, `rollback N`,
copying a file over the running configuration, deleting files. These are **refused at
plan time** and no setting enables them. The reason is uniform: none of them can be
diffed, verified by reading the configuration back, or undone by a revert timer — the
three things that make every other change here recoverable.

A device whose plan contains such a command is blocked and left out, and the page names it
beside the button. The change can still be applied to the others. Where every device is
blocked there is nothing to approve, and the change ends as failed.

### Reviewing one

The plan page is built for the person who did **not** prepare the change. Every line is
shown with a gutter mark (`+` added, `-` removed, `·` scaffolding the product added), in
the order it will be sent, with the risky ones carrying the sentence explaining why — not
a colour. Scaffolding like `configure terminal` and `write memory` is dimmed, never
hidden: you should be able to count every command that will reach the device.

The numbers above the plans say how many devices are in scope, already match, or are blocked,
and the button says how many will be written to. While the change runs they are kept up to
date. A plan that this server cannot show, because it was stored under older masking rules and
could not be masked again, has not been reviewed by anybody, and the change cannot be applied
until it can be shown.

Each device also shows the **rollback**. For a snippet it is an estimate at plan time
(negating what was added cannot restore a value the snippet overwrote), labelled as one.
For a restore it is the reverse diff, where both sides are known. After the push it is
**recomputed** from the configuration captured before against the one captured after,
which is two facts rather than a guess.

### Applying one

Applying needs an **administrator**. Anyone who can write may prepare a change and anyone
may read it; sending configuration is a separate permission on purpose. Set
`push.four_eyes` and the person who applies must additionally not be the person who asked
— four eyes on a production change, built from the two roles that already exist. Cancelling
needs only a writer, because stopping is the safe direction.

The change begins when a server with `push.enabled` takes it up, which is within seconds. Until
then the page says that it is waiting for one, for example because `push.jobs` others are under
way. Changes that have begun are taken up first, and one that has waited for half an hour is begun
on beside the others, whether or not there is a place free.

An approval does not last: after an hour in which nothing was sent and no device was finished, or
four times `push.timeout` if that is longer, it lapses, and so it does when no server has had
`push.enabled` for a quarter of an hour. Nothing more is sent then, also by a server that was
suspended in the middle of the change and wakes up days later. The result of the device that it was
changing is still recorded. The change has to be asked for again, and it says why it ended.

A device takes one change at a time, whichever servers they run on. A second change waits for a
device that is being changed, also while a revert timer of the first is running on it, because one
confirmation would confirm both. It does not wait for the first change as a whole: whichever comes to
a device first changes it, and the other finds the device `stale`, sends nothing to it, and by
default stops there. That includes a change that is paused after its canary. The page of a change
names the others that still have to do with the same devices, so look at it before approving.

Then, per device, in this order:

1. **Capture** the configuration as it is, and check its hash against the one the plan was
   made from. A device that moved since planning is reported `stale` and **nothing is
   sent** — the plan describes a device that no longer exists.
2. **Arm a revert timer**, where the platform has one. IOS-XE, EOS and Junos do; classic
   IOS and NX-OS do not, and the capabilities table says so. IOS-XE starts it before the first
   line is typed, so a long change needs a longer timer, and the plan says so if it is likely
   to take more than half of it. If the timer runs out in the middle, nothing further is sent.
3. **Send the commands**, matching every reply against the platform's declared refusal
   markers. Devices report refusals in-band and then carry on accepting, so a batch that
   is "going fine" has to be checked line by line.
4. **Disconnect.**
5. **Reconnect on a new connection** and read the configuration back. This is not
   fastidiousness: an access list on the VTY lines, a management-address change or an SSH
   transport change does not disturb a session established *before* the change. Reading
   back down the session that made it would report success on a device nobody can reach
   again.
6. **Compare** it with what was intended.
7. **Confirm the revert timer** — last, only on that evidence, and only while it still runs.
   Anything that goes wrong leaves the timer to expire and the device puts its own configuration
   back. If it has run out by then, the device is read once more: it is `reverted` if it holds
   its old configuration, and otherwise "Not verified", because it may hold part of the change.
8. **Save**, after it verifies and never before. Saving a wrong change removes the last
   remedy, which is a power cycle.

The database is not needed between arming the timer and confirming it, so a failover in that time
does not undo a good change. Before anything is sent, a database that is away for longer than half of
`push.timeout` has the device left as it is and the change taken up again later. Neither is reported
as a fault of the device. If the server itself stops while the database is away, a device that it was
only reading is reported as "Not verified", because no other server can know that nothing was sent.

A device that accepted every command and applied none of them is reported `drifted`, with
the lines still missing listed. That is not a rare case — an unlicensed feature, a missing
module, or a platform quietly declining all look exactly like success on the wire — and
step 5 is the only thing in the product that catches it.

Some lines cannot be checked by reading a configuration back: a FortiOS setting that now
has its default value, a password the device stores hashed, `default interface …`. The
result says how many of the lines sent those were. If nothing in the change could be
checked, it says "Not verified" with that reason, and the change is kept.

"Not verified" is also what a device is called that took part of the change before something went
wrong, or that did not answer when it was asked to commit: nobody knows what state it is in, so
look at it. Such a device counts as the canary, and no second one is written to.

Reading back can be switched off for a change. The server then connects once more, confirms the
timer and saves. That proves that the device can still be reached and nothing else, and the result
says "not read back, as asked".

### The banner you must not ignore

If a collector stops between arming a timer and confirming it, devices are left minutes
away from changing underneath whoever is looking at them: the job still says "applying",
the devices still look fine, and then they revert. The timer is written down just before the
device is told to start it, so such a device is known of even if the server is lost a moment
later. The change page names every one at the top, loudly, until its time is up or it has been
told to keep the change. A minute is added for a device that is slow to put its configuration back.
It is the only banner in this product that reports on the product itself rather than on the network.

### Templates and credentials

A template is stored **sealed**, like a device credential, and rendered redacted. A
template that sets a community or a key is credential material the moment it is saved.
The unredacted body is an administrator-only, audited read — and the editor asks for it
explicitly before editing, because saving the redacted copy would store the masking
tokens as the body.

The values given for a template's placeholders are treated the same way: stored sealed,
and shown only where the template puts them somewhere a credential does not go.

The same split runs through the push itself: a plan is **rendered redacted and executed
raw**, and so are its rollback, the transcript of sending it and the error if a device
refuses it. Executing the redacted form would push the literal string `[secret:password:a1b2c3]`
into a device as somebody's password.

### Settings worth knowing

| | |
|---|---|
| `push.max_devices` | the most devices one change may cover. The real limit is how many plans a person will read before approving, which is well under a hundred. |
| `push.jobs` | **2**, how many changes a server takes up at once. One that is approved on the server itself, or has waited for half the time that its approval holds, is begun on in any case. |
| `push.timeout` | **10m**, how long one device may take, and how long a change waits for a device that another change has. |
| `options.concurrency` | devices at a time, **1** by default. Across an estate that shares a path, the twentieth device is being changed through a network the first nineteen have just altered. |
| `options.canary` | change no more than N devices, then wait for somebody to look at the network. That it waits is announced, and so is how the change ended. |
| `options.confirm_minutes` | **5**, how long the device waits before undoing it. The change has to be sent, read back and confirmed within it. |
| `push.announce_channel` | a channel name; every finished change is announced there with what verified and what did not. Paging channels are refused. |
| `retention.push_days` | **1095**, the longest in the file. This is the only record of who changed a network and what they changed it to, and an audit asking that question is asking about last year. |

Every plan, apply, cancel and raw-template read is in the audit log, with the risk, the
device count and the options the change was applied with.

## 11. Checking configurations against a policy

**Compliance** holds policies: a scope, and rules about what a configuration there must
or must not say. It touches no device. It reads what [section 7](#7-keeping-the-configurations)
has stored, so it is on by default and does nothing until you write a policy. A device
that has never been captured is "not assessed", and so, after a week, is one whose backups
have stopped working. A violation found before they stopped stays a violation.

1. **Start from a template** at the foot of the page. There are four: Cisco IOS
   management access, default SNMP communities, remote logging and time, and Junos
   management access. Each says what it does not cover. Read that before quoting its
   figure to an auditor.
2. **Set the scope** by role, platform or named device. Leave it empty for every device.
3. **Try it before saving.** A trial runs the draft against stored configurations and
   changes nothing. A warning under a rule means it may never be able to fail, or never
   be able to pass, and says why.
4. **Save.** The first evaluation starts within seconds. After that a changed
   configuration is judged about half a minute after it is stored, if the node that captured
   it also runs the sweep, and otherwise at the next one.

### Writing a rule

| Kind | Fails when |
|---|---|
| Must not appear | any line matches |
| Must appear | no line matches |
| Must appear in every matching block | a block whose first line matches has no matching line inside it |
| Must not appear in any matching block | such a block has one |
| Must not use a default credential | a masked credential matches one of a list of known defaults |

Patterns are RE2 regular expressions, tested against one line at a time. Lines inside a
block are indented as the device prints them, so `^ip http server` finds a global command
and `^\s+transport input telnet` finds one under a `line`. Limit a rule to platforms
unless its wording really is common to all of them: elsewhere it is "not applicable",
which is not a pass.

A rule reads the **redacted** text, so `snmp-server community public` can never match.
That is what the credential kind is for. Any writer may use the built-in list. Checking
for a word of your own takes an administrator, because the answer discloses whether a
device uses it. A credential typed into a pattern instead is hidden from viewers and from
the audit log, but it is better not put there: the pattern cannot match either.

### Reading the result

| Verdict | Meaning |
|---|---|
| Compliant | every rule that applies was checked and passed |
| In violation | at least one failed; the page cites the lines |
| Waived | failed, and somebody accepted it until a date |
| Not applicable | no rule speaks to this platform |
| Not assessed | there is no stored configuration, or the one that passes is too old |
| Check failed | the check did not finish, and says what stopped it |

The percentage is **withheld** when under nine tenths of the scope could be checked, or
when the policy has changed since its last complete evaluation. A device no sweep has
reached yet counts as one that could not be checked. That is deliberate, and the CSV
export says the same.

### Accepting a violation

A waiver covers one device under one policy, needs a reason, and lasts at most 366 days.
On its last day the violation returns, and is announced again, without anybody touching
anything. Exceptions about to end are listed on the Compliance page. Changing a policy,
deleting one, and granting or withdrawing a waiver are all in the audit log, in the same
transaction as the change.

### Being told

Give a policy a notification channel and each new violation is announced there once, in
one message per sweep. Paging channels are refused: a line of configuration that has been
wrong since March is not worth waking anybody for.

### Settings worth knowing

| | |
|---|---|
| `compliance.enabled` | off stops the timed sweep on this node. Saving a policy, trying a draft and pressing Evaluate still do their work here. |
| `compliance.max_config_age` | **168h**. How long after its last successful capture a configuration can still count as compliant. A device captured less often than this gets two of its own intervals. |
| `compliance.sweep_interval` | **10m**. How often every policy is reconciled. A quiet sweep reads no configurations, so this is cheap. |
| `compliance.workers` | **2** configurations judged at once **by each evaluation**. It competes with polling for processor time. A node runs up to four evaluations at a time, one per tenant, and two trials beside them, so the most it can use is six times this. |
| `retention.compliance_run_days` | **30**, for the log of sweeps only. History lasts as long as its policy, and waivers as long as both their policy and their device. The audit log keeps the grant after either is gone. |

### Running the tests that need a database

`go test ./...` skips the tests about what two sweeps do to each other unless
`VANTAGE_TEST_DATABASE_URL` names a database. They create and delete tenants in it, so
do not point it at one you care about. Many of them wait for something on purpose, and those
in `internal/devconf` take longer than the ten minutes that Go allows on a slow computer:
add `-timeout 40m`.

## 12. Seeing what uses a link

An interface counter says that a link is full. Flow data says with what. Routers and
switches can send a summary of every conversation they forward, as NetFlow v5, NetFlow v9,
IPFIX or sFlow v5, and the **Traffic** page adds those up by application, address,
conversation, interface, marking or autonomous system. Like the other listeners it is an
unauthenticated UDP port, so it is **off by default**.

```yaml
flow:
  enabled: true
  listen: [":2055", ":4739", ":6343"]
```

The format is read from the datagram, so any port takes all four. There are three only
because devices come with three different ones filled in.

Then point the devices at this server. On IOS-XE, for instance:

```
flow exporter VANTAGE
 destination 192.0.2.10
 source Loopback0
 transport udp 2055
 template data timeout 60
 option sampler-table
flow monitor VANTAGE-IN
 record netflow ipv4 original-input
 exporter VANTAGE
 cache timeout active 60
interface GigabitEthernet0/0/1
 ip flow monitor VANTAGE-IN input
```

**Repeat the last two lines on every interface that traffic can come in by.** What leaves
by an interface is known from having come in by another, so with the monitor on the uplink
alone, the page shows its downloads and none of its uploads. If only one interface can have
it, put it there as `input` and as `output`; what crosses both sides of a device is still
counted once. **IPv6 needs a monitor of its own**, with `record netflow ipv6 original-input`,
applied with `ipv6 flow monitor`.

Three things in there matter:

- **`source`** has to be an address the inventory knows for the device: its management
  address, or an address of one of its interfaces. Data from any other address is counted
  and not stored.
- **`cache timeout active 60`** makes the router report a long conversation every minute.
  The default on much equipment is half an hour. The traffic is still put into the minutes
  it was sent in, spread evenly, but it arrives half an hour late. A record that covers
  more than an hour is taken as the last hour.
- **`option sampler-table`** makes the device say what it samples. See below.

### Reading the page

**Overview** is the traffic over time and what it was made of. Click a line to look inside
it: an application leads to its conversations, a sender to whom it sent to. Each step is a
filter at the top, and the address of the page holds all of them, so it can be sent to
somebody. **Conversations** lists single conversations with ports, for up to a day.
**Interfaces** and **Exporters** say whether the rest can be believed.

The time shown ends now, unless **Until** says otherwise: 15 minutes until 14:30 last
Tuesday are the ones in which the link was full. Do that before sending somebody the
address, or they will see another quarter of an hour than you did.

- **Everything is counted once.** A conversation that crosses four routers is reported four
  times, and by a router that watches both sides of itself, eight. With no device chosen,
  each is counted at one device; with a device chosen, at one side of it. What passes one
  device twice, such as a core switch with a firewall attached to it, counts twice at that
  device, and in the total of the whole network too if that is the device it is counted at.
- **An application is a port number.** Anything can run on port 443.
- **"Added up without addresses"** is traffic of conversations too small to have been kept
  apart. It is in the total and, if its port has a name, under its application, but nobody
  can say whose it was. With a filter for an address, or for a port without a name, it
  cannot be known whether it belongs there. It is then left out, and the page says how much
  could be missing.
- **Anything longer than six hours, or older than `retention.flow_days`, is read by the
  hour**, where fewer conversations are kept apart (`flow.keep_per_hour`).
- **Averages are over the time shown**, including the part of it before the device began to
  export. Only the Interfaces tab leaves that out, since it compares with something that has
  been measured all along.

### Checking that the figures are right

Flow figures can be wrong by a factor of a thousand without looking wrong, because a device
that samples one packet in a thousand has to say so and not every device does.

The **Interfaces** tab puts what the flows add up to next to what the interface counted
itself. Near 100% is right. A tenth of a per cent means a sampling rate that nobody
mentioned; 200% means that something is reported twice, or scaled twice; nothing in one
direction means that the export is on for the other one only; and a large part missing in
both is often IPv6. It needs polling, and an interface with little traffic is not judged. A
few per cent below is normal: counters include Ethernet headers, and traffic that is not
IP. Interfaces that are busy by their counters and in no flow data at all are listed below
the others.

The **Exporters** tab lists every address that sends, and for each what is wrong with it:
nobody claims it, it does not say whether it samples, part of what it numbered did not
arrive, its clock is wrong, or it sends data without the template that describes it. An
operator can say there which device an address belongs to, set a sampling rate, or have an
address ignored. A rate set by hand is believed over what the device says, and applies to
what arrives from then on. All of these are in the audit log.

With **sampled** data, two more things hold. Large totals are close and small ones are
guesses: a conversation of which one packet was caught is shown as a thousand packets or
not at all. And with several devices that sample, the total over all of them can be too
high, because two devices rarely catch the same short conversation in a way that shows it
to be the same one. The page says so when it applies; choose a device for an exact answer.

### What it costs

Rows per minute depend on how many conversations are kept apart, and that has limits. They
are for each device **and each minute that a write is about**: at most `flow.keep_per_flush`
conversations of every such minute get a row, and `flow.keep_per_hour` of every hour in the
table that is kept longer. That is where the active timeout counts. Reported every minute, a
write is about two or three minutes. Reported every half hour, a long conversation is about
thirty-one, takes that many rows, and takes that many of the `flow.max_conversations` too.
For planning, take about 200 bytes a row, or measure with one busy router for a day.

A question about one device is answered in a second or two. One about every device has to
find each conversation in the reports of all of them, and on a large estate a long window
can take longer than the 45 seconds it is given. The page then says so and asks for a
shorter time or a device. A server works on three questions about traffic at a time and
lets the others wait their turn, so that asking cannot keep the database from storing.

| | |
|---|---|
| `flow.per_source_rate` | **5000** datagrams a second from one address, with bursts of `per_source_burst` (**20000**). A datagram holds about thirty flows. |
| `flow.read_buffer_bytes` | **8 MB**, asked of the kernel for each socket. Linux grants no more than `net.core.rmem_max`, which is far less until raised, and does not say so. |
| `flow.flush_interval` | **30s**. How far behind the page is. |
| `flow.senders_interval` | **30s**. How long a device added to the inventory waits before its data is taken. |
| `flow.max_conversations` | **100000** for each device in memory between two writes, counted once for every minute they lasted. Beyond it the smallest are added up. All devices together have room for ten times that. |
| `flow.keep_per_flush` | **5000** of each minute get a row, the largest. |
| `flow.keep_per_hour` | **1000** for each device in the hourly table. |
| `retention.flow_days` | **7** days to the minute; at least 2. |
| `retention.flow_hour_days` | **90** days to the hour. |

It has been tested against a simulator written from the published formats and against
reference packets, not against real equipment. Before relying on a new platform, look at
its line on both tabs. One case is known to be read as half of the truth: nProbe can put
both directions of a conversation into one NetFlow v9 record, as fields 1 and 23, and the
second is not read, because on routers it is the same traffic once more. Use a template
with one direction in each record.

## 13. Signing in with a company account

People can sign in through an identity provider that speaks **OpenID Connect**: Microsoft
Entra ID, Okta, Google Workspace, Keycloak, Auth0, Ping, ADFS and most others. **Single
sign-on** in the menu (administrators only) has the whole of it; nothing goes into the
configuration file.

1. Enter the **address of this product**, exactly as people type it into a browser. The
   provider sends them back there, so it is not the address of one server behind a load
   balancer.
2. Add a provider. Give it a short name first: the page then shows the **redirect address**
   to register at the provider, `https://<address>/api/v1/auth/sso/<short name>/callback`.
   The provider gives you a client ID and a secret in return.
3. Enter the **issuer**, the client ID and the secret.
4. Decide **what people may do**. Either name the provider's groups and the role each gives:
   they then decide at every sign-in, and whoever leaves the group loses the role. (Not the
   password, if their account has one here: until single sign-on is required, disable such an
   account under Accounts.) Or leave
   the list empty, and roles are managed under Accounts; you then choose a role under
   *Everybody else* for new people, or untick *Get an account when they first sign in*.
5. Press **Check the provider**. It needs the form filled in as far as this, reads the
   provider's own description and says what does not fit.
6. Switch it on. The sign-in page gets a button.
7. **Try it in a private window**, now and after every change, with this window left open. If you
   are turned away there, nothing has happened to your account or to this session, and you can
   correct the setting here. Do it soon. 12 hours after you signed in here, or once another
   administrator has come in through the provider since the change, the settings are applied to
   you as to everybody else: a wrong group then takes your role, or ends all your sessions.

Once people have signed in through a provider, its issuer and client ID are fixed, because it
knows them only under those. To move to another, add it as a second provider: people are
matched by address there, once, like the first time.

| Provider | Issuer | Groups |
|---|---|---|
| Entra ID | `https://login.microsoftonline.com/<tenant id>/v2.0` | add the *groups* claim to the token; it carries object IDs, not names |
| Okta | `https://<company>.okta.com` or your authorization server | add a *groups* claim, and the scope `groups` |
| Google | `https://accounts.google.com` | none in the token; use mail domains and a role for everybody else |
| Keycloak | `https://<host>/realms/<realm>` | a group mapper, or the claim `realm_access.roles` (not `realm_access`) |
| Auth0 | `https://<tenant>.auth0.com/`, **with** the slash at the end | a claim added by an action |

**Who gets which account.** The first time, somebody is matched to an account by email
address, and only if the provider says that it has verified the address. That holds as well
for an account that an administrator added beforehand as *Through the identity provider*. A
break-glass account is never matched. Without an account, one is made if the provider is
allowed to. After that people are recognised by the provider's own identifier and never by
address again, so an address that is given to somebody else does not carry the old account
with it. Entra ID does not say that it has verified addresses, so nobody can be matched or
added there until the switch *Trust addresses the provider does not call verified* is on; use
it only where the provider's administrator alone decides them.

**Requiring it.** The page can switch passwords off for everybody. It takes two
administrators. One is **break-glass**: its password goes on working on the day the provider
does not, and it cannot sign in through the provider. The first account made at installation
is one already; others are marked under Accounts. The other signs in through the provider and
presses *Require single sign-on* from that session, which shows that it works. If a setting that
could keep administrators out was changed since, sign in through the provider once more first.
The switch is refused without either. Each use of a break-glass account while single sign-on is required is
in the audit log.

**Scripts.** There are no API tokens or service accounts yet. A script signs in with an
address and a password as a person does, and once single sign-on is required only a
break-glass account can do that, which has to be an administrator. If scripts read from the
API, weigh that before requiring single sign-on: each of their runs then appears in the audit
log as a use of the emergency account.

**When somebody leaves.** The provider is asked at sign-in and not in between, so disabling
somebody there ends their access here when the session does: after 8 hours at most, unless
the provider is given another length. To end it at once, disable the account under Accounts, and
do that for an administrator in any case. What follows is the reason.

**If a mistake shuts out every administrator**, by a wrong group, a wrong claim or a wrong mail
domain, they can still get in to correct it, and for nothing else. An administrator who has
signed in through this provider before, has no password, and would now be turned away or get a
lower role, is taken to the page Single sign-on. It says what was wrong and which groups the
provider named. There they can change the groups and roles, the claims, the scopes and the mail
domains of that one provider. They see and change nothing else: no accounts, no passwords, no
other provider, no devices. This lasts an hour and can be repeated. It is over as soon as another
administrator can sign in, or the person themselves can: sign out and in again after the
correction.

It is offered only if there is no other administrator who

- has a password, or
- has been let in as an administrator in the last 30 days, with no change here since that could
  keep administrators out, or
- has been let in as an administrator in the last 12 hours, whatever was changed since. They may
  still be signed in, and can correct it.

So after a wrong setting was saved here it can take 12 hours, and after a mistake at the provider,
which nothing here learns of, 30 days. An administrator with a password does not have to wait.

While it is not known whether the settings are wrong or somebody was removed, an administrator is
turned away with just that message, and keeps the role and the sessions they have. Where the
settings are known to work, they are applied: no role ends all sessions, and a lower role is
given. Groups that cannot be read, because there are too many for the token, the claim is not a
list, or the provider does not answer, take nobody's role away.

What this cannot do:

- **Tell a mistake from a dismissal.** An administrator who was removed at the provider on
  purpose, and not here, can be let in like this too when none of the three is true of anybody.
  Whoever may correct the groups can also name a group of their own, and is then an administrator
  again. The audit log has each such sign-in and each change made in it (*repair_only* in the
  details), and the log of the server has a warning. If you see one that should not have been,
  disable the account under Accounts, and check the groups and roles of the provider.
- **Help after a mistake in the client secret, or in the address of this product,** or in a scope
  that the provider refuses. Then the provider does not say who anybody is.
- **Give back a role.** If the groups were changed at the provider so that they give a lower role,
  the first administrator to come back gets it as long as another one counts. If that other one
  has left meanwhile, nobody is left.
- **Let in somebody the provider has not let in here before**, not even with the address of an
  administrator.

An administrator with a password, marked as break-glass, prevents all of these. Keep one.

**Failed sign-ins** are limited with and without single sign-on. After ten wrong passwords for
an account from one address, that address has to wait before it tries that account again: five
seconds, then twice as long each time, up to a quarter of an hour. While an account or an
address collects many failures within an hour, three tries or one are free instead of ten.
Somebody who has to wait can sign in from another address, or an administrator sets a new
password for them, which ends the wait. All servers count together, and the audit log says when
a limit is reached.

This tells people apart by their address, so behind a load balancer or a reverse proxy it needs
`server.trusted_proxies` (section 14, step 5). Without that everybody has the address of the
proxy, and a stranger who keeps typing wrong passwords for an administrator makes that
administrator wait as well. Whoever is caught in this can connect to the server directly, past
the proxy, or sign in through the provider.

**HTTPS.** If the public address is an `https://` one, or a proxy named in
`server.trusted_proxies` says that a request came over HTTPS, the session cookie is only sent
over HTTPS, so have the load balancer redirect plain HTTP on that host.

What it does not do: SAML, SCIM, signing out of the provider, a second factor of its own
(that is the provider's business), and reaching a provider through an HTTP proxy.

### Settings worth knowing

| Setting | |
|---|---|
| `sso.ca_file` | A PEM file with your own certificate authority, for a provider with an internal certificate. |
| `sso.allow_hosts` | Providers that may speak plain HTTP or be on this machine. For a trial only. |

## 14. Running several servers

One server is enough for most estates, and nothing here has to be done for it. Two or more on
one database share the work and take over from each other. There is no cluster software and no
port between them: they meet in the database.

### Setting it up

1. Install the same version on each machine, with the same configuration.
2. **Copy the key file** (`key_file`) from the first server to every other one. The secret that
   sessions are signed with needs no copying: it is in the database, sealed with that key.
   (If you do set `session_secret`, it has to be the same everywhere.) With `-driver-dir`, copy
   that directory as well, or devices are polled differently by each server.
   A server that has no key file or another one refuses to start and says so. It would
   otherwise look healthy and report every device as unreachable, because it could not read
   their credentials.
3. Give each a name of its own with `cluster.node_name`, if the host name does not do.
4. Put a load balancer in front, and have it ask `GET /api/v1/ready` of each server. Any
   server can answer any request, so sessions need not stick to one.
5. Name the load balancer's address in `server.trusted_proxies`, the same on every server, and
   have it set `X-Forwarded-For` and `X-Forwarded-Proto`. Without this everybody is recorded in
   the audit log, and counted for failed sign-ins, under the address of the load balancer. The
   headers are ignored from everybody who is not named, and the log says so once. This holds
   for a single server behind a reverse proxy as well. `X-Real-IP` is not read any more.

`deploy/docker-compose.ha.yml` has two servers behind HAProxy on one host. It shows how the
parts fit; for real use each belongs on a machine of its own.

**Servers** in the menu lists them, what each does at the moment, and what is wrong with
them together: a server that was lost and which of its work nobody does now, different
versions, key files or session secrets, clocks that disagree, an older version that is still
running, and settings that have to agree and do not. Everybody who is signed in sees the
serious ones in a banner on every page. A lost server whose work has all been taken over is
one of those for six hours, and after that only on the Servers page, since it may have been
retired. A server that was stopped in the ordinary way is not reported as missing. Servers
that were started, lost and back again are in the audit log.

These settings have to be the same everywhere, and a difference is shown once all servers run
the same version: everything under `retention`, `flow.keep_per_hour`, the rules under
`alerting`, `notify`, `backup`, `push` and `sso`, `notify.base_url`,
`cluster.announce_channel`, `compliance.max_config_age`, `server.trusted_proxies` and the
files in `-driver-dir`. `push.timeout` has to agree also on servers that do not apply changes.
How many workers a server has, how often it looks and which listeners it runs is its own
affair.

### What happens when one stops

| Work | Shared how | When a server is lost |
|---|---|---|
| Polling | each device belongs to one server | the others take its devices over |
| Alerts, scheduled reports, housekeeping | one server at a time | another one takes it up |
| Discovery, backups, notifications | whoever is free takes the next | goes back into the queue |
| Reports run by hand | the server that was asked | marked failed; run it again |
| Configuration changes | one server for each change | another one ends it, see below |
| The UI and API | all | the load balancer stops asking it |

A server is taken for lost when it has been silent for `cluster.dead_after`, 20 seconds. If it
was the one that looks for lost servers, what it had claimed is handed back half a minute
after that: whoever takes this over first gives all the others time to report. A server
that is stopped in the ordinary way hands its work over at once, but first finishes what cannot be
left half done: the message it is sending, for up to 40 seconds, and the device whose
configuration it is changing, for up to `push.timeout`. Give it a minute to stop before it is
killed, and where `push` is on, `push.timeout` and a minute, which is 11 minutes unless told
otherwise. `cluster.shutdown_delay` comes on top. It takes that long only while a change is
under way. Both compose files allow 12 minutes; in a systemd unit this is `TimeoutStopSec`, and
in Kubernetes `terminationGracePeriodSeconds`. After a takeover, the first
poll of an interface has no rate, since a rate takes two readings by the same server.

**A configuration change** is the one thing that is not simply tried again. The device that was
being changed when the server died is marked *unverified*, because nobody knows how far it
got, and is not touched again. If the change is set to stop at the first device that fails,
which is the default, the remaining devices are then skipped. Otherwise another server does
them. Either way this waits until the lost server could not still be at work, and the change
as a whole ends as *partial*. If the device had a revert timer, it puts its old configuration
back by itself. A change that has been cancelled cannot be deleted while the outcome for one
of its devices is still to be recorded. If no server that is running has `push` switched on, a
change whose planning was cut short is given up after a quarter of an hour, and has to be
asked for again.

A scheduled report that was cut short by a server or by the database is run once more. One
that took longer than `reporting.timeout` says so and is not repeated before its next date.

**Alerts** can be acknowledged and closed on any server, also on one that delivers no
notifications. If a server stops at the moment at which an alert ends, the message about that
is not lost: any server that delivers notifications finds it at its next cycle. It looks back
as far as `notify.reconcile_window`, two hours.

`cluster.announce_channel` names a notification channel that is told when a server is lost and
when it is back.

### What stays yours

- **The database is one thing.** Vantage does not replicate it. For no single point of
  failure, run PostgreSQL with a standby and something that promotes it (Patroni,
  repmgr, or a managed service), and list both:
  `postgres://vantage:...@db1:5432,db2:5432/vantage?target_session_attrs=read-write`. The
  servers find the new primary by themselves. With asynchronous replication, whatever the old
  one had not passed on is gone; use synchronous replication if that matters to you.
  Events received while the database is away are kept for up to two minutes.
- **Every server that polls has to reach every device** and be allowed by its access lists.
  There is no assignment of sites to servers. One that loses sight of most of its devices
  leaves polling to the others for five minutes at a time, and comes back when a few of the devices
  that the others can see answer it again.
- **Syslog, traps and flow data arrive at an address**, and a device sends to the one it was
  given. Give devices two receivers where they can have them (each event is then stored
  twice), or an address that moves with the servers (keepalived, or a UDP load balancer that
  keeps each sender on one server). For flow data the last is a requirement: NetFlow v9 and
  IPFIX describe their records in separate datagrams, and a server without the description
  cannot read the data. One that takes over keeps the data until the device repeats the
  description, for half an hour at most. Rate limits per sender are counted by each server.
- **Connections.** Each server opens up to 18 to the database. PostgreSQL allows 100 unless
  told otherwise.

### Parts on their own

What a server does can differ. For one with only the UI and API, such as one in a DMZ, turn
off `poller`, `alerting`, `discovery`, `backup`, `push`, `notify`, `reporting` and the syslog,
trap and flow listeners. `compliance` reads only the database and can stay on. A change
approved there is applied by a server that has `push` on, and a test message is sent by one
that has `notify` on. A backup asked for by hand and the planning of a change are done by the
server that receives the request, so ask for those on a server that reaches the devices. For
reports and alerts there
is no longer any need to choose the one server that does them: leave them on everywhere, and
one at a time will.

### Upgrading

**From a version without the Servers page**, stop the old server before the first new one is
started. It knows nothing of other servers: while it runs beside a new one, every device is
polled twice. The Servers page says so if one is
still running. Work that the old server was cut off from is taken up again, but not at once: a
configuration change after three times `push.timeout`, half an hour unless told otherwise,
and a discovery after an hour, because nothing in the database says that such a server has
stopped. The file `<key_file>.session` is no longer needed, since what it holds is now in the
database. Delete it once you are sure that you will not go back: whoever reads it can sign in
as anybody. Going back to the old version works, but it does not know that single sign-on is
required, and accepts passwords again.

If there is a load balancer or a reverse proxy in front, with a single server too, set
`server.trusted_proxies` **before** the first start of the new version, and have the proxy send
`X-Forwarded-For` and `X-Forwarded-Proto` (step 5 above). The old version believed these headers
from anybody, and `X-Real-IP` as well, which is not read any more. Without the setting everybody
shares the address of the proxy, in the audit log and for the limit on wrong passwords.

Look through the `VANTAGE_*` variables first, and through the file. A variable whose value could
not be read, such as `15` for a duration in place of `15s`, used to be passed over and now keeps
the server from starting, as do a configuration file that is not there and an interval of zero.
`yes` and `on` now count as true. Every key of the file can now be set by a variable, so one that
did nothing before may take effect.

**After that**, replace one server at a time, best while no configuration change is being
applied, since a server finishes the device in hand before it stops. The first to start with the new version changes the database, and
the others wait for it if they start at the same moment. The rest go on running the old version until
their turn. Read the release notes first: a release that does not allow this says so. Set `cluster.shutdown_delay`
to a little more than the load balancer takes to notice, so that nobody's request
meets a server that has just gone. Take a database dump before, as for any upgrade.

### If the key is lost

Start **one** server once with `VANTAGE_NEW_KEY=true`. It takes the key file it has, or makes
one, and everybody has to sign in again. What was sealed with the old key cannot be read from then on:
credentials, channel secrets and the client secrets of identity providers have to be entered
again, and configurations stored so far cannot be restored. The same start repairs an
installation that lost its key under an older version and has not been able to back up
configurations since. Secrets in configurations look
changed once in the next backup. Remove the setting afterwards.

### Settings worth knowing

| Setting | |
|---|---|
| `cluster.node_name` | The host's name if empty. |
| `cluster.heartbeat` | **5s**, how often a server reports. |
| `cluster.dead_after` | **20s**, at least three times the heartbeat. Shorter takes over sooner, and for nothing when the database is slow. |
| `cluster.shutdown_delay` | **0**. How long a stopping server still answers while `/ready` already says no. |
| `cluster.announce_channel` | Empty: nobody is told. |

## Operational notes

- **A poll cycle that overruns its interval is logged with a hint.** Raise
  `poller.workers` before raising the interval; the interval is what bounds how
  stale a dashboard can be.
- **Pings need a raw socket.** Grant `cap_net_raw` rather than running as root:
  `setcap cap_net_raw+ep vantaged`. Without it Linux is asked for the kind of ping socket that
  `net.ipv4.ping_group_range` allows, which is enough in a Docker container. If there is
  neither, devices are watched by SNMP alone. Those without an SNMP credential are then not
  watched at all, and alert rules about loss and round-trip time never fire. A rule about
  whether a device answers to ping, such as "Device unreachable", then goes by whether it
  answers over SNMP. The log says so once, and Settings shows a banner.
- **Retention drops whole partitions.** Changing `retention.raw_days` takes effect on
  the next hourly maintenance pass; it never runs a `DELETE` sweep that competes with
  ingestion.
- **A maintenance window outranks everything else**, including dependency suppression:
  an operator who declared one has already said they do not want to hear about it.
  Windows always end on their own — the longest accepted is a year — and ending one
  early resumes alerting without erasing the record that it ran. Who scheduled what,
  over which scope, is in the audit log, flagged there as an action that reduced
  reporting.
- **Disabling, deleting or resetting takes effect immediately, not at token expiry.**
  Every account carries a `sessions_version`; each session token is stamped with the
  value it was issued under, and the server compares the two on every request. Disabling
  an account or changing its password bumps the counter, so sessions already open stop
  working at once. A *role change* deliberately does not: the role is re-read from the
  account on every request, so a demotion applies to the next action without signing
  anyone out mid-shift — and without signing them out on a promotion either.
- **The last administrator cannot be removed.** Demoting, disabling or deleting the
  only administrator who can sign in is refused, and a disabled administrator does not
  count. The check lives inside the UPDATE and DELETE statements rather than ahead of
  them, so two administrators acting at the same moment cannot both pass it. If you do
  lose every administrator, no screen in this product can restore one; it takes a
  database change.
- **The audit log is admin-only, and that is enforced at the API.** It names who signed
  in, who changed device configuration and who stopped the product reporting; read
  backwards, the failed-sign-in rows are a list of valid account names and the
  suppression rows are a map of where this estate is currently blind. All five audit
  routes refuse a viewer or an operator.
- **The trail is never pruned, and no code path in the product deletes from it.** It
  has no retention policy, and its `tenant_id` carries no foreign key to `tenants`, so
  removing a tenant does not cascade that tenant's history away. Plan disk for it, and
  take it in a database dump rather than through the CSV export, which is a bounded
  report rather than a backup.
- **A configuration backup is one SSH login per device per interval.** Raise
  `backup.workers` before shortening the interval. Equipment that logs every login will
  log every capture, which is worth knowing before pointing this at a thousand devices
  with a five-minute interval — the server refuses anything under five minutes for that
  reason.
- **Configuration retention is counted, not aged.** `retention.config_versions` keeps
  the last N per device and kind; the newest version and version 1 are never dropped,
  and `retention.config_days` adds an age limit only if you set one. Backup *attempt*
  records are aged instead, at `retention.backup_run_days`, because an old attempt
  answers no question once the device's standing position has moved on.
- **Losing the key file loses the configurations too.** They are sealed under the same
  key-encryption key as the device credentials. The redacted copy survives, which means
  search and diff keep working, but the restorable bytes do not.
- **Device support is data.** Point `-driver-dir` at a directory of YAML definitions to
  add a platform without a release. Settings lists what is loaded and where each
  driver came from.
- **One failure is one alert.** While a device is down, the alerts of what depends on it are
  withheld and name it: the devices behind it, and the ports and sessions that its
  neighbours have lost with it. It explains only what has not answered since. Where a second
  path keeps the devices behind a dead core switch reachable, what fails there two poll
  intervals later or more, and never sooner than two minutes, is reported as a fault of
  its own.
  For a port, the topology has to show which device it leads to; if it does not, the alert
  goes out.
- **After an outage only a new measurement is news.** When the device at fault is back, the
  alerts withheld because of it wait until each device has been polled again. They then end
  without a message, or go out if the fault is still there. The same holds after an
  incident about the collector. What has not been heard of for two poll intervals after the
  end (at least two minutes) goes out as well.
- **"For five minutes" is measured from one poll to a later one.** One bad value is not
  enough, and a device that is polled every quarter of an hour needs two bad polls, so its
  alerts come that much later.
- **When most of the estate goes quiet at once, one incident is raised instead of one
  alert per device**, on the reasoning that independent failures on that scale are more
  often this collector, its path or its credentials than that many simultaneous faults.
  The per-device alerts are still recorded and still queryable; they are withheld from
  notification, not discarded, and the incident is banner-ed on the Alerts page. Tune it
  with `VANTAGE_COLLECTOR_SCOPE_MIN_UNEXPLAINED`, `_MIN_DEVICES` and `_MIN_PERCENT`, or
  turn it off with `VANTAGE_COLLECTOR_SCOPE=false`. The judgement is made per tenant
  across the whole inventory, not per collector: if you run collectors in several
  places and one of them is cut off, the share of the estate it was responsible for is
  what has to clear `_MIN_PERCENT`. Raise the thresholds if that is not what you want.
