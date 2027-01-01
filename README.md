# Vantage

A network monitoring system built around one claim: **the industry's unsolved problem
is not collection, it is correlation.** Every incumbent can poll a switch. None of
them can reliably tell an operator that four hundred alerts are one fault.

The name is the thesis. A vantage point is where you watch from, and this system
reasons about its own: a dead collector reports itself as one incident rather than an
estate-wide outage, and a device behind a failed upstream is recorded `unreachable`,
never `down`, because what was lost was the view and not the device.

## Status

**Phase 1 vertical slice — complete and building. Phase 2 complete: syslog and SNMP
trap ingestion is built and verified, an event can now raise an alert, device
configurations are backed up, diffed and searched, an alert worth sending reaches a
webhook, Slack, a mailbox or a paging vendor, availability, capacity and inventory are
reported over a period and exportable, and held against a service level with an error
budget, a configuration can be written back — planned against the live device, reviewed
command by command, applied by an administrator who can be required to be a second person,
and proved by reading the device again
afterwards — and every stored configuration can be checked against a policy, with a
report that says how much of the estate it could not read. People sign in with a company
account, and several servers on one database share the work and take over from each other.
Phase 3 has begun: flow data from NetFlow, IPFIX and sFlow now says what a link is used for,
and by whom.**
Discovery → topology → polling → alerting with dependency suppression → path trace,
across IOS-XE, NX-OS, classic IOS, EOS, Junos and FortiOS.

| | |
|---|---|
| Backend | Go, ~126,000 lines across 305 files |
| Schema | PostgreSQL, 22 migrations |
| Device support | 7 declarative YAML drivers |
| Frontend | React + TypeScript, 29 pages |
| Tests | 114 test files; `go test ./...` passes; `go vet ./...` and `gofmt -l .` clean |
| Verification | 1,877 checks across seventeen harnesses — 245 configuration compliance, 189 configuration backup, 169 configuration push, 159 notification delivery, 141 traffic analysis, 127 event rules, 126 service levels, 112 reporting, 94 audit trail, 85 rule editor, 84 push ingestion, 77 accounts, 72 correlation and suppression, 59 single sign-on, 57 against live SNMP agents, 48 API, 33 several servers |

**Verified end to end against PostgreSQL 18**, including the behaviour the product
exists for: nine devices, one broken core, **one alert instead of nine**, every
withheld alert attributed to the device actually at fault.

## Quick start

```bash
# Build
cd web && npm ci && npm run build && cd ..
go build -o bin/vantaged ./cmd/vantaged

# Run
export VANTAGE_DATABASE_URL="postgres://vantage:...@localhost:5432/vantage?sslmode=disable"
export VANTAGE_BOOTSTRAP_EMAIL="you@example.com"
export VANTAGE_BOOTSTRAP_PASSWORD="choose-something"
./bin/vantaged
```

Then open <http://localhost:8080>. Full instructions: [docs/01-RUNNING.md](docs/01-RUNNING.md).

Container deployment: [`deploy/docker-compose.yml`](deploy/docker-compose.yml), and
[`deploy/docker-compose.ha.yml`](deploy/docker-compose.ha.yml) for two servers behind a load
balancer. The second has not been run yet: it was written on a computer without Docker.

## Verification

Seventeen harnesses, all against a real database — none of them mocks anything, and seven of
them do not mock what is on the other end of the wire either:

```bash
export VANTAGE_DATABASE_URL="postgres://vantage:...@localhost:5432/vantage?sslmode=disable"

scripts/verify-e2e.sh          # 48 checks: schema, auth, every endpoint, the UI bundle
PSQL=psql scripts/verify-suppression.sh   # 72 checks: the suppression claims themselves
PSQL=psql scripts/verify-devices.sh       # 57 checks: the pipeline against live SNMP agents
PSQL=psql scripts/verify-audit.sh         # 94 checks: the trail, and who may read it
PSQL=psql scripts/verify-accounts.sh      # 77 checks: accounts, roles and session invalidation
PSQL=psql scripts/verify-rules.sh         # 85 checks: the rule editor, and what it refuses
PSQL=psql scripts/verify-events.sh        # 84 checks: syslog and traps, and what the listeners refuse
PSQL=psql scripts/verify-event-rules.sh   # 127 checks: firing, grouping and clearing on events
PSQL=psql scripts/verify-config.sh        # 189 checks: configuration backup, diff, and what must not leak
PSQL=psql scripts/verify-notify.sh        # 159 checks: what is delivered, and what is withheld
PSQL=psql scripts/verify-reports.sh       # 112 checks: the figures, and what the report refuses to say
PSQL=psql scripts/verify-push.sh          # 169 checks: writing to a network, and everything it declines to do
PSQL=psql scripts/verify-sla.sh           # 126 checks: the promise, and whether it can still be kept
PSQL=psql scripts/verify-compliance.sh    # 245 checks: whether "compliant" can be believed
PSQL=psql scripts/verify-flow.sh          # 141 checks: traffic by application and address, to the byte
PSQL=psql scripts/verify-sso.sh           # 59 checks: signing in through a provider, and one that lies
PSQL=psql scripts/verify-ha.sh            # 33 checks: three servers, killed at the worst moments
```

Point them at a scratch database, not a live one: each takes the inventory exclusively
and truncates it, so that counts and the tenant-wide API aggregates mean what they say.
They restore any alert rule they change. The server bootstraps an administrator only
into an empty `users` table, so after the first run pass the account it made:
`ADMIN_EMAIL=... ADMIN_PASSWORD=... scripts/verify-suppression.sh`.

`verify-e2e.sh` proves the plumbing: migrations apply, unauthenticated and
wrong-password requests are refused, every read endpoint it knows of answers, a stored SNMP
community **cannot be read back out of the API**, a mistyped `/8` is refused at
submission, and the embedded SPA deep-links.

`verify-suppression.sh` proves the thesis. It builds a nine-device campus
(core → 2 distribution → 6 access), breaks the core, and asserts:

| | |
|---|---|
| 9 | raw conditions detected — nothing is missed |
| **1** | alert reaches a human |
| 8 | withheld as `dependency_down`, each naming its root cause |
| 8 / 1 | devices reclassified `unreachable` vs left `down` — victims are not blamed |
| 0 | victims misattributed to an intermediate casualty |
| 88.9% | suppression rate, as the API reports it |

Then it restores the core and checks all nine alerts resolve.

It then covers planned work, which is the other half of "do not page me for this":
a window over the six access switches, the whole campus broken, and assertions that the
six are withheld as `maintenance_window` while the core — outside the scope — still
pages; that ending the window early restores alerting without erasing the record it
ran; and that dependency suppression takes back over cleanly afterwards. The guards get
their own checks, because a maintenance window is the one control whose purpose is to
stop the product telling you things: an estate-wide scope, a window already in the past,
and an open-ended one are each refused.

Next it takes the opposite case: the nine devices keep answering ICMP while every SNMP
agent goes quiet, which is what a rotated community string or a tightened management
ACL looks like from the collector. Nothing is down, so nothing is upstream of anything,
and dependency suppression structurally cannot help. All nine conditions are still
detected, none is sent on its own, and **one critical incident is raised in the same
cycle** — naming no device, because the claim is that no device explains it. Then one
device alone is left dark and the harness checks that its alert pages normally: the
verdict is withdrawn, not kept. Finally it grows the estate past 1200 devices and checks that every one of them still gets a dependency row
and is still evaluated for alerts — the boundary where the product used to go quiet —
and that rebuilding them costs a handful of queries rather than one per device.

`verify-devices.sh` proves the collector. It starts eleven SNMP agents from
`internal/snmpsim` — a Nexus core, two Catalyst distribution switches, three Catalyst
and three Arista access switches, a Juniper WAN router and a FortiGate, on real UDP
sockets — then discovers the estate from **one seed**, so every other device has to be
found by walking LLDP and CDP. It asserts the ten cables are all confirmed from both
ends, that the dependency tree roots on the actual core, that CPU and memory come back
from all six platforms' separate vendor MIBs, that path trace resolves a start device
and names the real routing protocol, and then breaks the core and checks the alert
storm collapses to the one device at fault — and, just as importantly, that a genuine
core outage is **not** explained away as a collector problem. Last, it stops all eleven
agents while leaving every host pingable, and checks that the eleven separate pages
that case used to produce collapse into one incident.

`verify-audit.sh` proves the trail. The audit log is the only screen whose output is
evidence: everywhere else a wrong answer is a wrong answer, but here an empty result is
read as "this did not happen". So the harness is less interested in whether the page
renders than in whether its output can be believed. It checks that a failed sign-in is
recorded **before anyone is logged in**, and recorded against the address that was
tried, since that is how an operator discovers which of their accounts is being
guessed; that a sealed credential's audit row names the key that sealed it and **not
the secret**; that an unmatchable filter is refused rather than answered with an empty
page; that paging through 250 rows sharing a single timestamp returns each exactly once,
in order, which is the case a cursor without a tiebreak silently drops; that a
spreadsheet formula submitted as a login address — the one audit field an
unauthenticated attacker can choose — is neutralised before it reaches an export an
administrator opens in Excel; and that a viewer is refused all five audit routes while
still being able to read devices.

`verify-accounts.sh` proves that the account controls do what their labels say. The
claim worth testing is not that a button returns 200 — it is that pressing *Disable*
disables someone. Authorisation used to be read entirely from the session token, which
lasts twelve hours, so disabling, demoting or deleting an account did nothing until
that token expired on its own; and those three actions are taken precisely when
somebody has left or an account is believed compromised, which is when twelve hours is
not a delay but the whole exposure. The harness opens a real second session and then,
against that live session, checks that a demotion refuses the next write while leaving
the person signed in, that a disable refuses it outright, that a deleted account's
session stops at once, and that resetting a password ends every session that knew the
old one while a self-service change keeps the session that made it. It then attacks
the lockout guard from four directions — demote, disable, delete, and a *disabled*
second administrator that must not count — and confirms the one remaining
administrator is untouched after all of them.

`verify-rules.sh` proves that a rule can be costed before it is saved. An alert rule is
a standing instruction to wake someone up, and every other NMS lets you write one
blind: you pick a number, save, and find out days later that it pages twelve people a
night. So the harness asserts the editor answers first. It plants three devices with
known latencies, drafts a rule, and checks the preview counts the two that are already
past the threshold; raises the threshold and checks the count falls to zero; narrows
the scope and checks the breaching cores drop out. It then checks what the editor
refuses — a metric nothing in the build records, and a threshold on a lifetime SNMP
counter, which latches on and can never clear — and what it only advises against, like
a missing hold-down, because an operator who means to write an unusual rule is usually
right about their own network. It sends five malformed drafts to the preview and the
save and requires the same verdict from both, since a preview that parsed a draft
differently from the save would be showing the impact of a rule other than the one
about to be stored. Finally it replays 42 breaching samples through the backtest and
requires the answer **one alert, not forty-two**: anyone can count samples past a
threshold, and that number scales with the poll interval rather than with how often
somebody would have been interrupted.

`verify-events.sh` proves push ingestion, and it is the one harness that cannot be
written against mocks at all: it binds real UDP sockets, sends real datagrams from
chosen source addresses, and fires real SNMP traps. Half of what it asserts is about
refusal, because a listener on an unauthenticated port is the product's most exposed
surface. A trap arriving with the wrong community must be rejected — `gosnmp` does not
check the community itself, so if this build does not, anyone who can reach port 162
can manufacture a `linkDown` for the core — and the rejected community must not appear
in the log, since a log line holding a failed one holds a working one as soon as
somebody mistypes a character. Sixty datagrams from one address in a tight loop must
be clipped to that sender's budget while a second address keeps getting through,
because a switch in a reboot loop should lose its own events and not the estate's. An
address no device claims must have its events *kept* and attributed to nobody, and must
not cause a device to be invented, since that would make an unauthenticated datagram an
inventory write. It also pins the two things most likely to be quietly wrong: that a
v1 generic trap and its v2c equivalent arrive as the same OID after the RFC 3584
translation, and that "error and worse" filters to `severity_num <= 3` — the syslog
scale runs backwards, and getting it the other way round returns debug messages to
someone asking for errors.

That harness also pins a defect it found. `inet::text` in PostgreSQL renders
`127.0.0.33` as `127.0.0.33/32`, which `netip.ParseAddr` rejects — so every event the
API served carried the string `"invalid IP"` where its source address should have
been, and the UI would have shown that for every unattributed sender. The queries now
use `host()`, and a parse failure returns an error instead of the zero address, because
a zero `netip.Addr` renders as text that looks like device data rather than like a bug.

`verify-event-rules.sh` proves that an event can raise an alert, which is a harder
claim than it sounds, because an event is not a measurement. A metric rule compares the
latest sample against a number; an event has no current value to compare, so an event
rule counts matching events inside a window and the count *is* the value. That is why
both kinds live in one `alert_rules` table under a `kind` discriminator: an event rule's
threshold really is its occurrence count and its comparison really is `>=`, so nothing is
being abused, and in exchange there is one alert state machine, one suppression path,
one notion of enabled, and one page to edit either kind. The harness asserts the count
is the point — two flaps raise nothing, the third raises one alert, and fifteen more
transitions are still that one alert — and that the window is counted in *event* time
rather than in collector cycles, so a slow or restarted collector cannot change the
verdict.

The three harder questions each get a section. **An event never says it is over**: the
absence of a `linkDown` is not a `linkUp`, so a rule declares how it clears, and the
harness checks all three answers — `match` closes on a paired clearing event, which is
the only mode that closes on evidence; `window` closes when the matching events stop
arriving, and the UI says in those words that this is the noise stopping and not the
fault being fixed; `manual` closes only when a person closes it, and that close is
written to the audit trail as `alert.close`. **An event's identity may not exist**: a
`linkDown` names an `ifIndex`, and the port may not be in inventory, so the harness
sends a trap for an interface the build has never seen and requires the alert to be
raised against the device with the key recorded — never dropped, and never attached to
the nearest interface that happens to be there. It also covers the quieter version of
the same bug: an interface that *is* in inventory but has not been polled yet carries
`admin_status = 'unknown'`, and the metric-path selector requires `up`, so those ports
were being treated worse than ports the product had never heard of. **An unattributed
event cannot page anyone**: events from an address no device claims are stored and
listed, but a rule may not fire on them, because otherwise anybody who can reach an
unauthenticated UDP port could manufacture an alert against whatever they liked. The
harness also checks the preview *says* so, since a rule whose matches can never name a
device looks identical to a rule that simply has not fired yet.

Two shipped defects came out of writing it. A starter rule for Cisco configuration
changes matched `%SYS-5-CONFIG_I` in the message body, where it never appears — the
mnemonic is the syslog *tag* — so the rule could never have fired on a single device;
it is now split per platform, and the editor warns when a draft pattern looks like a
mnemonic. And trap varbinds were effectively unwritable-against: a `linkDown` carries
`1.3.6.1.2.1.2.2.1.1.7`, where the trailing `7` is both the instance and the value, so
the listener now also records the well-known columns under readable names and a rule can
group on `if_index` without anybody parsing an OID by hand.

`verify-config.sh` proves the configuration subsystem, and about a third of it proves a
negative: that the credentials do not come back out. A stored configuration is the most
valuable object this product will ever hold — one running config carries the enable
secret, every local account's hash, the SNMP communities, the RADIUS and TACACS keys and
sometimes a private key in full — so the harness greps every redacted response, every
stored error, every diff and finally the whole server log for each of the simulated
estate's real secrets, and a single appearance fails the run. It starts six real SSH
servers from `internal/sshsim` on real sockets, across IOS, IOS-XE, NX-OS, EOS, Junos and
FortiOS, and those simulated devices advance the byte count, the `! Last configuration
change at` stamp and the NTP drift figure **on every read, on purpose**, so a build with
no normalisation cannot pass: the check that two captures of an untouched device agree is
the one that decides whether anybody will still be opening the change page in a week.
Then it edits one line on one device and requires one hunk naming the interface the line
was in — not an alignment against an identical `  switchport mode access` line forty
ports away — rotates a key and requires the rotation to be *visible as a rotation while
its value stays masked*, restarts a device with fresh host keys and requires the backup
to be refused until somebody clears the recorded one, and checks that a device that was
skipped for want of a credential is never counted as a device that failed.

Writing it found four defects worth naming. A redaction pattern matched the tail of
`message-digest-key 1 md5 7 <secret>` — a word boundary also holds after a hyphen — and
masked the word `md5`, printing a token that *said* the secret had been masked beside
the secret itself. The SSH session spawned a reader goroutine per read on one shared
stream, and a read that returned on seeing the prompt left its goroutine blocked in
`Read`, so the next phase lost whatever that one had already taken: in practice the first
few lines of a configuration, which made two captures of an unchanged device disagree and
the product report a change that had not happened. The pager cleanup consumed the erase
sequence *and the whitespace after it*, which took the next line's indentation with it and
made every paged device look edited. And a single over-large hunk was dropped rather than
clipped, so the page reported thousands of changed lines and showed none of them.

The rules harness pins a defect of its own. The API used to serialise a rule's hold-down
as Go nanoseconds under `for_duration` while reading `for_duration_sec` on the way back
in, so the UI — which reads a rule, changes one field and writes the whole thing back —
stored every rule with no hold-down and no clear delay at all. Pressing *Disable* and
then *Enable* on a shipped rule was enough to turn it into the flap generator this
product promises it never ships. The read shape and the write shape are now one shape,
in seconds, and a Go test fails if a field is ever writable without being readable back
under the same name.

`verify-notify.sh` is the only harness that cannot assert from inside the product.
"The alert was delivered" is a claim about something that left the process, so the
harness starts three sinks from `internal/notifysim` — two HTTP receivers and a real
SMTP server — and reads the requests that arrive. Asserting from the product's own
delivery log would pass with a sender that formats PagerDuty's envelope wrongly, retries
a permanent 400 for ever, or sends a resolve whose dedup key does not match the trigger
it is meant to close; all three are visible only from the receiving end.

Most of it proves a negative, because the subsystem's main job is declining to send. The
alerting engine spends four mechanisms deciding that most conditions are not worth waking
anybody for, and a channel that relays every transition hands all of it back — so the
harness fires an alert below a route's floor, one inside a maintenance window and one
outside a route's scope, and for each requires that **no outbox row was written at all**,
rather than that nothing was sent: a row that exists is a row some future code path can
decide to deliver. It then fires five faults inside one grouping window and requires
fewer messages than alerts, with the number carried printed in the body, because
otherwise the grouping is a claim rather than a measurement.

Writing it found four defects. The email sender's own validation checked its SMTP host by
writing `smtp://host:port` and handing it to the URL guard, which refuses any scheme that
is not HTTP — so no email channel could ever be saved, and no unit test noticed, because
every email test called `Send` against a sink directly and never went through the form's
gate. Closing an alert by hand sent no resolve, which for a paging vendor means the
incident stays open for ever: nothing else will ever close an alert whose rule clears
manually. Messages carried no `Message-ID`, which a good number of relays penalise and
which is the header a mail client threads a resolve under the fire it closes. And a
`CHECK` constraint requiring every outbox row to name its subject was re-evaluated by
PostgreSQL during the `ON DELETE SET NULL` that preserves delivery history past a pruned
alert, so deleting an alert failed on a constraint violation — the guarantee is wanted at
insert, and is now a trigger that fires there.

`verify-reports.sh` proves the figures, and most of it proves what the product refuses
to say. A report is the one artefact that leaves the building: it gets pasted into a
service review, quoted in a contract argument, and read six months later by somebody who
did not run it, after the device has been renamed and the samples behind the number have
been expired. So the harness builds four devices — one up throughout, one down for a
known day, one whose outage was an upstream failure, and one that is monitored and has
never said anything — and checks the figures against arithmetic it does itself.

The assertion that matters is the denominator. A device sampled for part of a window
must not report the availability of one sampled for all of it. The industry shortcut is
to count unsampled time as up, because an absence of evidence of failure reads as
health — which makes an estate whose monitoring has quietly broken report perfectly. The
harness requires that the device nobody measured has **no availability figure at all**:
not 100%, not 0%, and no verdict against the target, because "did not meet it" and "we
have no idea" are different findings. It then requires the same of the CSV — the
`Available` cell empty, the `Measured` cell a literal `0`, and no zero standing in
anywhere for a measurement that was never taken.

Writing it found nothing wrong with the product and one thing wrong with the harness,
which is worth recording because the failure looked exactly like a bug. A fully sampled
device reported 85.23% where the arithmetic said 85.71%. The product was right: the
harness had written its samples through `date_trunc('day', now() AT TIME ZONE 'UTC')`,
which returns a timestamp with no zone, so casting it back read the window in the
machine's local zone and moved every sample five and a half hours off the week the report
actually resolved. The missing 5.5 hours were kept out of the denominator exactly as they
should have been. The one real change the harness forced was in the export: its header
mixed human labels with internal keys, so a column read as `unknown_sec` in the file
somebody opens and "Not measured" on the screen it was discussed on. The header now
carries the declared labels throughout; scripts that want the stable keys have them in
the catalogue, where they do not change.

The other half is the refusal. The capacity report is given three shapes of data: a clean
ramp, which gets a date; thirteen samples, which get "not enough data"; and a rise whose
line explains 8% of the variation, which gets "no clear trend" **with the slope still
printed beside it** — a direction was measured, a date was not, and blanking both would
hide the first. The count of refusals is published in the run's summary, because how
often a product declined to project is the figure that says whether its projections are
worth anything.

`verify-push.sh` proves the only part of this product that writes to a network, and
almost every check in it is a check that it declined to do something. It drives six
simulated devices over real SSH, three of which misbehave on purpose: one accepts every
command and applies none of them, one refuses a command mid-batch, and one stops
accepting connections the moment its configuration changes.

Four claims carry the subsystem, and the harness is built around them.

**Planning changes nothing.** A plan is made by reading the device, diffing and writing
commands into a table, so the first thing the harness does is plan a change on a node
with `push.enabled` off, read the plan back, confirm applying is refused in those words,
and then read the device's configuration from the simulator to prove the line is not on
it. That posture — plan everything, apply nothing, read the plans — is what the product
recommends, and it is only safe if this is true.

**Pasting a configuration back is not a restore.** A configuration CLI is additive:
re-sending last month's running config merges with what is there now and leaves the
device in a state matching neither. The harness captures a device, changes it, restores
it, and asserts the added line is **gone** — which no paste could achieve.

**"The commands were accepted" is not "the change was made."** The device that accepts
and ignores is the central test. Nothing in the exchange reports a problem: no error, no
complaint, the prompt comes back. Only reading the configuration back over a fresh
connection catches it, and the product must report that device as `drifted` — never as
applied.

**A revert timer is confirmed last and only on evidence.** The simulated devices really
do revert. The device that stops answering gets its change, is unreachable for the
read-back, is reported as `reverted` rather than applied, and then puts its own
configuration back while the harness watches.

It found four real defects, every one of them the kind that passes a unit test. The
presence check that decides whether a line is already on a device was a flat set, so
" shutdown" — which sits under `interface Vlan1` on nearly every switch in existence —
made a snippet shutting down a different interface plan to nothing and report that the
device **already matched**. The same flatness was in verification, where a line found in
any block counted as evidence for a line intended for one specific block. Every
redaction rule is anchored at the start of a line, so `no snmp-server community s3cr3t`
matched none of them — and a snippet's rollback is built by negating what it added,
which published the credential through the plan people read before approving. And a
driver that arms its revert timer on the way out had been recorded as armed on the way
in, which put untouched devices in the loudest banner in the product and reported a
clean refusal as a revert. All four have regression tests; the harness also had its own
reckoning, since two of its assertions were passing vacuously on an empty pipe.

A fifth got out, and was found only when a later check pushed three commands that sit in
no block. A global command (`snmp-server location`, `ntp server`) was looked for in a
block named after itself, so one that had landed was reported as missing and reverted,
and one that had **not** been removed was reported as verified.

`verify-sla.sh` proves that an objective is more than a report with a target on it. The
same scope and window must give the same availability on both pages to the last decimal,
because the first thing anybody does with a missed objective is open the report to see
which device caused it. The error budget must be exactly the minutes the target buys. A
month the collector mostly did not watch must be certified neither way: calling it met
invents a good month, and calling it breached declares a failure nobody can prove. And a
closed period never moves again, whatever is later done to the objective.

`verify-compliance.sh` proves the subsystem whose failures look like good news. It
captures real configurations from the simulated estate and then tries to make the product
say "compliant" without grounds: a device whose backup never worked, a rule for another
platform, a rule that can never match because the line it looks for is masked, an
evaluation that has not reached every device. Each must come out as something other than a
pass, and the percentage must be withheld when too little was read. It checks that an
accepted violation returns on its date with nobody touching anything, that an operator
cannot use a credential check to test guesses, that no cited line is copied into the
results table, that a quiet sweep reads no configuration, and that a violation is
announced once and never to a pager.

What the harness could not show, tests against a database do: a policy corrected, a waiver
granted, a device deleted or the sweep cut short half-way through an evaluation.

`verify-flow.sh` compares figures with what was sent, because a flow collector that is
wrong looks exactly like one that is right. It sends all four formats from simulated
exporters and requires the answers to match to the byte: after sampling has been multiplied
out, when the template comes after the data, from a router whose clock is three years slow,
for a flow that took half an hour, and for one conversation reported by two devices and from
both sides of one. It also checks what is refused: data from an address nobody claims, from
one that two devices claim, and from one an operator chose to ignore.

It found that looking up the names of addresses failed for every question that had any, and
a test against a database in India's time zone found that no hour was ever added up there.
Neither showed in anything run before.

`verify-sso.sh` signs in through a small OpenID Connect provider written for it, which can also
be told to lie: a token signed with another key, for somebody else, already expired, or for
another product. It requires that a person is recognised by the provider's identifier and not
by an address that may since belong to somebody else, that leaving a group takes the role
away, and that requiring single sign-on is refused as long as nobody could get in without it.

`verify-ha.sh` runs three servers on one database and kills them without warning: the one that
evaluates alerts in the middle of an outage, and the one that is changing devices. It counts at
the receiving end what arrived twice, asks the simulated devices what was typed into them, and
requires that a report due while all three look at it is made once.

The devices harness is where most of the real bugs were found, because they were the kind
that only appear end to end and over time: role inference that rooted the dependency tree on
an access switch and left the core a leaf, OSPF routes reported as BGP from the wrong
MIB enumeration, a GETBULK fallback that never fired because a refusal reads as an
empty success, and interface addresses erased by the next poll after discovery stored
them. See [docs/02-ARCHITECTURE.md](docs/02-ARCHITECTURE.md) for why the simulator is
in the repository and where it is weaker than hardware.

## Documentation

| Document | What it covers |
|---|---|
| [docs/01-RUNNING.md](docs/01-RUNNING.md) | Install, configure, first five minutes, signing in with a company account, running several servers |
| [docs/02-ARCHITECTURE.md](docs/02-ARCHITECTURE.md) | How each architectural rule shows up in the code |

## Research

The product thesis rests on a survey of the market, done before any code was written.

| Document | What it covers |
|---|---|
| [research/01-COMPETITIVE-LANDSCAPE.md](research/01-COMPETITIVE-LANDSCAPE.md) | ~40 products across 7 categories, with features *and* demerits; the ten failures the whole industry shares |
| [research/02-FEATURE-CATALOG.md](research/02-FEATURE-CATALOG.md) | ~150 capabilities across 10 domains, each with a P0–P3 build priority |
| [research/03-GAPS-AND-STRATEGY.md](research/03-GAPS-AND-STRATEGY.md) | Ten exploitable gaps, positioning per incumbent, the architecture, the four-phase plan |

Claims in the landscape document are tagged `[vendor-sourced]` or
`[review-aggregated]`; untagged claims are structural facts. **Pricing figures in
public sources contradict each other by 2–10× and must be re-quoted before any
pricing strategy is committed to.**

## Layout

```
cmd/vantaged/          the single binary: wiring, workers, graceful shutdown
internal/model/        the one inventory — Device, Interface, Link, Alert
internal/store/        PostgreSQL access, migrations, partitioning
internal/snmpx/        SNMP client, standard-MIB collection, value normalisation
internal/drivers/      declarative platform definitions and the scoring engine
internal/discovery/    seed expansion, breadth-first neighbour walk
internal/topology/     link resolution and the dependency tree
internal/poller/       scheduling, counter rates, status determination
internal/alerting/     the state machine, event rules and dependency suppression
internal/pathtrace/    forwarding path from collected routing state
internal/devconf/      configuration capture over SSH, redaction, normalisation, diff;
                       the push side: risk, planning, execution, verification; and
                       compliance: the rule engine, its linter, templates, the sweep
internal/sshsim/       simulated device CLIs on real SSH sockets, for the harness
internal/notify/       channels, the delivery outbox, the SSRF guard, the senders
internal/notifysim/    HTTP and SMTP sinks on real sockets, for the harness
internal/reporting/    availability, capacity and inventory over a period; the scheduler
internal/syslogd/      syslog listeners and the RFC 3164/5424/Cisco parser
internal/trapd/        SNMP trap and inform receiver, v1 to v2c translation
internal/flow/         NetFlow v5/v9, IPFIX and sFlow: decoders, templates, sampling, accounting
internal/flowsim/      simulated flow exporters, for the harness
internal/ingest/       sender resolution, per-source flood control, batched writes
internal/vault/        envelope encryption for device credentials
internal/auth/         Argon2id passwords, pinned-algorithm JWT sessions
internal/sso/          OpenID Connect: discovery, keys, token checks
internal/oidcsim/      a simulated identity provider that can lie, for the harness
internal/clientip/     who sent a request, when there are proxies in between
internal/cluster/      several servers on one database: who is alive, who does what, takeover
internal/dbfault/      a database connection that fails on demand, for tests
internal/api/          the HTTP surface — the UI's only interface
web/                   React UI, embedded into the binary at build time
deploy/                Dockerfile, compose, example configuration
```

## Next

Phase 3 continues with the digital twin and snapshot diff, a query language over the
network, what-if simulation, gNMI streaming and controller APIs. Besides those:

1. Redaction against real equipment. Masking now reads a line with the blocks around it,
   covers change plans, transcripts, syslog text and alerts as well as configurations,
   and is applied again to what is already stored. It was written from vendor
   documentation and invented configurations, and has not been run over captured output
   from real devices. Do that before storing a real estate's configurations.
2. FortiOS restore. The platform is pushable and its block-structured configuration
   defeats the line-oriented diff, so this build refuses to generate one rather than
   offer a plausible wrong plan. Doing it properly means a structural diff.
3. On-call rotations and escalation policies are deliberately not on this list. That is
   a paging product, and the honest thing is to integrate with the ones that exist —
   which is what the PagerDuty channel does.
4. Flow data against real routers. The decoders were checked against the published formats
   and against two independent implementations, and never against a device. Sampling is
   where platforms differ most.
5. API tokens and service accounts. A script signs in with a password today, and once single
   sign-on is required only the emergency administrator can do that.
6. Single sign-on against real providers, and several servers on real machines. Both have been
   tested against a simulated provider and with processes on one computer. SAML and SCIM are
   not built.
7. Re-quote competitor pricing before committing to the pricing wedge.

Done since the first draft of this list: SNMP collection, driver identification and
neighbour discovery are now proven against live agents rather than by unit test alone
(`verify-devices.sh`, 57 checks); syslog and SNMP trap ingestion are built and proven
against live sockets (`verify-events.sh`, 84 checks); an event can now raise, group and
clear an alert (`verify-event-rules.sh`, 127 checks); device configurations are captured
over SSH, redacted, diffed and searchable, with every unredacted read audited
(`verify-config.sh`, 189 checks); an alert worth sending now has somewhere to go —
webhook, Slack, email and PagerDuty, through a transactional outbox that records every
attempt and withholds everything the suppression engine withheld (`verify-notify.sh`,
159 checks); availability, capacity and inventory are reported over a period, kept as
evidence rather than recomputed, exportable, and honest about what they do not know
(`verify-reports.sh`, 112 checks); a configuration can now be written back as well as
read — planned against the live device, rendered command by command with its risk
stated, refused outright where it would reload or erase, applied by a second person if so set,
armed with a revert timer the device itself enforces, and proved by reading the device
again over a new connection (`verify-push.sh`, 169 checks); availability is held
against an objective with an error budget (`verify-sla.sh`, 126 checks); every stored
configuration is checked against policies that say what they could not assess, with
exceptions that expire (`verify-compliance.sh`, 245 checks); traffic is broken down by who and what, counted
once however many devices report it (`verify-flow.sh`, 141 checks); people sign in through an
identity provider (`verify-sso.sh`, 59 checks); several servers share one database and take
over from each other (`verify-ha.sh`, 33 checks); and the module path is
settled at `github.com/pratapdalai/vantage-nms`.

## Licence

Proprietary — copyright (c) 2026, all rights reserved. See [LICENSE](LICENSE).

This repository is source-visible, not open source: reading it grants no right to use
it. Third-party Go modules and npm packages keep their own licences and are not
covered by that notice.
