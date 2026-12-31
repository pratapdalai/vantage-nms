# Architecture of the P1 slice

The seven architectural rules in
[`research/03-GAPS-AND-STRATEGY.md`](../research/03-GAPS-AND-STRATEGY.md) are not
aspirations written down once; each one is visible in the code, and this document
says where.

## The slice

```
discovery ──► inventory ──► topology ──► dependency tree
                 │              │              │
                 ▼              ▼              ▼
              polling ──► metrics ──► alerting (suppression) ──► UI / API
                                           ▲
                 routing tables ───────────┴──► path trace
```

Everything in that diagram is implemented. Nothing in it is stubbed.

## Rule 1 — one inventory service

`internal/model` defines the only `Device`, `Interface` and `Link` the product has.
Discovery writes it, the poller updates it, alerting reads it, topology indexes it,
path trace walks it. There is no second copy to reconcile, which is the problem that
produces the industry's 4–6× duplicated inventory.

Upserts are keyed on `(tenant_id, mgmt_ip)` and only overwrite identity fields when
the new value is non-empty — a device that stops answering for `sysName` does not
lose its hostname.

## Rule 2 — push-first, event-time ingestion

`internal/store/metrics.go` writes with `pgx.CopyFrom` and stores an explicit sample
time rather than an insert time, so a store-and-forward collector replaying a backlog
lands its samples where they belong. The metrics table is `PARTITION BY RANGE (time)`,
with `ensure_metrics_partition(day)` pre-creating partitions and retention enforced by
dropping them — an O(1) metadata operation.

Counter rates are derived in `internal/poller/counters.go` against an in-memory
previous-reading cache, not a per-interface database round trip. At 10,000 interfaces
that is the difference between zero and 10,000 queries a minute. The rate function
refuses a first reading, a sub-second gap, a 64-bit counter *decrease* (a reload, never
a wrap), and any implied rate above 1.5× the interface's own line speed — bounding
against the interface rather than an arbitrary constant is what makes wrap-versus-reset
decidable.

## Rule 3 — the graph is a peer of the time-series store

`links`, `neighbors` and `device_dependencies` are first-class tables, not a cache
rebuilt for a diagram. `internal/store/topology.go` answers `FailedAncestor` with a
recursive CTE walking the parent chain, bounded at 64 hops against cycles. That query
is on the alerting hot path, which is only possible because the graph lives beside
the metrics rather than in a separate service.

`internal/topology/tree.go` isolates the dependency tree as a pure function so it can
be tested without a database. Its guarantees are covered by eight tests, including a
20-run determinism check: equidistant topologies must reparent the same way every
time, because a tree that reshuffles between rebuilds flips suppression decisions.

## Rule 4 — one stateless binary

`cmd/vantaged` is the whole product: migrations, vault, drivers, poller, alerting,
discovery worker, maintenance worker, API and embedded UI. No message bus, no search
cluster, no sidecars. Several of them coordinate through the database alone, which is the
subject of *Several servers, one database* below.

## Rule 5 — everything the UI does, the API does

`web/src/lib/api.ts` is the complete UI surface and calls nothing that is not a
documented endpoint. There is no private route and no server-rendered view. The
consequence is that the public API is honest by construction rather than by policy.

## Rule 6 — device support is data, not code

`internal/drivers/defs/*.yaml` holds seven platforms (IOS-XE, NX-OS, classic IOS,
EOS, Junos, FortiOS, generic). A definition gives sysObjectID prefixes, sysDescr
patterns, version and model extraction regexes, vendor CPU/memory OIDs with
fallbacks, neighbour protocols and interface-name normalisation.

The hard case is Cisco: IOS-XE, NX-OS and classic IOS all sit under enterprise OID 9,
and classic IOS's sysDescr pattern also matches IOS-XE. `score()` resolves it — an
OID hit *and* a sysDescr hit outranks either alone, and a vendor-OID-only match is
insufficient for any driver that defines sysDescr patterns. Verified against real
sysDescr strings for all seven platforms.

`-driver-dir` loads extra definitions from disk, so a new platform is a file, not a
release.

## Rule 7 — deployment-topology agnostic

Nothing assumes where the collector runs. `tenant_id` is on every table from the
first migration rather than retrofitted, polling and alerting are independently
disablable per instance, and the credential vault wraps data keys through a pluggable
`KEKProvider` — `LocalKEK` today, a KMS or HSM later, without touching call sites.

## The thing the product is actually for

`internal/alerting/engine.go` is where the thesis lands. Five mechanisms, in order:

1. **Hold-down and hysteresis.** A condition becomes `pending` first and only fires
   after `for_duration`; it resolves only after `clear_duration`. Every shipped rule
   has both non-zero.
2. **Dependency suppression.** Before opening an alert, `suppressionFor` checks for a
   failed ancestor. If one exists, the alert is recorded as `suppressed` with reason
   `dependency_down`, linked to the upstream device's own open alert. The victim
   device is marked `unreachable`, not `down` — that single distinction is what stops
   one broken core switch from being reported as four hundred failures.
3. **Maintenance windows**, checked before everything else — see below.
4. **Collector-scope correlation**, below.
5. **Scope.** `matchesInterface` never alerts on an administratively shut port.
   Reporting the operator's own decision back to them is noise by definition.

Attribution points at the **top** of the failed chain, not at the hop immediately
above. This distinction is easy to get wrong and was in fact wrong until the
end-to-end harness caught it: during a core outage, every access switch's *nearest*
failed ancestor is its own distribution switch — which is itself a casualty — so
reporting that as the root cause sends the responder to the wrong rack. `FailedUpstream`
therefore carries both: `Nearest` for the correlation chain that `suppressed_by` walks,
and `Root` for the device to actually go and fix.

Suppression is auditable: every suppressed alert carries why it was withheld and what
it was attributed to, and the UI shows both. Suppression nobody can audit is
suppression nobody trusts.

The feedback loop closes in `RuleQualityReport`, which ranks rules by fired-versus-
actioned and names the ones to retire. A rule that fires constantly and is never acted
on is, by its own record, costing attention and buying nothing — and the product says
so rather than leaving the operator to work it out.

## Writing a rule is an operation too

A rule is a standing instruction to interrupt a human being. The incumbents treat
authoring one as data entry: a form, a number, a Save button, and no answer at all to
the only two questions that decide whether the rule is any good — what does this match,
and how much of it is already past the threshold. The answer arrives days later, as
pages.

So `POST /alert-rules/preview` answers both before the save, and `GET /metrics/catalog`
constrains the question itself.

**The catalog is served, not shipped in the bundle.** The UI used to carry its own
hand-written metric list, and the list had drifted: it offered four metrics the
collector has never written, so a rule built through the editor for "interface
operationally up" could never fire and nothing anywhere said so. It also omitted every
metric a device driver contributes, which contradicts rule 6 — a YAML driver adding a
metric should make that metric targetable without a release of the front end.
`model.MetricCatalog` therefore merges the collector's own metrics with the loaded
drivers' specs, and the editor renders whatever it is handed. Each entry carries what
an author needs and a UI cannot invent: what the number is, its unit, whether a plain
threshold means anything against it, which driver supplies it, and a seeded comparison
and threshold so a first draft is a sane one.

Two shapes are refused rather than warned about:

- **A metric this build does not record.** It cannot fire. There is nothing to advise.
- **A lifetime counter.** `if.in_errors` only ever rises. A threshold against it
  latches on at whatever moment the switch passes the number and can never clear, so
  the alert is permanent and the rule is a lie. The catalog marks these
  `thresholdable: false` and names the rate to use instead, because refusing without
  saying what to do is just an obstacle.

This was not hypothetical. The product shipped `if.in_errors > 100`, enabled, as a
starter rule. On any switch up more than a few weeks that fires on every physical port
and never clears. Migration 0009 repoints it at `if.in_errors_per_s`, which the poller
now derives, and `verify-rules.sh` fails if any enabled rule thresholds a counter.

Everything else is advice. A missing hold-down, a scope that matches nothing, a
critical rule over the whole estate, an overlap with a rule that already covers the
same targets on the same metric — all are warnings that do not block the save, because
an operator who means to write an unusual rule is usually right about their own
network, and a tool that argues with them gets worked around rather than corrected.
`sys.uptime_sec` is exempt from the hold-down advice: uptime rises monotonically, so
the condition crosses once and cannot flap, and a hold-down would only delay the
notification of a reboot.

`Store.PreviewRule` walks the inventory and applies the rule's **own selector** rather
than translating the scope into SQL, for the same reason the maintenance preview does:
two implementations of "what does this match" eventually disagree, and the shape of
that bug is a preview the product then does not honour. For the same reason the
preview and the save share one `ruleRequest.toRule`. If they parsed a draft even
slightly differently, the editor would be showing the impact of a rule other than the
one about to be stored — which is worse than showing nothing, because it would be
believed.

`Store.BacktestRule` replays the window with gaps-and-islands SQL and counts
**episodes, not samples**: runs of consecutive breaching samples per target that lasted
at least the hold-down. Anyone can count samples past a threshold; that number is
useless, because it scales with the poll interval rather than with how often somebody
would have been interrupted. One seven-hour outage polled every thirty seconds is 840
bad readings and one alert, and reporting the former would overstate the noise by three
orders of magnitude — which is exactly the kind of number that gets a threshold moved in
the wrong direction. The replay is opt-in, and it does not merge runs across a gap in
polling, because the engine holds an alert open across one too.

The replay is bounded at 250 devices and reports `devices_replayed` against
`devices_matched`, and the panel says "at least *n* times … replayed 250 of the 1,204
devices this rule covers" when the two differ. A partial replay that printed its
episode count as the answer would understate a large rule by exactly the factor nobody
would think to apply — and it would do it in the one place the product is asking to be
trusted over the operator's own judgement.

### Read shape and write shape are one shape

`model.AlertRule` carries `time.Duration`, which marshals to nanoseconds, while
`ruleRequest` reads `for_duration_sec`. A client that read a rule, changed one field
and wrote the whole thing back therefore sent `300000000000` in a field nothing was
listening to, and the rule was stored with **no hold-down and no clear delay at all**.
That is the flap generator the first mechanism above exists to prevent, and the UI did
it on every save — pressing *Disable* and then *Enable* on a shipped rule was enough.
The rules table was also printing a five-minute hold-down as "3472d 5h", which is the
visible half of the same fault and the only reason it was found.

Rules now leave the API through `ruleView`, in seconds, under exactly the names
`ruleRequest` accepts. `TestRuleReadAndWriteShapesAgree` fails if any field becomes
writable without being readable back under the same name, or readable without being
writable unless it is one the server owns.

## Maintenance windows, and what they are allowed to cover

A maintenance window is checked before every other mechanism, because an operator who
declared one has already said they do not want to hear about it, whatever the cause.
That ordering makes the feature the most dangerous control in the product: its entire
purpose is to stop the product telling you things, and the way it fails is by quietly
covering more than its author meant. The failure is invisible at the time and lands
during the next real outage, far enough away that nobody connects the two.

So the design treats scope as the thing to get right, not the form:

- **`POST /maintenance/preview` answers "what would this silence" before anything is
  saved**, and the page re-runs it on every change to the scope rather than behind a
  button — a preview you have to remember to ask for is a preview nobody sees.
- **The count of covered devices travels with every window** in the list. A selector
  reads identically whether it covers four switches or four hundred; the number does
  not.
- **An empty selector is refused unless it is confirmed.** Empty means "every device",
  which for a shipped alert rule is a sensible default and for a maintenance window is
  a decision to stop monitoring the network. `Selector.IsEmpty` exists to keep those
  two from being the same keystroke.
- **There is no open-ended window.** Over a year is rejected, and so is one that has
  already ended. Monitoring switched off and forgotten is the expensive failure here.
- **Ending early is not deleting.** `EndMaintenanceNow` shortens the window to now, so
  alerting resumes while the record of what was silenced, by whom and for how long
  survives. A window that has already ended cannot be edited at all, because rewriting
  it would change the record an after-the-fact reader needs to trust.
- **Every create, update and early end is audited** with the scope and both timestamps.
  Suppression that leaves no trace of who authorised it is the version of this feature
  that gets blamed after an outage and cannot defend itself.

One thing the window must be is **prompt**, and that cost a bug. The engine loads the
estate once per cycle so that every device is judged against the same picture — which is
right for dependency attribution and collector scope, where letting the verdict change
halfway through would attribute half the alerts one way and half the other. Applied to
maintenance it was wrong. The sequence an engineer actually performs is: open a window,
then start work; the first condition the work causes arises seconds later, inside a cycle
whose snapshot predates the window. The alert fired, somebody was paged, and the next
cycle quietly reclassified it as suppressed. The window had been active throughout.

So maintenance — and only maintenance — is re-read from the database at the moment the
engine decides to announce something. The asymmetry is deliberate: a dependency verdict
is a statement about the estate as a whole and has to be internally consistent, while a
window is a per-device fact declared by a person. There is nothing for it to be
consistent with, and a window that became active mid-cycle should apply to everything
raised after it. The cost is one indexed query per breaching, unsuppressed device per
cycle, which is the cost already paid on that path for the dependency lookup beside it.
A read that fails answers "not in a window": a product that cannot reach its own database
must not respond by going quiet.

The bug surfaced as an intermittent harness failure — two runs in five, on a two-second
cycle — which is exactly how long it takes to stop believing a check. `verify-notify.sh`
now opens the window and fires the condition twice, half a cycle apart, so both sides of
the boundary are covered on every run and the answer cannot depend on timing.

`Selector.Matches` lives on the model rather than inside the alerting engine for one
reason: the preview and the engine must give the same answer. Two implementations of
"what does this match" would eventually disagree, and the shape of that bug is an
operator shown a promise the product then breaks. `MaintenanceCoverage` therefore walks
the estate through the same function the engine calls, rather than translating the
selector into SQL.

## The device decides when to speak

Everything in the P1 slice was pulled. The collector chose when to look, so the
fastest it could notice anything was one poll interval, and anything that happened and
resolved between two polls did not happen as far as the product was concerned. Syslog
and traps are the other half, and Rule 2 — push-first, event-time ingestion — finally
has something to describe.

Inverting the direction inverts two things the pull path could take for granted.

**Trust.** A poll is a conversation we started, with an address held in inventory,
authenticated with a credential we stored. An event is an unsolicited UDP datagram
from whoever sent it, carrying whatever source address they chose to put in it.
Nothing in `internal/ingest` treats an event's self-description as fact: not the
hostname it claims, not the timestamp it claims, and not its identity. The one
identity claim that was *observed* rather than asserted is the datagram's source
address, so that is what the sender is resolved from — against `devices.mgmt_ip`
first, then against `interface_addresses`. The second lookup is not thoroughness:
`logging source-interface Loopback0` is standard practice on a core router, and
matching only the management address would leave every event from a correctly
configured core unattributed.

The trap listener's authorisation is worth stating plainly, because the library does
not do it. `gosnmp`'s `TrapListener` unmarshals a datagram and calls the handler
whatever community arrived — reasonable of it, since v1 and v2c have no
authentication worth the name. But it means that if `internal/trapd` does not check,
nothing does, and the listener becomes an open writer into the event store: anyone
able to reach port 162 could manufacture a `linkDown` for the core from a spoofed
address and the product would file it as fact. So the community is checked against an
explicit allow-list, an empty list refuses every v1 and v2c notification, and the
failed community is counted but never logged — a log line containing a rejected
community contains a working one as soon as somebody fat-fingers a character.

**Time.** A polled sample is stamped by the collector, so its clock is our clock. An
event carries the sender's idea of the time, and network equipment is famous for not
having one. RFC 3164 does not even carry a year or a timezone to be wrong about. So
an event has two timestamps and the difference between them is kept as a column:

- `time` is the sender's claim, after repair. It is the partition key and the axis a
  human reasons in, and it is the axis a correlation against a metric sample has to
  share, since the sample is stamped with when the value was true.
- `received_at` is when this collector had the bytes. When the two disagree, this is
  the one to trust.
- `clock_skew_sec` is the difference. Seconds of it are normal; hours of it are an
  operational finding, because it means NTP is broken on that device and every
  correlation involving its events is working from a lie.

`model.EventClock` does the repair, and its asymmetry is deliberate. An event can
genuinely arrive late — a queued relay, a congested link — but it cannot genuinely
happen *after* it arrives, so lateness is accepted and earliness is repaired. The
case that forces the rule is New Year's Eve: a yearless message sent at 23:59:58 on 31
December and received four seconds later gets the receive year filled in, which puts
it eleven months and thirty days in the future, in a partition that does not exist,
where no "last hour" query will ever find it. A year is rolled back only for a format
that stated none; a sender that said 2027 said it, and silently subtracting a year
would turn a clock fault into clean data and destroy the only evidence of it.

### Both easy answers to an unknown sender are wrong

An event arrives from an address no device claims. Dropping it loses exactly the
evidence an operator needs, because the commonest cause is a device configured to log
here before it was added to monitoring — the normal order of events at a new site.
Creating a device for it is worse: it would let anyone who can reach an
unauthenticated port write rows into the inventory that every other subsystem trusts,
which is the "unguarded crown jewel" failure (`research/03-GAPS-AND-STRATEGY.md` Gap
6).

So the event is stored with no device and the address is recorded in `event_sources`
for a human to adopt or ignore. Adopting does not retrospectively re-attribute the
events already stored against it: those arrived before anyone knew whose they were,
and rewriting them would make the record claim the product knew something it did not —
the same reason an ended maintenance window cannot be edited.

Ignoring a sender is filed in the audit trail as a *silencing* action, beside the
maintenance windows, because that is what it is: it stops the product storing anything
that address says.

### A dropped datagram leaves no trace unless you leave one

This is the failure mode that makes push ingestion different from everything else in
the product. A UDP listener has no sender to return an error to. A datagram discarded
because the kernel buffer was full, or the sender was over its rate budget, or the
writer was behind, is indistinguishable from one that was never sent — and a
monitoring product whose event stream silently thins out under load is worse than one
with no event stream at all, because the quiet screen reads as a quiet network.

Three things follow:

- **Every refusal is counted and attributed**, to the sender in `event_sources` and to
  the listener in `event_listener_stats`, with the reasons kept apart: rate-limited,
  unauthorised, unparseable, dropped for a full queue. "We are not hearing from X" and
  "we are discarding everything X sends" call for opposite actions.
- **Flood control is per sender.** One device in a reboot loop, or one left with
  `debugging` on, can emit tens of thousands of messages a second. A global limit
  would let that device crowd out everybody else's events; a per-sender token bucket
  makes it lose its own. The tracking table is capped, because the set of source
  addresses is attacker-controlled — and when the cap is reached the limiter *accepts*
  rather than refuses, so filling it cannot become a way to get a real device's events
  discarded.
- **The kernel buffer is requested loudly.** Linux silently clamps `SO_RCVBUF` to
  `net.core.rmem_max`, so a deployment that asked for 8 MiB may have 208 KiB. The
  listener logs what it was granted, because an operator cannot raise a limit they
  cannot see.

An unparseable datagram is not a drop either. `syslogd.Parse` returns `ErrMalformed`
*with the payload*, and the pipeline stores it as a message with no structure: the
commonest cause is a relay that stripped the priority header, and discarding the
message would discard the only evidence the relay is misconfigured.

### Two versions of SNMP wearing the same name

A v1 trap has no `snmpTrapOID`. It carries an enterprise OID, a generic trap number, a
specific trap number and the agent's own idea of its address. RFC 3584 §3.1 defines
the translation into the v2c form, and doing it once at the edge is what lets
everything downstream treat a notification as one shape. The alternative is every
rule, query and view dealing with both — which is how products end up with a trap
view that works for one version of the protocol.

Trap severity is synthesised, because SNMP has none: a trap is a notification and the
manager decides what it is worth, which is correct and unhelpful when an operator is
filtering a mixed stream. `linkDown` is mapped to *error* rather than *critical* on
purpose. A single port going down is not an emergency in any estate with more than one
port, and this product's answer to "is this link important" is dependency analysis,
not a severity guess made at parse time by something that has not looked at the
topology.

An OID this build has no name for keeps its numeric form. A wrong name is worse than a
number: a number prompts a lookup, and a wrong name prompts a wrong conclusion.

## When the fault is on this side of the glass

Dependency suppression answers *which device failed*. It cannot answer *did anything
fail at all, or did we just stop being able to look* — and that second question has a
case the first silently gets wrong.

The case is an estate-wide loss of SNMP while every host keeps answering ICMP: a
rotated community string, a management ACL tightened, a collector moved. Nothing is
`down`, so nothing is upstream of anything, so `FailedAncestor` finds nothing for any
device and every one of them is its own root cause. The honest, uncorrelated answer is
one page per device, which is precisely the failure mode this product exists to
prevent — arriving through the one door suppression does not cover. The device harness
measured exactly that before this existed: eleven of eleven degraded, eleven notified,
zero suppressed. The same signature covers total loss spanning several independent
roots, where an uncorrelated NMS pages once per root.

`VisibilitySnapshot` (`internal/store/visibility.go`) is the evidence, gathered once
per cycle in one recursive query:

| | |
|---|---|
| `Monitored` | devices expected to answer, excluding maintenance |
| `Unseen` | of those, how many are `down`/`unreachable` **or** last reported `snmp.reachable = 0` inside the window |
| `Unexplained` | of the unseen, how many have no failed device above them |

`Unexplained` is the load-bearing number. A device fault can only affect what depends
on it, so a genuine outage leaves its victims *explained*; several devices failing with
nothing above them is a different shape of event. `collectorScopeTriggered` demands all
three of: at least 3 unexplained, at least 5 unseen, and at least 60% of the estate
unseen. Every clause is there to keep a real network failure from being explained away
— a single core outage leaves `Unexplained` at 1, and one site dark behind its own root
leaves it at 1 too. Both thresholds and the window are configurable
(`VANTAGE_COLLECTOR_SCOPE*`).

Four properties are deliberate, and each one is a check in the harnesses:

- **Withheld, not hidden.** The per-device alerts are still created, still queryable
  under the Suppressed tab, each carrying reason `collector_scope_suspected` and the
  evidence the verdict was reached on. A correlation claim nobody can inspect is
  indistinguishable from a bug.
- **Never silence.** One critical incident is raised in the *same* cycle that withholds
  the alerts, so an estate-wide failure can never produce an empty screen. The UI polls
  `GET /incidents` and banners it on the Alerts page, because the default "needs
  attention" tab excludes suppressed alerts by design.
- **No device is blamed.** The incident carries no `root_cause_device_id`. Naming one
  would be the exact mistake this exists to avoid.
- **Dependency suppression always wins where it applies**, and only reachability
  metrics qualify at all (`model.ReachabilityMetrics`). A threshold breach on CPU or
  interface errors came from a sample that *arrived*, which is itself proof the
  collector could see the device, so no theory about lost visibility can explain it.
  Latency is excluded for the same reason: a measured RTT is a successful measurement.

### The incident view

An incident asserts that several alerts are one event. `alerts.incident_id` has existed
since the first migration and was never populated; it is now, by
`AttachSuppressedToIncident` after each cycle's rules have run. That one link is what
turns the assertion into something checkable: `GET /incidents/{id}` returns the
incident together with the exact alerts filed under it, instead of the view re-deriving
the set from a suppression reason and hoping the two agree.

The evidence lives on the incident as well, in `incidents.enrichment` (migration 0006),
not only on the alerts it withheld. An incident whose alerts have aged out of retention
must still be able to say why it existed, which is most of what a post-mortem asks of
it. Resolving an incident leaves the links in place for the same reason.

The page itself (`web/src/pages/IncidentDetail.tsx`) is ordered as the argument is: the
finding in words, then the counts it rests on, then one proportion bar of what the
collector could still read, then where to look first, then every alert it absorbed with
its own device, metric and value. An operator who disbelieves the correlation reaches
the raw observations in one step. The colour on that bar was measured rather than
chosen: green against red separates by only ΔE 4 under deuteranopia, so the two never
touch — the middle segment is a neutral, which is also what it means — and the segment
carrying the finding is hatched, ordered and labelled with its count, so nothing is read
by colour alone.

If the evidence query fails, the assessment fails closed. The operator then gets the
per-device alerts they would have had anyway — noisy, but never wrong. Failing open
would mean withholding alerts on a guess.

## Accounts, and what a session proves

A session token proves who signed in. It does not prove what they may still do, and
for most of this product's life it was used for both: `requireAdmin` read the role out
of the JWT, which lasts twelve hours. That is a reasonable default until there is a
screen whose purpose is to change those things, at which point it becomes the defect
that makes the screen dishonest — disabling an account, demoting it or deleting it all
appeared to work and changed nothing until the token expired. Those are not routine
edits. They are what an administrator does when someone has left or an account is
believed compromised, so the gap between pressing the button and the button meaning
anything is the entire exposure.

So `requireSession` now re-reads the account on every request: it refuses a deleted or
disabled one, replaces the token's copy of the role with the account's, and compares a
session version. The cost is one primary-key lookup per request and there is
deliberately no cache, because a cache here is precisely a window in which a revoked
session still works.

The version is a counter rather than a timestamp, and that choice was forced by a test
rather than foreseen. The obvious design is a `sessions_valid_from` cut-off compared
against the token's `iat` — but `iat` has one-second resolution by specification, so a
token minted in the same second as the cut cannot be distinguished from one minted just
after it. Widening the comparison to keep the person who just changed their own
password signed in is exactly what lets a token issued in that second survive; the
account harness won that race on the first run. A counter has no resolution to exhaust
and no clock to disagree about.

Which actions bump it is a deliberate shorter list than "everything":

| Action | Sessions ended | Why |
|---|---|---|
| Disable | yes | The reason for disabling has not stopped being true; re-enabling later must not revive the old tokens. |
| Delete | n/a | The account is gone, so the lookup fails. |
| Password reset or change | yes | A reset done because a password may be known to someone else has contained nothing if their session stays open. |
| Role change | **no** | The role is re-read per request, so it already applies. Ending the session as well would sign someone out mid-shift, and the same code would do it on a promotion. |

Two refusals are enforced rather than advised. The tenant must keep one administrator
who can sign in, and nobody may disable or delete their own account. The first lives
inside the `UPDATE` and `DELETE` statements as a `NOT EXISTS` guard rather than in a
preceding check, because a check followed by a write is not an invariant: two
administrators demoting each other at the same moment would both read "another admin
exists" and both proceed, leaving nobody who can sign in and no route back short of
the database. Inside the statement the row lock serialises them and the second fails.
The UI greys those controls out with the reason, but that is a courtesy; the rule is
in the database.

One smaller thing worth naming, because it was a live trap: `CreateUser` was an upsert
on `(tenant_id, email)`. Adding a viewer whose address already belonged to an
administrator would have silently rewritten that account's role, and the only trace
would have been an audit row saying a user was created. Creation is now a strict
insert, and addresses are normalised before comparison, since sign-in matches them
case-insensitively and two rows differing only in case would make it arbitrary which
one a sign-in reached.

## Somebody else says who they are

With single sign-on, an identity provider answers the question of who somebody is, and
`internal/sso` is only as good as what it refuses to take from it. The flow is OpenID
Connect's authorization code with PKCE. The token's signature, issuer, audience, nonce and
times are checked against the provider's published keys, and only asymmetric algorithms are
accepted, so the client secret can never double as a signing key. It is written with the
standard library and the JWT package that sessions already use.

Three decisions deserve a reason:

- **An account is tied to the provider's identifier (`iss` and `sub`), and an address is
  used once.** Matching by address each time is common and makes whoever controls an
  address the owner of the account. It happens once, for an address that the provider says
  is verified, and never for an account that is already tied to somebody at that provider.
- **Requiring single sign-on needs a break-glass account**, and the rule holds under the
  same lock as the one for the last administrator. A product that monitors the network has to be
  reachable on the day that the network has taken the provider with it.
- **The provider is not asked again until the session ends.** That is the gap in which
  somebody who has left still gets in, so sessions from a provider are 8 hours by default
  and the page says what the number means.

## Several servers, one database

Any number of servers can run on one database, and `internal/cluster` is what makes that
safe. There is nothing between them but the database: no quorum and no second opinion about
who is alive. A server that cannot reach the database can neither poll usefully nor evaluate
anything, so losing the database is the same as being dead.

Finding out that a server is gone is the easy half. The hard half is a server that is not
gone: one whose machine was suspended for a minute wakes up in the middle of a function,
convinced that it is still the one to evaluate alerts. A lease with an expiry time does not
help, because it checked that before. So the writes themselves carry the proof. Each
statement of the alerting engine calls `require_lease` in the same transaction, and a server
whose lease has passed to another gets an error instead of a second alert. A lease has a
number that grows with each holder, and time is the database's and never a server's.

Work is divided in three ways, each where it fits:

- **Queues** are claimed row by row with `FOR UPDATE SKIP LOCKED`, under the name of the run of
  the server that claims. Somebody else's claim is given back once that run is known to
  be gone, and finishing something checks that it is still one's own.
- **Polling** is divided by rendezvous hashing over the servers that are alive. When one goes, only
  its devices move. A server that has lost its own network is the awkward case: it is alive,
  and half the devices are down as far as it can tell. So before
  a server says that a device went down, it tries a few devices that were seen a moment ago. If
  most of them are silent too, it takes its own network for the cause, stores nothing and
  leaves polling to the others for five minutes.
- **One at a time** (alerts, scheduled reports, housekeeping) is done by whoever holds the lease.

The case that decided the design of the rest is a configuration change cut off halfway. To
resume it would send commands to a device whose state nobody knows. To give up on it would
leave the remaining devices in a state nobody chose. So the device in question is
marked unverified, for a person to look at. The others are skipped if the change was to stop
at the first failure, which is the default, and finished if not; in both cases only after the
longest time that the lost server could still have been typing.

Two mistakes that a set-up of several servers invites are better prevented than explained.
A server with another credential key would report every device as unreachable, so it is refused
at the start; the key is recognised by its fingerprint. One with another session secret would
sign everybody out at every second click, so the secret lives in the database, sealed, and
there is nothing to copy. Whoever still sets `session_secret` has to set the same value
everywhere: a difference is not refused, but shown as an error on every page.

`scripts/verify-ha.sh` runs three servers against simulated devices, kills them
outright, and counts at the receiving end what arrived twice.

## The trail

Three of the five mechanisms above exist to stop the product telling you something, and
a fourth — removing a device — stops it watching at all. That is the right design, and
it is also the design that cannot defend itself after an outage unless every use of it
is attributable. `internal/model/audit.go` holds the whole vocabulary: every action
code with a human label, an area, and two flags. `Security` marks actions
concerning who may get in or the secrets that let the product in. `Silences` marks
actions that reduce what gets reported — opening or changing a maintenance window,
deleting an alert rule, removing a device — which is what lets the audit view answer
"why was it quiet?" without the reader knowing the product's internals.

The vocabulary is a catalog rather than a `SELECT DISTINCT action`. A filter list built
from what has already happened offers no control for the question worth asking — *has
anyone deleted a credential?* — until the answer is already yes. Writers name actions
by constant, so the set the UI can filter for and the set the handlers can emit are the
same set by construction. A code the catalog does not know is still shown, marked
unrecognised: a row written by a newer build is precisely the row an investigation
wants, and a log that hides what it cannot classify is worse than one showing a raw
string.

Three properties decide whether the trail can be believed, and each is a deliberate
choice rather than a default:

- **An unmatchable filter is refused, not answered.** An empty audit page is not a
  neutral result; it is read as "this did not happen". Handing someone that conclusion
  because they misspelled an action is the worst thing the screen can do, so
  `parseAuditFilter` rejects an unknown action, an unknown category, an action outside
  the category it is combined with, and a reversed period.
- **Paging is keyset, on `(at, id)`.** The log is append-only and unbounded, so an
  `OFFSET` deep into it costs a scan of everything above — and, worse, a row inserted
  mid-read shifts every later page by one, which in an audit trail means a row can be
  skipped by someone paging through a live system. The `id` tiebreak matters because
  rows written in one request share a timestamp to the microsecond; without it a page
  boundary landing inside such a group drops or repeats rows.
- **No total count.** Counting a table that is never pruned costs a full index scan per
  page load and answers no question anyone has. The cursor says whether there is more,
  which is the only part that changes what the reader can do next.

The CSV export neutralises leading `=`, `+`, `-` and `@`, because an export exists to
be opened in a spreadsheet by someone outside the NOC and the actor field on a failed
sign-in is whatever address was submitted — so an attacker with no account at all can
choose the contents of a cell in a file an administrator will later open in Excel.

Reading the trail requires admin. It had been readable by any authenticated session
while the UI hid the card from non-admins, which is authorisation enforced in the
browser. Read backwards, the trail is an asset: the failed-sign-in rows enumerate valid
account names, and the suppression rows map where the estate is currently blind.

## Verified, not asserted

`scripts/verify-suppression.sh` exercises all of the above against live PostgreSQL:
nine devices, one broken core, and assertions on every claim this section makes —
including that none of the eight victims is misattributed to an intermediate casualty —
then the same estate with its SNMP agents dark and nothing down, where the answer has to
be one incident and no device blamed. `scripts/verify-devices.sh` repeats both against
live agents, and asserts the inverse in each direction: a genuine core outage must not
be filed as a collector problem, and one device losing its agent must still page.
`scripts/verify-audit.sh` covers the trail: that a failed sign-in is recorded before
anyone has logged in, that a credential's row names the sealing key and not the secret,
that an unmatchable filter is refused, that 250 rows sharing one timestamp page back
exactly once each in order, that a formula submitted as a login address is neutralised
in the export, and that a viewer is refused every audit route while still reading
devices. `scripts/verify-accounts.sh` covers the account controls against live
sessions: that a demotion refuses the next write without signing the person out, that
a disable and a delete stop an open session at once, that a password reset ends every
session but the one that performed a self-service change, and that the last
administrator survives demotion, disabling and deletion — including when a second
administrator exists but is disabled. `scripts/verify-rules.sh` covers rule authoring:
that the catalog offers no metric the collector cannot write, that every counter is
barred and names its rate, that the preview's breaching count moves when the threshold
and the scope move, that five malformed drafts get the same verdict from the preview
and the save, that a rule survives a read-modify-write round trip with its hold-down
intact, and that 42 breaching samples in one run replay as one alert rather than
forty-two. `scripts/verify-events.sh` covers push ingestion against live sockets,
which is the only way to test it: that a Cisco-format message is parsed down to its
mnemonic, that a loopback source resolves through `interface_addresses`, that a
current RFC 5424 timestamp is believed while a yearless December one is never filed in
the future, that a v1 generic trap and its v2c equivalent arrive as the same OID, that
a trap with the wrong community is refused and the community itself stays out of the
log, that a 60-datagram burst from one address is clipped to its budget while a second
address is untouched, that an ignored sender stops being stored and keeps being
counted, and that "error and worse" means `severity_num <= 3` rather than the
inversion half the products with that filter get wrong. `scripts/verify-reports.sh`
covers the figures, and mostly covers what the product refuses to say: that a device
sampled for part of a window does not report the availability of one sampled for all of
it, that a device nobody measured has no percentage and no verdict rather than a
flattering one, that a day of downtime is one outage and not 288 failed polls, that an
upstream failure is named to the device at fault and charged to nobody else, that
maintenance is excluded only where it actually overlapped, that a projection is declined
with its reason while the slope it was declined on is still shown, and that the CSV
leaves an unmeasured figure empty while stating a measured share of 0% — the two being
opposite findings that a zero in both places would merge. `scripts/verify-e2e.sh` covers
the rest of the surface. See the README.

## What was written, not just that somebody wrote

The event pipeline can report that a configuration was changed. `internal/devconf`
answers the question that immediately follows, and three decisions shape all of it.

**A configuration is credential material.** One running config carries the enable
secret, every local account's hash, the SNMP communities, the RADIUS and TACACS keys and
sometimes a private key in full. So the body is sealed with the same envelope encryption
as the device credentials, and what the product *serves* is a redacted rendering in
which every secret has been replaced by a keyed fingerprint — `[secret:password:a19f3c]`.
Keyed, because an unkeyed hash of "public" or "private" is recognisable from a wordlist
by anyone who can read the redacted copy. A fingerprint rather than a constant mask,
because a secret blanked to a constant makes a rotation invisible: the fingerprint
renders identically while the value is unchanged and differently once it is rotated, so
a diff can report "a credential rotated here" without the value ever reaching the page.
The baseline redaction rules live in Go, not in the driver YAML, so that no edit to a
data file can stop a password being masked; a driver may only add to them.

**A line does not say what it means by itself.** `key 4471` is a credential under a RADIUS
server and a number under a key chain; `set name "x"` is an SNMP community in one FortiOS
block and a label in forty others. So the redactor reads a line with the blocks around it,
and anything that masks a line on its own (a plan, a rollback, what verification found
missing) carries those blocks with the line. They are sealed with the plan, because the
name of a block can be a credential too. The first version kept a list of line shapes
instead, and against lines it had not been written from it missed nearly half.

**Better rules are worth nothing to text already stored.** Each rendering records the
revision of the rules that made it. The store refuses to serve one that is behind, and a
background pass makes them again from the sealed originals, newest first; whatever
somebody opens meanwhile is done on the spot. Where the original cannot be opened the
rendering stays withheld. An operator's own patterns have no revision, so each collector
also states a fingerprint of the patterns it has loaded, and one that has not loaded those
the operator asked for cannot mark anything as done. What was once masked in a job's
variables is never unmasked, whatever later rules say. A version also records which
platform it was captured as: a device can turn out to be something else later, and its
history masked with the patterns of what it is now would show what the others had hidden.

**Whose credentials had been readable is written down with the row that is masked.** Once
a row has been made again nothing remembers what it used to say, so a list kept in memory
until the end would be lost with the process. The audit entry is made from that table, in
the transaction that empties it.

**A message has no original.** A device that logs its commands logs the credentials in
them, and that text reaches the event stream, the sample in an alert, the title of a
notification and the preview of a rule. It is masked once, where events are written and
read, rather than in each of those. Since nothing can be put back, the message rules only
look at the parts of a message that quote a command or name a setting: a rule that matches
on an interface name must go on matching. Events, alerts and notifications are masked
again whenever they are read, since an older collector may still be writing them, but a
search runs in the database on what is stored. So each event records whether it was
masked as it was written, and one that was not is not searched until it has been.

**The text to be masked may be hostile.** Syslog is a packet from anybody. A line that made
the masker fail would take the collector down with it, and one that kept it busy would
hold up every other message. So each line has a budget in proportion to its length, a
failure is caught, and in either case the line is hidden whole. Before that, one
twelve-kilobyte line could cost a minute, and `password ""` followed by a word ended the
process.

**Text somebody typed is never masked under the tenant's key.** Equal tokens mean equal
secrets, which is how a credential used on forty devices is found. Whoever could have
their own guess masked under that key could compare the two. Templates, snippets, and
everything made from them, are masked under a key that is thrown away.

**A diff is worthless if it is noisy.** Cisco rewrites `! Last configuration change at`,
the byte count and `ntp clock-period` continuously, so a product that compares raw text
reports a change on every device on every cycle, and within a week nobody opens the
page. Volatile lines are stripped per driver before anything is compared — but the
stored artifact is still the raw configuration, because a backup you normalised is not
a backup you can restore. The content hash is taken over the normalised, redacted text,
exactly what a diff is computed from, so "the hash differs" and "the diff is non-empty"
are one statement rather than two that can disagree.

**The comparison is patience diff, not Myers.** Two reasons, and the second is the one
that matters to a reader. Myers with a stored trace is O(D²) in space, so a replaced
20,000-line configuration costs gigabytes. And patience anchors on lines that are unique
in both versions, which on a switch configuration means the block headers — `interface
GigabitEthernet1/0/3`, `router bgp 65001` — so a change is reported inside the interface
it was actually made in. Myers aligns against the nearest identical line, and a switch
has forty-seven other ports whose bodies read `  switchport mode access`. Each hunk is
labelled with the block it sits in, anchored on the first *changed* line rather than the
hunk's first line, which is context and names the previous port.

Capture is an interactive SSH shell with a PTY, not an exec channel, because device CLIs
largely do not implement exec correctly, and stderr is merged into stdout because they
write `% Invalid input` there. The host key presented on first contact is recorded and
pinned; a device that later presents a different one has its backup refused until an
administrator clears the record, because that is what a replaced switch looks like and
also what an interception looks like, and the product is not in a position to tell them
apart. Writing a configuration *back* to a device is deliberately not here: holding
every version and showing exactly what changed is one problem, and pushing is a much
more dangerous one that does not belong in the same increment.

## Testing against devices, without devices

`internal/snmpsim` is an SNMP agent written against the protocol rather than against a
library: it encodes BER itself, answers GET, GETNEXT and GETBULK per RFC 3416, and
serves a real UDP socket. `cmd/vantage-simnet` stands up eleven of them —
a Nexus core, two Catalyst distribution switches, three Catalyst and three Arista
access switches, a Juniper WAN router and a FortiGate — cabled into a campus that
advertises itself over both LLDP and CDP, with ENTITY-MIB inventory, per-vendor CPU and
memory MIBs, counters that wrap, and a control API that can take a device and
everything behind it offline on demand.

It is in the repository rather than being a dependency for three reasons. It adds
nothing to the runtime; it runs air-gapped, which the product has to; and because it
encodes SNMP independently, a bug in the client library cannot be cancelled out by the
same bug in the fixture. It reads `.snmprec`, so recordings taken from real hardware
import directly.

What it is for is the class of fault that only appears end to end and over time, which
is most of what it found. Role inference keyed off model numbers that describe a
chassis rather than its position, so the dependency tree rooted on an access switch and
left the real core a leaf — inverting suppression. The route protocol table was read
with RFC 1213's enumeration instead of RFC 2096's, so every OSPF route in the product
was labelled BGP. The GETBULK fallback was keyed on an error, but an agent that refuses
GETBULK answers with an empty varbind list that the client reports as a successful walk
of nothing, so the fallback never ran. Interface addresses were erased by the next poll
after discovery stored them, because the poller refreshes interfaces without collecting
addresses and the upsert read an absent list as an instruction to delete — which left
path trace unable to resolve a start device in any estate that had been polled once.
None of those is visible in a unit test, and none would have been found by a single
discovery run against one device.

Its honest limits are stated where they bite. Agents listen on loopback addresses,
which always answer ICMP, so stopping an agent produces a device that is alive but
unmonitored rather than one that is down; `scripts/verify-devices.sh` reaches for
TEST-NET-1 addressing when it needs a real outage, and says so at that check.

`internal/sshsim` does the same job for the configuration subsystem: real SSH servers on
real sockets, with the CLI behaviour that actually breaks a collector — the command
echoed back before the output, `--More--` paging with a genuine backspace erase run, a
device that answers nothing until the prompt, one that refuses `show running-config`
without enable, and one with no startup configuration at all. Its configurations contain
real credentials, because a redaction test against a fixture with no secrets in it proves
nothing. Most importantly, every simulated device advances its byte count, its change
stamp and its NTP drift figure **on every read**, so a build with no normalisation cannot
pass the check that two captures of an untouched device agree. That check found the two
defects worth naming here: an SSH session that spawned a reader goroutine per read on one
shared stream, losing whatever a blocked goroutine had already taken — in practice the
first lines of a configuration, which made an unchanged device look edited — and a pager
cleanup that consumed the erase sequence together with the whitespace after it, taking
the next line's indentation with it and making every paged device look edited too.

## Whole-estate reads

A dependency tree, a link index and an alert evaluation are each wrong if they see only
part of the estate, so they do not read devices through the paged list the API uses.
`store.EachDevice` walks every device of a tenant by primary key, and those three
callers use it.

They previously used the paged list with a limit of 1000 and worked from whatever came
back. Nothing reported a problem, because from the caller's side a short page and a
small estate are indistinguishable — so past a thousand devices the topology quietly
truncated, every device beyond it became a parentless root that no suppression could
cover, and the alerting engine never evaluated those devices against any rule at all.
An estate large enough to need this product was the only kind that hit it.

The walk is by primary key rather than by `OFFSET`. Discovery inserts devices while
these rebuilds run, and `OFFSET` with an `ORDER BY` on a mutable column skips rows
whenever an earlier row shifts beneath the cursor.

One cap remains, deliberately: `GET /topology` still draws at most
`store.MaxDevicePage` nodes, because a diagram of fifty thousand devices is unreadable
and would only stall the browser. It reports `device_total`, `node_limit` and
`truncated` so the map can say it is partial, and the UI does. Dependency analysis and
suppression are unaffected by it.

Interfaces are read the same way, by `store.EachInterface`. The link index and alert
evaluation used to fetch them one device at a time, and that per-device call is two
queries — the ports, then their addresses — so assembling the index cost twice the
device count in round-trips, and the alert cycle paid it every few seconds. Both now
walk once and group in memory. Measured on 1,211 devices and 28,853 interfaces, a full
rebuild costs **39 queries and about 0.6s**; the old shape would have issued 2,422 for
the same estate. `scripts/verify-suppression.sh` counts the queries a rebuild takes and
fails if the figure starts scaling with the estate again.

`EachInterface` deliberately does not populate addresses, because none of the
whole-estate callers reads them and fetching them would reinstate half the cost. The
per-device `ListInterfaces` still does, for path trace, which genuinely wants one device
at a time. An interface from the walk therefore has a nil `Addresses` field meaning "not
loaded", not "none".

The topology map endpoint went further and stopped loading the estate's interfaces at
all: it needs a name and a status for the two ports on each drawn edge, so it collects
those interface ids from the links and keeps nothing else.

## Telling somebody, and declining to

`internal/notify` is the one subsystem whose quality is measured by what it does *not*
send. The engine ahead of it spends four mechanisms — dependency suppression,
maintenance windows, hold-downs and collector-scope correlation — deciding that most
conditions are not worth waking anyone for, and a channel that relays every transition
hands all of that back. If the notifications are noisy, the routes are wrong, not the
thresholds.

Three structural decisions follow from that.

**Delivery is a transactional outbox, not an inline send.** Rule evaluation writes a row
saying a notification is owed; a separate dispatcher delivers it and records every
attempt. An inline POST would mean a slow endpoint stalls evaluation for the whole
estate, a crash between "alert stored" and "webhook sent" loses the page with no record
of it, and nothing is retried or auditable. The payload is **rendered and frozen at
enqueue**, because an alert is a moving object: a digest assembled at send time can
report a state that never existed at any single moment.

**What is withheld gets no row at all.** A suppressed or still-pending alert is not
enqueued and filtered later — it is never enqueued. A row that exists is a row some
future code path can decide to send, and the history of monitoring products is largely
the history of such code paths. The grouping window is expressed as the row's
`next_attempt_at` rather than as a separate mechanism, so the retry path and the
grouping path are the same code and a row cannot be stuck in a group that never flushes.

**A channel's target is credential material, and where it points is a security
decision.** A Slack webhook URL is the password; so is a PagerDuty routing key. They are
sealed with the same envelope encryption as device credentials, and the API serves an
endpoint without its secret part plus a keyed six-hex fingerprint, so a rotation is
visible without the value ever reaching a screen. And because this product sits in a
management VLAN that reaches every device's control plane, an operator-supplied URL is a
request-forgery primitive aimed at the most privileged position in the estate:
`internal/notify/guard.go` refuses loopback, link-local, metadata, multicast and
broadcast addresses with no setting that permits them, refuses RFC 1918, CGNAT and
`fc00::/7` unless the operator turns them on, and decodes the IPv6 transition formats
(`64:ff9b::/96`, `2002::/16`, `2001::/32`) that embed a forbidden v4 address inside an
apparently global one. Enforcement is in the dialer's `Control` hook, which is the only
point immune to DNS rebinding — a hostname that resolves publicly when the channel is
saved and to `169.254.169.254` when it is used is refused at the socket.

The senders are deliberately uneven, because the far ends are. Slack and webhook take a
batch and send a digest; **PagerDuty never digests**, because ten faults are ten
incidents to a vendor whose job is tracking which are still open, and its dedup key is
keyed on the alert's id rather than its fingerprint — an alert that resolves and
re-breaches is a new alert here, and PagerDuty opens a new incident for a trigger whose
key it has already resolved, so keying on the fingerprint would make the second fault
re-open the conversation about the first. Email has no opportunistic TLS mode: STARTTLS
*fails* if the server will not upgrade rather than sending the password in the clear.
There is no Microsoft Teams sender, which is a judgement rather than an omission —
Microsoft retired Office 365 connectors inside Teams, so a dedicated sender would have
shipped already dead; the generic webhook is the Teams path, through a Power Automate
workflow, and the documentation says so.

On-call rotations, escalation policies and quiet hours are not here and are not planned.
That is a paging product. The honest thing is to integrate with the ones that exist.

## A report is evidence, not a view

`internal/reporting` is the only subsystem in the product that is not allowed to be a
function of current state. Every screen elsewhere recomputes — that is what makes them
trustworthy. A report does the opposite, and the reason is the sentence it ends up in:
once "99.93% in November" has been quoted in a service review, it has to still read
99.93% in June, after the device has been renamed, its poll interval changed, a
maintenance window added retrospectively, and retention has dropped the samples. A run
therefore stores its window, scope, options, figures and the names of its subjects as
they were. Deleting the definition sets `report_runs.def_id` to NULL rather than
cascading: deleting the question does not retract the answer.

**The denominator is stored beside the number.** Five-way accounting over the window —
up, down through its own fault, down behind an upstream failure, declared maintenance,
and *not measured*. That last one is the whole argument. Counting unsampled time as up
is the industry shortcut, because an absence of evidence of failure reads as an absence
of failure, and it means an estate whose monitoring has quietly broken reports perfect
availability. Here the gap is a column, it is outside every denominator, and a device
that produced nothing at all gets no percentage at all — not 100%, not 0%, and no verdict
against the target, because "missed it" and "we have no idea" are opposite findings.

**Attribution reads the engine's judgement rather than re-deriving it.** Time a device
could not be seen because something it depends on had failed is reported in its own
column and named to the device at fault. The alerting engine already made that call and
recorded it — the alert is in state `suppressed` with `suppress_reason =
'dependency_down'` and `root_cause_device_id` naming the device — so the report reads the
reasoning as it stood at the time instead of re-walking a topology that has since
changed. This is the part no incumbent can do, and without it one core failure makes
forty access switches look unreliable.

**Measurement and explanation come from different places, on purpose.** The percentages
come from samples; the attribution comes from alerts. Deriving both from one of them
would mean either an availability figure that depends on a rule having been configured,
or an attribution that depends on a graph that no longer exists.

**A projection may refuse to project.** Four tests: enough samples and at least three
daily means, a slope that is rising rather than flat or falling, a fit above the
configured floor, and not already over the threshold. When one fails there is no date
and the reason is printed in a fixed vocabulary where the date would be — a blank cell
reads as a bug, "no clear trend" reads as information. The slope is still shown, because
a direction *was* measured. The count of refusals is published in the run's summary: how
often a product declined to project is the figure that says whether its projections are
worth anything.

The aggregation is all SQL, for reasons of volume rather than taste. Outages come out of
a gaps-and-islands query (`bucket - row_number() OVER (PARTITION BY device_id ORDER BY
bucket)`), so a fortnight's outage is one row and not twenty thousand failed polls.
Trends come from `regr_slope`/`regr_r2` over daily means computed in the database, so a
month of one-minute samples never crosses the wire. Reachability is bucketed by each
device's own `poll_interval_sec`, because availability has to be a share of the cycles
that should have happened and a device polled every five minutes cannot be compared with
one polled every thirty seconds by counting rows. Each bucket takes `max(value)` across
both reachability metrics, so a box that answers ICMP but not SNMP counts as up — that is
a different fault with its own rule, and folding it into downtime would report a switch
as down to a customer whose traffic never stopped.

One column list, `model.ReportColumns(kind)`, is read by the computation, the API, the
UI and the CSV writer, and a test fails if a row writes a metric no column declares. The
columns travel with the run rather than being looked up by the page, so a run stored
before a column existed renders with that cell empty instead of putting this year's
heading over last year's number.

Reports are **addressed, not routed**. A definition names one channel; no route is
consulted, because a report is a document sent to the people who asked for it rather than
an event matched against who should hear about it. That decision removed the need for an
`on_report` switch on every route and shrank the notification change to one column, two
constraints, a trigger and a renderer. Paging channels are refused at save time: a report
arriving on a pager at 06:00 is how a pager gets muted.

The scheduler runs due reports sequentially and never catches up a missed window.
Sequentially because reports are not urgent to the minute and polling is; and no catch-up
because computing November's report in mid-December and announcing it as though it were
on time is worse than not producing it.

## Why a paste is not a restore

`internal/devconf` reads devices and, since this slice, writes to them. The two are not
two directions of the same feature, and the push side is built around four facts that
make the obvious implementation wrong.

**A configuration CLI is additive.** Re-sending a stored running config does not remove
the lines added since; it merges with them, and the device ends in a state matching
neither side. So a restore is either *native* — the platform has a real whole-configuration
replace, as Junos does with `load override terminal`, and the result is exactly the stored
version — or *derived* from a diff between what the device holds **now** and the target,
with negations for what has to go. There is no third option, and the product publishes
which one applies per platform rather than hiding both behind one Restore button.

The two sides are compared block by block (`restore.go`), and every line is sent by way of
all the blocks it was in. The first version compared lines and named only the outermost
block. A line of one address family went to the router itself, which takes it and does
something else; a block under another name came back empty, because its contents had not
changed; and the contents of an inner block that was to go were taken out one at a time,
after the block. Within a block, what goes is sent from the inside out and before what
comes: a BGP neighbour is taken away after what is said about it in each address family. A
banner, a certificate, a script or a macro is one command.

Blocks in another order are left as they are, and not counted as a difference afterwards:
a device lists them as it likes. Between lines of one kind the order counts unless it is
known not to. A difference that is none gets looked at, while a router that starts the wrong
image after a restore that was called good does not. Images, name servers and the classes of a
policy are put in order, by taking out what is to stand after a new one and putting it back.
The entries of an access list and the servers of a group are not, because a device can depend
on them at that moment, and the read-back reports them.

Comparing blocks is not enough, because `no` and a line do not always undo that line and
nothing else. `restore_rules.go` holds the exceptions:

| Line | What `no` and the line does | What is sent |
|---|---|---|
| `access-list 10 permit …` | removes the whole of list 10 on IOS | the list once, and then all its entries |
| `vlan 10,20` → `vlan 10,20,30` | takes down two VLANs that stay | `vlan 30`: the VLANs are compared, not the lines |
| `switchport trunk allowed vlan …` | allows every VLAN until the new list comes | the new list, with its `add` lines |
| `neighbor … remote-as`, `… peer-group` | removes the neighbour, everywhere | that, and everything about the neighbour again |
| `redistribute static route-map R` | removes the route map on IOS, and redistributes everything | `no redistribute static` |
| `ip address …`, `hostname …`, `ip default-gateway …` | leaves a moment without one | the new line, which takes the place of the old |
| `ip route 0.0.0.0/0 …` | takes away the way to the collector before there is another | the new route, and then `no` and the old one |
| `username bob privilege 15 …` | removes the account; the new line alone leaves the privilege | `privilege 1` or `no … role`, and the new line; the whole account again where IOS will not change the kind of its password |
| `neighbor GROUP peer-group` | removes the neighbours in it as well | that alone, and everything about those that stay again |
| `vrf forwarding …` on an interface | takes its addresses along | that, and the addresses again |
| a VLAN name, VNI, route distinguisher or address that moves | is refused where another block still has it | the block that has it gives it up first |
| `no shutdown` on NX-OS | depends on whether the port is switched or routed | the state the target means, said outright |

What others are made with goes last, once nothing names it: a class map, a VRF, an object
group, an access list, and after them a `feature`. What comes is sent where it stands in the
target. These rules come from what is known of the platforms and are tested against
`internal/sshsim`, which behaves that way too. None has been tried on real equipment. Where
a wrong guess could do harm nothing is sent, and the read-back reports the difference.

A device tries a command in the block it is in before it tries it outside, so after a
change inside a VRF, `ip route` is a route of that VRF. The sender therefore says `exit`
before every command that is not indented, until the prompt is the one it saw on entering
configuration mode. It reads the prompt because the configuration does not say how many
times: `exit` leads out of an address family into its router, and out of an IP SLA probe
all the way, and one too many leaves configuration mode.

That makes the prompt worth being careful about. A device can print a message, and its prompt
again, while a command is being typed, and a line of a banner can look like a prompt. Where a
device repeats what is typed, only a prompt after that counts, and `exit` is never said again
before the last one is answered. If the prompt stops saying that the device is in
configuration mode, nothing more is sent. The text of a banner goes out only when the device
has asked for it, because a device that refused the first line would carry out the rest. It is
not searched for refusals, and a banner that the device would end before its text does is not
planned. One question is answered without a person, the one IOS puts after `no username`; the
driver file names it, and any other leaves the change unfinished.

FortiOS gets push and no generated restore, and the refusal is written into the driver
file with its reasoning. A line-oriented diff of a block-structured configuration
produces something that *looks* like a plan and is not one, and a plausible wrong plan is
worse than none, because somebody would approve it.

**A plan is made against a specific configuration, and the device may move.** Each task
records the comparable hash of the capture it was planned from. Applying re-reads the
device and refuses as `stale` on a mismatch: optimistic concurrency against a network
device. The hash is the stored `content_hash` — over the normalised, redacted text —
rather than the planner's own, because only that one can be compared with a later
capture.

**"Accepted" is not "applied", and the read-back must use a new connection.** Every reply
is matched against the platform's declared refusal markers, because devices report
refusals in-band and then carry on accepting. Afterwards the configuration is captured
again and compared with intent — over a *third* connection. An access list on the VTY
lines, a management-address change or an SSH transport change does not disturb a TCP
session established before the change, so reading back down the session that made it
would report success on a device nobody can reach again. Three connections per device is
not caution; it is the only arrangement that can detect the failure.

**A revert timer is confirmed last and only on evidence.** Arm, change, disconnect,
reconnect, read, compare, then confirm. Anything that goes wrong leaves the timer to
expire and the device restores itself. Which command arms it is a per-platform fact:
IOS-XE arms as it enters configuration mode, EOS and Junos arm on the way out. Getting
that distinction wrong had the product recording untouched devices as holding an
unconfirmed change.

Four smaller decisions follow from the same reasoning:

- **Risk classification is compiled into Go**, not declared in the driver YAML — the same
  reasoning as the redaction baseline. No data edit can switch off a warning that an
  interface is about to go down.
- **Refusals are absolute.** `reload`, `erase`, `format`, `boot system`, `configure
  replace` and file deletion are refused at plan time whatever the operator typed,
  because none of them can be diffed, verified by read-back, or undone by a timer.
- **A snippet's lines are looked up in the whole of their block**, not its outermost one,
  by each platform's own rules (`push.syntax` in the driver: indentation, FortiOS
  `config`/`edit`/`next`/`end`, or Junos statements). Planning and verification use the same
  lookup, and what a later line of the snippet takes back is not looked for. `exit`, `next`
  and comments are sent and never counted. Where a configuration cannot say -- FortiOS leaves
  defaults out, a password is stored hashed -- the line is reported as one that could not be
  checked, because calling it missing would have the revert timer undo a correct change.
  "Missing" is said only with evidence, which includes what the block held before the push:
  a line that is absent while another form of the same command came or went in its block
  is unchecked, not missing, since the device may have written it in its own words.
- **A plan is rendered redacted and executed raw**, sealed exactly like a configuration
  version. Executing the redacted form would push `[secret:password:a1b2c3]` into a device
  as somebody's password; rendering the raw form would publish the password. The
  redaction has to follow a negation too — every rule is anchored at the start of a line,
  so `no snmp-server community …` matches none of them, and a snippet's rollback is built
  by negating what it added. A mask is refused as input: a body that holds one is not
  sent.
- **Presence is qualified by block.** Whether a line is "already there" cannot be asked of
  a flat set: `shutdown` under `interface Vlan1` is on nearly every switch in existence,
  and reading that as "this interface is already shut" makes the product decline a real
  change and report that the device matched. Every short configuration command has this
  shape. A command outside any block is the other half of it: it is in no block, and
  filing it under its own name made a global command that had landed look missing.

Authorisation reuses the roles that exist rather than adding a third. Planning is a
writer's act, applying an administrator's, cancelling a writer's again — stopping is the
safe direction, which is why it needs no approval. `push.four_eyes` adds the one rule a
change window actually needs: the applier is not the requester.

## Compliance is a claim, and most of the ways to make it are wrong

A policy is a set of rules about what a configuration must or must not say; a sweep
applies every enabled policy to the stored configuration of every device in scope. The
matching is the easy part. What takes the work is that a compliance report is believed by
people who cannot check it, and the obvious implementation is wrong in the direction
nobody complains about: a device that was never read, a rule that can never match and a
check that broke all look like good news.

**Six verdicts, and only one of them is a pass.** A device with no stored configuration
is `unknown`, never compliant. So is one whose configuration passes but was last read from
the device more than a week ago: backups that break leave a text behind that would go on
passing for years. The startup configuration has a date of its own, because a capture
succeeds without one. One whose platform no rule speaks to is `not_applicable`.
A check that could not finish is `error`. A percentage is served only when at least nine
tenths of the scope was assessed or had nothing to assess, and is withheld, with the
reason, below that; "100% compliant" over the three devices that happened to have a
backup is the most persuasive wrong thing this product could put on a screen.
It is withheld too while a policy's rules are newer than its last complete sweep, and
devices no sweep has reached count against it: the rows a sweep leaves when it is cut
short look exactly like a small estate that was gone over completely.

**A rule that cannot fail is said to be one.** `forbidden: snmp-server community public`
passes on every device for ever, because the stored text holds a fingerprint where the
community was. So a rule is linted against the real redactor and the real shape of stored
text (nothing in a block starts in column one, no line ends in a blank) each time it is
shown, and the editor will run a draft against the estate before it is saved.

**It reads the redacted rendering, and never the sealed one.** Evaluating a policy
decrypts nothing. Known-default credentials are found by comparing fingerprints, and the
finding says that one matched without saying which. A finding is stored as line *numbers*
and turned back into text when somebody opens it: a copy of each cited line would freeze
whatever the redactor missed that day into a table built to be mailed to an auditor. The
schema has no place in a finding for a cited line; the one sentence it does hold is the
engine's own, and that no line gets into it is the engine's job and is tested.

**A credential check is a question about a secret, so choosing the question is
privileged.** "Does this device use X" is answered to whoever chose X. Any writer may ask
about the built-in defaults. Asking about anything else takes an administrator, who
approves the whole question: these words, against these devices, on these platforms. An
operator may go on editing the rest of that policy, but regrouping the words or moving
the scope is a new question. Every preview that contains such a word is recorded.

**An exception is a decision with an end date.** A waiver accepts a violation that
exists, for at most a year, with a reason. The violation stays on record underneath.
Waivers, policy edits and deletions are written in the same transaction as their audit
row, so there is no such change without its record.

**Verdicts are carried forward, and five things end that:** the policy's revision, the
configuration's hash, the engine's revision, the device's platform, and a pass growing too
old to vouch for. A quiet sweep
reads no configuration and writes no result. Announcements are level-triggered and claimed
row by row, so two collectors send one message, and a violation whose message was dropped
undelivered is owed again. One that a failed check interrupted is the same violation when
the check next runs, and is not announced twice. Compliance never pages: a paging channel is refused when a
policy is saved, and again when a message is about to be sent.

What it does not establish, all of which the interface also says where it matters:

- **It is only as complete as redaction.** A credential on a line the redactor does not
  recognise is in the stored text in clear, is shown in a cited line like any other, and
  is not found by a credential check. A hashed or encoded password is compared as the hash
  or the encoding, so a weak one behind either is not found.
- **Blocks are one level deep.** A rule can be scoped to a Junos `system` stanza, not to
  `system services`. Settings in Junos configuration groups are read where the group is
  written, whether or not it is applied.
- **Banner text and quoted values that run over several lines are not configuration.**
  What a banner says, on its first line or a later one, can be checked with a block rule
  on `^banner`. What a FortiOS quoted value says cannot be checked at all, past the line it
  opens on. Where the end of either cannot be found, its lines are read as configuration
  rather than hidden.
- **It is given a budget.** A pattern too expensive to run is refused when it is saved. A
  device that takes more than five seconds is an `error`, a policy is abandoned after three
  of those or five minutes. Tenants are swept in turn, so a costly policy in one delays the
  next.

What a device answers during a push is masked as well. `show` output puts a credential in a
sentence or a column rather than in a command, so those lines are read by their labels,
and every credential of a kind gets the same mask there: a reply is evidence of what
happened, not something to compare.

The push planner used to answer the same question by another way: a plan leaves out what
the device already has, so planning a guess said whether it was right. A line recognised by
a credential, or inside a block that is, now always counts as something to do, and is
always in the estimated rollback. The cost is that a snippet which sets a credential is
never reported as "already correct".

Tests that depend on what two transactions do to each other need a real database. Set
`VANTAGE_TEST_DATABASE_URL` to one that may be written to and `go test ./internal/devconf`
runs them; without it they are skipped, and say so.

## A wrong traffic figure looks like a right one

A flow collector that is wrong shows figures that go up during the day and down at night.
Nothing in them says that they are a tenth of the truth, or three times it. `internal/flow`
is mostly about the ways in which that happens.

**The device's word is taken for what it forwarded, and for little else.** Who is speaking
is decided by the source address of the datagram, because that is the one thing in it that
was observed. An sFlow agent also states an address, which is shown and not used. When a
flow happened is worked out as an age, from the exporter's clock and its own export time,
and placed by the clock of the server. So a router that believes it is 2023 reports today's
traffic under today, and its clock being wrong is a note on the page.

**A sampling rate that is missing is an error and not a one.** A device that samples one in
a thousand says so in an options record, minutes after the data or never. Data that names a
sampler nobody has described waits for it. If it does not come, the figures are stored as
they are and the exporter is marked, because the alternative is a link that seems nearly
idle. Where the rate is stated once for the whole device and no record refers to it,
nothing in the data shows that something is missing. What was stored before the rate came
is then counted, and the exporter is marked with that. For devices that never mention sampling at all, there is the comparison with the
interface's own counter. Those two figures come from different parts of the router, and a
factor of a thousand between them is hard to miss.

**A flow happened over a time, not at a moment.** A half-hour download is reported in one
record at its end. Put into the minute of its arrival it is a spike of thirty times what
the link can carry, in a minute in which nothing happened. Bytes are therefore spread over
the minutes the flow lasted, exactly, so that they still add up to what was reported.

**What is too small to keep is added up, not dropped.** A port scan is a hundred thousand
conversations of one packet each. Rows are limited per device, the largest get their own,
and the rest is added up by interface, protocol and application, where the application is
one with a name. Which are the largest is decided when the room is used up and not by who
came first: the smaller half is added up, and what comes next is kept apart again.
Otherwise a scan would hide the transfer that starts after it. Totals are therefore complete
whatever the limits are, and the share without a name is a figure on the page. A filter for
an address cannot be held against that share, so the answer has it separately, as the most
that could be missing from it.

**Nothing is counted as lost that was not, and nothing is lost without being counted.** The
number in NetFlow v9 counts datagrams by the standard and flows in some programs; it is
only believed of a sender in which it goes up by one. Which datagrams are numbered together
cannot be seen in any of them: a device may send from several ports with one sequence, a
program each datagram from another port, and two programs behind one address have a sequence
each. The collector follows both, all ports together and each by itself, and believes the
one that has predicted the numbers better. A datagram that arrives late only takes back loss
that was counted for it, so copies and restarts hide nothing. A batch that
the database refuses for good is counted for the devices it came from. While the database
cannot be reached at all, the collector goes on trying for as long as it runs. A batch has a
random number that is stored with it, because a connection can break between a commit and
its answer, and trying again would then store everything twice.

### Counting once

The same conversation is reported by every device it crosses, and twice by a device that
watches both the way in and the way out. The usual answer is a setting: tell the product
which interfaces to believe. Here every report is stored, and the choice is made when
reading.

*Within a device* the choice is between its two sides, made for each pair of interfaces
and hour by which side saw more. It is not made for each conversation, and that matters:
with sampling, the two sides catch different packets, and of a short conversation often one
side catches one and the other none. Choosing for each conversation the side that saw it
would count nearly every short conversation at both.

*Across the estate* one device is taken for each conversation and hour: the one that looks
at the most of its packets, and among equals the one that saw most of it. A device that
samples is preferred to one that looks at everything only if it caught at least thirty
packets of the conversation and has more than twice the bytes: then the other one saw only
a part of it, or samples as well and does not say so. How a device sampled is stored with
the traffic of each hour, so that whatever is changed about an exporter later leaves the
totals of the past alone. Here the choice can only be made for each conversation, since that is what the devices have in common, so
the weakness just described is real: with several devices that sample, a total over all of
them can be too high. The answer carries a note that says so.

*What was added up without addresses* cannot be compared between devices at all. Of two
routers on one path it would count twice, of two sites it must. Each device's part is
counted in the share that the same device won of the conversations that can be compared, in
that hour and for that protocol. Two sites have nothing in common and win all of theirs;
two routers on one path win half each. A protocol of which every conversation is small,
such as ICMP, has none to compare; its part is counted in the share the device won of
everything. It is an estimate, and the only one in these totals.

For the same reason *which interface traffic came in by* is only answered for one device.
Counted once, a conversation is at one of the devices it crossed, and the interfaces of the
others would look idle.

The hourly table is without ports, so it could not make the second choice. It carries the
result instead: each row has what was observed, what counts for the device and what counts
for the estate.

### An hour is not finished when it is over

Traffic is reported when a flow ends and counted in the minutes it took place in, so an
hour can still change after it has been added up. Each write raises a number for the hours
it touched, in the same transaction, and each sum notes the number it was made from. Where
the two differ, the hour is read from the minutes and is due to be added up again. Nothing
has to guess how late data can be, and no answer mixes an old sum with new minutes. The
adding up does not depend on collection being on, and is done once more for the hours whose
minutes are about to be dropped: an hour without its minutes is never added up again.

### Held against the counters

The comparison with an interface's own counters is made over the same ten minutes on both
sides, and only those in which there are both. Otherwise a device that began to export an
hour ago would seem to explain a sixth of its traffic, and the obvious remedy, a sampling
rate set by hand, would make every later figure wrong.

### What is not believed about the network

The port is open and unauthenticated, and UDP source addresses can be forged. Anybody who
can reach it and knows a device's address can invent traffic for it; that is a property of
these protocols, and the port belongs in a management network. What the collector does
ensure is that it stays bounded: datagrams for each sender, templates, waiting data,
conversations and rows all have limits, for each device and for all of them together, so
has the work that records of long flows can cause, and
only addresses in the inventory get anything stored. A counter with a value that no link
could have reached stops at a limit instead of running over, so that one broken device does
not stop everybody's figures from being stored.

What an exporter has said about its records is stored with it, since it says so only every
few minutes. A server that is started again reads the next datagram and does not wait.

The simulator (`internal/flowsim`) was written from the published formats by somebody who
had not seen the collector, and its output was read by two independent decoders. That
protects against a misreading shared by both ends. It does not replace a real router, whose
mistakes nobody would think of simulating.

## Path trace without probes

`internal/pathtrace` walks the routing tables already collected, so it answers for
traffic that does not exist yet and for destinations that drop traceroute. It reports
the age of every route it used and names the hop where forwarding breaks. A confident
answer from a stale table is worse than an honest one, so staleness is on screen.

## What is deliberately not here

gNMI streaming, cloud flow logs, and putting a compliance violation right automatically. A
policy reports and says how to fix it; the change itself goes through a push, which
somebody reads and approves. Flow data does not raise alerts yet, and is not used by path
trace or by the capacity report.

SAML and SCIM are not here either, nor is replication of the database, which PostgreSQL and
the tools around it do better than a monitoring product would.

Eight things that were on that list have since been built and have moved into the sections
above: syslog and SNMP trap ingestion, an event rule that can raise, group and clear an
alert, configuration backup with diff and search, notification channels, reporting over
a period, configuration push and restore, compliance policy, and flow analytics. Notification stayed separate from the
alerting engine on purpose — deciding that something matters and deciding where to send
it are different decisions, and a product that conflates them ends up with a notifier
that cannot be reasoned about. The seam is visible in the code: `internal/alerting`
declares a one-method `Notifier` interface and never imports `internal/notify`.

Configuration push was on this list for most of the project's life, and the entry said
reading a device and writing one are not two directions of the same feature: a read that
goes wrong costs a failed backup, and a write that goes wrong costs the network. That
turned out to be exactly right, and it is why the subsystem has its own model of
planning, approval, verification and rollback rather than a flag on the backup code. The
reasoning is in *Why a paste is not a restore* above.

What it still will not do is write a configuration it cannot reason about. FortiOS gets
no generated restore; `reload`, `erase` and `format` are refused on every platform; and
with `push.enabled` off — the default — a change can be planned and read but not sent.
Those are not gaps waiting to be filled in a later version. They are the shape of the
feature.
