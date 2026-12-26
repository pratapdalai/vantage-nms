# Vantage

A network monitoring system built around one claim: **the industry's unsolved problem
is not collection, it is correlation.** Every incumbent can poll a switch. None of
them can reliably tell an operator that four hundred alerts are one fault.

The name is the thesis. A vantage point is where you watch from, and this system
reasons about its own: a dead collector reports itself as one incident rather than an
estate-wide outage, and a device behind a failed upstream is recorded `unreachable`,
never `down`, because what was lost was the view and not the device.

## Status

**Phase 1 vertical slice — complete and building.**
Discovery → topology → polling → alerting with dependency suppression → path trace,
across IOS-XE, NX-OS, classic IOS, EOS, Junos and FortiOS.

| | |
|---|---|
| Backend | Go, ~17,100 lines across 56 files |
| Schema | PostgreSQL, 10 migrations |
| Device support | 7 declarative YAML drivers |
| Frontend | React + TypeScript, 15 pages |
| Tests | 20 test files; `go test ./...` passes; `go vet ./...` and `gofmt -l .` clean |
| Verification | 393 checks across six harnesses — 38 API, 85 rule editor, 64 audit trail, 77 accounts, 72 correlation and suppression, 57 against live SNMP agents |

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
export VANTAGE_BOOTSTRAP_PASSWORD="choose-something"
./bin/vantaged
```

Then open <http://localhost:8080>. Full instructions: [docs/01-RUNNING.md](docs/01-RUNNING.md).

Container deployment: [`deploy/docker-compose.yml`](deploy/docker-compose.yml).

## Verification

Six harnesses, all against a real database — none of them mocks anything, and the
third does not mock the devices either:

```bash
export VANTAGE_DATABASE_URL="postgres://vantage:...@localhost:5432/vantage?sslmode=disable"

scripts/verify-e2e.sh          # 38 checks: schema, auth, every endpoint, the UI bundle
PSQL=psql scripts/verify-suppression.sh   # 72 checks: the suppression claims themselves
PSQL=psql scripts/verify-devices.sh       # 57 checks: the pipeline against live SNMP agents
PSQL=psql scripts/verify-audit.sh         # 64 checks: the trail, and who may read it
PSQL=psql scripts/verify-accounts.sh      # 77 checks: accounts, roles and session invalidation
PSQL=psql scripts/verify-rules.sh         # 85 checks: the rule editor, and what it refuses
```

Point them at a scratch database, not a live one: each takes the inventory exclusively
and truncates it, so that counts and the tenant-wide API aggregates mean what they say.
They restore any alert rule they change. The server bootstraps an administrator only
into an empty `users` table, so after the first run pass the account it made:
`ADMIN_EMAIL=... ADMIN_PASSWORD=... scripts/verify-suppression.sh`.

`verify-e2e.sh` proves the plumbing: migrations apply, unauthenticated and
wrong-password requests are refused, all sixteen read endpoints answer, a stored SNMP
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

That harness also pins a defect it found. The API used to serialise a rule's hold-down
as Go nanoseconds under `for_duration` while reading `for_duration_sec` on the way back
in, so the UI — which reads a rule, changes one field and writes the whole thing back —
stored every rule with no hold-down and no clear delay at all. Pressing *Disable* and
then *Enable* on a shipped rule was enough to turn it into the flap generator this
product promises it never ships. The read shape and the write shape are now one shape,
in seconds, and a Go test fails if a field is ever writable without being readable back
under the same name.

That harness is where most of the real bugs were found, because they were the kind that
only appear end to end and over time: role inference that rooted the dependency tree on
an access switch and left the core a leaf, OSPF routes reported as BGP from the wrong
MIB enumeration, a GETBULK fallback that never fired because a refusal reads as an
empty success, and interface addresses erased by the next poll after discovery stored
them. See [docs/02-ARCHITECTURE.md](docs/02-ARCHITECTURE.md) for why the simulator is
in the repository and where it is weaker than hardware.

## Documentation

| Document | What it covers |
|---|---|
| [docs/01-RUNNING.md](docs/01-RUNNING.md) | Install, configure, first five minutes, scaling out |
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
internal/alerting/     the state machine and dependency suppression
internal/pathtrace/    forwarding path from collected routing state
internal/vault/        envelope encryption for device credentials
internal/auth/         Argon2id passwords, pinned-algorithm JWT sessions
internal/api/          the HTTP surface — the UI's only interface
web/                   React UI, embedded into the binary at build time
deploy/                Dockerfile, compose, example configuration
```

## Next

1. Re-quote competitor pricing before committing to the pricing wedge.
2. Phase 2: trap and syslog ingestion, configuration backup and diff, notification
   channels, reporting.

Done since the first draft of this list: SNMP collection, driver identification and
neighbour discovery are now proven against live agents rather than by unit test alone
(`verify-devices.sh`, 57 checks), and the module path is settled at
`github.com/pratapdalai/vantage-nms`.

## Licence

Proprietary — copyright (c) 2026, all rights reserved. See [LICENSE](LICENSE).

This repository is source-visible, not open source: reading it grants no right to use
it. Third-party Go modules and npm packages keep their own licences and are not
covered by that notice.
