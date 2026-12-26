# Gaps, Positioning & Build Strategy

**Compiled:** 2026-12-25
**Input:** [01-COMPETITIVE-LANDSCAPE.md](01-COMPETITIVE-LANDSCAPE.md) · [02-FEATURE-CATALOG.md](02-FEATURE-CATALOG.md)

---

## 1. The ten exploitable gaps

Ranked by *(buyer pain × incumbent weakness × our ability to deliver)*.

### Gap 1 — Monitoring and the digital twin are separate products
**The gap.** NetBrain, Forward and IP Fabric all build a model of the network and all three
assume a *different* product is watching it. SolarWinds, Zabbix and PRTG all watch the network
and none of them understands it. So the alert arrives in tool A, the engineer opens tool B to
find the path, tool C to see what config changed, and tool D to fix it.
**The product.** One platform where **an alert instantly resolves to a path, a topology, a
recent-change list and a diagnostic runbook result** — because the twin and the time-series
engine share one inventory. Nobody has shipped this.
**Why it wins:** it collapses 4 tools into 1 and attacks MTTR, which is the only metric network
leadership is measured on.

### Gap 2 — Licensing that punishes visibility
**The gap.** Per-sensor (PRTG), per-element-tier (SolarWinds), per-billable-device (Auvik),
per-hybrid-unit (LogicMonitor), per-flow-volume (Kentik), per-host-GB (Dynatrace). Every model
makes the customer *monitor less* to control cost. Engineers routinely leave interfaces
unmonitored for budget reasons — and then get caught by an outage on an unmonitored link.
**The product.** Price on **sites, or named admin users, or a flat capacity band with
unlimited interfaces** — and publish it. Combine with a telemetry pipeline (2.23) that lets the
customer control *data* cost independently of *licence* cost.
**Why it wins:** it is the one thing every buyer complains about and no incumbent can match
without destroying their own revenue model. This is classic disruption economics.

### Gap 3 — Alert noise is structurally unsolved
**The gap.** 60–80% of NOC alerts are noise; teams get 2,000+/week and ~3% matter.
`[vendor-sourced]` Causes are known and fixable: static thresholds, per-device alerting with no
dependency graph, duplicates across tools, no grouping.
**The product.** Make **topology-aware suppression + event correlation the default, not a
configuration exercise**, and add the thing nobody ships: an **alert-quality feedback loop**
(5.12) that tracks which alerts were ever actioned and automatically proposes retuning or
retiring the ones that never are. Ship an "alert noise score" dashboard that proves the
reduction.
**Why it wins:** it is measurable in a POC within two weeks and it is what actually makes
engineers love a tool.

### Gap 4 — Deployment and operational burden
**The gap.** NetBrain deployments take longer than expected; SolarWinds needs Windows + SQL
Server + tuning + extra polling engines; Zabbix needs proxy design and DB tuning; the carrier
tier takes 6–18 months. The entire market's second-worst complaint after price.
**The product.** **Container-native, Linux-only, Helm-installable, single-binary collector,
rolling upgrades with pre-flight checks, and self-monitoring of the collection pipeline**
(9.3, 9.11, 9.12). Target: *useful topology and alerts inside one hour* from a cold start.
**Why it wins:** time-to-value is the POC-winning metric, and it is a pure engineering choice —
incumbents cannot retrofit it onto a 20-year-old Windows/SQL codebase.

### Gap 5 — Nobody serves on-prem/air-gapped properly any more
**The gap.** Mist is cloud-only. Auvik, Domotz, Kentik, ThousandEyes, Datadog are SaaS-only.
The remaining on-prem options (SolarWinds, OpManager, DX NetOps, NNMi) are architecturally dated.
Defence, government, utilities, healthcare, finance, OT/ICS and industrial networks are
*structurally underserved* and have budget and compliance-driven urgency.
**The product.** **Identical product, customer's choice of deployment** (9.4) — SaaS, private
cloud, on-prem, fully air-gapped with offline licence and offline device-driver update bundles.
**Why it wins:** it is a whole segment the fashionable competitors have abandoned, and it is
also the segment most hostile to per-flow SaaS billing.

### Gap 6 — The monitoring platform is an unguarded crown jewel
**The gap.** The NMS holds SSH/SNMPv3/API credentials to every device in the estate. SUNBURST
demonstrated the consequences. Buyer security guides now explicitly score credential handling,
audit logging and SSO/MFA with break-glass. Most products still store credentials
unimpressively and audit thinly.
**The product.** **Security as a headline feature, not a checkbox**: KMS/HSM-backed vault,
native HashiCorp Vault/CyberArk integration, credentials never displayable, per-use credential
audit, tamper-evident SIEM-exportable audit log, signed collector binaries, least-privilege
read-only mode, and a published threat model (9.8, 9.9, 1.18).
**Why it wins:** it neutralises the incumbent-trust objection *and* turns it against SolarWinds
specifically. In regulated accounts it is a gate, not a preference.

### Gap 7 — Multivendor controller aggregation
**The gap.** Catalyst Center is Cisco-only. Mist is Juniper-only. Meraki, Aruba Central,
CloudVision, ExtremeCloud IQ, Panorama, FortiManager — each is an island with rich data and no
neighbours. A typical enterprise runs four to six of them. Vendor-native platforms will never
fix this; it is against their interest.
**The product.** Treat controllers as **first-class telemetry sources, not competitors**
(1.6, 2.17) — ingest their APIs, normalise their health/assurance/client data into one model,
and present one cross-vendor answer.
**Why it wins:** it is a problem that *grows* with every vendor acquisition and refresh cycle,
and it positions us as complementary (easier sale) rather than rip-and-replace.

### Gap 8 — Push telemetry is bolted on, not designed in
**The gap.** SNMP polling at 30–60s (commonly 5 min) structurally cannot see link flaps or
microbursts. gNMI/OpenConfig with ON_CHANGE subscriptions solves this and is supported by
modern Cisco/Juniper/Arista/Nokia gear. Every incumbent treats it as one more feed into a
polling-shaped database.
**The product.** An **event-time, push-first ingestion core** that treats SNMP polling as the
legacy adapter rather than the primary path — while still supporting SNMP fully, because the
installed base demands coexistence for 10+ years.
**Why it wins:** it is a genuine architectural advantage that cannot be retrofitted, and it
makes sub-second fault detection demonstrable in a POC.

### Gap 9 — Telemetry cost control is now its own market
**The gap.** Gartner launched an inaugural **2026 MQ for Observability Pipelines**; the 2026
Observability MQ names telemetry cost management as a core theme. Buyers are actively hunting
for ways to cut ingest bills. `[vendor-sourced]`
**The product.** Build the **pipeline in the product** (2.23) — filter, aggregate, sample,
route and drop telemetry before it hits storage, with a visible cost-per-signal view. Also
*export* to the customer's existing Splunk/Datadog/Grafana so we reduce their bill instead of
adding to it.
**Why it wins:** it turns our product from a cost line into a cost *saving*, which is the
easiest possible budget conversation.

### Gap 10 — AI that acts, honestly
**The gap.** The agentic-NOC field (Cisco AgenticOps, Nokia NSP, ServiceNow, Ericsson, plus a
startup wave) is making 25–40% cost-reduction and 60% workload-reduction claims with **zero
independent verification**, while industry guidance says unattended closed-loop remediation is
2–3 years from production trust. Buyers are simultaneously excited and sceptical.
**The product.** **Graduated autonomy with receipts** (8.4, 8.11, 8.12): tier 0 observe →
tier 1 diagnose-and-propose → tier 2 execute-with-approval → tier 3 auto-execute within a
declared blast radius, per playbook, per device group. Every AI conclusion cites the evidence
that produced it. Plus an **MCP/agent-callable tool interface** so the customer's own AI agents
can safely drive the platform — nobody offers this yet.
**Why it wins:** honesty differentiates in a market full of unverifiable claims, and the
graduated model is what actually gets through a change-advisory board.

---

## 2. Positioning

> **A single platform that watches the network, understands it, and fixes it — on your
> infrastructure, at a price you can predict.**

Against each incumbent class:

| Against | The line |
|---|---|
| **NetBrain / Forward / IP Fabric** | "You already bought a tool that understands the network. You still need one that watches it. We are both." |
| **SolarWinds** | "Same coverage, no Windows, no SQL Server, no element tiers, no module tax, no 2020." |
| **PRTG** | "Your switch costs you 40 sensors. It costs us nothing." |
| **Zabbix / LibreNMS** | "Everything your stack does, as one product, with multi-tenancy, support, and no bus factor of one." |
| **Auvik / Domotz** | "Enterprise depth, MSP economics, and you can run it yourself." |
| **Datadog / Dynatrace** | "We're the network layer you can actually afford to turn on, and we export to you." |
| **Kentik / ThousandEyes** | "Flow and internet visibility inside the same tool that manages the devices." |
| **Catalyst Center / Mist** | "Keep them. We make all five of your consoles agree." |
| **DX NetOps / NNMi / Spectrum** | "Carrier scale without the carrier contract, and an interface built this decade." |

**Beachhead recommendation:** the **mid-to-large multivendor enterprise (1,000–20,000 devices)
running SolarWinds or a Zabbix/LibreNMS stack, with at least two vendor controllers and an
on-prem or hybrid constraint.** They have the pain, the budget, and no good option today.
Secondary: MSPs priced out of Auvik. Tertiary: regulated/air-gapped.

---

## 3. Recommended architecture

```
                     ┌──────────────────── CONTROL / UX ────────────────────┐
                     │  Web UI · Dashboards · Maps · API (REST+GraphQL)      │
                     │  MCP agent interface · ChatOps · Reporting            │
                     └───────────────────────┬───────────────────────────────┘
                                             │
  ┌──────────────────────────────── SERVICES ──────────────────────────────────┐
  │  Inventory & SoT │ Twin/Path Engine │ Alerting & Correlation │ Runbooks     │
  │  Config & Compliance │ Flow Analytics │ Reporting │ Tenancy/RBAC │ Vault    │
  └──────────────────────────────────┬─────────────────────────────────────────┘
                                     │
  ┌────────────────────────────── DATA PLANE ──────────────────────────────────┐
  │  TSDB (metrics)  │  Event/Incident store │ Log store │ Flow store          │
  │  Graph store (topology/twin)  │  Config/Git store  │  Object archive       │
  └──────────────────────────────────┬─────────────────────────────────────────┘
                                     │  (streaming bus: Kafka/NATS)
  ┌───────────────────── TELEMETRY PIPELINE (filter/route/drop) ───────────────┐
  └──────────────────────────────────┬─────────────────────────────────────────┘
                                     │
  ┌──────────────────────────── COLLECTORS (distributed) ──────────────────────┐
  │ gNMI/gRPC │ SNMP+traps │ CLI/SSH parsers │ NETCONF │ Syslog │ Flow │ ICMP   │
  │ Cloud APIs │ Controller APIs │ Synthetic probes │ OTLP/Prometheus ingest    │
  └────────────────────────────────────────────────────────────────────────────┘
```

**Non-negotiable architectural decisions:**
1. **One inventory service.** Every other subsystem is a consumer of it. This is the thesis —
   do not let any module keep its own device list.
2. **Push-first, event-time ingestion.** SNMP is an adapter into the same bus, not a parallel path.
3. **Graph store for topology/twin as a peer of the TSDB**, not a view computed on top of it.
4. **Single-binary, stateless, store-and-forward collector.** Deployable as container, VM,
   or small appliance; survives WAN loss; signed; auto-upgrading.
5. **Everything the UI does, the API does.** The UI is the first API client.
6. **Device support is data, not code** — declarative driver/parser definitions loadable at
   runtime, so customers and the community extend coverage without a release. This is how
   LibreNMS got ~1000 OS definitions and how NetBox got its ecosystem.
7. **Deployment-topology agnostic from day one.** Retrofitting air-gap support later is
   extremely expensive; designing for it costs little up front.

---

## 4. Phasing

| Phase | Duration (est.) | Scope | Proves |
|---|---|---|---|
| **P1 — Credible NMS** | 0–6 mo | Inventory, SNMP+ICMP+syslog+traps, TSDB, discovery w/ CDP-LLDP, L2/L3 topology, dashboards, dependency-aware alerting, notifications, RBAC/SSO, credential vault, container deploy | We can replace LibreNMS/PRTG in a POC |
| **P2 — Differentiated** | 6–12 mo | CLI parser framework, config backup + diff + compliance, path calculation, dynamic incident maps, alert correlation + noise scoring, runbook engine v1, multi-tenancy, HA | We beat SolarWinds on a feature-for-feature POC |
| **P3 — Twin & flow** | 12–20 mo | Full digital twin + snapshot diff, network query engine, what-if simulation, flow analytics (NetFlow/sFlow/IPFIX), gNMI streaming, controller API ingestion, telemetry pipeline | We replace NetBrain *and* the NMS |
| **P4 — Autonomy** | 20–30 mo | Graduated auto-remediation, anomaly detection + forecasting, NL query, AI incident summarisation, MCP agent interface, change-impact analysis, migration importers | We define the category |

**Sequencing rule:** ship *depth* in one vertical slice before *breadth*. A tool that perfectly
monitors Cisco IOS-XE + NX-OS + Arista EOS + Juniper Junos + Fortinet beats one that poorly
monitors 400 platforms, because the POC happens on the buyer's core, not their long tail.

---

## 5. Risks to go in with open eyes

1. **Device driver coverage is the real moat and it is brutal.** LibreNMS has ~1000 OS
   definitions built over a decade by a community. NetBrain's driver library is its actual
   product. Mitigation: declarative drivers + community contribution + aggressive use of
   existing open standards (OpenConfig, TextFSM/ntc-templates, Genie parsers).
2. **This is a trust purchase with a long sales cycle.** Nobody gives a new vendor privileged
   credentials to their whole estate casually. Mitigation: read-only mode, open security
   posture, published threat model, strong free/community tier to build credibility.
3. **Scope is enormous.** The feature catalog is the union of ~10 mature products. Disciplined
   phasing is survival, not preference.
4. **Incumbent price response.** SolarWinds and ManageEngine can discount hard on any specific
   deal. Our pricing advantage must be *structural* (a different unit of account), not a
   discount — otherwise it is matchable.
5. **The AI narrative is noisy and buyers are sceptical.** Over-claiming puts us in the same
   bucket as the unverified 60%-workload-reduction vendors. Under-promise, then demonstrate.
6. **Data volume economics.** At 100k devices with 1s granularity the storage bill can exceed
   the licence revenue. The telemetry pipeline and rollup policy are commercial infrastructure,
   not features.

---

## 6. Immediate next steps

1. **Pick the beachhead and validate it** — 10–15 structured interviews with network leads in
   the target profile. Specifically test: what they pay today in total across all tools, how
   many consoles an incident touches, and whether on-prem is a hard constraint.
2. **Lock the pricing unit of account** before architecture — it dictates the tenancy and
   metering model and is painful to change later.
3. **Build the vertical slice POC**: discover → topology → poll → alert with dependency
   suppression → path trace, on five platforms (IOS-XE, NX-OS, EOS, Junos, FortiOS).
4. **Instrument the demerit list as the test plan** — every item in §H of the landscape doc is
   a competitor weakness we should be able to demo against.
5. **Get real quotes** from SolarWinds, Auvik, LogicMonitor, Kentik and NetBrain for a
   reference 5,000-device estate. Every public price in this research is unreliable and the
   pricing wedge is our primary strategy — it must be built on real numbers.
