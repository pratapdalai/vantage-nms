# Master Feature Catalog — Everything the Market Delivers

**Compiled:** 2026-12-25
**Purpose:** The union of every capability shipped by NetBrain, Forward Networks, IP Fabric,
SolarWinds, OpManager, PRTG, Zabbix, LibreNMS, Auvik, LogicMonitor, Datadog, Dynatrace, Kentik,
ThousandEyes, Catalyst Center, Mist, NetBox/Nautobot and the rest. This is the superset to
scope against — not a to-do list. Priority column is our build recommendation.

**Priority key:** `P0` = table stakes, cannot sell without it · `P1` = competitive necessity ·
`P2` = differentiator · `P3` = later / vertical-specific

---

## 1. Discovery & Inventory

| # | Capability | Who does it well | Priority |
|---|---|---|---|
| 1.1 | Seed-based IP range / CIDR discovery | All | P0 |
| 1.2 | Protocol-assisted neighbour crawl (CDP, LLDP, FDP) | LibreNMS, Auvik, NetBrain | P0 |
| 1.3 | Routing-table-assisted discovery (walk OSPF/BGP/EIGRP neighbours, route tables) | NetBrain, IP Fabric | P1 |
| 1.4 | ARP/MAC-table sweep for end-host discovery | SolarWinds UDT, Auvik | P1 |
| 1.5 | Cloud API discovery (AWS/Azure/GCP VPCs, TGW, NSG, route tables, ExpressRoute/DX) | Forward, IP Fabric, Kentik | P1 |
| 1.6 | Controller/API discovery (Meraki, Catalyst Center, Mist, Aruba Central, CloudVision, Fortinet, Panorama, Viptela/SD-WAN, NSX, ACI) | Partial everywhere | **P2 — major differentiator** |
| 1.7 | Container/K8s network discovery (CNI, services, ingress, service mesh) | Datadog, Dynatrace | P2 |
| 1.8 | Virtualisation discovery (vCenter, Hyper-V, Nutanix, Proxmox) | LogicMonitor, OpManager | P1 |
| 1.9 | Device identification & model normalisation (vendor/model/OS/serial/PSU/fan/module) | LibreNMS (~1000 OS defs), SolarWinds | P0 |
| 1.10 | Hardware lifecycle data (EoS/EoL/EoVSS enrichment, warranty, contract) | SolarWinds, Auvik, IP Fabric | P1 |
| 1.11 | Scheduled rediscovery + change detection on inventory | All commercial | P0 |
| 1.12 | Unified governed inventory as the *single* record every subsystem reads | **Nobody** | **P2 — core thesis** |
| 1.13 | Source-of-truth sync (NetBox/Nautobot/ServiceNow CMDB, bidirectional) | Nautobot, Itential | P1 |
| 1.14 | Drift detection: discovered reality vs intended source of truth | IP Fabric (partially) | **P2** |
| 1.15 | IPAM — subnet/IP allocation, conflict and reclaim detection | NetBox, SolarWinds IPAM, OpUtils | P1 |
| 1.16 | DCIM — rack, elevation, power, cabling, patch panel | NetBox | P3 |
| 1.17 | Agentless-first collection (no device-side install) | Auvik, LogicMonitor, IP Fabric | P0 |
| 1.18 | Credential-less / low-privilege read-only discovery mode | IP Fabric | P2 |

## 2. Collection & Telemetry Ingestion

| # | Capability | Notes | Priority |
|---|---|---|---|
| 2.1 | SNMP v1/v2c/v3 polling (GET/GETNEXT/GETBULK), MIB compiler, custom OID | Non-negotiable for the installed base | P0 |
| 2.2 | SNMP trap receiver with MIB-driven varbind decoding and trap-to-event mapping | P0 |
| 2.3 | ICMP ping / availability / RTT / jitter / loss | P0 |
| 2.4 | TCP/UDP port and service checks, HTTP(S) synthetic, certificate expiry | P0 |
| 2.5 | SSH/Telnet CLI collection with per-platform command parsers (TextFSM/TTP/Genie) | The hard, defensible engineering work | P0 |
| 2.6 | NETCONF + YANG, RESTCONF | P1 |
| 2.7 | **gNMI/gRPC streaming telemetry with ON_CHANGE + SAMPLE subscriptions, dial-in and dial-out, OpenConfig models, mandatory TLS** | Catches link flaps and microbursts SNMP misses; almost no commercial NMS is *architected* on it | **P2 — architectural differentiator** |
| 2.8 | Syslog ingestion, parsing, severity mapping, correlation to device/interface | P0 |
| 2.9 | Flow: NetFlow v5/v9, IPFIX, sFlow, jFlow, NetStream, AppFlow; template handling; sampling-rate correction | P1 |
| 2.10 | Cloud flow logs (VPC Flow Logs, NSG Flow Logs, GCP VPC) | P1 |
| 2.11 | BGP session peering (receive full/partial tables), RIB analysis, route-leak and hijack detection | Kentik's moat | P2 |
| 2.12 | Packet capture: on-demand, rolling, remote-triggered, ERSPAN/RSPAN/TAP ingest | NetScout territory | P3 |
| 2.13 | WMI / PowerShell / SSH host checks, optional lightweight host agent | P1 |
| 2.14 | OpenTelemetry (OTLP) ingest and export — metrics, logs, traces | Where the market is going | P1 |
| 2.15 | Prometheus scrape + remote-write compatibility | Cheap win, big credibility | P1 |
| 2.16 | Webhook/REST/GraphQL generic pollers + scriptable custom collectors (Python/Lua/JS) | P1 |
| 2.17 | Vendor controller API ingestion (see 1.6) as a first-class telemetry source | **P2** |
| 2.18 | IPMI/Redfish/out-of-band hardware health | P3 |
| 2.19 | Wireless: AP/client/RF/channel/noise/retry/airtime, per-SSID, per-band | Mist, Aruba, Meraki | P1 |
| 2.20 | IP SLA / TWAMP / Y.1731 / RFC2544 synthetic probe orchestration from network devices | SolarWinds VNQM, Obkio | P1 |
| 2.21 | Distributed collector/proxy architecture with store-and-forward across WAN outage | Zabbix proxy, LogicMonitor collector | P0 |
| 2.22 | Adaptive polling (poll faster when unhealthy, slower when stable) | **Rare** | P2 |
| 2.23 | Telemetry pipeline: filter/aggregate/route/drop before storage (cost control) | Now its own Gartner MQ category | **P2** |

## 3. Metrics, Storage & Analytics

| # | Capability | Priority |
|---|---|---|
| 3.1 | Purpose-built time-series store with per-metric retention and rollup/downsampling policies | P0 |
| 3.2 | Sub-minute and 1-second granularity for critical interfaces | P1 |
| 3.3 | High-cardinality tag/label model (device, interface, site, tenant, role, customer, service) | P0 |
| 3.4 | Query language + ad-hoc exploration (PromQL-like or SQL-like) | P1 |
| 3.5 | Long-term archive to cheap object storage with transparent query-through | P1 |
| 3.6 | Cross-metric correlation on one timeline (the PerfStack pattern) | P1 |
| 3.7 | Dynamic/seasonal baselining — hour-of-day, day-of-week aware | P1 |
| 3.8 | Anomaly detection (statistical first, ML second) with explainability | P2 |
| 3.9 | Capacity forecasting — interface saturation, when-will-it-fill projections | P1 |
| 3.10 | Top-N / bottom-N, percentile (95th billing), and SLA calculation engines | P0 |
| 3.11 | Event/metric/log/flow/config in one correlatable data model and one timeline | **P2 — nobody does this properly** |

## 4. Topology, Mapping & Digital Twin

| # | Capability | Priority |
|---|---|---|
| 4.1 | Auto-generated L2 topology (CDP/LLDP/STP/MAC) | P0 |
| 4.2 | Auto-generated L3 topology (routing adjacency, subnets, VRFs) | P0 |
| 4.3 | Overlay topology (VXLAN/EVPN, MPLS L2/L3VPN, GRE/IPSec, SD-WAN fabrics) | P1 |
| 4.4 | Hybrid topology — on-prem + cloud + internet on one map | P1 |
| 4.5 | Dynamic, contextual maps generated per-incident rather than hand-drawn | NetBrain's crown jewel | **P1** |
| 4.6 | Live metric/health overlay on the map (link utilisation, errors, state) | P0 |
| 4.7 | **Hop-by-hop path calculation from parsed config + routing/FIB state** (works without sending traffic) | **P1** |
| 4.8 | Full path enumeration — *all* possible paths including ECMP, not one sample | Forward Networks | P2 |
| 4.9 | Policy/ACL/NAT/firewall-rule-aware path simulation | Forward | P2 |
| 4.10 | What-if change simulation against the twin before production | Forward | **P2** |
| 4.11 | Snapshot versioning + point-in-time diff ("what changed since Tuesday") | Forward, IP Fabric | P1 |
| 4.12 | Network-wide query engine over parsed config and state (the NQE pattern) | Forward | **P2 — high value, underrated** |
| 4.13 | Segmentation / isolation / reachability proof for audit (PCI, zero-trust) | Forward | P2 |
| 4.14 | Service and application dependency mapping (app → path → devices) | Dynatrace Smartscape, IP Fabric | P2 |
| 4.15 | Rack/floorplan/wireless heatmap views | SolarWinds, Ekahau | P3 |
| 4.16 | Map export: Visio, SVG, PNG, PDF, embeddable | NetBrain | P1 |

## 5. Fault, Events & Alerting

| # | Capability | Priority |
|---|---|---|
| 5.1 | Threshold alerting — static, multi-condition, hysteresis, sustained-for-N | P0 |
| 5.2 | Baseline/anomaly-driven alerting | P1 |
| 5.3 | **Topology-aware dependency suppression** — one upstream failure = one alert, not 400 | P0 |
| 5.4 | Event deduplication, grouping and correlation into a single incident | P0 |
| 5.5 | Root-cause inference with an auditable explanation of *why* | Spectrum, Davis, Marvis | **P1** |
| 5.6 | Flapping detection and damping | P0 |
| 5.7 | Maintenance windows, scheduled suppression, blackout calendars | P0 |
| 5.8 | Alert routing, escalation chains, on-call rotas, acknowledgement, ownership | P0 |
| 5.9 | Notification channels: email, SMS, voice, Slack, Teams, PagerDuty, Opsgenie, webhook | P0 |
| 5.10 | ITSM integration — ServiceNow, Jira SM, Remedy; bidirectional ticket sync with auto-close | P1 |
| 5.11 | SLA/SLO-based alerting instead of per-device thresholds | Mist SLEs | **P2** |
| 5.12 | Alert-quality feedback loop — track which alerts were actionable, auto-tune the noisy ones | **Nobody** | **P2 — strong differentiator** |
| 5.13 | Alert enrichment: attach topology, recent config changes, last-known-good, runbook, owner | NetBrain (partial) | **P1** |
| 5.14 | Synthetic/trap storm protection and rate limiting | P1 |

## 6. Flow & Traffic Analysis

| # | Capability | Priority |
|---|---|---|
| 6.1 | Top talkers / conversations / applications / protocols / ports, per interface and per site | P1 |
| 6.2 | Application recognition (NBAR2, DPI, port+heuristic classification) | P1 |
| 6.3 | QoS/CoS/DSCP queue analysis and policy validation | P1 |
| 6.4 | Historical flow retention and forensic drill-down to the conversation | P1 |
| 6.5 | AS/peering/transit analytics, interconnect cost, CDN and cloud egress attribution | Kentik | P2 |
| 6.6 | DDoS and volumetric anomaly detection, with mitigation triggering | Kentik | P2 |
| 6.7 | Flow-to-identity enrichment (user, device, VLAN, geo, cloud account, k8s pod) | P2 |
| 6.8 | WAN/SD-WAN tunnel and underlay/overlay traffic correlation | P1 |
| 6.9 | Flow-based capacity planning and traffic-matrix modelling | P2 |

## 7. Configuration, Compliance & Change

| # | Capability | Priority |
|---|---|---|
| 7.1 | Scheduled + event-triggered (syslog) config backup to versioned store/Git | P0 |
| 7.2 | Config diffing — device-to-device, device-to-time, device-to-golden | P0 |
| 7.3 | Golden config / intended-config generation from templates (Jinja) + source of truth | Nautobot | P1 |
| 7.4 | Compliance policy engine (CIS, PCI-DSS, NIST, DISA STIG, HIPAA + custom rules) with remediation text | P1 |
| 7.5 | Bulk configuration push with per-device templating | P1 |
| 7.6 | **Pre-change verification + post-change verification + automatic rollback on failed assertion** | NetBrain (partial) | **P1** |
| 7.7 | Change-impact analysis against the twin before execution | Forward | **P2** |
| 7.8 | Approval workflows, change windows, dry-run/diff preview, four-eyes authorisation | P1 |
| 7.9 | OS image/firmware management: repository, pre-checks, staged upgrade, post-validation | Catalyst Center, BackBox | P2 |
| 7.10 | Vulnerability correlation — device OS version vs CVE/PSIRT feeds | IP Fabric, Catalyst Center | **P2 — very high buyer pull** |
| 7.11 | Unauthorised-change detection and attribution (who, when, from where) | P1 |
| 7.12 | Config-as-code: Git-backed, PR-reviewed, CI-validated (Batfish-style pre-merge checks) | Batfish + Nautobot | P2 |

## 8. Automation, Diagnostics & Remediation

| # | Capability | Priority |
|---|---|---|
| 8.1 | **No-code / low-code runbook builder** — gather, parse, assert, branch, act | NetBrain's real moat | **P0 for differentiation** |
| 8.2 | Runbook triggering from alerts (auto-diagnose before a human reads the ticket) | NetBrain | **P1** |
| 8.3 | Diagnostic output captured into the incident record as evidence | NetBrain | P1 |
| 8.4 | Guarded auto-remediation: interface bounce, failover, route adjust, service restart, config rollback — with blast-radius limits and autonomy tiers | Agentic-NOC vendors | **P2** |
| 8.5 | Ansible / Terraform / Nornir / Python integration and export | Itential | P1 |
| 8.6 | Scheduled network assessments and audit reports | NetBrain, IP Fabric | P1 |
| 8.7 | ChatOps — operate and query from Slack/Teams | Nautobot | P2 |
| 8.8 | Open API-first: everything in the UI available via REST/GraphQL, plus SDK and webhooks | P0 |
| 8.9 | Plugin/extension framework so customers and partners add device support themselves | NetBox's secret weapon | **P2** |
| 8.10 | Natural-language querying over inventory, telemetry and topology | Marvis | **P2** |
| 8.11 | AI incident summarisation + suggested-next-step with cited evidence (not a black box) | Emerging | **P2** |
| 8.12 | MCP / agent-callable tool interface so external AI agents can safely drive the platform | **Nobody yet** | **P2 — land-grab opportunity** |

## 9. Platform, Scale & Operations

| # | Capability | Priority |
|---|---|---|
| 9.1 | Horizontal scale to 100k+ devices / millions of interfaces, with published sizing guidance | P1 |
| 9.2 | High availability and automatic failover for every tier (collector, queue, store, UI) | P0 |
| 9.3 | Linux-native, container/Kubernetes deployable; Helm chart; no Windows/SQL Server dependency | **P0 — direct SolarWinds attack** |
| 9.4 | Deployment choice: on-prem, air-gapped, private cloud, SaaS, hybrid — **same product** | **P2 — Mist/Auvik/Kentik cannot do this** |
| 9.5 | True multi-tenancy with per-tenant data isolation, branding, and templated onboarding | **P1 — Zabbix cannot do this at all** |
| 9.6 | RBAC scoped by tenant, site, device group, and action; least-privilege roles | P0 |
| 9.7 | SSO (SAML/OIDC), MFA, SCIM provisioning, break-glass local account | P0 |
| 9.8 | Credential vault: encrypted at rest, HSM/KMS-backed, HashiCorp Vault/CyberArk integration, zero credential display, per-use audit | **P0 — post-SUNBURST this is a buying criterion** |
| 9.9 | Full audit log of every read, write and device interaction, tamper-evident, SIEM-exportable | P0 |
| 9.10 | Backup/restore, disaster recovery, config-as-code for the platform itself | P0 |
| 9.11 | In-place rolling upgrade with no downtime and automated pre-flight checks | **P1 — upgrade pain is a top incumbent complaint** |
| 9.12 | Self-monitoring: poller health, collection-cycle completion, queue depth, missed polls, data gaps | **P1 — buyers explicitly ask and are rarely answered** |
| 9.13 | Dashboarding: drag-drop, templated, per-role, public/NOC wallboard, mobile | P0 |
| 9.14 | Reporting: scheduled, branded, PDF/CSV/XLSX, executive and technical, custom builder | P0 |
| 9.15 | Data export, no lock-in, documented schema, bulk API | P1 |
| 9.16 | IPv6 throughout — monitored and as transport | P0 |
| 9.17 | FIPS 140-2/3, FedRAMP, SOC 2, ISO 27001 readiness | P3 (P1 for public sector) |

## 10. Commercial & Licensing

| # | Capability | Why | Priority |
|---|---|---|---|
| 10.1 | **Published, predictable pricing** | Auvik/Kentik/ThousandEyes/Forward all hide it; Domotz wins deals on transparency alone | **P0** |
| 10.2 | **Pricing that does not punish monitoring more** — not per-sensor, not per-element-tier | Every incumbent model does | **P2 — the sharpest wedge** |
| 10.3 | Free tier that is genuinely useful (PRTG's 100 sensors drives its funnel) | P1 |
| 10.4 | Perpetual licence option alongside subscription | OpManager's stated differentiator | P2 |
| 10.5 | No per-module unbundling of core function (flow, config, topology all included) | P1 |
| 10.6 | Published sizing calculator and reference architectures | Nobody publishes 100k benchmarks | P1 |
| 10.7 | MSP/partner model: multi-tenant billing, white-label, per-site pricing | P1 |
| 10.8 | Migration tooling: import from SolarWinds, Zabbix, PRTG, LibreNMS, OpManager | **P2 — directly lowers switching cost** |
