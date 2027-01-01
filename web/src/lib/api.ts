// Typed client for the Vantage API.
//
// The UI is the API's first client and uses nothing the API does not expose, which is
// what keeps the public surface honest.

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
    this.name = 'ApiError'
  }
}

export const REPAIR_ONLY = 'vantage-repair-only'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
    credentials: 'same-origin',
  })

  if (res.status === 204) return undefined as T

  let body: unknown
  const text = await res.text()
  if (text) {
    try {
      body = JSON.parse(text)
    } catch {
      body = { error: text }
    }
  }

  if (!res.ok) {
    const msg =
      body && typeof body === 'object' && 'error' in body
        ? String((body as { error: unknown }).error)
        : `request failed with status ${res.status}`
    // A page that was open from before, in a browser that has since been let in only to correct
    // the identity provider. App shows the page for that instead.
    if (body && typeof body === 'object' && 'code' in body && body.code === 'repair_only') {
      window.dispatchEvent(new Event(REPAIR_ONLY))
    }
    throw new ApiError(res.status, msg)
  }
  return body as T
}

const get = <T,>(path: string, signal?: AbortSignal) => request<T>(path, { signal })
const post = <T,>(path: string, data?: unknown) =>
  request<T>(path, { method: 'POST', body: data === undefined ? undefined : JSON.stringify(data) })
const put = <T,>(path: string, data?: unknown) =>
  request<T>(path, { method: 'PUT', body: data === undefined ? undefined : JSON.stringify(data) })
const patch = <T,>(path: string, data?: unknown) =>
  request<T>(path, { method: 'PATCH', body: data === undefined ? undefined : JSON.stringify(data) })
const del = <T,>(path: string) => request<T>(path, { method: 'DELETE' })

// --- Types ----------------------------------------------------------------

export type DeviceStatus =
  | 'up' | 'down' | 'degraded' | 'unreachable' | 'unknown' | 'maintenance'

export type Severity = 'info' | 'warning' | 'minor' | 'major' | 'critical'

export type AlertState =
  | 'pending' | 'firing' | 'suppressed' | 'acknowledged' | 'resolved'

export type SuppressReason =
  | '' | 'dependency_down' | 'maintenance_window' | 'flapping' | 'correlated_into_parent'
  | 'collector_scope_suspected'

export type Role = 'admin' | 'operator' | 'viewer'

export interface User {
  id: number
  email: string
  display_name: string
  role: Role
  tenant_id: number
  disabled: boolean
  break_glass: boolean
  created_at: string
  last_login_at?: string
  // False for an account that cannot sign in locally. It looks identical to a working
  // account in a list, so the UI has to say so.
  has_password: boolean
  // The identity providers the account has signed in through.
  identities?: { provider_id: number; provider: string; enabled: boolean; email: string; decides_role: boolean }[]
  // Set for a session that may only correct the settings of one identity provider.
  repair?: { provider_id: number; why: string; groups: string[] | null }
}

export interface AuthMethods {
  providers: { key: string; name: string }[]
  require_sso: boolean
}

export interface SSOProvider {
  id: number
  key: string
  name: string
  issuer: string
  client_id: string
  has_secret: boolean
  enabled: boolean
  scopes: string[]
  email_claim: string
  groups_claim: string
  role_map: { group: string; role: Role }[]
  default_role: '' | Role
  allowed_domains: string[]
  trust_email: boolean
  create_accounts: boolean
  session_hours: number
  updated_at: string
  updated_by: string
  people: number
  last_login_at?: string
}

export type SSOProviderInput = Omit<SSOProvider,
  'id' | 'has_secret' | 'updated_at' | 'updated_by' | 'people' | 'last_login_at'> & { client_secret?: string }

export interface SSOOverview {
  providers: SSOProvider[]
  settings: { require_sso: boolean; public_url: string }
  available: boolean
  signed_in_by_sso: boolean
}

export interface SSOCheck {
  issuer: string
  notes: string[]
}

export interface UserList {
  users: User[]
  require_sso: boolean
  // How many administrators can currently sign in. The UI needs it to explain a
  // disabled control before it is pressed, rather than letting the press fail.
  enabled_admins: number
}

export interface Device {
  id: number
  tenant_id: number
  site_id?: number
  hostname: string
  mgmt_ip: string
  platform: string
  vendor: string
  model?: string
  os_version?: string
  serial_number?: string
  sys_descr?: string
  sys_name?: string
  sys_location?: string
  role: string
  status: DeviceStatus
  credential_id?: number
  poll_interval_sec: number
  monitored: boolean
  first_seen: string
  last_seen: string
  last_polled?: string
  last_changed?: string
  labels?: Record<string, string>
}

export interface Interface {
  id: number
  device_id: number
  ifindex: number
  name: string
  alias?: string
  description?: string
  iftype: number
  phys_addr?: string
  speed_bps: number
  mtu?: number
  admin_status: string
  oper_status: string
  addresses?: string[]
  vrf?: string
  monitored: boolean
  updated_at: string
}

export interface Dependency {
  device_id: number
  parent_device_id?: number
  root_device_id?: number
  depth: number
  downstream_count: number
}

export interface Alert {
  id: number
  rule_id: number
  rule_name: string
  device_id: number
  device_hostname: string
  if_id?: number
  interface_name?: string
  fingerprint: string
  severity: Severity
  state: AlertState
  metric: string
  value: number
  threshold: number
  summary: string
  suppress_reason?: SuppressReason
  suppressed_by?: number
  root_cause_device_id?: number
  root_cause_hostname?: string
  count: number
  starts_at: string
  last_seen_at: string
  fired_at?: string
  resolved_at?: string
  /** Why it ended, where its condition was not seen to end. */
  ended_because?: string
  acked_by?: string
  acked_at?: string
  actioned?: boolean
  enrichment?: Record<string, unknown>
}

export type Comparison = 'gt' | 'gte' | 'lt' | 'lte' | 'eq' | 'neq'

export interface AlertRule {
  id: number
  name: string
  description?: string
  enabled: boolean
  target_kind: 'device' | 'interface'
  metric: string
  comparison: Comparison
  threshold: number
  /** Seconds. The API serialises and accepts these under the same names, in the same
   *  unit, so a read-modify-write round-trip cannot silently disarm a rule's
   *  hold-down. It used to emit Go nanoseconds here and read `for_duration_sec` on
   *  the way back in, so every rule saved from this page was stored with no hold-down
   *  at all. */
  for_duration_sec: number
  clear_duration_sec: number
  severity: Severity
  selector: Selector

  /** Which series the rule is evaluated over. An event rule compares the same way a
   *  metric rule does -- a number against a threshold -- but the number is how many
   *  matching events arrived inside its window, so it lives in the same table, is
   *  listed beside the others, and raises an ordinary alert. */
  kind: RuleKind
  /** The event half. `occurrences` is the same number as `threshold`, published under
   *  the name it has in this context; every one of these fields is returned even when
   *  empty, so reading a rule and writing it back cannot drop any of them. */
  occurrences: number
  window_sec: number
  clear_mode: ClearMode | ''
  match: EventMatch | null
  clear_match: EventMatch | null
  /** Server-rendered one-line description, so every client says the same thing about
   *  the same rule. Read-only. */
  explains: string
}

export type RuleKind = 'metric' | 'event'

/** How an alert raised by an event rule is allowed to end.
 *
 *  Nothing arrives to say a linkDown has stopped being true -- the absence of a trap
 *  is not a linkUp -- so the ending has to be chosen rather than assumed, and these
 *  are the three honest choices. */
export type ClearMode = 'window' | 'match' | 'manual'

/** What an event rule matches. Fields are ANDed; values inside a field are ORed. */
export interface EventMatch {
  kinds?: EventKind[]
  /** Syslog severity, matched at or WORSE than this. The scale runs backwards: 0 is
   *  emergency and 7 is debug, so "error or worse" is 3. */
  min_severity_num?: number
  facilities?: number[]
  /** Exact OIDs, or a subtree when the entry ends in ".*". */
  trap_oids?: string[]
  /** The syslog tag. A Cisco mnemonic such as %SYS-5-CONFIG_I is the tag, not part of
   *  the message -- so it is matched here and never with the pattern. */
  app_names?: string[]
  /** A PostgreSQL regular expression over the message. Its first capture group, if it
   *  has one, becomes the grouping key -- which is how one alert per port is possible
   *  from a log format the product has never seen. */
  pattern?: string
}

/** What a rule may be written against. Served by the API rather than hard-coded here,
 *  because this file's own copy of the list had drifted: it offered four metrics the
 *  collector has never written, so a rule built through the editor for "interface
 *  operationally up" could never fire. */
export interface MetricInfo {
  name: string
  label: string
  target: 'device' | 'interface'
  kind: 'gauge' | 'state' | 'counter'
  unit?: string
  help?: string
  thresholdable: boolean
  rate_of?: string
  prefer_instead?: string
  reachability: boolean
  from_driver?: string
  suggested_comparison?: Comparison
  suggested_threshold?: number
  /** Whether this installation has actually recorded the metric lately. A catalogued
   *  metric nothing reports is the dangerous case: the rule saves, enables, and then
   *  sits silent, which looks exactly like a healthy network. */
  seen: boolean
}

export interface RuleTarget {
  device_id: number
  hostname: string
  if_id?: number
  interface_name?: string
  role?: string
  value?: number
  breaches: boolean
}

export interface RuleImpact {
  estate: number
  matched: number
  reporting: number
  breaching: number
  sample: RuleTarget[]
  matches_everything: boolean
  /** Devices the scope selects — for an interface rule, the devices those interfaces
   *  live on. This is what the backtest replays. */
  matched_devices: number
}

export interface RuleBacktest {
  window_hours: number
  /** Distinct runs that lasted at least the hold-down — the count of alerts, not of
   *  bad samples. */
  episodes: number
  targets: number
  breaching_samples: number
  total_samples: number
  busiest?: string
  busiest_episodes?: number
  truncated: boolean
  /** How much of the rule was actually re-evaluated. A replay capped below
   *  devices_matched is a sample of the rule, not the rule, and the panel says so
   *  rather than letting the episode count be read as the whole answer. */
  devices_replayed: number
  devices_matched: number
}

export interface RuleWarning {
  /** `blocker` cannot work at all; `warning` will work and probably should not;
   *  `info` is worth knowing. Only blockers stop the save. */
  level: 'blocker' | 'warning' | 'info'
  field: string
  text: string
}

export interface RuleOverlap {
  id: number
  name: string
  threshold: number
  severity: Severity
}

export interface RulePreview {
  impact: RuleImpact
  backtest?: RuleBacktest
  warnings: RuleWarning[]
  overlaps: RuleOverlap[]
  metric: MetricInfo
  /** Present instead of a backtest for an event rule. The questions are different
   *  enough that sharing one shape would leave half its fields always zero with
   *  nothing saying which half. */
  event_impact?: EventRuleImpact
}

export interface EventRuleImpact {
  matched_events: number
  matched_devices: number
  /** How many alert identities those events fall into: devices, or interfaces. */
  groups: number
  /** Episodes, not events. A port that flapped for an hour is one alert, not sixty. */
  would_fire: number
  window: string
  /** True when nothing at all was received, which is a different problem from a rule
   *  that matches nothing and looks identical in every number above. */
  no_events_at_all: boolean
  /** Matching events from an address no device claims. They cannot raise an alert. */
  unattributed_matches: number
  samples: EventRuleSample[]
}

export interface TrapInfo {
  oid: string
  name: string
  help?: string
}

export interface EventRuleSample {
  time: string
  hostname: string
  key?: string
  text: string
}

export interface Selector {
  site_ids?: number[]
  device_ids?: number[]
  platforms?: string[]
  roles?: string[]
  labels?: Record<string, string>
  physical_only?: boolean
}

export interface MaintenanceWindow {
  id: number
  name: string
  selector: Selector
  starts_at: string
  ends_at: string
  created_by?: string
  /** How many devices the selector covers right now, counted by the server against the
   *  live inventory. A selector on screen does not tell you whether it silences four
   *  switches or four hundred; this does. */
  devices_covered: number
  matches_everything: boolean
}

export interface MaintenanceCoverage {
  matched: number
  estate: number
  devices: { id: number; hostname: string; role: string; platform: string; status: string }[]
  matches_everything: boolean
}

export interface NoiseStats {
  window_hours: number
  raw_alerts: number
  notified: number
  suppressed: number
  suppression_rate: number
  actioned: number
  never_actioned: number
}

// COLLECTOR_SCOPE_TITLE must match alerting.CollectorScopeTitle on the server. An
// incident carries no kind column, so the title is the only handle the UI has on
// "this one is about us, not about the network".
export const COLLECTOR_SCOPE_TITLE = 'Collector has lost sight of most of the estate'

// Incident is what the product raises when no single device explains a failure.
// RootCauseDeviceID is deliberately absent on a collector-scope incident: the whole
// claim is that no device explains it.
export interface Incident {
  id: number
  title: string
  severity: Severity
  state: AlertState
  root_cause_device_id?: number
  root_cause_alert_id?: number
  root_cause_hostname?: string
  alert_count: number
  suppressed_count: number
  starts_at: string
  resolved_at?: string
  /** The evidence the incident was raised on, kept on the incident so it outlives the
   *  alerts it collapsed. `kind` says which correlation produced it. */
  enrichment?: CollectorScopeEvidence & Record<string, unknown>
}

export interface CollectorScopeEvidence {
  kind?: string
  monitored_devices?: number
  unseen_devices?: number
  without_upstream_cause?: number
  finding?: string
  what_to_check?: string[]
}

export interface IncidentDetail {
  incident: Incident
  alerts: Alert[]
  alert_total: number
  alerts_shown: number
}

export interface RuleQuality {
  rule_id: number
  rule_name: string
  fired: number
  actioned: number
  action_rate: number
  recommendation: string
}

export interface DeviceCounts {
  total: number
  up: number
  down: number
  degraded: number
  unreachable: number
  unknown: number
  maintenance: number
}

export interface InterfaceCounts {
  total: number
  up: number
  down: number
  admin_down: number
}

export interface DashboardSummary {
  devices: DeviceCounts
  interfaces: InterfaceCounts
  links: number
  open_alerts: number
  alerts_by_severity: Record<string, number>
  recent_alerts: Alert[]
  noise: NoiseStats
}

export interface TopoNode {
  id: number
  hostname: string
  mgmt_ip: string
  platform: string
  vendor: string
  model?: string
  role: string
  status: DeviceStatus
  depth: number
  downstream_count: number
  parent_id?: number
  is_root: boolean
  open_alerts: number
}

export interface TopoEdge {
  id: number
  source: number
  target: number
  source_if?: string
  target_if?: string
  layer: string
  discovered_by: string
  confidence: number
  degraded: boolean
}

export interface Topology {
  nodes: TopoNode[]
  edges: TopoEdge[]
  explicit_roots: number[] | null
  /**
   * The map is capped at node_limit nodes because a drawing of a very large estate is
   * unreadable, so `truncated` tells the operator the picture is partial rather than
   * letting a cut-off map read as the whole network. The cap applies only to this
   * drawing: dependency analysis and suppression always run over every device.
   */
  device_total: number
  node_limit: number
  truncated: boolean
}

export interface SeriesPoint {
  t: string
  avg: number
  min: number
  max: number
  n: number
}

export interface DiscoveryProgress {
  phase: string
  targets_total: number
  targets_probed: number
  responded: number
  identified: number
  devices_created: number
  devices_updated: number
  interfaces_seen: number
  neighbors_seen: number
  links_resolved: number
  current_depth: number
  message?: string
}

export interface DiscoveryJob {
  id: number
  name: string
  seeds: string[]
  credential_ids: number[]
  site_id?: number
  max_depth: number
  state: 'pending' | 'running' | 'completed' | 'failed' | 'cancelled'
  progress: DiscoveryProgress
  error?: string
  created_by?: string
  created_at: string
  started_at?: string
  finished_at?: string
}

export interface Credential {
  id: number
  name: string
  kind: 'snmp_v2c' | 'snmp_v3' | 'ssh' | 'api_key'
  username?: string
  created_at: string
  updated_at: string
  last_used_at?: string
}

export interface Driver {
  key: string
  vendor: string
  display_name: string
  priority: number
  neighbor_protocols: string[] | null
  route_table: boolean
  metric_count: number
  source: string
}

export interface PathHop {
  index: number
  device_id: number
  hostname: string
  mgmt_ip: string
  platform: string
  role: string
  status: string
  kind: 'forward' | 'delivered' | 'no_route' | 'unknown_next_hop' | 'loop'
  in_interface?: string
  out_interface?: string
  out_if_id?: number
  out_interface_status?: string
  matched_prefix?: string
  next_hop?: string
  protocol?: string
  route_age_seconds?: number
  note?: string
}

export interface PathResult {
  source: string
  destination: string
  vrf: string
  hops: PathHop[] | null
  complete: boolean
  outcome: string
  broken_at_hop?: number
  computed_at: string
  oldest_route_seconds: number
}

export interface PollerStats {
  cycles_run: number
  devices_polled: number
  polls_failed: number
  samples_written: number
  last_cycle_devices: number
  last_cycle_ms: number
  avg_poll_ms: number
  counters_cached: number
  icmp_available: boolean
  /** Whether that has been tried. Until then it is only assumed. */
  icmp_checked: boolean
  running: boolean
}

export interface ClusterNode {
  id: string
  name: string
  hostname: string
  listen: string
  version: string
  roles: string[]
  leads: string[]
  started_at: string
  last_seen_at: string
  stopped_at?: string
  seen_ago_sec: number
  dead_after_sec: number
  clock_offset_ms: number
  polling_off_until?: string
  polling_off_reason?: string
  alive: boolean
  this: boolean
  status: { poller?: PollerStats; draining?: boolean }
}

export interface ClusterOverview {
  nodes: ClusterNode[]
  problems: { level: 'error' | 'warning' | 'info'; text: string; node?: string }[]
}

export interface SystemStats {
  servers?: number
  version: string
  uptime_seconds: number
  drivers_loaded: number
  poller?: PollerStats
  alerting?: {
    rules_evaluated: number
    targets_evaluated: number
    opened: number
    fired: number
    refreshed: number
    suppressed: number
    resolved: number
  }
  metrics?: {
    samples_last_hour: number
    distinct_metrics: number
    newest_sample: string
    partitions: number
    timescale: boolean
  }
}

export interface AuditEntry {
  id: number
  at: string
  actor: string
  action: string
  object_kind?: string
  object_id?: string
  detail?: Record<string, unknown>
  source_ip?: string
  // Added by the server from the action catalog, so the client never carries a second
  // copy of the vocabulary that could disagree with the writers.
  label: string
  category: string
  security: boolean
  silences: boolean
  // False for an action this build does not recognise. Such a row is shown, marked,
  // never hidden: a row written by a newer build is the one an investigation wants.
  known: boolean
}

export interface AuditActionInfo {
  code: string
  label: string
  category: string
  security: boolean
  silences: boolean
}

export interface AuditCatalog {
  actions: AuditActionInfo[]
  categories: string[]
}

export interface AuditPage {
  entries: AuditEntry[]
  has_more: boolean
  next_cursor?: string
}

export interface AuditFilters {
  actor?: string
  action?: string
  category?: string
  object_kind?: string
  object_id?: string
  q?: string
  window?: string
  since?: string
  until?: string
  security?: boolean
  silences?: boolean
  cursor?: string
  limit?: number
}

export interface AuditBucket {
  bucket: string
  count: number
}

// auditQuery drops empty values so an untouched filter control sends nothing at all.
// Sending actor= would otherwise ask the server for entries whose actor matches the
// empty string, which is a different question from "any actor".
function auditQuery(f: AuditFilters): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(f)) {
    if (v === undefined || v === '' || v === null) continue
    q.set(k, String(v))
  }
  const s = q.toString()
  return s ? `?${s}` : ''
}

// --- Endpoints -------------------------------------------------------------


// ---------------------------------------------------------------------------
// Events: syslog and SNMP traps
// ---------------------------------------------------------------------------

export type EventKind = 'syslog' | 'trap'
export type EventSourceState = 'resolved' | 'unknown' | 'ignored'

export interface NetEvent {
  id: number
  time: string
  received_at: string
  /** received_at - time, in seconds. Large values mean the sender's clock is wrong. */
  clock_skew_sec: number
  kind: EventKind
  source_ip: string
  device_id?: number
  hostname?: string
  /** -1 for a trap, which has no facility. */
  facility: number
  facility_name: string
  /** The syslog scale, 0 (emergency) to 7 (debug): LOWER IS WORSE. */
  severity_num: number
  severity_word: string
  severity: Severity
  app_name?: string
  proc_id?: string
  msg_id?: string
  message: string
  /** Already filled in for a trap, which carries no message text of its own. */
  summary: string
  truncated?: boolean
  trap_oid?: string
  trap_name?: string
  varbinds?: Record<string, unknown>
}

export interface EventPage {
  events: NetEvent[]
  total: number
  limit: number
  offset: number
}

export interface EventBucket {
  bucket: string
  count: number
  by_severity?: Record<string, number>
}

export interface EventSource {
  source_ip: string
  state: EventSourceState
  device_id?: number
  hostname?: string
  claimed_hostname?: string
  first_seen: string
  last_seen: string
  event_count: number
  dropped_count: number
}

export interface ListenerStat {
  listener: string
  updated_at: string
  received: number
  stored: number
  unparseable: number
  rate_limited: number
  unauthorised: number
  queue_dropped: number
}

export interface IngestHealth {
  listeners: ListenerStat[] | null
  /** False when both push listeners are disabled, which is the default. */
  enabled: boolean
  queue_depth?: number
  queue_capacity?: number
  queue_used_pct?: number
}

export interface EventFilters {
  q?: string
  window?: string
  device_id?: number
  kind?: EventKind
  /** A syslog severity number or keyword. "error" keeps error and worse. */
  min_severity?: string
  facility?: string
  trap_oid?: string
  source_ip?: string
  unresolved?: boolean
  limit?: number
  offset?: number
}

function eventQuery(f: EventFilters): string {
  const p = new URLSearchParams()
  if (f.q) p.set('q', f.q)
  if (f.window) p.set('window', f.window)
  if (f.device_id !== undefined) p.set('device_id', String(f.device_id))
  if (f.kind) p.set('kind', f.kind)
  if (f.min_severity) p.set('min_severity', f.min_severity)
  if (f.facility) p.set('facility', f.facility)
  if (f.trap_oid) p.set('trap_oid', f.trap_oid)
  if (f.source_ip) p.set('source_ip', f.source_ip)
  if (f.unresolved) p.set('unresolved', 'true')
  if (f.limit !== undefined) p.set('limit', String(f.limit))
  if (f.offset) p.set('offset', String(f.offset))
  const s = p.toString()
  return s ? `?${s}` : ''
}

// --- Configuration backup -----------------------------------------------------
//
// Two shapes matter here and they are deliberately not interchangeable. Everything the
// UI draws comes from the REDACTED rendering, in which each credential is a keyed
// fingerprint of the form [secret:class:abc123]; the device's real bytes are reachable
// only through configRaw, which is administrator-only and audited server-side.

// ---------------------------------------------------------------------------
// Notification channels
// ---------------------------------------------------------------------------

export type ChannelKind = 'webhook' | 'slack' | 'email' | 'pagerduty'

export type DeliveryOutcome = 'sent' | 'retrying' | 'failed' | 'dropped' | 'blocked'

export type OutboxState = 'pending' | 'sent' | 'failed' | 'dropped'

export type NotifyKind =
  | 'alert.fire' | 'alert.withheld' | 'alert.resolve' | 'alert.ack'
  | 'incident.open' | 'incident.resolve'
  | 'report.ready' | 'push.finished' | 'sla.breach' | 'sla.at_risk'
  | 'compliance.violation' | 'node.lost' | 'node.back' | 'test'

export interface ChannelConfig {
  url?: string
  method?: string
  headers?: Record<string, string>
  auth_header?: string
  slack_channel?: string
  username?: string
  icon_emoji?: string
  smtp_host?: string
  smtp_port?: number
  smtp_user?: string
  from?: string
  to?: string[]
  tls_mode?: string
  pagerduty_url?: string
}

export interface Channel {
  id: number
  tenant_id: number
  name: string
  kind: ChannelKind
  enabled: boolean
  config: ChannelConfig
  /** A display rendering. Never the credential: see secret_fp. */
  endpoint: string
  /**
   * Six hex characters of a keyed MAC over the stored secret. It exists so a rotation
   * is visible -- a constant mask renders a rotation and a no-op identically. It is
   * never the value, and there is no endpoint that returns the value.
   */
  secret_fp: string
  has_secret: boolean
  last_attempt_at?: string
  last_success_at?: string
  last_error?: string
  consec_failures: number
  created_at: string
  updated_at: string
  created_by?: string
}

export interface NotifyRoute {
  id: number
  tenant_id: number
  channel_id: number
  name: string
  enabled: boolean
  channel_name?: string
  channel_kind?: ChannelKind
  min_severity: Severity
  selector: Selector
  on_fire: boolean
  on_resolve: boolean
  on_ack: boolean
  on_incident: boolean
  include_suppressed: boolean
  /** Nanoseconds, as Go encodes a time.Duration. */
  group_window: number
  max_per_message: number
  created_at: string
  updated_at: string
  created_by?: string
}

export interface Notification {
  kind: NotifyKind
  severity: Severity
  title: string
  body: string
  device_id?: number
  device_hostname?: string
  device_ip?: string
  site_name?: string
  if_name?: string
  alert_id?: number
  incident_id?: number
  rule_name?: string
  metric?: string
  value?: number
  threshold?: number
  alert_count?: number
  suppressed_count?: number
  root_cause_hostname?: string
  actor?: string
  url?: string
  at: string
}

export interface OutboxItem {
  id: number
  channel_id: number
  route_id?: number
  kind: NotifyKind
  dedup_key?: string
  alert_id?: number
  incident_id?: number
  device_id?: number
  severity: Severity
  payload: Notification
  state: OutboxState
  attempts: number
  next_attempt_at: string
  last_error?: string
  created_at: string
  sent_at?: string
  channel_name?: string
  channel_kind?: ChannelKind
  route_name?: string
}

export interface Delivery {
  id: number
  outbox_id?: number
  channel_id: number
  attempt: number
  /** How many notifications left in this one request. Over one is a digest. */
  batched: number
  started_at: string
  duration_ms: number
  outcome: DeliveryOutcome
  status_code?: number
  error?: string
  response?: string
  channel_name?: string
  channel_kind?: ChannelKind
}

export interface NotifySummary {
  channels: number
  channels_enabled: number
  channels_failing: number
  /** Never had a successful delivery. On a new deployment this is the number that matters. */
  channels_untested: number
  routes: number
  routes_enabled: number
  pending: number
  /** Pending with an attempt behind it: failing, rather than merely waiting for a window. */
  retrying: number
  failed_24h: number
  sent_24h: number
  blocked_24h: number
  /** Notifications that left, against messages that carried them: the collapse ratio. */
  batched_24h: number
  delivered_24h: number
  oldest_pending_at?: string
}

export interface NotifyCycle {
  claimed: number
  messages: number
  delivered: number
  retried: number
  failed: number
  dropped: number
  blocked: number
  reconciled: number
  duration: number
}

// ---------------------------------------------------------------------------
// Reporting
// ---------------------------------------------------------------------------
//
// These types mirror a stored run, not a live query, and the difference shows in two
// places. A run carries its own `name`, `selector` and `options` rather than reading
// them from the definition it came from: the definition may since have been edited or
// deleted, and the figures have to keep meaning what they meant. And the `columns` a
// run is read under arrive WITH the run, so a page never renders last quarter's
// numbers under this quarter's headings.

// --- Configuration push ---------------------------------------------------
//
// The states are wider than any other object in this product because the outcomes
// genuinely are. "Applied" and "failed" would hide the three that matter most:
// unverified (changed, and nobody can say into what), drifted (accepted and not what
// was asked for) and reverted (the device undid it by itself).

export type PushKind = 'snippet' | 'restore'

export type PushJobState =
  | 'planning' | 'planned' | 'applying' | 'paused'
  | 'applied' | 'partial' | 'failed' | 'cancelled'

export type PushTaskState =
  | 'pending' | 'planning' | 'planned' | 'no_change' | 'blocked' | 'applying'
  | 'applied' | 'unverified' | 'drifted' | 'reverted' | 'failed' | 'stale'
  | 'skipped' | 'cancelled'

export type PushRisk = 'safe' | 'sensitive' | 'dangerous' | 'refused'

export type PushPlanOp = 'section' | 'add' | 'remove' | 'control'

export interface PushPlanLine {
  op: PushPlanOp
  text: string
  section?: string
  risk?: PushRisk
  why?: string
  secret?: boolean
}

export interface PushPlan {
  strategy: string
  lines: PushPlanLine[] | null
  adds: number
  removes: number
  risk: PushRisk
  notes?: string[] | null
  refusals?: string[] | null
  base_hash?: string
  secrets: number
  truncated?: boolean
}

export interface PushOptions {
  confirm: boolean
  confirm_minutes: number
  save: boolean
  stop_on_error: boolean
  canary: number
  concurrency: number
  verify: boolean
}

export interface PushVerification {
  checked: boolean
  matches: boolean
  residual?: PushPlanLine[] | null
  residual_adds: number
  residual_removes: number
  /** Lines sent that the configuration read back says nothing about, either way. */
  unclear?: number
  reason?: string
  /** Not read back because the job asked for that, and nothing went wrong. */
  waived?: boolean
}

export interface PushTemplate {
  id: number
  tenant_id: number
  name: string
  notes?: string
  platform?: string
  body: string
  lines: number
  secrets: number
  risk: PushRisk
  variables?: string[] | null
  // The body is masked under older rules and could not be masked again, so it is empty.
  withheld?: boolean
  created_by?: string
  created_at: string
  updated_at: string
}

export interface PushJob {
  id: number
  tenant_id: number
  name: string
  kind: PushKind
  state: PushJobState
  /** Approved, and no server is working on it. */
  waiting?: boolean
  template_id?: number
  source_version_id?: number
  template_name?: string
  source_label?: string
  selector: Selector
  options: PushOptions
  variables?: Record<string, string> | null
  requested_by: string
  requested_at: string
  planned_at?: string
  approved_by?: string
  approved_at?: string
  started_at?: string
  finished_at?: string
  risk: PushRisk
  devices_total: number
  devices_changed: number
  devices_no_change: number
  devices_failed: number
  devices_blocked: number
  devices_skipped: number
  error?: string
  withheld?: boolean
}

export interface PushTask {
  id: number
  job_id: number
  tenant_id: number
  device_id: number
  hostname: string
  platform: string
  seq: number
  state: PushTaskState
  plan: PushPlan
  rollback: PushPlan
  confirm_mode: string
  confirm_armed_at?: string
  /** When its revert timer runs out. Not known for changes made by older versions. */
  confirm_until?: string
  confirmed_at?: string
  /** The timer was started, was not confirmed, and is not over yet. */
  timer_running?: boolean
  pre_version_id?: number
  post_version_id?: number
  verification: PushVerification
  transcript?: string
  started_at?: string
  finished_at?: string
  error?: string
  reason?: string
  withheld?: boolean
}

export interface PushPlatform {
  platform: string
  display_name: string
  push: boolean
  restore: string
  confirm: boolean
  needs_save: boolean
  error_patterns: number
  note?: string
}

export interface PushCapabilities {
  platforms: PushPlatform[] | null
  enabled: boolean
  four_eyes: boolean
  max_devices: number
  risks: { risk: PushRisk; describe: string }[]
  defaults: PushOptions
  variables: Record<string, string>
}

export interface PushArmedDevice {
  task_id: number
  job_id: number
  hostname: string
  since: string | null
  until: string | null
}

/** What a selector comes to, counted by the server over the whole inventory. */
export interface PushScope {
  devices: number
  left_out: number
  left_out_names: string[] | null
  max_devices: number
  roles: string[] | null
  platforms: string[] | null
}

/** Another change that is under way on some of the same devices. */
export interface PushOverlap {
  job_id: number
  name: string
  devices: number
}

export interface PushOverview {
  summary: {
    templates: number
    pending: number
    running: number
    armed: number
    last_24h: number
    failed_24h: number
  }
  armed: PushArmedDevice[] | null
  enabled: boolean
  four_eyes: boolean
}

export type ReportKind = 'availability' | 'capacity' | 'inventory'

export type ReportPeriod =
  | 'last_7d' | 'last_30d' | 'last_90d' | 'last_month' | 'last_quarter'

export type ReportSchedule = 'off' | 'daily' | 'weekly' | 'monthly'

export type ReportRunState = 'running' | 'complete' | 'failed'

export type ReportColumnFormat =
  | 'percent' | 'duration' | 'number' | 'text' | 'time' | 'bits' | 'bool'

export interface ReportOptions {
  sla_target?: number
  exclude_maintenance?: boolean
  attribute_dependencies?: boolean
  metric?: string
  threshold_pct?: number
  min_samples?: number
  min_fit?: number
  top_n?: number
  physical_only?: boolean
}

export interface ReportColumn {
  key: string
  label: string
  format: ReportColumnFormat
  /** Why the column exists, in the words of whoever wrote the computation. */
  help?: string
  /** Shown in the collapsed table; the rest appear when a row is opened. */
  primary?: boolean
}

export interface ReportDef {
  id: number
  tenant_id: number
  name: string
  kind: ReportKind
  enabled: boolean
  selector: Selector
  period: ReportPeriod
  options: ReportOptions
  schedule: ReportSchedule
  schedule_hour: number
  next_run_at?: string
  channel_id?: number
  channel_name?: string
  /** The most recent run, joined on by the server so a list of reports is also a list
   *  of what each one last said. */
  last_run?: ReportRun
  created_at: string
  updated_at: string
  created_by?: string
}

export interface ReportRun {
  id: number
  tenant_id: number
  /** Null once the definition is deleted. The run survives it: deleting the question
   *  does not retract the answer. */
  def_id?: number
  name: string
  kind: ReportKind
  selector: Selector
  options: ReportOptions
  period_start: string
  period_end: string
  state: ReportRunState
  trigger: string
  started_at: string
  finished_at?: string
  duration_ms?: number
  error?: string
  /** The headline figures. Keys depend on the kind; the page reads the ones it knows
   *  and ignores the rest, which is what lets a stored run outlive a schema change. */
  summary: Record<string, unknown>
  row_count: number
  created_by?: string
}

// --- Service levels --------------------------------------------------------
//
// An objective is a commitment tracked while it can still be kept; a period is one
// window of it, and a closed period is evidence that never changes again. The figures
// that can be absent are typed as optional rather than defaulted to zero on purpose:
// zero per cent available and "nobody measured" are opposite findings, and a page that
// renders the second as the first invents an outage.

export type SLAWindow = 'calendar_month' | 'calendar_quarter' | 'rolling_30d'
export type SLAAggregate = 'fleet' | 'per_device'
export type SLACompliance = 'meeting' | 'at_risk' | 'breached' | 'uncertified' | 'no_data'
export type SLAPeriodState = 'open' | 'closed'

export interface SLAObjective {
  id: number
  tenant_id: number
  name: string
  description?: string
  enabled: boolean
  selector: Selector
  window: SLAWindow
  aggregate: SLAAggregate
  target_pct: number
  exclude_maintenance: boolean
  attribute_dependencies: boolean
  /** The share of a period that must have been measured before attainment becomes a
   *  verdict rather than a figure. */
  min_coverage_pct: number
  channel_id?: number
  channel_name?: string
  /** The newest period, joined on by the server so a list of commitments is also a list
   *  of whether each is being kept. */
  current?: SLAPeriod
  created_at: string
  updated_at: string
  created_by?: string
}

export interface SLAPeriod {
  id: number
  tenant_id: number
  objective_id: number
  /** Snapshotted from the objective, not joined: a period that reads "met 99.9%" when
   *  the target has since been lowered to 99% is not evidence of anything. */
  name: string
  window: SLAWindow
  aggregate: SLAAggregate
  target_pct: number
  period_start: string
  period_end: string
  state: SLAPeriodState
  /** Null when there was nothing to measure. Never render it as zero. */
  attained_pct: number | null
  coverage_pct: number
  compliance: SLACompliance
  budget_sec: number
  consumed_sec: number
  remaining_sec: number
  /** Consumption against elapsed time, normalised so 1.0 is exactly on course to
   *  exhaust the budget as the period ends. Absent until enough of the period has
   *  passed for a straight line through it to mean anything. */
  burn_rate?: number
  exhausts_at?: string
  down_sec: number
  dependency_sec: number
  maintenance_sec: number
  unknown_sec: number
  devices: number
  devices_measured: number
  devices_missing: number
  outages: number
  worst_device?: string
  worst_pct?: number | null
  breached_at?: string
  risk_notified_at?: string
  evaluated_at: string
  note?: string
}

export interface SLADevicePeriod {
  id: number
  period_id: number
  device_id?: number
  /** The hostname AS IT WAS. A device deleted after a bad month does not take the
   *  evidence of that month with it. */
  hostname: string
  site_name?: string
  role?: string
  up_pct: number | null
  coverage_pct: number
  met: boolean | null
  down_sec: number
  dependency_sec: number
  maintenance_sec: number
  unknown_sec: number
  outages: number
  longest_sec: number
  mttr_sec: number
  root_causes?: string
}

export interface SLAHistory {
  objective: SLAObjective
  /** Oldest first, for the chart. */
  periods: SLAPeriod[] | null
  current?: SLAPeriod
  devices: SLADevicePeriod[] | null
  met_periods: number
  closed_periods: number
}

export interface SLAOverview {
  objectives: number
  enabled: number
  meeting: number
  at_risk: number
  breached: number
  uncertified: number
  no_data: number
  evaluated_at?: string
}

export interface SLACatalog {
  windows: {
    window: SLAWindow
    label: string
    rolling: boolean
    start: string
    end: string
    period_label: string
    /** What the default target actually buys over this window, in minutes. A target is
     *  an abstraction until somebody sees that three nines over a month is 43m12s. */
    budget_at_default_target: string
  }[]
  aggregates: { aggregate: SLAAggregate; label: string }[]
  compliance: { state: SLACompliance; label: string; bad: boolean }[]
  defaults: SLAObjective
  min_target: number
  max_target: number
  default_coverage: number
  evaluator_running: boolean
}

export interface ReportRow {
  id: number
  run_id: number
  device_id?: number
  if_id?: number
  /** The subject's name AS IT WAS. A device renamed after the run still reads under the
   *  name the report was discussed under. */
  subject: string
  detail?: string
  site_name?: string
  role?: string
  sort_key: number
  metrics: Record<string, unknown>
}

export interface ReportKindInfo {
  kind: ReportKind
  label: string
  subject_noun: string
  columns: ReportColumn[]
  defaults: ReportOptions
}

export interface ReportPeriodInfo {
  period: ReportPeriod
  label: string
  /** What the window resolves to right now, so the editor can show what "last calendar
   *  quarter" currently means instead of leaving it to be worked out. */
  start: string
  end: string
}

export interface ReportCatalog {
  kinds: ReportKindInfo[]
  periods: ReportPeriodInfo[]
  schedules: ReportSchedule[]
  capacity_metrics: string[]
  /** False means nothing is running the schedule, which is a different thing from
   *  nothing being scheduled. */
  scheduler_running: boolean
}

// --- Configuration compliance -------------------------------------------
//
// Whether each device is configured the way somebody decided it should be.
//
// Three verdicts here mean "nobody can say", and none of them is a pass: `unknown` is a
// device with no stored configuration, `not_applicable` is a device no rule in the policy
// speaks to, and `error` is a check that broke. `compliant_pct` is null whenever too
// little of the scope was read for a percentage to mean anything, and a page that renders
// that null as 100 -- or as 0 -- has invented a finding.

export type ComplianceSeverity = 'low' | 'medium' | 'high' | 'critical'
export type ComplianceVerdict =
  | 'pass' | 'fail' | 'waived' | 'not_applicable' | 'unknown' | 'error'
export type ComplianceRuleKind =
  | 'forbidden' | 'required' | 'block_required' | 'block_forbidden' | 'weak_secret'
export type ComplianceTrigger = 'schedule' | 'change' | 'manual' | 'policy'
export type WaiverState = 'active' | 'expired' | 'revoked' | 'renewed'

export interface ComplianceRule {
  name: string
  kind: ComplianceRuleKind
  pattern?: string
  /** The header of the blocks a block rule looks inside. */
  within?: string
  platforms?: string[]
  /** Served only to accounts that may write policies. See `candidates`. */
  wordlist?: string[]
  /** How many credentials the rule checks for: what a viewer is told instead. */
  candidates?: number
  classes?: string[]
  remediation?: string
  /** Reasons this rule may never fail, recomputed by the server on every read. */
  warnings?: string[]
}

export interface CompliancePosture {
  pass: number
  fail: number
  waived: number
  not_applicable: number
  unknown: number
  errored: number
  /** In scope, and not reached by a sweep yet. */
  pending: number
  /** The policy has changed since some of these verdicts were reached. */
  superseded: boolean
  evaluated_at?: string
  assessed: number
  in_scope: number
  /** Whether enough of the scope was read for a percentage to be quoted at all. */
  certified: boolean
  /** Null means withheld, never zero. */
  compliant_pct: number | null
  verdict: ComplianceVerdict
}

export interface CompliancePolicy {
  id: number
  name: string
  standard?: string
  description?: string
  severity: ComplianceSeverity
  selector: Selector
  kind: ConfigKind
  enabled: boolean
  rules: ComplianceRule[]
  channel_id?: number
  channel_name?: string
  revision?: number
  /** Set while an evaluation somebody asked for is still owed. */
  evaluate_requested_at?: string
  created_at?: string
  updated_at?: string
  created_by?: string
  posture?: CompliancePosture
  /** Derived for display, and not accepted back. */
  scope: string
  platform_scope: string[]
  warning_count: number
}

export interface ConfigCitation {
  line: number
  /** Absent when the stored rendering is no longer the one the verdict was reached on. */
  text?: string
  section?: string
}

export interface ComplianceFinding {
  rule: string
  kind: ComplianceRuleKind
  verdict: ComplianceVerdict
  detail?: string
  evidence?: ConfigCitation[]
  matches?: number
  remediation?: string
}

export interface ComplianceResult {
  policy_id: number
  policy_name?: string
  device_id: number
  hostname?: string
  platform?: string
  verdict: ComplianceVerdict
  severity?: ComplianceSeverity
  checked: number
  failed: number
  skipped: number
  findings?: ComplianceFinding[]
  config_version_id?: number
  config_captured_at?: string
  evaluated_at: string
  evidence_stale?: boolean
  verdict_since?: string
  policy_revision?: number
  /** The policy has been edited since. */
  outdated?: boolean
  config_kind?: 'running' | 'startup'
  waiver_id?: number
  waiver_reason?: string
  waiver_expires?: string
  error?: string
}

export interface ComplianceWaiver {
  id: number
  policy_id: number
  device_id: number
  policy_name?: string
  hostname?: string
  reason: string
  created_by?: string
  created_at?: string
  expires_at: string
  ended_at?: string
  ended_by?: string
  ended_why?: string
  state?: WaiverState
}

export interface ComplianceRun {
  id: number
  trigger: ComplianceTrigger
  started_at: string
  finished_at?: string
  duration_ms?: number
  policies: number
  devices: number
  /** Configurations actually re-read. Zero on a quiet estate, and that zero is how the
   *  cache is seen to be working rather than the sweep to be broken. */
  evaluated: number
  changed: number
  posture: CompliancePosture
  error?: string
}

export interface ComplianceSnapshot {
  day: string
  policy_id: number
  posture: CompliancePosture
}

export interface ComplianceOverview {
  overview: {
    policies: number
    enabled: number
    /** Counts VERDICTS -- device and policy pairs. `devices` below counts devices. */
    posture: CompliancePosture
    expiring_waivers?: ComplianceWaiver[]
    last_run?: ComplianceRun
  }
  devices: { assessed: number; violating: number; unassessed: number }
  pending: boolean
  waiver_warning_days: number
  sweep_running: boolean
}

export interface ComplianceTemplate {
  key: string
  title: string
  summary: string
  /** What a pass does not prove. Shown wherever the template is offered. */
  caveat?: string
  policy: CompliancePolicy
}

export interface ComplianceCatalog {
  severities: { severity: ComplianceSeverity; label: string }[]
  verdicts: { verdict: ComplianceVerdict; label: string; describe: string; assessed: boolean; bad: boolean }[]
  rule_kinds: { kind: ComplianceRuleKind; label: string; describe: string; scoped: boolean; wordlist: boolean }[]
  secret_classes: { class: string; describe: string }[]
  platforms: { key: string; name: string; vendor: string; has_startup: boolean }[]
  config_kinds: ConfigKind[]
  defaults: CompliancePolicy
  templates: ComplianceTemplate[]
  limits: {
    max_rules: number
    max_pattern: number
    max_name: number
    max_text: number
    max_wordlist: number
    max_evidence: number
    waiver_max_days: number
    waiver_min_reason: number
    preview_max_devices: number
  }
  sweep_running: boolean
}

export interface CompliancePreview {
  in_scope: number
  /** Smaller than in_scope when the scope was sampled. */
  evaluated: number
  sampled: boolean
  posture: CompliancePosture
  results: ComplianceResult[]
  omitted: number
}

export type ConfigKind = 'running' | 'startup'

export type BackupOutcome = 'stored' | 'unchanged' | 'failed' | 'skipped'

export type ConfigHealth = 'ok' | 'never' | 'failing' | 'failed' | 'skipped' | 'off' | 'empty'

export interface ConfigVersion {
  id: number
  device_id: number
  hostname?: string
  platform?: string
  kind: ConfigKind
  version_no: number
  content_hash: string
  lines: number
  bytes: number
  secret_count: number
  captured_at: string
  changed_by: string
  changed_from: string
  change_event_id?: number
  attributed: boolean
  lines_added: number
  lines_removed: number
  summary: string
}

export interface ConfigState {
  device_id: number
  hostname: string
  platform: string
  enabled: boolean
  health: ConfigHealth
  last_checked_at?: string
  last_changed_at?: string
  last_outcome?: string
  last_error?: string
  consec_failures: number
  running_versions: number
  startup_versions: number
  // null means the platform has no separate startup configuration, which is neither
  // saved nor unsaved. Rendering it as "saved" would be an invention.
  unsaved: boolean | null
  next_due_at?: string
  supported: boolean
  has_startup: boolean
  has_credential: boolean
}

export interface BackupRun {
  id: number
  device_id: number
  started_at: string
  finished_at: string
  duration_ms: number
  outcome: BackupOutcome
  trigger: string
  error?: string
  running_version_id?: number
  startup_version_id?: number
  unsaved?: boolean | null
}

export interface HostKeyInfo {
  fingerprint: string
  key_type: string
  first_seen: string
  last_seen: string
  rejected_fingerprint?: string
  rejected_at?: string
}

export interface ConfigCapability {
  supported: boolean
  has_startup: boolean
  running_command: string
  startup_command: string
  volatile_rules: number
  attributable: boolean
}

export interface DeviceConfig {
  device_id: number
  hostname: string
  platform: string
  running: ConfigVersion[] | null
  startup: ConfigVersion[] | null
  runs: BackupRun[] | null
  host_key: HostKeyInfo | null
  state?: ConfigState
  capability?: ConfigCapability
}

export interface ConfigSummary {
  devices: number
  enabled: number
  with_backup: number
  never_run: number
  failing: number
  skipped: number
  unsaved: number
  versions: number
  changes_24h: number
  changes_7d: number
  unattributed_24h: number
  host_key_alerts: number
}

// What is stored and not shown, because it was masked under older rules and has not been
// masked again yet.
export interface MaskingBacklog {
  versions: number
  devices: number
  templates: number
  jobs: number
  tasks: number
}

export type DiffOp = '=' | '+' | '-'

export interface DiffLine {
  op: DiffOp
  old_no: number
  new_no: number
  text: string
  secret?: boolean
}

export interface DiffHunk {
  old_start: number
  old_count: number
  new_start: number
  new_count: number
  lines: DiffLine[]
  section?: string
}

export interface ConfigDiff {
  from_version: number
  to_version: number
  from_id: number
  to_id: number
  from_captured_at: string
  to_captured_at: string
  added: number
  removed: number
  hunks: DiffHunk[] | null
  truncated?: boolean
  secrets_changed: number
  identical: boolean
}

export interface ConfigMatch {
  device_id: number
  hostname: string
  platform: string
  version_id: number
  version_no: number
  kind: string
  captured_at: string
  line_no: number
  line: string
}

// ---- Traffic ----------------------------------------------------------------

export interface FlowNote { text: string; attention: boolean }

export interface FlowExporter {
  source_ip: string
  state: 'resolved' | 'unknown' | 'ignored'
  device_id?: number
  hostname?: string
  /** Somebody said whose it is, rather than inventory. */
  decided: boolean
  format?: string
  agent_ip?: string
  /** One packet in how many; 0 where the device does not say. */
  sampling: number
  sampling_override: number
  clock_skew_sec: number
  held: number
  first_seen: string
  last_seen: string
  silent: boolean
  datagrams: number
  records: number
  refused: number
  lost_pct: number
  notes: FlowNote[]
}

export interface FlowStatus {
  enabled: boolean
  listening?: string[]
  exporters: FlowExporter[]
  /** needs_device is a breakdown that means something for one device only. */
  dimensions: { id: string; label: string; note?: string; needs_device?: boolean }[]
  minute_days: number
  /** When the minutes begin, if traffic from before that is known by the hour. */
  minutes_from?: string
  hour_days: number
}

export interface FlowLine {
  key: string
  label: string
  note?: string
  /** What to filter by to look at only this. Absent where there is no such filter. */
  filter?: Record<string, string>
  bytes: number
  packets: number
  flows: number
  bps: number
  pct: number
  /** Bits a second, one for each of the answer's times. */
  series: number[] | null
}

export interface FlowBreakdown {
  by: string
  from: string
  to: string
  step_sec: number
  resolution: 'minute' | 'hour'
  times: string[]
  total: FlowLine
  top: FlowLine[]
  not_kept_apart: FlowLine
  /** Traffic whose address or port was not kept, so that the filter cannot be held against
   *  it. It is not in the total, and the most that could be missing from it. */
  unplaced: { bytes: number; packets: number }
  notes: string[]
}

export interface FlowRecord {
  first: string
  last: string
  device_id: number
  device: string
  in_if: number
  in_name?: string
  out_if: number
  out_name?: string
  observed: string
  src: string
  dst: string
  src_port: number
  dst_port: number
  proto: string
  app: string
  dscp: string
  tcp_flags?: string
  bytes: number
  packets: number
  flows: number
}

export interface FlowInterface {
  device_id: number
  hostname: string
  if_index: number
  name: string
  alias?: string
  speed_bps: number
  in_bps: number
  out_bps: number
  in_counted_bps: number | null
  out_counted_bps: number | null
  in_explained_pct: number | null
  out_explained_pct: number | null
  /** How much of the time asked for the figures are about. */
  compared_sec: number
}

export interface FlowInterfaces {
  from: string
  to: string
  interfaces: FlowInterface[]
  /** Busy by their counters, on devices that send flow data, and not in it. */
  unseen: Omit<FlowInterface, 'in_explained_pct' | 'out_explained_pct'>[]
}

export const api = {
  flowStatus: () => get<FlowStatus>('/flow/status'),
  flowBreakdown: (q: URLSearchParams, signal?: AbortSignal) => get<FlowBreakdown>(`/flow/breakdown?${q}`, signal),
  flowRecords: (q: URLSearchParams, signal?: AbortSignal) =>
    get<{ records: FlowRecord[]; more: boolean }>(`/flow/records?${q}`, signal),
  flowInterfaces: (q: URLSearchParams, signal?: AbortSignal) => get<FlowInterfaces>(`/flow/interfaces?${q}`, signal),
  decideFlowExporter: (body: { source_ip: string; state?: string; device_id?: number; sampling?: number }) =>
    post<{ source_ip: string }>('/flow/exporters/decide', body),

  login: (email: string, password: string) =>
    post<{ token: string; expires_at: string; user: User }>('/auth/login', { email, password }),
  logout: () => post<{ status: string }>('/auth/logout'),
  me: () => get<User>('/auth/me'),

  changePassword: (current_password: string, new_password: string) =>
    post<{ status: string; expires_at: string; other_sessions_ended: boolean }>(
      '/auth/password', { current_password, new_password },
    ),

  authMethods: () => get<AuthMethods>('/auth/methods'),
  sso: () => get<SSOOverview>('/sso'),
  createSSOProvider: (body: SSOProviderInput) => post<{ provider: SSOProvider }>('/sso/providers', body),
  updateSSOProvider: (id: number, body: SSOProviderInput) => put<{ provider: SSOProvider }>(`/sso/providers/${id}`, body),
  deleteSSOProvider: (id: number) => del<{ status: string }>(`/sso/providers/${id}`),
  checkSSOProvider: (body: SSOProviderInput) => post<SSOCheck>('/sso/providers/check', body),
  saveAuthSettings: (body: { require_sso: boolean; public_url: string }) =>
    put<{ settings: SSOOverview['settings'] }>('/sso/settings', body),
  users: () => get<UserList>('/users'),
  createUser: (body: { email: string; display_name: string; role: Role; password?: string; sso?: boolean }) =>
    post<{ user: User }>('/users', body),
  updateUser: (id: number, body: { display_name?: string; role?: Role; disabled?: boolean; break_glass?: boolean }) =>
    patch<{ user: User }>(`/users/${id}`, body),
  deleteUser: (id: number) => del<{ status: string }>(`/users/${id}`),
  resetPassword: (id: number, new_password: string) =>
    post<{ status: string; sessions_ended: boolean }>(`/users/${id}/password`, { new_password }),

  health: () => get<{ status: string; version: string; uptime_seconds: number }>('/health'),
  systemStats: () => get<SystemStats>('/system/stats'),
  nodes: () => get<ClusterOverview>('/system/nodes'),
  dashboard: () => get<DashboardSummary>('/dashboard/summary'),
  drivers: () => get<{ drivers: Driver[] }>('/drivers'),
  audit: (f: AuditFilters = {}) => get<AuditPage>(`/audit${auditQuery(f)}`),
  auditCatalog: () => get<AuditCatalog>('/audit/catalog'),

  events: (f: EventFilters = {}) => get<EventPage>(`/events${eventQuery(f)}`),
  eventHistogram: (window = '24h', bucket?: string) =>
    get<{ buckets: EventBucket[] | null; bucket_sec: number; window_sec: number }>(
      `/events/histogram?window=${window}${bucket ? `&bucket=${bucket}` : ''}`),
  eventSources: (state?: EventSourceState) =>
    get<{ sources: EventSource[] | null }>(`/events/sources${state ? `?state=${state}` : ''}`),
  ingestHealth: () => get<IngestHealth>('/events/health'),
  decideEventSource: (source_ip: string, state: EventSourceState, device_id?: number) =>
    post<{ source_ip: string; state: string }>('/events/sources/decide',
      { source_ip, state, device_id }),
  auditActivity: (days = 30) => get<{ buckets: AuditBucket[]; days: number }>(`/audit/activity?days=${days}`),
  auditObject: (kind: string, id: string) =>
    get<{ entries: AuditEntry[] }>(
      `/audit/object?object_kind=${encodeURIComponent(kind)}&object_id=${encodeURIComponent(id)}`,
    ),
  // The export is a browser navigation, not a fetch: the response is a file with a
  // Content-Disposition, and letting the browser handle it keeps the download out of
  // memory and gives the user their own browser's save dialog.
  auditExportUrl: (f: AuditFilters = {}) => `/api/v1/audit/export.csv${auditQuery(f)}`,

  devices: (params: Record<string, string | number> = {}) => {
    const q = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== '' && v !== undefined).map(([k, v]) => [k, String(v)]),
    )
    const qs = q.toString()
    return get<{ devices: Device[]; total: number; limit: number; offset: number }>(
      `/devices${qs ? `?${qs}` : ''}`,
    )
  },
  device: (id: number) =>
    get<{
      device: Device
      dependency?: Dependency
      upstream?: { id: number; hostname: string; status: string }
      root_cause?: { id: number; hostname: string }
      driver?: { key: string; display_name: string; vendor: string; neighbor_protocols: string[] | null; route_table: boolean }
    }>(`/devices/${id}`),
  deviceInterfaces: (id: number) => get<{ interfaces: Interface[] }>(`/devices/${id}/interfaces`),
  updateDevice: (id: number, fields: Record<string, unknown>) =>
    patch<{ device: Device }>(`/devices/${id}`, fields),
  deleteDevice: (id: number) => del<{ status: string }>(`/devices/${id}`),

  deviceSeries: (id: number, metric: string, range = '6h', buckets = 300) =>
    get<{ metric: string; from: string; to: string; points: SeriesPoint[] }>(
      `/devices/${id}/metrics?metric=${encodeURIComponent(metric)}&range=${range}&buckets=${buckets}`,
    ),
  interfaceSeries: (id: number, metric: string, range = '6h', buckets = 300) =>
    get<{ metric: string; from: string; to: string; points: SeriesPoint[] }>(
      `/interfaces/${id}/metrics?metric=${encodeURIComponent(metric)}&range=${range}&buckets=${buckets}`,
    ),

  topology: () => get<Topology>('/topology'),
  rebuildTopology: () =>
    post<{ links_resolved: number; dependencies_computed: number }>('/topology/rebuild'),
  setRoots: (device_ids: number[]) =>
    put<{ roots: number[]; links_resolved: number; dependencies_computed: number }>(
      '/topology/roots',
      { device_ids },
    ),

  /** Lists alerts.
   *
   *  params.state: "open" (default), "resolved", "all", or a concrete state.
   *  params.suppressed: omit for both, false for only what reached a human,
   *  true for only what was withheld. */
  alerts: (params: Record<string, string | number | boolean> = {}) => {
    const q = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v !== '' && v !== undefined).map(([k, v]) => [k, String(v)]),
    )
    const qs = q.toString()
    return get<{ alerts: Alert[]; total: number }>(`/alerts${qs ? `?${qs}` : ''}`)
  },
  ackAlert: (id: number) => post<{ status: string }>(`/alerts/${id}/ack`),
  /** Resolve an alert because an operator says it is over. Distinct from
   *  acknowledging, which says somebody has seen one that is still true. Needed for
   *  event rules that clear manually: nothing will ever arrive to close those. */
  closeAlert: (id: number) => post<{ closed: number }>(`/alerts/${id}/close`),
  setActioned: (id: number, actioned: boolean) =>
    post<{ actioned: boolean }>(`/alerts/${id}/actioned`, { actioned }),
  noiseStats: (window = '24h') => get<NoiseStats>(`/alerts/noise-stats?window=${window}`),
  incidents: (state?: 'open' | 'resolved' | 'all') =>
    get<{ incidents: Incident[]; total: number }>(`/incidents${state ? `?state=${state}` : ''}`),
  incident: (id: number) => get<IncidentDetail>(`/incidents/${id}`),
  ruleQuality: (window = '168h') =>
    get<{ window_hours: number; rules: RuleQuality[] }>(`/alerts/rule-quality?window=${window}`),

  maintenance: (state?: 'active' | 'scheduled' | 'past' | 'all') =>
    get<{ maintenance: MaintenanceWindow[]; total: number; estate: number }>(
      `/maintenance${state ? `?state=${state}` : ''}`),
  maintenanceWindow: (id: number) =>
    get<{ maintenance: MaintenanceWindow; coverage: MaintenanceCoverage }>(`/maintenance/${id}`),
  previewMaintenance: (selector: Selector) =>
    post<MaintenanceCoverage>('/maintenance/preview', { selector }),
  saveMaintenance: (body: Record<string, unknown>, id?: number) =>
    id
      ? put<{ maintenance: MaintenanceWindow }>(`/maintenance/${id}`, body)
      : post<{ maintenance: MaintenanceWindow }>('/maintenance', body),
  endMaintenance: (id: number) =>
    post<{ maintenance: MaintenanceWindow }>(`/maintenance/${id}/end`),
  deleteMaintenance: (id: number) => del<{ status: string }>(`/maintenance/${id}`),

  rules: () => get<{ rules: AlertRule[] }>('/alert-rules'),
  metricCatalog: () =>
    get<{ metrics: MetricInfo[]; seen_window: string }>('/metrics/catalog'),
  /** The notifications this build can name, plus the syslog vocabularies. Served so
   *  the editor offers "linkDown" rather than asking for an OID from memory. */
  eventCatalog: () =>
    get<{
      traps: TrapInfo[]
      severities: { num: number; name: string }[]
      facilities: { num: number; name: string }[]
      severity_note: string
    }>('/events/catalog'),
  previewRule: (draft: Record<string, unknown>, backtest?: string) =>
    post<RulePreview>(
      backtest ? `/alert-rules/preview?backtest=${encodeURIComponent(backtest)}`
        : '/alert-rules/preview',
      draft,
    ),
  saveRule: (rule: Record<string, unknown>, id?: number) =>
    id ? put<{ rule: AlertRule }>(`/alert-rules/${id}`, rule) : post<{ rule: AlertRule }>('/alert-rules', rule),
  deleteRule: (id: number) => del<{ status: string }>(`/alert-rules/${id}`),

  discoveryJobs: () => get<{ jobs: DiscoveryJob[] }>('/discovery/jobs'),
  discoveryJob: (id: number) => get<{ job: DiscoveryJob }>(`/discovery/jobs/${id}`),
  createDiscovery: (body: {
    name?: string
    seeds: string[]
    credential_ids: number[]
    site_id?: number | null
    max_depth: number
  }) => post<{ job: DiscoveryJob }>('/discovery/jobs', body),

  credentials: () => get<{ credentials: Credential[] }>('/credentials'),
  createCredential: (body: Record<string, unknown>) =>
    post<{ credential: Credential }>('/credentials', body),
  deleteCredential: (id: number) => del<{ status: string }>(`/credentials/${id}`),

  notifySummary: () => get<{
    summary: NotifySummary
    dispatcher_running: boolean
    last_cycle?: NotifyCycle
  }>('/notify/summary'),
  channels: () => get<{ channels: Channel[] | null; kinds: ChannelKind[] }>('/notify/channels'),
  saveChannel: (body: Record<string, unknown>, id?: number) =>
    id
      ? put<Channel>(`/notify/channels/${id}`, body)
      : post<Channel>('/notify/channels', body),
  deleteChannel: (id: number) => del<{ status: string }>(`/notify/channels/${id}`),
  testChannel: (id: number) =>
    post<{ status: string; outbox_id: number; note: string }>(
      `/notify/channels/${id}/test`, {}),

  notifyRoutes: () => get<{ routes: NotifyRoute[] | null }>('/notify/routes'),
  saveNotifyRoute: (body: Record<string, unknown>, id?: number) =>
    id
      ? put<NotifyRoute>(`/notify/routes/${id}`, body)
      : post<NotifyRoute>('/notify/routes', body),
  deleteNotifyRoute: (id: number) => del<{ status: string }>(`/notify/routes/${id}`),

  deliveries: (f: { channel_id?: number; outcome?: string; limit?: number } = {}) => {
    const p = new URLSearchParams()
    if (f.channel_id) p.set('channel_id', String(f.channel_id))
    if (f.outcome) p.set('outcome', f.outcome)
    if (f.limit) p.set('limit', String(f.limit))
    const q = p.toString()
    return get<{ deliveries: Delivery[] | null; total: number }>(
      `/notify/deliveries${q ? `?${q}` : ''}`)
  },
  notifyOutbox: (f: { state?: OutboxState; limit?: number } = {}) => {
    const p = new URLSearchParams()
    if (f.state) p.set('state', f.state)
    if (f.limit) p.set('limit', String(f.limit))
    const q = p.toString()
    return get<{ outbox: OutboxItem[] | null }>(`/notify/outbox${q ? `?${q}` : ''}`)
  },

  configSummary: () => get<{
    summary: ConfigSummary
    redaction_baseline_rules: number
    secret_classes: string[]
    scheduler_enabled: boolean
    masking: { revision: number; waiting: MaskingBacklog; total: number }
  }>('/config/summary'),
  remaskConfigs: () => post<{ queued: MaskingBacklog; note: string }>('/config/remask', {}),
  configState: (f: { health?: string; platform?: string; q?: string } = {}) => {
    const p = new URLSearchParams()
    if (f.health) p.set('health', f.health)
    if (f.platform) p.set('platform', f.platform)
    if (f.q) p.set('q', f.q)
    const q = p.toString()
    return get<{ devices: ConfigState[] | null; count: number }>(`/config/state${q ? `?${q}` : ''}`)
  },
  configChanges: (f: { since?: string; device_id?: number; attributed?: boolean; limit?: number } = {}) => {
    const p = new URLSearchParams()
    if (f.since) p.set('since', f.since)
    if (f.device_id) p.set('device_id', String(f.device_id))
    if (f.attributed) p.set('attributed', 'true')
    if (f.limit) p.set('limit', String(f.limit))
    const q = p.toString()
    return get<{ changes: ConfigVersion[] | null; count: number }>(`/config/changes${q ? `?${q}` : ''}`)
  },
  deviceConfig: (id: number) => get<DeviceConfig>(`/devices/${id}/config`),
  configVersion: (id: number) =>
    get<{ version: ConfigVersion; text: string; redacted: boolean; note: string }>(
      `/config/versions/${id}`),
  configDiff: (to: number, from?: number) =>
    get<{ diff: ConfigDiff; device: { id: number; hostname: string }; kind: ConfigKind }>(
      `/config/diff?to=${to}${from ? `&from=${from}` : ''}`),
  configSearch: (pattern: string, kind: ConfigKind = 'running') =>
    get<{ matches: ConfigMatch[] | null; count: number; devices: number; not_searched: number; note: string }>(
      `/config/search?pattern=${encodeURIComponent(pattern)}&kind=${kind}`),
  backupNow: (id: number) =>
    post<{ device_id: number; outcome?: BackupOutcome; ran?: boolean; queued?: boolean }>(
      `/devices/${id}/config/backup?wait=1`, {}),
  setBackupEnabled: (id: number, enabled: boolean) =>
    post<{ device_id: number; enabled: boolean }>(`/devices/${id}/config/enabled`, { enabled }),
  forgetHostKey: (id: number) =>
    del<{ device_id: number; forgotten: string; note: string }>(`/devices/${id}/config/host-key`),
  // Not a JSON call: the unredacted body is served as a file download, and it is the
  // one response in the product that must not pass through the shared fetch helper --
  // which would put the estate's credentials into a promise chain and, on an error
  // path, into a logged message.
  configRawURL: (id: number) => `/api/v1/config/versions/${id}/raw`,

  reportCatalog: () => get<ReportCatalog>('/reports/catalog'),
  reportDefs: () => get<{ reports: ReportDef[] | null; scheduler_running: boolean }>(
    '/reports/defs'),
  saveReportDef: (body: Record<string, unknown>, id?: number) =>
    id
      ? put<ReportDef>(`/reports/defs/${id}`, body)
      : post<ReportDef>('/reports/defs', body),
  deleteReportDef: (id: number) => del<{ deleted: number }>(`/reports/defs/${id}`),
  // A POST, and 202 rather than 200: the figures are not ready when this returns. The
  // run row comes back so the page has something to poll instead of an operator having
  // to guess whether the button worked.
  runReport: (id: number, body: { period?: ReportPeriod; period_start?: string; period_end?: string } = {}) =>
    post<{ run: ReportRun; note: string }>(`/reports/defs/${id}/run`, body),
  reportRuns: (f: { kind?: ReportKind; state?: ReportRunState; def_id?: number; limit?: number } = {}) => {
    const p = new URLSearchParams()
    if (f.kind) p.set('kind', f.kind)
    if (f.state) p.set('state', f.state)
    if (f.def_id) p.set('def_id', String(f.def_id))
    if (f.limit) p.set('limit', String(f.limit))
    const q = p.toString()
    return get<{ runs: ReportRun[] | null; total: number }>(`/reports/runs${q ? `?${q}` : ''}`)
  },
  slaCatalog: () => get<SLACatalog>('/sla/catalog'),
  slaOverview: () => get<{ overview: SLAOverview; evaluator_running: boolean }>('/sla/overview'),
  slaObjectives: () => get<{ objectives: SLAObjective[] | null; evaluator_running: boolean }>(
    '/sla/objectives'),
  slaObjective: (id: number, periods = 24) =>
    get<SLAHistory>(`/sla/objectives/${id}?periods=${periods}`),
  saveSLAObjective: (body: Record<string, unknown>, id?: number) =>
    id ? put<SLAObjective>(`/sla/objectives/${id}`, body)
       : post<SLAObjective>('/sla/objectives', body),
  deleteSLAObjective: (id: number) => del<void>(`/sla/objectives/${id}`),
  evaluateSLAObjective: (id: number) => post<SLAPeriod>(`/sla/objectives/${id}/evaluate`),
  slaExportURL: (periodID: number) => `/api/v1/sla/periods/${periodID}/export.csv`,

  // --- Configuration compliance ---------------------------------------
  complianceCatalog: () => get<ComplianceCatalog>('/compliance/catalog'),
  complianceOverview: () => get<ComplianceOverview>('/compliance/overview'),
  compliancePolicies: () =>
    get<{ policies: CompliancePolicy[]; sweep_running: boolean }>('/compliance/policies'),
  compliancePolicy: (id: number, days = 90) =>
    get<{
      policy: CompliancePolicy
      history: ComplianceSnapshot[]
      waivers: ComplianceWaiver[]
      /** More than waivers.length when the register is longer than one page of it. */
      waivers_total: number
      sweep_running: boolean
    }>(`/compliance/policies/${id}?days=${days}`),
  saveCompliancePolicy: (body: Record<string, unknown>, id?: number) =>
    id ? put<{ policy: CompliancePolicy; sweep_running: boolean }>(`/compliance/policies/${id}`, body)
       : post<{ policy: CompliancePolicy; sweep_running: boolean }>('/compliance/policies', body),
  deleteCompliancePolicy: (id: number) => del<void>(`/compliance/policies/${id}`),
  // Waits for the verdicts. Somebody pressed a button, and a page that then showed them
  // the figures from before they pressed it would be answering a different question.
  evaluateCompliancePolicy: (id: number) =>
    post<{ policy_id: number; ran: boolean; run?: ComplianceRun }>(
      `/compliance/policies/${id}/evaluate?wait=1`),
  // Stores nothing. `id` names the policy a draft is an edit of, so that the waivers
  // already granted under it are applied and the preview agrees with what saving shows.
  previewCompliancePolicy: (body: Record<string, unknown>, id?: number) =>
    post<{ preview: CompliancePreview; policy: CompliancePolicy }>(
      '/compliance/preview', id ? { ...body, id } : body),
  complianceResults: (
    id: number,
    f: { verdict?: ComplianceVerdict; q?: string; limit?: number; offset?: number } = {},
  ) => {
    const p = new URLSearchParams()
    if (f.verdict) p.set('verdict', f.verdict)
    if (f.q) p.set('q', f.q)
    if (f.limit) p.set('limit', String(f.limit))
    if (f.offset) p.set('offset', String(f.offset))
    const q = p.toString()
    return get<{ results: ComplianceResult[]; total: number }>(
      `/compliance/policies/${id}/results${q ? `?${q}` : ''}`)
  },
  complianceResult: (id: number, device: number) =>
    get<{ result: ComplianceResult; outdated: boolean }>(
      `/compliance/policies/${id}/results/${device}`),
  complianceExportURL: (id: number) => `/api/v1/compliance/policies/${id}/export.csv`,
  deviceCompliance: (id: number) =>
    get<{ device_id: number; results: ComplianceResult[]; posture: CompliancePosture }>(
      `/devices/${id}/compliance`),
  complianceRuns: (limit = 15) =>
    get<{ runs: ComplianceRun[]; sweep_running: boolean }>(`/compliance/runs?limit=${limit}`),
  grantComplianceWaiver: (body: { policy_id: number; device_id: number; reason: string; days: number }) =>
    post<ComplianceWaiver>('/compliance/waivers', body),
  revokeComplianceWaiver: (id: number) =>
    post<ComplianceWaiver>(`/compliance/waivers/${id}/revoke`),

  reportRun: (id: number, limit = 200, offset = 0) =>
    get<{
      run: ReportRun
      columns: ReportColumn[]
      subject_noun: string
      rows: ReportRow[] | null
      total: number
      period_label: string
    }>(`/reports/runs/${id}?limit=${limit}&offset=${offset}`),
  deleteReportRun: (id: number) => del<{ deleted: number }>(`/reports/runs/${id}`),
  // A file download, so it is a URL and not a fetch: the browser names the file from
  // Content-Disposition, and putting a CSV through the JSON helper would mean holding
  // an estate's worth of rows in a string first.
  reportExportURL: (id: number) => `/api/v1/reports/runs/${id}/export.csv`,

  // --- Configuration push ---------------------------------------------
  pushCapabilities: () => get<PushCapabilities>('/push/capabilities'),
  pushOverview: () => get<PushOverview>('/push/overview'),

  pushTemplates: () => get<{ templates: PushTemplate[] | null }>('/push/templates'),
  pushTemplate: (id: number) => get<PushTemplate>(`/push/templates/${id}`),
  savePushTemplate: (body: Record<string, unknown>, id?: number) =>
    id
      ? put<PushTemplate>(`/push/templates/${id}`, body)
      : post<PushTemplate>('/push/templates', body),
  deletePushTemplate: (id: number) => del<void>(`/push/templates/${id}`),
  // The unredacted body, served as a plain fetch to an administrator-only route that
  // writes its audit row before the first byte. Named "reveal" rather than "get"
  // because that is what it is.
  revealPushTemplate: (id: number) =>
    get<{ id: number; name: string; body: string }>(`/push/templates/${id}/raw`),

  // Creating a job PLANS it. Nothing is sent. 202, because the plan is not ready when
  // this returns and a 201 implying it was would have the page render an empty plan
  // once before the real one arrives.
  pushScope: (selector: Selector) => post<PushScope>('/push/scope', { selector }),
  createPushJob: (body: Record<string, unknown>) => post<PushJob>('/push/jobs', body),
  pushJobs: (f: { state?: PushJobState; kind?: PushKind; limit?: number } = {}) => {
    const p = new URLSearchParams()
    if (f.state) p.set('state', f.state)
    if (f.kind) p.set('kind', f.kind)
    if (f.limit) p.set('limit', String(f.limit))
    const q = p.toString()
    return get<{ jobs: PushJob[] | null }>(`/push/jobs${q ? `?${q}` : ''}`)
  },
  pushJob: (id: number) => get<{
    job: PushJob
    tasks: PushTask[] | null
    overlaps: PushOverlap[] | null
    can_apply: boolean
    four_eyes: boolean
  }>(`/push/jobs/${id}`),
  pushTask: (id: number) => get<{ task: PushTask; describe: string }>(`/push/tasks/${id}`),
  // The one call in this product that changes a network.
  applyPushJob: (id: number) => post<PushJob>(`/push/jobs/${id}/apply`),
  cancelPushJob: (id: number) =>
    post<{ cancelled: boolean; was: PushJobState; note: string }>(`/push/jobs/${id}/cancel`),
  deletePushJob: (id: number) => del<void>(`/push/jobs/${id}`),

  pathTrace: (src: string, dst: string, startDeviceId?: number) => {
    const q = new URLSearchParams({ src, dst })
    if (startDeviceId) q.set('start_device_id', String(startDeviceId))
    return get<PathResult>(`/path-trace?${q.toString()}`)
  },
}
