import { useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  type AlertRule, type ClearMode, type Comparison, type Device, type EventKind,
  type EventMatch, type MetricInfo, type RuleKind, type RulePreview, type RuleQuality,
  type RuleWarning, type Selector, type Severity, type TrapInfo,
} from '../lib/api'
import { Banner, Card, Empty, Field, Spinner, Stat } from '../components/Primitives'
import { SeverityBadge } from '../components/Status'
import { formatDuration, formatMetric } from '../lib/format'

const SEVERITIES: Severity[] = ['info', 'warning', 'minor', 'major', 'critical']

const COMPARISONS: { value: Comparison; label: string }[] = [
  { value: 'gt', label: 'is greater than' },
  { value: 'gte', label: 'is at least' },
  { value: 'lt', label: 'is less than' },
  { value: 'lte', label: 'is at most' },
  { value: 'eq', label: 'equals' },
  { value: 'neq', label: 'does not equal' },
]

/** Hold-downs an operator actually wants, rather than a bare seconds box. The box is
 *  still there for anything else; these are the answers that are usually right. */
const HOLD_PRESETS = [0, 60, 180, 300, 600, 900, 1800]

/** Counting windows for an event rule. The floor is a minute, because a window shorter
 *  than one alerting cycle can hold events the next cycle has already dropped out of
 *  it, so the rule fires or not on scheduling jitter. */
const WINDOW_PRESETS = [60, 300, 600, 1800, 3600, 21600, 86400]

const CLEAR_MODES: { value: ClearMode; label: string; help: string }[] = [
  {
    value: 'window',
    label: 'when the events stop',
    help: 'Closes once the window no longer holds enough matching events. That is the '
      + 'noise stopping, not the fault being fixed — and the alert will say so.',
  },
  {
    value: 'match',
    label: 'when a clearing event arrives',
    help: 'linkUp after linkDown, an adjacency coming back. The only mode that closes '
      + 'on evidence rather than on silence, and the right one wherever the equipment '
      + 'sends the paired event.',
  },
  {
    value: 'manual',
    label: 'only when a person closes it',
    help: 'For something irreversible: a configuration was written, a device rebooted. '
      + 'Nothing will ever arrive to say that is no longer the case, so an automatic '
      + 'expiry would quietly close a record nobody had looked at.',
  },
]

interface Draft {
  id?: number
  name: string
  description: string
  enabled: boolean
  kind: RuleKind
  target_kind: 'device' | 'interface'
  metric: string
  comparison: Comparison
  threshold: number
  for_duration_sec: number
  clear_duration_sec: number
  severity: Severity
  roles: string[]
  platforms: string[]
  deviceIDs: number[]
  physical_only: boolean

  // The event half. Held alongside the metric half rather than in a separate draft
  // type, so switching kind mid-edit keeps the name, description, scope and severity —
  // which is what somebody who picked the wrong kind first actually wants.
  occurrences: number
  window_sec: number
  clear_mode: ClearMode
  match: EventMatch
  clear_match: EventMatch
}

function emptyDraft(): Draft {
  return {
    name: '', description: '', enabled: true, kind: 'metric', target_kind: 'device',
    metric: '', comparison: 'gt', threshold: 90,
    for_duration_sec: 300, clear_duration_sec: 300, severity: 'warning',
    roles: [], platforms: [], deviceIDs: [], physical_only: true,
    occurrences: 1, window_sec: 600, clear_mode: 'window',
    match: {}, clear_match: {},
  }
}

function toDraft(r: AlertRule): Draft {
  const sel = r.selector ?? {}
  return {
    id: r.id,
    name: r.name,
    description: r.description ?? '',
    enabled: r.enabled,
    target_kind: r.target_kind,
    metric: r.metric,
    comparison: r.comparison,
    threshold: r.threshold,
    for_duration_sec: r.for_duration_sec,
    clear_duration_sec: r.clear_duration_sec,
    severity: r.severity,
    roles: sel.roles ?? [],
    platforms: sel.platforms ?? [],
    deviceIDs: sel.device_ids ?? [],
    physical_only: sel.physical_only === true,
    kind: r.kind ?? 'metric',
    occurrences: r.occurrences || 1,
    window_sec: r.window_sec || 600,
    clear_mode: (r.clear_mode || 'window') as ClearMode,
    match: r.match ?? {},
    clear_match: r.clear_match ?? {},
  }
}

function selectorOf(d: Draft): Selector {
  const sel: Selector = {}
  if (d.roles.length) sel.roles = d.roles
  if (d.platforms.length) sel.platforms = d.platforms
  if (d.deviceIDs.length) sel.device_ids = d.deviceIDs
  if (d.target_kind === 'interface' && d.physical_only) sel.physical_only = true
  return sel
}

/** Strips a match of the fields the operator left empty.
 *
 *  Sending `{"trap_oids": []}` and sending nothing mean the same thing to the server,
 *  but an empty array in a stored rule reads as a deliberate choice to somebody
 *  looking at the row later. */
function cleanMatch(m: EventMatch): EventMatch {
  const out: EventMatch = {}
  if (m.kinds?.length) out.kinds = m.kinds
  if (m.min_severity_num !== undefined && m.min_severity_num !== null) {
    out.min_severity_num = m.min_severity_num
  }
  if (m.facilities?.length) out.facilities = m.facilities
  if (m.trap_oids?.length) out.trap_oids = m.trap_oids
  if (m.app_names?.length) out.app_names = m.app_names
  if (m.pattern?.trim()) out.pattern = m.pattern.trim()
  return out
}

/** True when a match says anything beyond which transport delivered the event.
 *
 *  "Every trap" is not a rule: it fires on the first one that arrives and never stops.
 *  The server refuses it, and the editor should not let somebody get as far as pressing
 *  Save to find that out. */
function isNarrowed(m: EventMatch): boolean {
  const c = cleanMatch(m)
  return c.min_severity_num !== undefined || !!c.facilities?.length
    || !!c.trap_oids?.length || !!c.app_names?.length || !!c.pattern
}

/** The wire form, used for both the save and the preview. One function so the thing
 *  previewed is byte-for-byte the thing saved. */
function wireOf(d: Draft): Record<string, unknown> {
  const common = {
    name: d.name,
    description: d.description,
    enabled: d.enabled,
    kind: d.kind,
    target_kind: d.target_kind,
    severity: d.severity,
    selector: selectorOf(d),
  }
  if (d.kind === 'event') {
    // metric, comparison, threshold and the two durations are deliberately absent.
    // The server sets the first three and refuses the last two, because
    // occurrences-within-a-window already is a hold-down and two on one rule is a rule
    // whose timing nobody can predict.
    return {
      ...common,
      occurrences: Number(d.occurrences),
      window_sec: Number(d.window_sec),
      clear_mode: d.clear_mode,
      match: cleanMatch(d.match),
      clear_match: d.clear_mode === 'match' ? cleanMatch(d.clear_match) : {},
    }
  }
  return {
    ...common,
    metric: d.metric,
    comparison: d.comparison,
    threshold: Number(d.threshold),
    for_duration_sec: Number(d.for_duration_sec),
    clear_duration_sec: Number(d.clear_duration_sec),
  }
}

function toggleIn<T>(list: T[], v: T): T[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v]
}

function describeScope(sel: Selector): string {
  const parts: string[] = []
  if (sel.roles?.length) parts.push(sel.roles.join(', '))
  if (sel.platforms?.length) parts.push(`platform ${sel.platforms.join(', ')}`)
  if (sel.device_ids?.length) parts.push(`${sel.device_ids.length} named`)
  if (sel.physical_only) parts.push('physical')
  return parts.join(' · ')
}

export function RulesPage() {
  const [rules, setRules] = useState<AlertRule[]>([])
  const [catalog, setCatalog] = useState<MetricInfo[]>([])
  const [devices, setDevices] = useState<Device[]>([])
  const [quality, setQuality] = useState<RuleQuality[]>([])
  const [qualityWindow, setQualityWindow] = useState(168)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [draft, setDraft] = useState<Draft | null>(null)
  const [saving, setSaving] = useState(false)
  const [traps, setTraps] = useState<TrapInfo[]>([])
  const [facilities, setFacilities] = useState<{ num: number; name: string }[]>([])
  const [severities, setSeverities] = useState<{ num: number; name: string }[]>([])

  const load = () => {
    api.rules()
      .then((r) => { setRules(r.rules ?? []); setError('') })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
    api.ruleQuality('168h')
      .then((r) => { setQuality(r.rules ?? []); setQualityWindow(r.window_hours) })
      .catch(() => setQuality([]))
  }

  useEffect(() => {
    load()
    api.metricCatalog()
      .then((r) => setCatalog(r.metrics ?? []))
      .catch((e) => setError(e.message))
    api.devices({ limit: 1000 }).then((r) => setDevices(r.devices ?? [])).catch(() => {})
    api.eventCatalog()
      .then((r) => {
        setTraps(r.traps ?? [])
        setFacilities(r.facilities ?? [])
        setSeverities(r.severities ?? [])
      })
      .catch(() => {})
  }, [])

  const roles = useMemo(
    () => [...new Set(devices.map((d) => d.role).filter(Boolean))].sort(), [devices])
  const platforms = useMemo(
    () => [...new Set(devices.map((d) => d.platform).filter(Boolean))].sort(), [devices])

  const metricsFor = (kind: 'device' | 'interface') =>
    catalog.filter((m) => m.target === kind)

  const beginNew = () => {
    const d = emptyDraft()
    const first = metricsFor('device').find((m) => m.thresholdable && m.seen)
      ?? metricsFor('device').find((m) => m.thresholdable)
    if (first) applyMetric(d, first)
    setDraft(d)
  }

  const beginNewEvent = () => {
    const d = emptyDraft()
    d.kind = 'event'
    // Seeded with linkDown rather than left blank: an empty match is refused, and the
    // first thing almost everybody writes an event rule for is a port going down.
    const linkDown = traps.find((t) => t.name === 'linkDown')
    d.match = { kinds: ['trap'], trap_oids: linkDown ? [linkDown.oid] : [] }
    d.target_kind = 'interface'
    d.occurrences = 3
    d.window_sec = 600
    d.severity = 'major'
    setDraft(d)
  }

  /** Switching kind keeps everything the two have in common. Somebody who picked the
   *  wrong kind first has already typed a name, a description and a scope, and
   *  throwing those away to punish the mistake is how a form gets abandoned. */
  const chooseRuleKind = (kind: RuleKind) => {
    if (!draft || draft.kind === kind) return
    const next: Draft = { ...draft, kind }
    if (kind === 'event') {
      if (!isNarrowed(next.match)) {
        const linkDown = traps.find((t) => t.name === 'linkDown')
        next.match = { kinds: ['trap'], trap_oids: linkDown ? [linkDown.oid] : [] }
      }
    } else if (!next.metric) {
      const first = metricsFor(next.target_kind).find((m) => m.thresholdable && m.seen)
        ?? metricsFor(next.target_kind).find((m) => m.thresholdable)
      if (first) applyMetric(next, first)
    }
    setDraft(next)
  }

  /** Choosing a metric reseeds the comparison and the threshold, because the
   *  defaults carried over from the previous metric are almost always wrong for the
   *  new one — 90 is a sensible CPU percentage and a nonsensical error rate. */
  const applyMetric = (d: Draft, m: MetricInfo) => {
    d.metric = m.name
    if (m.suggested_comparison) d.comparison = m.suggested_comparison
    if (m.suggested_threshold !== undefined) d.threshold = m.suggested_threshold
  }

  const chooseMetric = (name: string) => {
    if (!draft) return
    const m = catalog.find((x) => x.name === name)
    const next = { ...draft, metric: name }
    if (m) applyMetric(next, m)
    setDraft(next)
  }

  const chooseKind = (kind: 'device' | 'interface') => {
    if (!draft) return
    const next = { ...draft, target_kind: kind }
    if (next.kind === 'metric') {
      const first = metricsFor(kind).find((m) => m.thresholdable && m.seen)
        ?? metricsFor(kind).find((m) => m.thresholdable)
      if (first) applyMetric(next, first)
    }
    setDraft(next)
  }

  const save = async () => {
    if (!draft) return
    setSaving(true)
    setError('')
    try {
      await api.saveRule(wireOf(draft), draft.id)
      setNotice(draft.id
        ? 'Rule updated. Its open alerts were resolved so the new threshold is judged cleanly.'
        : 'Rule created.')
      setDraft(null)
      load()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const remove = async (r: AlertRule) => {
    setError('')
    try {
      await api.deleteRule(r.id)
      setNotice(`Deleted "${r.name}".`)
      load()
    } catch (e) {
      setError((e as Error).message)
    }
  }

  // Toggling sends the whole rule back, so it goes through the same wire shape the
  // editor uses. It once sent the rule as the API had rendered it, which meant
  // flipping "enabled" also reset the hold-down to zero.
  const toggle = async (r: AlertRule) => {
    try {
      await api.saveRule(wireOf({ ...toDraft(r), enabled: !r.enabled }), r.id)
      setNotice(`"${r.name}" ${r.enabled ? 'disabled' : 'enabled'}.`)
      load()
    } catch (e) {
      setError((e as Error).message)
    }
  }

  if (loading) return <Spinner />

  return (
    <div className="stack">
      <div className="row row-wrap">
        <div>
          <h1>Alert rules</h1>
          <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
            Two kinds, one list. A <strong>threshold</strong> rule compares the latest
            sample against a number. An <strong>event</strong> rule counts what a device
            pushed — syslog and traps — inside a window. Both raise the same alerts and
            obey the same suppression; what differs is that an event never says it is
            over, so an event rule has to be told how it is allowed to end.
          </div>
        </div>
        <div className="spacer" />
        {!draft && (
          <div className="row" style={{ gap: 8 }}>
            <button className="btn" onClick={beginNewEvent}>New event rule</button>
            <button className="btn btn-primary" onClick={beginNew}>New threshold rule</button>
          </div>
        )}
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}

      {draft && (
        <RuleEditor
          draft={draft}
          setDraft={setDraft}
          catalog={catalog}
          metricsFor={metricsFor}
          chooseMetric={chooseMetric}
          chooseKind={chooseKind}
          chooseRuleKind={chooseRuleKind}
          traps={traps}
          facilities={facilities}
          severities={severities}
          roles={roles}
          platforms={platforms}
          devices={devices}
          onSave={save}
          onCancel={() => setDraft(null)}
          saving={saving}
        />
      )}

      <Card
        title="Rule quality"
        note={
          <>
            Fired versus actioned over the last {formatDuration(qualityWindow * 3600)}.
            A rule that fires constantly and is never acted on is costing attention and
            buying nothing — this table names those rules instead of leaving you to guess.
          </>
        }
        bodyless
      >
        {quality.length === 0 ? (
          <Empty title="Not enough history yet">
            Quality scoring needs alerts that have been opened and triaged. Come back
            after a few days of operation.
          </Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Rule</th>
                  <th className="num">Fired</th>
                  <th className="num">Actioned</th>
                  <th className="num">Action rate</th>
                  <th>Recommendation</th>
                </tr>
              </thead>
              <tbody>
                {quality.map((q) => (
                  <tr key={q.rule_id}>
                    <td>{q.rule_name}</td>
                    <td className="num">{q.fired}</td>
                    <td className="num">{q.actioned}</td>
                    <td className="num">
                      <div className="row" style={{ gap: 8, justifyContent: 'flex-end' }}>
                        <span>{(q.action_rate * 100).toFixed(0)}%</span>
                        <div className="bar-track" style={{ width: 54 }}>
                          <div
                            className="bar-fill"
                            style={{
                              width: `${Math.min(100, q.action_rate * 100)}%`,
                              background: q.action_rate >= 0.5 ? 'var(--good)'
                                : q.action_rate > 0 ? 'var(--warning)' : 'var(--critical)',
                            }}
                          />
                        </div>
                      </div>
                    </td>
                    <td style={{ color: 'var(--text-secondary)' }}>{q.recommendation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title={`Rules (${rules.length})`} bodyless>
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Rule</th>
                <th>Severity</th>
                <th>Condition</th>
                <th className="num">Hold / window</th>
                <th>Clears</th>
                <th>Scope</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rules.map((r) => {
                const cmp = COMPARISONS.find((c) => c.value === r.comparison)?.label ?? r.comparison
                const info = catalog.find((m) => m.name === r.metric)
                const scope = describeScope(r.selector ?? {})
                return (
                  <tr key={r.id} style={r.enabled ? undefined : { opacity: 0.55 }}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{r.name}</div>
                      {r.description && (
                        <div style={{ fontSize: 11.5, color: 'var(--text-tertiary)', maxWidth: 380 }}>
                          {r.description}
                        </div>
                      )}
                    </td>
                    <td><SeverityBadge severity={r.severity} /></td>
                    <td style={{ fontSize: 12.5 }}>
                      {r.kind === 'event' ? (
                        <>
                          <div>{r.explains}</div>
                          {r.match?.min_severity_num !== undefined && (
                            <div style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>
                              syslog severity {r.match.min_severity_num} or worse
                            </div>
                          )}
                        </>
                      ) : (
                        <>
                          <div>
                            {info?.label ?? <span className="mono">{r.metric}</span>} {cmp}{' '}
                            <strong>{formatMetric(r.metric, r.threshold)}</strong>
                          </div>
                          {info && !info.seen && (
                            <div style={{ fontSize: 11, color: 'var(--warning-ink)' }}>
                              nothing has reported this metric lately
                            </div>
                          )}
                          {info?.kind === 'counter' && (
                            <div style={{ fontSize: 11, color: 'var(--critical-ink)' }}>
                              lifetime counter — cannot clear once it fires
                            </div>
                          )}
                        </>
                      )}
                    </td>
                    <td className="num">
                      {r.kind === 'event'
                        ? formatDuration(r.window_sec)
                        : r.for_duration_sec === 0
                          ? <span style={{ color: 'var(--warning-ink)' }} title="One bad sample pages someone.">none</span>
                          : formatDuration(r.for_duration_sec)}
                    </td>
                    <td style={{ fontSize: 12 }}>
                      {r.kind === 'event'
                        ? <ClearModeTag mode={r.clear_mode as ClearMode} />
                        : r.clear_duration_sec === 0
                          ? <span style={{ color: 'var(--warning-ink)' }} title="A value on the threshold opens and closes an alert every cycle.">none</span>
                          : <span style={{ color: 'var(--text-secondary)' }}>
                              after {formatDuration(r.clear_duration_sec)} below
                            </span>}
                    </td>
                    <td style={{ fontSize: 12 }}>
                      <span className={`tag${r.kind === 'event' ? ' tag-event' : ''}`}>
                        {r.kind === 'event' ? `event · ${r.target_kind}` : r.target_kind}
                      </span>
                      {scope
                        ? <> <span className="tag">{scope}</span></>
                        : <> <span style={{ color: 'var(--text-tertiary)' }}>everything</span></>}
                    </td>
                    <td className="num">
                      <div className="row" style={{ gap: 5, justifyContent: 'flex-end' }}>
                        <button className="btn btn-sm" onClick={() => setDraft(toDraft(r))}>Edit</button>
                        <button className="btn btn-sm" onClick={() => toggle(r)}>
                          {r.enabled ? 'Disable' : 'Enable'}
                        </button>
                        <button className="btn btn-sm btn-danger" onClick={() => remove(r)}>Delete</button>
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  )
}

/** The editor, with the preview beside it.
 *
 *  The argument the whole product rests on is that incumbents let people write alert
 *  rules blind: you pick a number, save, and find out days later that it pages twelve
 *  people a night. So the editor answers, before the save, the two questions a rule
 *  cannot be judged without — how many things this matches, and how many of them are
 *  already past the threshold. */
function RuleEditor({
  draft, setDraft, catalog, metricsFor, chooseMetric, chooseKind, chooseRuleKind,
  traps, facilities, severities, roles, platforms, devices, onSave, onCancel, saving,
}: {
  draft: Draft
  setDraft: (d: Draft) => void
  catalog: MetricInfo[]
  metricsFor: (k: 'device' | 'interface') => MetricInfo[]
  chooseMetric: (name: string) => void
  chooseKind: (k: 'device' | 'interface') => void
  chooseRuleKind: (k: RuleKind) => void
  traps: TrapInfo[]
  facilities: { num: number; name: string }[]
  severities: { num: number; name: string }[]
  roles: string[]
  platforms: string[]
  devices: Device[]
  onSave: () => void
  onCancel: () => void
  saving: boolean
}) {
  const [preview, setPreview] = useState<RulePreview | null>(null)
  const [previewing, setPreviewing] = useState(false)
  const [previewError, setPreviewError] = useState('')
  const [backtest, setBacktest] = useState('')
  const generation = useRef(0)

  const info = catalog.find((m) => m.name === draft.metric)
  const wire = JSON.stringify(wireOf(draft))

  // Debounced, and guarded by a generation counter: a reply for a draft two
  // keystrokes old must not overwrite the current one.
  useEffect(() => {
    // An event rule has no metric; a threshold rule with no metric has nothing to
    // preview. Previewing an unnarrowed event match is pointless too -- the server
    // refuses it -- and would spend a replay over the whole event stream to say so.
    if (draft.kind === 'event' ? !isNarrowed(draft.match) : !draft.metric) {
      setPreview(null)
      return
    }
    const gen = ++generation.current
    const timer = setTimeout(() => {
      setPreviewing(true)
      api.previewRule(JSON.parse(wire), backtest || undefined)
        .then((p) => { if (gen === generation.current) { setPreview(p); setPreviewError('') } })
        .catch((e) => { if (gen === generation.current) setPreviewError((e as Error).message) })
        .finally(() => { if (gen === generation.current) setPreviewing(false) })
    }, 350)
    return () => clearTimeout(timer)
  }, [wire, backtest])

  const warnings = preview?.warnings ?? []
  const blockers = warnings.filter((w) => w.level === 'blocker')
  const forField = (field: string) => warnings.filter((w) => w.field === field)

  const unit = info?.unit ? ` ${info.unit}` : ''

  return (
    <Card
      title={draft.id ? `Edit rule: ${draft.name}` : 'New rule'}
      actions={<button className="btn btn-sm" onClick={onCancel}>Cancel</button>}
    >
      <div className="rule-editor">
        <div className="rule-form">
          <div className="field-wide">
            <Field label="Name">
              <input
                value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                placeholder="Core switch CPU sustained high"
              />
            </Field>
          </div>
          <div className="field-wide">
            <Field label="Description" hint="Written for whoever is paged at 03:00. Say what to do, not what happened.">
              <input
                value={draft.description} onChange={(e) => setDraft({ ...draft, description: e.target.value })}
                placeholder="Check for a control-plane loop or a routing churn event before escalating."
              />
            </Field>
          </div>

          <div className="field-wide">
            <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', fontWeight: 600 }}>
              What this rule watches
            </label>
            <div className="seg" style={{ marginTop: 6 }}>
              <button
                type="button"
                className={draft.kind === 'metric' ? 'active' : ''}
                onClick={() => chooseRuleKind('metric')}
              >A measured value</button>
              <button
                type="button"
                className={draft.kind === 'event' ? 'active' : ''}
                onClick={() => chooseRuleKind('event')}
              >What a device pushed</button>
            </div>
          </div>

          <Field label="One alert per">
            <select
              value={draft.target_kind}
              onChange={(e) => chooseKind(e.target.value as 'device' | 'interface')}
            >
              <option value="device">Device</option>
              <option value="interface">Interface</option>
            </select>
          </Field>

          <Field label="Severity">
            <select
              value={draft.severity}
              onChange={(e) => setDraft({ ...draft, severity: e.target.value as Severity })}
            >
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>

          {draft.kind === 'metric' ? (
            <>
              <Field label="Metric" hint={info?.help}>
                <select value={draft.metric} onChange={(e) => chooseMetric(e.target.value)}>
                  {!draft.metric && <option value="">Choose a metric…</option>}
                  <MetricOptions metrics={metricsFor(draft.target_kind)} />
                </select>
              </Field>

              {info?.from_driver && (
                <div className="field-wide field-hint">
                  Supplied by the {info.from_driver} device driver, so it exists only for
                  devices that driver matches.
                </div>
              )}

              <Field label="Condition">
                <select
                  value={draft.comparison}
                  onChange={(e) => setDraft({ ...draft, comparison: e.target.value as Comparison })}
                >
                  {COMPARISONS.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                </select>
              </Field>

              <Field label={`Threshold${unit}`}>
                <input
                  type="number" step="any" value={draft.threshold}
                  onChange={(e) => setDraft({ ...draft, threshold: Number(e.target.value) })}
                />
              </Field>

              <Field
                label="Must hold for"
                hint="Zero means every transient spike pages someone."
              >
                <HoldPicker
                  value={draft.for_duration_sec}
                  onChange={(v) => setDraft({ ...draft, for_duration_sec: v })}
                />
              </Field>

              <Field
                label="Must clear for"
                hint="Hysteresis. Without it a metric sitting on the threshold opens and closes an alert every cycle."
              >
                <HoldPicker
                  value={draft.clear_duration_sec}
                  onChange={(v) => setDraft({ ...draft, clear_duration_sec: v })}
                />
              </Field>
            </>
          ) : (
            <EventConditionFields
              draft={draft}
              setDraft={setDraft}
              traps={traps}
              facilities={facilities}
              severities={severities}
              warnings={warnings}
            />
          )}

          <div className="field-wide">
            <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', fontWeight: 600 }}>
              Scope
            </label>
            <div className="field-hint" style={{ marginTop: 2, marginBottom: 8 }}>
              Criteria combine: a target must satisfy every one you pick. Leave all of
              them clear and the rule covers the whole estate.
            </div>

            {roles.length > 0 && (
              <div className="chip-row">
                <span className="chip-label">Roles</span>
                {roles.map((r) => (
                  <button
                    key={r} type="button"
                    className={`chip${draft.roles.includes(r) ? ' chip-on' : ''}`}
                    onClick={() => setDraft({ ...draft, roles: toggleIn(draft.roles, r) })}
                  >{r}</button>
                ))}
              </div>
            )}

            {platforms.length > 0 && (
              <div className="chip-row">
                <span className="chip-label">Platforms</span>
                {platforms.map((p) => (
                  <button
                    key={p} type="button"
                    className={`chip${draft.platforms.includes(p) ? ' chip-on' : ''}`}
                    onClick={() => setDraft({ ...draft, platforms: toggleIn(draft.platforms, p) })}
                  >{p}</button>
                ))}
              </div>
            )}

            <div className="chip-row">
              <span className="chip-label">Devices</span>
              <select
                value=""
                onChange={(e) => {
                  const v = Number(e.target.value)
                  if (v && !draft.deviceIDs.includes(v)) {
                    setDraft({ ...draft, deviceIDs: [...draft.deviceIDs, v] })
                  }
                }}
              >
                <option value="">Add a device…</option>
                {devices
                  .filter((d) => !draft.deviceIDs.includes(d.id))
                  .map((d) => <option key={d.id} value={d.id}>{d.hostname}</option>)}
              </select>
              {draft.deviceIDs.map((id) => {
                const d = devices.find((x) => x.id === id)
                return (
                  <button
                    key={id} type="button" className="chip chip-on"
                    onClick={() => setDraft({
                      ...draft, deviceIDs: draft.deviceIDs.filter((x) => x !== id),
                    })}
                    title="Remove"
                  >{d?.hostname ?? `device ${id}`} ✕</button>
                )
              })}
            </div>

            {draft.target_kind === 'interface' && (
              <label className="row" style={{ gap: 8, fontSize: 13, marginTop: 10 }}>
                <input
                  type="checkbox" checked={draft.physical_only}
                  onChange={(e) => setDraft({ ...draft, physical_only: e.target.checked })}
                />
                Physical interfaces only — skips VLANs, loopbacks and tunnels
              </label>
            )}
          </div>

          {forField('selector').map((w, i) => <WarningLine key={`sel${i}`} w={w} />)}
          {forField('for_duration').map((w, i) => <WarningLine key={`for${i}`} w={w} />)}
          {forField('clear_duration').map((w, i) => <WarningLine key={`clr${i}`} w={w} />)}

          <div className="field-wide row" style={{ gap: 10 }}>
            <button
              className="btn btn-primary"
              onClick={onSave}
              disabled={
                saving || !draft.name || blockers.length > 0
                || (draft.kind === 'metric' ? !draft.metric : !isNarrowed(draft.match))
                || (draft.kind === 'event' && draft.clear_mode === 'match'
                    && !isNarrowed(draft.clear_match))
              }
              title={blockers.length > 0 ? blockers[0].text : undefined}
            >
              {saving ? 'Saving…' : draft.id ? 'Save rule' : 'Create rule'}
            </button>
            <label className="row" style={{ gap: 8, fontSize: 13 }}>
              <input
                type="checkbox" checked={draft.enabled}
                onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })}
              />
              Enabled
            </label>
            {blockers.length > 0 && (
              <span style={{ fontSize: 12, color: 'var(--critical-ink)' }}>
                This rule could never fire as written.
              </span>
            )}
          </div>
        </div>

        {draft.kind === 'event' ? (
          <EventPreviewPanel
            draft={draft}
            preview={preview}
            previewing={previewing}
            error={previewError}
            backtest={backtest}
            setBacktest={setBacktest}
            warnings={warnings}
          />
        ) : (
          <RulePreviewPanel
            draft={draft}
            preview={preview}
            previewing={previewing}
            error={previewError}
            backtest={backtest}
            setBacktest={setBacktest}
            warnings={warnings.filter((w) => w.field === 'metric' || w.field === 'threshold')}
          />
        )}
      </div>
    </Card>
  )
}

/** The metric list, grouped so the counters sit apart from the things you should
 *  actually be thresholding, and marked for what this estate has really reported. */
function MetricOptions({ metrics }: { metrics: MetricInfo[] }) {
  const usable = metrics.filter((m) => m.thresholdable && m.seen)
  const quiet = metrics.filter((m) => m.thresholdable && !m.seen)
  const counters = metrics.filter((m) => !m.thresholdable)
  const label = (m: MetricInfo) => m.unit ? `${m.label} (${m.unit})` : m.label
  return (
    <>
      {usable.length > 0 && (
        <optgroup label="Reported by this estate">
          {usable.map((m) => <option key={m.name} value={m.name}>{label(m)}</option>)}
        </optgroup>
      )}
      {quiet.length > 0 && (
        <optgroup label="Nothing has reported these lately">
          {quiet.map((m) => <option key={m.name} value={m.name}>{label(m)}</option>)}
        </optgroup>
      )}
      {counters.length > 0 && (
        <optgroup label="Lifetime counters — use the rate instead">
          {counters.map((m) => (
            <option key={m.name} value={m.name}>{label(m)}</option>
          ))}
        </optgroup>
      )}
    </>
  )
}

function HoldPicker({ value, onChange }: { value: number; onChange: (v: number) => void }) {
  return (
    <div className="row" style={{ gap: 8 }}>
      <select
        value={HOLD_PRESETS.includes(value) ? String(value) : 'custom'}
        onChange={(e) => { if (e.target.value !== 'custom') onChange(Number(e.target.value)) }}
      >
        {HOLD_PRESETS.map((s) => (
          <option key={s} value={s}>{s === 0 ? 'No delay' : formatDuration(s)}</option>
        ))}
        <option value="custom">Custom…</option>
      </select>
      <input
        type="number" min={0} max={86400} value={value} style={{ width: 92 }}
        aria-label="seconds"
        onChange={(e) => onChange(Number(e.target.value))}
      />
      <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>sec</span>
    </div>
  )
}

function WarningLine({ w }: { w: RuleWarning }) {
  const colour = w.level === 'blocker' ? 'var(--critical-ink)'
    : w.level === 'warning' ? 'var(--warning-ink)' : 'var(--text-secondary)'
  const glyph = w.level === 'blocker' ? '✕' : w.level === 'warning' ? '!' : 'i'
  return (
    <div className="field-wide rule-warning" style={{ color: colour }}>
      <span className="rule-warning-glyph" aria-hidden="true">{glyph}</span>
      <span>
        <span className="sr-only">
          {w.level === 'blocker' ? 'Blocker: ' : w.level === 'warning' ? 'Warning: ' : 'Note: '}
        </span>
        {w.text}
      </span>
    </div>
  )
}

function RulePreviewPanel({
  draft, preview, previewing, error, backtest, setBacktest, warnings,
}: {
  draft: Draft
  preview: RulePreview | null
  previewing: boolean
  error: string
  backtest: string
  setBacktest: (v: string) => void
  warnings: RuleWarning[]
}) {
  const impact = preview?.impact
  const noun = draft.target_kind === 'interface' ? 'interfaces' : 'devices'

  return (
    <div className="rule-preview">
      <div className="row" style={{ gap: 8, marginBottom: 10 }}>
        <strong style={{ fontSize: 13 }}>What this rule would do</strong>
        <div className="spacer" />
        {previewing && <span style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>checking…</span>}
      </div>

      {error && <Banner tone="warn">{error}</Banner>}

      {!draft.metric && (
        <div className="field-hint">Choose a metric and this fills in.</div>
      )}

      {impact && (
        <>
          <div className="rule-preview-stats">
            <Stat
              label={`Matched ${noun}`}
              value={String(impact.matched)}
              sub={impact.estate > 0 ? `of ${impact.estate} in the estate` : 'nothing in inventory'}
            />
            <Stat
              label="Reporting this metric"
              value={String(impact.reporting)}
              sub={impact.matched > 0 && impact.reporting < impact.matched
                ? `${impact.matched - impact.reporting} have no recent sample`
                : 'all of them'}
              tone={impact.matched > 0 && impact.reporting === 0 ? 'warning' : undefined}
            />
            <Stat
              label="Past the threshold now"
              value={String(impact.breaching)}
              sub={impact.breaching > 0 ? 'alerts this rule would open' : 'nothing is breaching'}
              tone={impact.breaching > 0 ? 'warning' : 'good'}
            />
          </div>

          {warnings.map((w, i) => <WarningLine key={i} w={w} />)}

          {preview!.overlaps.length > 0 && (
            <div className="rule-overlaps">
              <div className="chip-label" style={{ marginBottom: 4 }}>Already covered by</div>
              {preview!.overlaps.map((o) => (
                <div key={o.id} className="rule-overlap">
                  <SeverityBadge severity={o.severity} />
                  <span>{o.name}</span>
                  <span className="mono" style={{ color: 'var(--text-tertiary)' }}>
                    {formatMetric(draft.metric, o.threshold)}
                  </span>
                </div>
              ))}
            </div>
          )}

          {impact.sample.length > 0 && (
            <div className="table-scroll" style={{ marginTop: 10, maxHeight: 260 }}>
              <table className="rule-sample">
                <thead>
                  <tr>
                    <th>{draft.target_kind === 'interface' ? 'Interface' : 'Device'}</th>
                    <th className="num">Now</th>
                  </tr>
                </thead>
                <tbody>
                  {impact.sample.map((t) => (
                    <tr
                      key={`${t.device_id}:${t.if_id ?? 0}`}
                      className={t.breaches ? 'rule-sample-breach' : undefined}
                    >
                      <td>
                        {t.hostname}
                        {t.interface_name && (
                          <span style={{ color: 'var(--text-tertiary)' }}> · {t.interface_name}</span>
                        )}
                      </td>
                      <td className="num">
                        {t.value === undefined
                          ? <span style={{ color: 'var(--text-tertiary)' }} title="This target has never reported the metric.">no data</span>
                          : formatMetric(draft.metric, t.value)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="rule-backtest">
            <div className="row" style={{ gap: 8 }}>
              <span className="chip-label">If this rule had been running</span>
              <div className="spacer" />
              <select value={backtest} onChange={(e) => setBacktest(e.target.value)}>
                <option value="">Don't check</option>
                <option value="24h">last 24 hours</option>
                <option value="168h">last 7 days</option>
                <option value="720h">last 30 days</option>
              </select>
            </div>
            {preview!.backtest && (
              <BacktestResult b={preview!.backtest} holdSec={draft.for_duration_sec} />
            )}
          </div>
        </>
      )}
    </div>
  )
}

/** Episodes, not samples. One seven-hour outage polled every thirty seconds is 840
 *  bad samples and one alert; reporting the former would overstate the noise by three
 *  orders of magnitude, which is exactly the kind of number that gets a threshold
 *  "fixed" in the wrong direction. */
function BacktestResult({ b, holdSec }: { b: NonNullable<RulePreview['backtest']>; holdSec: number }) {
  if (b.total_samples === 0) {
    return (
      <div className="field-hint" style={{ marginTop: 8 }}>
        No history for this metric over that window, so there is nothing to replay.
      </div>
    )
  }
  const perDay = b.episodes / Math.max(1, b.window_hours / 24)
  const tone = perDay >= 5 ? 'var(--critical-ink)' : perDay >= 1 ? 'var(--warning-ink)' : 'var(--good-ink)'
  const partial = b.devices_replayed < b.devices_matched
  return (
    <div style={{ marginTop: 8, fontSize: 12.5 }}>
      <div style={{ color: tone, fontWeight: 600 }}>
        {b.episodes === 0
          ? (partial ? 'It would not have fired once on the devices replayed.'
            : 'It would not have fired once.')
          : `It would have fired ${partial ? 'at least ' : ''}${b.episodes}` +
            ` ${b.episodes === 1 ? 'time' : 'times'}` +
            ` across ${b.targets} ${b.targets === 1 ? 'target' : 'targets'}` +
            ` — about ${perDay < 1 ? perDay.toFixed(1) : Math.round(perDay)} a day.`}
      </div>
      {b.busiest && (
        <div style={{ color: 'var(--text-secondary)', marginTop: 3 }}>
          Busiest: {b.busiest} ({b.busiest_episodes}). Usually either the real problem
          or the reason the threshold is wrong.
        </div>
      )}
      <div style={{ color: 'var(--text-tertiary)', marginTop: 3 }}>
        {b.breaching_samples} of {b.total_samples} samples were past the threshold.
        Runs shorter than the {holdSec === 0 ? 'hold-down' : formatDuration(holdSec)} hold-down
        are not counted, because they would not have fired.
        {b.truncated && ' The window holds more data than this replay reads, so these are a floor.'}
      </div>
      {partial && (
        <div style={{ color: 'var(--warning-ink)', marginTop: 3 }}>
          Replayed {b.devices_replayed} of the {b.devices_matched} devices this rule
          covers, so the real figure is higher — read it as a sample of the rule, not
          the rule.
        </div>
      )}
    </div>
  )
}

/** A compact label for a clearing mode, for the rule table.
 *
 *  The word alone is not enough: "window" tells somebody nothing, and the difference
 *  between closing on silence and closing on evidence is the whole reason the modes
 *  exist. So the tag carries the explanation in its title. */
function ClearModeTag({ mode }: { mode: ClearMode }) {
  const m = CLEAR_MODES.find((x) => x.value === mode)
  if (!m) return <span style={{ color: 'var(--text-tertiary)' }}>—</span>
  return (
    <span
      className={`tag tag-clear-${mode}`}
      title={m.help}
    >{m.label}</span>
  )
}

/** The event rule's condition: what to match, how many, how long, and how it ends.
 *
 *  Laid out in that order deliberately. An operator writing one of these is answering
 *  four questions, and the fourth — how it ends — is the one no other product asks,
 *  which is also why it is the one most likely to be got wrong by default. */
function EventConditionFields({
  draft, setDraft, traps, facilities, severities, warnings,
}: {
  draft: Draft
  setDraft: (d: Draft) => void
  traps: TrapInfo[]
  facilities: { num: number; name: string }[]
  severities: { num: number; name: string }[]
  warnings: RuleWarning[]
}) {
  const m = draft.match
  const setMatch = (patch: Partial<EventMatch>) =>
    setDraft({ ...draft, match: { ...m, ...patch } })

  const forField = (field: string) => warnings.filter((w) => w.field === field)
  const trapName = (oid: string) => traps.find((t) => t.oid === oid)?.name ?? oid

  return (
    <>
      <div className="field-wide">
        <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', fontWeight: 600 }}>
          Match
        </label>
        <div className="field-hint" style={{ marginTop: 2, marginBottom: 8 }}>
          Every criterion you add narrows the match; none of them widens another. An
          empty match is refused, because it would select every event this product
          receives and fire on the next datagram.
        </div>

        <div className="chip-row">
          <span className="chip-label">Source</span>
          {(['trap', 'syslog'] as EventKind[]).map((k) => (
            <button
              key={k} type="button"
              className={`chip${m.kinds?.includes(k) ? ' chip-on' : ''}`}
              onClick={() => setMatch({ kinds: toggleIn(m.kinds ?? [], k) })}
            >{k === 'trap' ? 'SNMP traps' : 'syslog'}</button>
          ))}
          <span className="field-hint" style={{ marginLeft: 4 }}>
            {m.kinds?.length ? '' : 'both'}
          </span>
        </div>

        <div className="chip-row">
          <span className="chip-label">Notification</span>
          <select
            value=""
            onChange={(e) => {
              const oid = e.target.value
              if (oid && !m.trap_oids?.includes(oid)) {
                setMatch({ trap_oids: [...(m.trap_oids ?? []), oid] })
              }
            }}
          >
            <option value="">Add a trap…</option>
            {traps
              .filter((t) => !m.trap_oids?.includes(t.oid))
              .map((t) => <option key={t.oid} value={t.oid} title={t.help}>{t.name}</option>)}
          </select>
          {(m.trap_oids ?? []).map((oid) => (
            <button
              key={oid} type="button" className="chip chip-on"
              title={traps.find((t) => t.oid === oid)?.help ?? oid}
              onClick={() => setMatch({
                trap_oids: (m.trap_oids ?? []).filter((x) => x !== oid),
              })}
            >{trapName(oid)} ✕</button>
          ))}
        </div>

        {/* The OID box, for the notifications this build has no name for. Most
            estates have at least one vendor trap that matters and no MIB loaded. */}
        <Field
          label="Other notification OIDs"
          hint="Comma separated. End one in .* to match a whole subtree, such as 1.3.6.1.4.1.9.* for every Cisco notification."
        >
          <input
            value={(m.trap_oids ?? []).filter((o) => !traps.some((t) => t.oid === o)).join(', ')}
            placeholder="1.3.6.1.4.1.9.9.187.0.1"
            onChange={(e) => {
              const typed = e.target.value.split(',').map((x) => x.trim()).filter(Boolean)
              const known = (m.trap_oids ?? []).filter((o) => traps.some((t) => t.oid === o))
              setMatch({ trap_oids: [...known, ...typed] })
            }}
          />
        </Field>

        <Field
          label="Syslog severity"
          hint="Matched at or WORSE than this. The scale runs backwards: 0 is emergency, 7 is debug."
        >
          <select
            value={m.min_severity_num ?? ''}
            onChange={(e) => setMatch({
              min_severity_num: e.target.value === '' ? undefined : Number(e.target.value),
            })}
          >
            <option value="">any severity</option>
            {severities.map((sv) => (
              <option key={sv.num} value={sv.num}>{sv.name} ({sv.num}) or worse</option>
            ))}
          </select>
        </Field>

        <Field
          label="Syslog tag"
          hint="Comma separated. A Cisco mnemonic is the tag — %SYS-5-CONFIG_I goes here, not in the pattern, because the message text begins after it."
        >
          <input
            value={(m.app_names ?? []).join(', ')}
            placeholder="%LINK-3-UPDOWN, %SYS-5-CONFIG_I"
            onChange={(e) => setMatch({
              app_names: e.target.value.split(',').map((x) => x.trim()).filter(Boolean),
            })}
          />
        </Field>

        <Field
          label="Message pattern"
          hint={
            draft.target_kind === 'interface'
              ? 'A regular expression over the message. Put a capture group round the port name — its first group becomes the grouping key, which is how one alert per port works for a log format nobody anticipated.'
              : 'A regular expression over the message, evaluated in PostgreSQL.'
          }
        >
          <input
            className="mono"
            value={m.pattern ?? ''}
            placeholder={
              draft.target_kind === 'interface'
                ? 'Interface ([A-Za-z0-9/._-]+), changed state'
                : 'Neighbor .* Down'
            }
            onChange={(e) => setMatch({ pattern: e.target.value })}
          />
        </Field>

        <div className="chip-row">
          <span className="chip-label">Facility</span>
          <select
            value=""
            onChange={(e) => {
              const n = Number(e.target.value)
              if (e.target.value !== '' && !m.facilities?.includes(n)) {
                setMatch({ facilities: [...(m.facilities ?? []), n] })
              }
            }}
          >
            <option value="">Add a facility…</option>
            {facilities
              .filter((f) => !m.facilities?.includes(f.num))
              .map((f) => <option key={f.num} value={f.num}>{f.name} ({f.num})</option>)}
          </select>
          {(m.facilities ?? []).map((n) => (
            <button
              key={n} type="button" className="chip chip-on"
              onClick={() => setMatch({
                facilities: (m.facilities ?? []).filter((x) => x !== n),
              })}
            >{facilities.find((f) => f.num === n)?.name ?? n} ✕</button>
          ))}
        </div>

        {forField('match').map((w, i) => <WarningLine key={`m${i}`} w={w} />)}
        {forField('pattern').map((w, i) => <WarningLine key={`p${i}`} w={w} />)}
        {forField('target_kind').map((w, i) => <WarningLine key={`t${i}`} w={w} />)}
      </div>

      <Field
        label="Fire after"
        hint="A single event is often enough. More than one turns a rule into a rate, which is what catches a flapping port without paging on a single transition."
      >
        <div className="row" style={{ gap: 6 }}>
          <input
            type="number" min={1} step={1} value={draft.occurrences}
            style={{ width: 80 }}
            onChange={(e) => setDraft({ ...draft, occurrences: Number(e.target.value) })}
          />
          <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
            {draft.occurrences === 1 ? 'occurrence' : 'occurrences'}
          </span>
        </div>
      </Field>

      <Field
        label="Within"
        hint="The counting window, and — in the first clearing mode below — also how long the alert survives after the events stop."
      >
        <WindowPicker
          value={draft.window_sec}
          onChange={(v) => setDraft({ ...draft, window_sec: v })}
        />
      </Field>

      <div className="field-wide">
        <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', fontWeight: 600 }}>
          This alert closes
        </label>
        <div className="field-hint" style={{ marginTop: 2, marginBottom: 8 }}>
          Nothing arrives to say a fault is over — the absence of a linkDown is not a
          linkUp — so an event rule has to be told how it is allowed to end. No other
          choice on this form matters as much.
        </div>
        <div className="clear-modes">
          {CLEAR_MODES.map((cm) => (
            <label
              key={cm.value}
              className={`clear-mode${draft.clear_mode === cm.value ? ' clear-mode-on' : ''}`}
            >
              <input
                type="radio" name="clear_mode" value={cm.value}
                checked={draft.clear_mode === cm.value}
                onChange={() => setDraft({ ...draft, clear_mode: cm.value })}
              />
              <div>
                <div style={{ fontWeight: 600, fontSize: 13 }}>{cm.label}</div>
                <div style={{ fontSize: 11.5, color: 'var(--text-secondary)' }}>{cm.help}</div>
              </div>
            </label>
          ))}
        </div>
        {forField('clear_mode').map((w, i) => <WarningLine key={`c${i}`} w={w} />)}
        {forField('window').map((w, i) => <WarningLine key={`w${i}`} w={w} />)}
      </div>

      {draft.clear_mode === 'match' && (
        <div className="field-wide">
          <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', fontWeight: 600 }}>
            Clearing event
          </label>
          <div className="field-hint" style={{ marginTop: 2, marginBottom: 8 }}>
            Scoped to the same target as the alert, so a linkUp on one port does not
            close the alert for another. Without one the alert would never close, so
            this rule cannot be saved until it is set.
          </div>
          <div className="chip-row">
            <span className="chip-label">Notification</span>
            <select
              value=""
              onChange={(e) => {
                const oid = e.target.value
                if (oid && !draft.clear_match.trap_oids?.includes(oid)) {
                  setDraft({
                    ...draft,
                    clear_match: {
                      ...draft.clear_match,
                      kinds: ['trap'],
                      trap_oids: [...(draft.clear_match.trap_oids ?? []), oid],
                    },
                  })
                }
              }}
            >
              <option value="">Add a trap…</option>
              {traps
                .filter((t) => !draft.clear_match.trap_oids?.includes(t.oid))
                .map((t) => <option key={t.oid} value={t.oid}>{t.name}</option>)}
            </select>
            {(draft.clear_match.trap_oids ?? []).map((oid) => (
              <button
                key={oid} type="button" className="chip chip-on"
                onClick={() => setDraft({
                  ...draft,
                  clear_match: {
                    ...draft.clear_match,
                    trap_oids: (draft.clear_match.trap_oids ?? []).filter((x) => x !== oid),
                  },
                })}
              >{trapName(oid)} ✕</button>
            ))}
          </div>
          <Field label="Or a message pattern" hint="For equipment that reports recovery in syslog rather than a trap.">
            <input
              className="mono"
              value={draft.clear_match.pattern ?? ''}
              placeholder="changed state to up"
              onChange={(e) => setDraft({
                ...draft,
                clear_match: { ...draft.clear_match, pattern: e.target.value },
              })}
            />
          </Field>
          {!isNarrowed(draft.clear_match) && (
            <WarningLine w={{
              level: 'blocker', field: 'clear_match',
              text: 'Pick the event that closes this alert. Without one it would stay '
                + 'open for ever.',
            }} />
          )}
        </div>
      )}
    </>
  )
}

/** The window picker, same shape as the hold-down picker so the two forms feel alike. */
function WindowPicker({ value, onChange }: { value: number; onChange: (v: number) => void }) {
  return (
    <div className="row" style={{ gap: 6, flexWrap: 'wrap' }}>
      {WINDOW_PRESETS.map((p) => (
        <button
          key={p} type="button"
          className={`chip${value === p ? ' chip-on' : ''}`}
          onClick={() => onChange(p)}
        >{formatDuration(p)}</button>
      ))}
      <input
        type="number" min={60} max={86400} step={60} value={value}
        style={{ width: 92 }}
        onChange={(e) => onChange(Number(e.target.value))}
        aria-label="window in seconds"
      />
    </div>
  )
}

/** What the draft event rule would have done, over real history.
 *
 *  A threshold rule can be judged from the estate's current state — how many devices
 *  are past the number right now. An event rule has no current state: an empty window
 *  looks identical whether the rule matches nothing, nothing has arrived, or no
 *  listener is running. Those three mean completely different things, so this panel
 *  names which one it is instead of showing three zeroes. */
function EventPreviewPanel({
  draft, preview, previewing, error, backtest, setBacktest, warnings,
}: {
  draft: Draft
  preview: RulePreview | null
  previewing: boolean
  error: string
  backtest: string
  setBacktest: (v: string) => void
  warnings: RuleWarning[]
}) {
  const imp = preview?.event_impact
  const blockers = warnings.filter((w) => w.level === 'blocker')
  const rest = warnings.filter((w) => w.level !== 'blocker')

  return (
    <div className="rule-preview">
      <div className="row" style={{ marginBottom: 10 }}>
        <strong style={{ fontSize: 13 }}>What this rule would have done</strong>
        <div className="spacer" />
        {previewing && <span className="field-hint">checking…</span>}
      </div>

      {!isNarrowed(draft.match) && (
        <Banner tone="warn">
          Add something to match. An empty match selects every event this product
          receives, which is not a rule — it is the event stream with a severity
          stapled to it.
        </Banner>
      )}

      {error && <Banner tone="error">{error}</Banner>}
      {blockers.map((w, i) => <WarningLine key={`b${i}`} w={w} />)}

      {imp && (
        <>
          <div className="row" style={{ gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
            <label className="field-hint">Replay over</label>
            <select value={backtest} onChange={(e) => setBacktest(e.target.value)}>
              <option value="">24h</option>
              <option value="168h">7 days</option>
              <option value="720h">30 days</option>
            </select>
          </div>

          <div className="rule-preview-stats">
            <Stat label="Matching events" value={imp.matched_events} />
            <Stat
              label="Would have fired"
              value={imp.would_fire}
              sub="episodes, not events"
            />
            <Stat
              label={draft.target_kind === 'interface' ? 'Interfaces' : 'Devices'}
              value={imp.groups}
              sub="one alert each"
            />
          </div>

          {/* The three ways an empty result happens, told apart. Showing a bare zero
              for all of them is how somebody concludes their rule is wrong when their
              listener is off, or that their listener is off when the rule is wrong. */}
          {imp.no_events_at_all ? (
            <Banner tone="warn">
              No events at all arrived in the last {imp.window}. There is nothing to
              judge this rule against yet — check a listener is running and that the
              devices are configured to send to it.
            </Banner>
          ) : imp.matched_events === 0 ? (
            <Banner tone="warn">
              Events arrived, but none of them matched. A rule that matches nothing
              looks exactly like a healthy network.
            </Banner>
          ) : imp.would_fire === 0 ? (
            <Banner tone="info">
              {imp.matched_events} matched, but never {draft.occurrences} inside{' '}
              {formatDuration(draft.window_sec)} on one target — so this rule would not
              have fired. Lower the occurrence target or widen the window if that is
              not what you meant.
            </Banner>
          ) : null}

          {imp.unattributed_matches > 0 && (
            <Banner tone={imp.unattributed_matches === imp.matched_events ? 'error' : 'warn'}>
              {imp.unattributed_matches} of them came from an address no device claims.
              An event that cannot name a device cannot raise an alert — adopt the
              sender on the Events page first.
            </Banner>
          )}

          {imp.samples.length > 0 && (
            <div style={{ marginTop: 12 }}>
              <div className="field-hint" style={{ marginBottom: 6 }}>
                What it is selecting, most recent first. Read these before saving: this
                is the rule's own evidence that it matches what you think it does.
              </div>
              <div className="sample-list">
                {imp.samples.map((sm, i) => (
                  <div key={i} className="sample">
                    <div className="sample-meta">
                      <span className="mono">{new Date(sm.time).toLocaleTimeString()}</span>
                      <span>{sm.hostname}</span>
                      {sm.key && <span className="tag">key {sm.key}</span>}
                    </div>
                    <div className="sample-text mono">{sm.text}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </>
      )}

      {rest.map((w, i) => <WarningLine key={`r${i}`} w={w} />)}
    </div>
  )
}
