import { useEffect, useMemo, useRef, useState } from 'react'
import {
  api,
  type AlertRule, type Comparison, type Device, type MetricInfo,
  type RulePreview, type RuleQuality, type RuleWarning, type Selector, type Severity,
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

interface Draft {
  id?: number
  name: string
  description: string
  enabled: boolean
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
}

function emptyDraft(): Draft {
  return {
    name: '', description: '', enabled: true, target_kind: 'device',
    metric: '', comparison: 'gt', threshold: 90,
    for_duration_sec: 300, clear_duration_sec: 300, severity: 'warning',
    roles: [], platforms: [], deviceIDs: [], physical_only: true,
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

/** The wire form, used for both the save and the preview. One function so the thing
 *  previewed is byte-for-byte the thing saved. */
function wireOf(d: Draft): Record<string, unknown> {
  return {
    name: d.name,
    description: d.description,
    enabled: d.enabled,
    target_kind: d.target_kind,
    metric: d.metric,
    comparison: d.comparison,
    threshold: Number(d.threshold),
    for_duration_sec: Number(d.for_duration_sec),
    clear_duration_sec: Number(d.clear_duration_sec),
    severity: d.severity,
    selector: selectorOf(d),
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
    const first = metricsFor(kind).find((m) => m.thresholdable && m.seen)
      ?? metricsFor(kind).find((m) => m.thresholdable)
    if (first) applyMetric(next, first)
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
            Every rule has a hold-down and a clear delay, because a threshold with neither
            is a flap generator. Ten starter rules ship enabled.
          </div>
        </div>
        <div className="spacer" />
        {!draft && (
          <button className="btn btn-primary" onClick={beginNew}>New rule</button>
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
                <th className="num">Hold</th>
                <th className="num">Clear</th>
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
                    </td>
                    <td className="num">
                      {r.for_duration_sec === 0
                        ? <span style={{ color: 'var(--warning-ink)' }} title="One bad sample pages someone.">none</span>
                        : formatDuration(r.for_duration_sec)}
                    </td>
                    <td className="num">
                      {r.clear_duration_sec === 0
                        ? <span style={{ color: 'var(--warning-ink)' }} title="A value on the threshold opens and closes an alert every cycle.">none</span>
                        : formatDuration(r.clear_duration_sec)}
                    </td>
                    <td style={{ fontSize: 12 }}>
                      <span className="tag">{r.target_kind}</span>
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
  draft, setDraft, catalog, metricsFor, chooseMetric, chooseKind,
  roles, platforms, devices, onSave, onCancel, saving,
}: {
  draft: Draft
  setDraft: (d: Draft) => void
  catalog: MetricInfo[]
  metricsFor: (k: 'device' | 'interface') => MetricInfo[]
  chooseMetric: (name: string) => void
  chooseKind: (k: 'device' | 'interface') => void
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
    if (!draft.metric) { setPreview(null); return }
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

          <Field label="Applies to">
            <select
              value={draft.target_kind}
              onChange={(e) => chooseKind(e.target.value as 'device' | 'interface')}
            >
              <option value="device">Each device</option>
              <option value="interface">Each interface</option>
            </select>
          </Field>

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

          <Field label="Severity">
            <select
              value={draft.severity}
              onChange={(e) => setDraft({ ...draft, severity: e.target.value as Severity })}
            >
              {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </Field>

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
              disabled={saving || !draft.name || !draft.metric || blockers.length > 0}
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

        <RulePreviewPanel
          draft={draft}
          preview={preview}
          previewing={previewing}
          error={previewError}
          backtest={backtest}
          setBacktest={setBacktest}
          warnings={warnings.filter((w) => w.field === 'metric' || w.field === 'threshold')}
        />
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
