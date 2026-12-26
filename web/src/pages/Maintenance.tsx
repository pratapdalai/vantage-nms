import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  api, type Device, type DeviceStatus, type MaintenanceCoverage,
  type MaintenanceWindow, type Selector,
} from '../lib/api'
import { Banner, Card, Empty, Field, Spinner, Stat } from '../components/Primitives'
import { StatusDot } from '../components/Status'
import { formatDuration, formatRelative } from '../lib/format'

type Tab = 'active' | 'scheduled' | 'past' | 'all'

const TABS: { key: Tab; label: string; hint: string }[] = [
  { key: 'active', label: 'Silent now', hint: 'Windows covering this moment. Alerts for the devices they match are being withheld.' },
  { key: 'scheduled', label: 'Scheduled', hint: 'Windows that have not started yet. Check the scope before they do.' },
  { key: 'past', label: 'Past', hint: 'Windows that have ended, kept as the record of what was silenced and when.' },
  { key: 'all', label: 'All', hint: 'Every window on record.' },
]

const PRESETS: { label: string; minutes: number }[] = [
  { label: '30 min', minutes: 30 },
  { label: '1 hour', minutes: 60 },
  { label: '4 hours', minutes: 240 },
  { label: '8 hours', minutes: 480 },
  { label: 'Overnight (12h)', minutes: 720 },
]

type Draft = {
  id?: number
  name: string
  startNow: boolean
  startsAt: string
  minutes: number
  deviceIDs: number[]
  roles: string[]
  platforms: string[]
  confirmEstateWide: boolean
}

function emptyDraft(): Draft {
  return {
    name: '', startNow: true, startsAt: localInputValue(new Date()), minutes: 60,
    deviceIDs: [], roles: [], platforms: [], confirmEstateWide: false,
  }
}

/** datetime-local wants the wall clock, not an ISO instant with a zone. */
function localInputValue(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

function draftSelector(d: Draft): Selector {
  const sel: Selector = {}
  if (d.deviceIDs.length) sel.device_ids = d.deviceIDs
  if (d.roles.length) sel.roles = d.roles
  if (d.platforms.length) sel.platforms = d.platforms
  return sel
}

/** Describes a selector the way an operator would say it out loud. */
function describeSelector(sel: Selector): string {
  const parts: string[] = []
  if (sel.device_ids?.length) parts.push(`${sel.device_ids.length} named device${sel.device_ids.length === 1 ? '' : 's'}`)
  if (sel.roles?.length) parts.push(`role ${sel.roles.join(', ')}`)
  if (sel.platforms?.length) parts.push(`platform ${sel.platforms.join(', ')}`)
  if (sel.site_ids?.length) parts.push(`site ${sel.site_ids.join(', ')}`)
  if (sel.labels && Object.keys(sel.labels).length) {
    parts.push(Object.entries(sel.labels).map(([k, v]) => `${k}=${v}`).join(', '))
  }
  return parts.length ? parts.join(' · ') : 'every device'
}

function windowState(w: MaintenanceWindow, now: number): 'active' | 'scheduled' | 'past' {
  if (new Date(w.ends_at).getTime() <= now) return 'past'
  if (new Date(w.starts_at).getTime() > now) return 'scheduled'
  return 'active'
}

// Maintenance is the one control in the product whose entire purpose is to stop it
// telling you things. That makes the usual priorities invert: the risk here is not that
// an operator cannot find the feature, it is that they silence more than they meant to
// and find out during the next real outage. So the scope is previewed against the live
// inventory before anything is saved, the count of covered devices travels with every
// row afterwards, and an empty selector — which matches the whole estate — has to be
// confirmed in as many words.
export function MaintenancePage() {
  const [tab, setTab] = useState<Tab>('active')
  const [windows, setWindows] = useState<MaintenanceWindow[]>([])
  const [estate, setEstate] = useState(0)
  const [devices, setDevices] = useState<Device[]>([])
  const [draft, setDraft] = useState<Draft | null>(null)
  const [coverage, setCoverage] = useState<MaintenanceCoverage | null>(null)
  const [previewing, setPreviewing] = useState(false)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const load = useCallback(() => {
    api.maintenance(tab)
      .then((r) => { setWindows(r.maintenance ?? []); setEstate(r.estate); setError('') })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [tab])

  useEffect(() => {
    setLoading(true)
    load()
    const t = setInterval(load, 20_000)
    return () => clearInterval(t)
  }, [load])

  useEffect(() => {
    api.devices({ limit: 1000 }).then((r) => setDevices(r.devices ?? [])).catch(() => {})
  }, [])

  const roles = useMemo(
    () => [...new Set(devices.map((d) => d.role).filter(Boolean))].sort(), [devices])
  const platforms = useMemo(
    () => [...new Set(devices.map((d) => d.platform).filter(Boolean))].sort(), [devices])

  // The preview re-runs on every scope change rather than on a button, because a
  // preview you have to remember to ask for is a preview nobody sees.
  useEffect(() => {
    if (!draft) { setCoverage(null); return }
    const sel = draftSelector(draft)
    let cancelled = false
    setPreviewing(true)
    const t = setTimeout(() => {
      api.previewMaintenance(sel)
        .then((c) => { if (!cancelled) setCoverage(c) })
        .catch(() => { if (!cancelled) setCoverage(null) })
        .finally(() => { if (!cancelled) setPreviewing(false) })
    }, 250)
    return () => { cancelled = true; clearTimeout(t) }
  }, [draft])

  const toggle = (list: string[], v: string) =>
    list.includes(v) ? list.filter((x) => x !== v) : [...list, v]

  const save = async () => {
    if (!draft) return
    setSaving(true)
    setError('')
    try {
      const start = draft.startNow ? new Date() : new Date(draft.startsAt)
      const end = new Date(start.getTime() + draft.minutes * 60_000)
      await api.saveMaintenance({
        name: draft.name,
        selector: draftSelector(draft),
        starts_at: start.toISOString(),
        ends_at: end.toISOString(),
        confirm_estate_wide: draft.confirmEstateWide,
      }, draft.id)
      setNotice(
        draft.id
          ? 'Window updated.'
          : `Window scheduled. ${coverage?.matched ?? 0} device${coverage?.matched === 1 ? '' : 's'} will stop alerting for ${formatDuration(draft.minutes * 60)}.`)
      setDraft(null)
      load()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const endNow = async (w: MaintenanceWindow) => {
    setError('')
    try {
      await api.endMaintenance(w.id)
      setNotice(`"${w.name}" ended. Monitoring has resumed for the devices it covered.`)
      load()
    } catch (e) { setError((e as Error).message) }
  }

  const remove = async (w: MaintenanceWindow) => {
    setError('')
    try {
      await api.deleteMaintenance(w.id)
      setNotice(`"${w.name}" deleted.`)
      load()
    } catch (e) { setError((e as Error).message) }
  }

  const now = Date.now()
  const active = windows.filter((w) => windowState(w, now) === 'active')
  const silencedCount = active.some((w) => w.matches_everything)
    ? estate
    : active.reduce((n, w) => Math.max(n, w.devices_covered), 0)
  const activeHint = TABS.find((t) => t.key === tab)!.hint

  return (
    <div className="stack">
      <div className="row row-wrap" style={{ justifyContent: 'space-between' }}>
        <div>
          <h1>Maintenance</h1>
          <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>{activeHint}</div>
        </div>
        {!draft && (
          <button className="btn btn-primary" onClick={() => setDraft(emptyDraft())}>
            Schedule a window
          </button>
        )}
      </div>

      {/* Monitoring that is off and forgotten is the expensive failure here, so the
          number of devices currently not being watched is stated before anything else. */}
      <div className="grid grid-3">
        <Stat
          label="Windows open now" value={active.length}
          sub={active.length === 0 ? 'Everything is being watched' : 'Alerts withheld for their scope'}
          tone={active.length > 0 ? 'warning' : 'good'}
          glyph={active.length > 0 ? '⚒' : '●'}
        />
        <Stat
          label="Devices not alerting" value={silencedCount}
          sub={estate > 0 ? `of ${estate} in the estate` : 'No devices in the inventory'}
          tone={silencedCount > 0 ? 'warning' : 'neutral'} glyph="⇣"
        />
        <Stat
          label="Next to end"
          value={active.length > 0
            ? formatDuration(Math.max(0, Math.min(...active.map((w) =>
                (new Date(w.ends_at).getTime() - now) / 1000))))
            : '—'}
          sub={active.length > 0 ? 'Until monitoring resumes' : 'Nothing is suppressed'}
          glyph="◷"
        />
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}

      {draft && (
        <Card
          title={draft.id ? 'Edit window' : 'Schedule a window'}
          note="Alerts for the devices in scope are withheld for the duration, recorded with the reason rather than discarded. Everything outside the scope keeps alerting normally."
          actions={<button className="btn btn-sm" onClick={() => setDraft(null)}>Cancel</button>}
        >
          <div className="rule-form">
            <Field label="What is happening" hint="Shown wherever an alert was withheld because of this window.">
              <input
                value={draft.name} autoFocus
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                placeholder="Firmware upgrade, north campus access layer"
              />
            </Field>

            <Field label="Lasting" hint="Windows end on their own. There is no open-ended option, by design.">
              <select
                value={draft.minutes}
                onChange={(e) => setDraft({ ...draft, minutes: Number(e.target.value) })}
              >
                {PRESETS.map((p) => <option key={p.minutes} value={p.minutes}>{p.label}</option>)}
              </select>
            </Field>

            <div className="field-wide row" style={{ gap: 14, flexWrap: 'wrap' }}>
              <label className="row" style={{ gap: 8, fontSize: 13 }}>
                <input
                  type="checkbox" checked={draft.startNow}
                  onChange={(e) => setDraft({ ...draft, startNow: e.target.checked })}
                />
                Start now
              </label>
              {!draft.startNow && (
                <input
                  type="datetime-local" value={draft.startsAt}
                  onChange={(e) => setDraft({ ...draft, startsAt: e.target.value })}
                />
              )}
            </div>

            <div className="field-wide">
              <label style={{ fontSize: 12.5, color: 'var(--text-secondary)', fontWeight: 600 }}>
                Scope
              </label>
              <div className="field-hint" style={{ marginTop: 2, marginBottom: 8 }}>
                Criteria combine: a device must satisfy every one you pick. Leave all of
                them clear and the window covers the whole estate.
              </div>

              {roles.length > 0 && (
                <div className="chip-row">
                  <span className="chip-label">Roles</span>
                  {roles.map((r) => (
                    <button
                      key={r} type="button"
                      className={`chip${draft.roles.includes(r) ? ' chip-on' : ''}`}
                      onClick={() => setDraft({ ...draft, roles: toggle(draft.roles, r) })}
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
                      onClick={() => setDraft({ ...draft, platforms: toggle(draft.platforms, p) })}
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
                      onClick={() => setDraft({ ...draft, deviceIDs: draft.deviceIDs.filter((x) => x !== id) })}
                      title="Remove"
                    >{d?.hostname ?? `device ${id}`} ✕</button>
                  )
                })}
              </div>
            </div>

            <div className="field-wide">
              <CoveragePreview coverage={coverage} previewing={previewing} estate={estate} />
            </div>

            {coverage?.matches_everything && (
              <div className="field-wide">
                <Banner tone="warn">
                  <strong>This covers every device.</strong> Nothing in the estate would
                  alert for the duration — including a genuine outage that starts during
                  it. If that is what you mean, say so:
                  <label className="row" style={{ gap: 8, fontSize: 13, marginTop: 8 }}>
                    <input
                      type="checkbox" checked={draft.confirmEstateWide}
                      onChange={(e) => setDraft({ ...draft, confirmEstateWide: e.target.checked })}
                    />
                    Yes, silence all {coverage.estate} devices
                  </label>
                </Banner>
              </div>
            )}

            <div className="field-wide row" style={{ gap: 10 }}>
              <button
                className="btn btn-primary" onClick={save}
                disabled={saving || !draft.name.trim() ||
                          (coverage?.matches_everything === true && !draft.confirmEstateWide)}
              >
                {saving ? 'Saving…' : draft.id ? 'Save window' : 'Schedule it'}
              </button>
              <span style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>
                Who scheduled it, the scope and the times are written to the audit log.
              </span>
            </div>
          </div>
        </Card>
      )}

      <div className="seg">
        {TABS.map((t) => (
          <button key={t.key} className={tab === t.key ? 'active' : ''} onClick={() => setTab(t.key)}>
            {t.label}
          </button>
        ))}
      </div>

      <Card bodyless>
        {loading && windows.length === 0 ? (
          <div style={{ padding: 16 }}><Spinner /></div>
        ) : windows.length === 0 ? (
          <Empty title={tab === 'active' ? 'Nothing is suppressed' : 'No windows here'}>
            {tab === 'active'
              ? 'No maintenance window covers this moment, so every monitored device is alerting normally.'
              : 'Schedule a window before planned work so the alerts it causes are withheld with a reason rather than ignored.'}
          </Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>State</th>
                  <th>Window</th>
                  <th>Scope</th>
                  <th className="num">Devices</th>
                  <th className="num">Starts</th>
                  <th className="num">Ends</th>
                  <th>Scheduled by</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {windows.map((w) => {
                  const st = windowState(w, now)
                  return (
                    <tr key={w.id}>
                      <td>
                        <span className={`badge badge-${st === 'active' ? 'warning' : st === 'scheduled' ? 'info' : 'good'}`}>
                          {st === 'active' ? 'silent now' : st}
                        </span>
                      </td>
                      <td><strong>{w.name}</strong></td>
                      <td style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                        {describeSelector(w.selector)}
                      </td>
                      {/* The number that matters. A selector reads the same whether it
                          covers four switches or four hundred. */}
                      <td className="num">
                        <span className={w.matches_everything ? 'coverage-all' : undefined}>
                          {w.devices_covered}
                        </span>
                      </td>
                      <td className="num">{formatRelative(w.starts_at)}</td>
                      <td className="num">{formatRelative(w.ends_at)}</td>
                      <td style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>{w.created_by || '—'}</td>
                      <td className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                        {st === 'active' && (
                          <button className="btn btn-sm" onClick={() => endNow(w)}>End now</button>
                        )}
                        {st === 'scheduled' && (
                          <button className="btn btn-sm" onClick={() => setDraft({
                            id: w.id,
                            name: w.name,
                            startNow: false,
                            startsAt: localInputValue(new Date(w.starts_at)),
                            minutes: Math.max(1, Math.round(
                              (new Date(w.ends_at).getTime() - new Date(w.starts_at).getTime()) / 60_000)),
                            deviceIDs: w.selector.device_ids ?? [],
                            roles: w.selector.roles ?? [],
                            platforms: w.selector.platforms ?? [],
                            confirmEstateWide: w.matches_everything,
                          })}>Edit</button>
                        )}
                        {st !== 'active' && (
                          <button className="btn btn-sm btn-danger" onClick={() => remove(w)}>Delete</button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}

// CoveragePreview answers "what will this silence" while the window is still a draft.
// A maintenance window is easy to get wrong in exactly one direction — too wide,
// quietly — and the cost lands during the next outage, long after anyone would connect
// the two. Showing the matched devices here moves that discovery to before the save.
function CoveragePreview({
  coverage, previewing, estate,
}: {
  coverage: MaintenanceCoverage | null
  previewing: boolean
  estate: number
}) {
  if (!coverage) {
    return <div className="coverage-box"><span className="field-hint">Working out what this covers…</span></div>
  }
  const share = coverage.estate > 0 ? (coverage.matched / coverage.estate) * 100 : 0
  const tone = coverage.matches_everything || share >= 50 ? 'coverage-wide' : 'coverage-narrow'

  return (
    <div className={`coverage-box ${tone}`}>
      <div className="coverage-head">
        <strong>
          {coverage.matched} of {coverage.estate || estate} device
          {coverage.matched === 1 ? '' : 's'} would stop alerting
        </strong>
        <span className="field-hint">
          {share.toFixed(0)}% of the estate{previewing ? ' · updating…' : ''}
        </span>
      </div>

      {coverage.matched === 0 ? (
        <div className="field-hint">
          Nothing matches this scope, so the window would suppress nothing. That is
          usually a typo in the criteria rather than an intention.
        </div>
      ) : (
        <div className="coverage-list">
          {coverage.devices.map((d) => (
            <span key={d.id} className="coverage-chip">
              <StatusDot status={d.status as DeviceStatus} />
              {d.hostname}
            </span>
          ))}
          {coverage.matched > coverage.devices.length && (
            <span className="field-hint">
              and {coverage.matched - coverage.devices.length} more
            </span>
          )}
        </div>
      )}
    </div>
  )
}
