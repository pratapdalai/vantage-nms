import { Fragment, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  api, ApiError, type Channel, type Device, type ReportCatalog, type ReportDef,
  type ReportKind, type ReportOptions, type ReportPeriod, type ReportRun,
  type ReportSchedule, type Selector, type User,
} from '../lib/api'
import { Banner, Card, Empty, Field, Spinner } from '../components/Primitives'
import {
  RunStateBadge, dateOnly, describeScope, kindLabel, percent, shortTime, summaryNum,
} from '../components/ReportView'

/**
 * Reports: the figures somebody else is going to read.
 *
 * Every other screen in this product recomputes from current state, which is right for
 * them and wrong here. The moment "99.93% in November" is quoted in a review or a
 * contract, it has to read the same in six months -- after the device has been renamed,
 * its poll interval changed, a maintenance window added retrospectively, and retention
 * has dropped the samples it was computed from. So a run is stored, not re-derived, and
 * this page is mostly a way of asking for one and then reading what it said.
 *
 * Three things on it are deliberately unflattering to the product.
 *
 * NOT MEASURED IS ITS OWN COLUMN. The usual shortcut is to count unsampled time as up,
 * because the absence of evidence of failure reads as health. That makes an estate whose
 * monitoring has quietly broken report perfect availability, so this product puts the
 * gap on screen beside the percentage and keeps it out of the denominator.
 *
 * A PROJECTION MAY BE REFUSED. The capacity report says "no clear trend" rather than
 * producing a date from noise, and the count of refusals is published next to the
 * projections -- which is the figure that says whether the projections are worth
 * anything.
 *
 * A SCHEDULE WITHOUT A SCHEDULER IS SAID OUT LOUD. "Nothing is scheduled" and "nothing
 * is running the schedule" look identical on a list of reports and are different
 * problems.
 */

type Tab = 'reports' | 'runs'

type Draft = {
  id?: number
  name: string
  kind: ReportKind
  enabled: boolean
  period: ReportPeriod
  schedule: ReportSchedule
  schedule_hour: number
  channel_id: number | ''
  roles: string[]
  platforms: string[]
  deviceIDs: number[]
  options: ReportOptions
}

function emptyDraft(cat: ReportCatalog | null): Draft {
  const kind: ReportKind = 'availability'
  return {
    name: '',
    kind,
    enabled: true,
    period: 'last_30d',
    schedule: 'off',
    schedule_hour: 7,
    channel_id: '',
    roles: [],
    platforms: [],
    deviceIDs: [],
    options: { ...(cat?.kinds.find((k) => k.kind === kind)?.defaults ?? {}) },
  }
}

function draftOf(d: ReportDef): Draft {
  return {
    id: d.id,
    name: d.name,
    kind: d.kind,
    enabled: d.enabled,
    period: d.period,
    schedule: d.schedule,
    schedule_hour: d.schedule_hour,
    channel_id: d.channel_id ?? '',
    roles: d.selector.roles ?? [],
    platforms: d.selector.platforms ?? [],
    deviceIDs: d.selector.device_ids ?? [],
    options: { ...d.options },
  }
}

function selectorOf(d: Draft): Selector {
  const sel: Selector = {}
  if (d.roles.length) sel.roles = d.roles
  if (d.platforms.length) sel.platforms = d.platforms
  if (d.deviceIDs.length) sel.device_ids = d.deviceIDs
  return sel
}

function wireOf(d: Draft): Record<string, unknown> {
  return {
    name: d.name.trim(),
    kind: d.kind,
    enabled: d.enabled,
    selector: selectorOf(d),
    period: d.period,
    options: d.options,
    schedule: d.schedule,
    schedule_hour: Number(d.schedule_hour),
    channel_id: d.channel_id === '' ? null : Number(d.channel_id),
  }
}

function toggleIn<T>(list: T[], v: T): T[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v]
}

function scheduleLabel(d: ReportDef): string {
  if (d.schedule === 'off') return 'on request'
  const hour = `${String(d.schedule_hour).padStart(2, '0')}:00 UTC`
  if (d.schedule === 'daily') return `daily, ${hour}`
  if (d.schedule === 'weekly') return `Mondays, ${hour}`
  return `1st of the month, ${hour}`
}

/** The one figure from a finished run worth putting on a list of reports.
 *
 *  A list that shows only "ran 4 hours ago" makes somebody open every report to find
 *  out whether anything in it needs attention. */
export function headline(run: ReportRun): string {
  if (run.state !== 'complete') return ''
  const s = run.summary ?? {}
  if (run.kind === 'availability') {
    const mean = summaryNum(s, 'mean_up_pct')
    const missed = summaryNum(s, 'sla_missed')
    const noData = summaryNum(s, 'devices_no_data')
    const parts: string[] = []
    if (mean !== undefined) parts.push(`${percent(mean, 4)} mean`)
    if (missed) parts.push(`${missed} below target`)
    if (noData) parts.push(`${noData} not measured`)
    return parts.join(' · ')
  }
  if (run.kind === 'capacity') {
    const over = summaryNum(s, 'over_threshold')
    const soon = summaryNum(s, 'within_90_days')
    const parts: string[] = []
    if (over) parts.push(`${over} over threshold`)
    if (soon) parts.push(`${soon} within 90 days`)
    if (!parts.length) parts.push('nothing over threshold')
    return parts.join(' · ')
  }
  const devices = summaryNum(s, 'devices')
  const silent = summaryNum(s, 'silent')
  const parts: string[] = []
  if (devices !== undefined) parts.push(`${devices} devices`)
  if (silent) parts.push(`${silent} silent`)
  return parts.join(' · ')
}

export function ReportsPage({ user }: { user: User }) {
  const canWrite = user.role === 'admin' || user.role === 'operator'

  const [tab, setTab] = useState<Tab>('reports')
  const [catalog, setCatalog] = useState<ReportCatalog | null>(null)
  const [defs, setDefs] = useState<ReportDef[]>([])
  const [channels, setChannels] = useState<Channel[]>([])
  const [devices, setDevices] = useState<Device[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [draft, setDraft] = useState<Draft | null>(null)
  const [saving, setSaving] = useState(false)
  const [running, setRunning] = useState<number | null>(null)
  const [confirmDelete, setConfirmDelete] = useState<number | null>(null)

  const load = () => {
    api.reportDefs()
      .then((r) => { setDefs(r.reports ?? []); setError('') })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    api.reportCatalog().then(setCatalog).catch((e) => setError(e.message))
    api.devices({ limit: 1000 }).then((r) => setDevices(r.devices ?? [])).catch(() => {})
    // A reader may not be allowed to list channels. The editor degrades to "no channel"
    // rather than the page failing, because choosing where a report is sent is not what
    // most people come here to do.
    api.channels().then((r) => setChannels(r.channels ?? [])).catch(() => {})
    load()
  }, [])

  const roles = useMemo(
    () => [...new Set(devices.map((d) => d.role).filter(Boolean))].sort(), [devices])
  const platforms = useMemo(
    () => [...new Set(devices.map((d) => d.platform).filter(Boolean))].sort(), [devices])

  const periodInfo = (p: ReportPeriod) => catalog?.periods.find((i) => i.period === p)

  const save = async () => {
    if (!draft) return
    setSaving(true)
    try {
      await api.saveReportDef(wireOf(draft), draft.id)
      setDraft(null)
      setNotice(draft.id ? 'Report updated.' : 'Report saved.')
      load()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setSaving(false)
    }
  }

  const run = async (d: ReportDef) => {
    setRunning(d.id)
    setNotice('')
    try {
      const res = await api.runReport(d.id)
      setNotice(
        `${d.name} is computing over ${dateOnly(res.run.period_start)} – ${dateOnly(res.run.period_end)}. ` +
        'It will appear under Runs when it finishes.',
      )
      setTab('runs')
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setError(`${d.name} is already computing. Wait for that run rather than starting a second one over the same window.`)
      } else {
        setError(e instanceof Error ? e.message : String(e))
      }
    } finally {
      setRunning(null)
    }
  }

  const remove = async (id: number) => {
    try {
      await api.deleteReportDef(id)
      setConfirmDelete(null)
      setNotice('Report deleted. Its finished runs are kept.')
      load()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  const schedulerOff = catalog ? !catalog.scheduler_running : false
  const scheduledDefs = defs.filter((d) => d.enabled && d.schedule !== 'off')

  return (
    <div className="stack">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'baseline' }}>
        <h1>Reports</h1>
        {defs.length > 0 && (
          <span className="low-confidence">
            {defs.length} saved · {scheduledDefs.length} on a schedule
          </span>
        )}
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}

      {schedulerOff && scheduledDefs.length > 0 && (
        <Banner tone="warn">
          <strong>
            {scheduledDefs.length} report{scheduledDefs.length === 1 ? ' has' : 's have'} a
            schedule, and nothing is running it.
          </strong>{' '}
          No running server has the scheduler on, so these will not run by themselves and no
          missed window is caught up afterwards — a monthly report whose night was missed
          is simply not produced. Running one by hand works regardless. Set{' '}
          <code>reporting.enabled</code> (or <code>VANTAGE_REPORTING_ENABLED=true</code>)
          on at least one server and restart it. With several, one at a time does this.
        </Banner>
      )}

      <div className="seg" role="tablist" aria-label="Reporting views">
        {([['reports', 'Saved reports'], ['runs', 'Runs']] as [Tab, string][]).map(([v, label]) => (
          <button
            key={v}
            role="tab"
            aria-selected={tab === v}
            className={tab === v ? 'active' : undefined}
            onClick={() => setTab(v)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'runs' && <RunsView canWrite={canWrite} />}

      {tab === 'reports' && (
        <>
          {draft && catalog && (
            <Card
              title={draft.id ? `Edit ${draft.name || 'report'}` : 'New report'}
              note={
                draft.kind === 'availability'
                  ? 'Availability answers "was it up, and if not, whose fault was it". Time nobody measured is reported separately and never counted as up.'
                  : draft.kind === 'capacity'
                    ? 'Capacity answers "what is filling up, and when does it run out" — and declines to give a date when the trend will not support one.'
                    : 'Inventory answers "what is actually out there, and what is monitoring it". A monitored device with no samples at all is listed first.'
              }
              actions={
                <div className="row" style={{ gap: 8 }}>
                  <button className="btn btn-sm" onClick={() => setDraft(null)}>Cancel</button>
                  <button
                    className="btn btn-sm btn-primary"
                    disabled={saving || !draft.name.trim()}
                    onClick={() => void save()}
                  >
                    {saving ? 'Saving…' : draft.id ? 'Save changes' : 'Save report'}
                  </button>
                </div>
              }
            >
              <ReportEditor
                draft={draft}
                setDraft={setDraft}
                catalog={catalog}
                channels={channels}
                roles={roles}
                platforms={platforms}
                devices={devices}
              />
            </Card>
          )}

          <Card
            title="Saved reports"
            bodyless
            note={
              defs.length > 0
                ? 'Running a report stores a copy of its figures, the window they cover and the names of its subjects as they were. Editing the report afterwards does not change what an earlier run said.'
                : undefined
            }
            actions={
              canWrite && !draft ? (
                <button className="btn btn-sm btn-primary" onClick={() => setDraft(emptyDraft(catalog))}>
                  New report
                </button>
              ) : undefined
            }
          >
            {loading ? (
              <div className="card-body"><Spinner label="Loading reports…" /></div>
            ) : defs.length === 0 ? (
              <Empty title="No saved reports">
                A report is a question asked of a period — how available was the estate
                last month, what is filling up, what is actually out there. Save one and
                run it when you need the answer, or put it on a schedule and have it
                delivered.
              </Empty>
            ) : (
              <div className="table-scroll">
                <table className="audit-table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Kind</th>
                      <th>Period</th>
                      <th>Scope</th>
                      <th>Schedule</th>
                      <th>Last run</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {defs.map((d) => (
                      <Fragment key={d.id}>
                        <tr>
                          <td>
                            <strong>{d.name}</strong>
                            {!d.enabled && <span className="badge" style={{ marginLeft: 7 }}>Off</span>}
                          </td>
                          <td>{kindLabel(d.kind)}</td>
                          <td>
                            {periodInfo(d.period)?.label ?? d.period}
                            {periodInfo(d.period) && (
                              <div className="low-confidence" style={{ fontSize: 12 }}>
                                {dateOnly(periodInfo(d.period)!.start)} – {dateOnly(periodInfo(d.period)!.end)}
                              </div>
                            )}
                          </td>
                          <td>{describeScope(d.selector)}</td>
                          <td>
                            {scheduleLabel(d)}
                            {d.schedule !== 'off' && (
                              <div className="low-confidence" style={{ fontSize: 12 }}>
                                {d.channel_name
                                  ? `to ${d.channel_name}`
                                  : 'kept on the server; nobody is told'}
                              </div>
                            )}
                          </td>
                          <td>
                            {d.last_run ? (
                              <>
                                <Link to={`/reports/runs/${d.last_run.id}`}>
                                  {shortTime(d.last_run.started_at)}
                                </Link>
                                <div style={{ marginTop: 3 }}>
                                  <RunStateBadge state={d.last_run.state} />{' '}
                                  <span className="low-confidence" style={{ fontSize: 12 }}>
                                    {d.last_run.state === 'failed'
                                      ? d.last_run.error
                                      : headline(d.last_run)}
                                  </span>
                                </div>
                              </>
                            ) : (
                              <span className="low-confidence">never run</span>
                            )}
                          </td>
                          <td>
                            <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                              {canWrite && (
                                <button
                                  className="btn btn-sm"
                                  disabled={running === d.id}
                                  onClick={() => void run(d)}
                                >
                                  {running === d.id ? 'Starting…' : 'Run now'}
                                </button>
                              )}
                              {canWrite && (
                                <button className="btn btn-sm" onClick={() => setDraft(draftOf(d))}>
                                  Edit
                                </button>
                              )}
                              {canWrite && (
                                <button className="btn btn-sm" onClick={() => setConfirmDelete(d.id)}>
                                  Delete
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                        {confirmDelete === d.id && (
                          <tr>
                            <td colSpan={7} className="row-confirm row-confirm-danger">
                              <div className="row" style={{ gap: 10, flexWrap: 'wrap' }}>
                                <span>
                                  Delete <strong>{d.name}</strong>? Its finished runs are
                                  kept and stay readable — deleting the question does not
                                  retract the answers. Nothing will run on its schedule
                                  afterwards.
                                </span>
                                <button className="btn btn-sm btn-danger" onClick={() => void remove(d.id)}>
                                  Delete it
                                </button>
                                <button className="btn btn-sm" onClick={() => setConfirmDelete(null)}>
                                  Keep it
                                </button>
                              </div>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
        </>
      )}
    </div>
  )
}

function ReportEditor({
  draft, setDraft, catalog, channels, roles, platforms, devices,
}: {
  draft: Draft
  setDraft: (d: Draft) => void
  catalog: ReportCatalog
  channels: Channel[]
  roles: string[]
  platforms: string[]
  devices: Device[]
}) {
  const set = (patch: Partial<Draft>) => setDraft({ ...draft, ...patch })
  const setOpt = (patch: Partial<ReportOptions>) =>
    setDraft({ ...draft, options: { ...draft.options, ...patch } })

  const info = catalog.kinds.find((k) => k.kind === draft.kind)
  const period = catalog.periods.find((p) => p.period === draft.period)

  // Paging channels are not offered at all. The server refuses them, and the reason is
  // worth stating once rather than as an error after somebody has filled the form in: a
  // report arriving on a pager at 06:00 is the fastest way to have the pager muted, and
  // then the page that matters is the one nobody hears.
  const addressable = channels.filter((c) => c.kind !== 'pagerduty')
  const pagingHidden = channels.length - addressable.length

  return (
    <div className="rule-form">
      <Field label="Name">
        <input
          value={draft.name}
          onChange={(e) => set({ name: e.target.value })}
          placeholder="Monthly availability — core and distribution"
        />
      </Field>

      <Field
        label="Kind"
        hint={info ? `One row per ${info.subject_noun}.` : undefined}
      >
        <select
          value={draft.kind}
          onChange={(e) => {
            const kind = e.target.value as ReportKind
            // The options are replaced rather than merged. A capacity threshold left
            // behind on an availability report is a stored setting that affects nothing
            // and reads, to the next person, as though it does.
            set({
              kind,
              options: { ...(catalog.kinds.find((k) => k.kind === kind)?.defaults ?? {}) },
            })
          }}
        >
          {catalog.kinds.map((k) => (
            <option key={k.kind} value={k.kind}>{k.label}</option>
          ))}
        </select>
      </Field>

      <Field
        label="Period"
        hint={period
          ? `Right now that is ${dateOnly(period.start)} to ${dateOnly(period.end)}. Windows end at the most recent UTC midnight, so consecutive runs tile exactly and never overlap.`
          : undefined}
      >
        <select
          value={draft.period}
          onChange={(e) => set({ period: e.target.value as ReportPeriod })}
        >
          {catalog.periods.map((p) => (
            <option key={p.period} value={p.period}>{p.label}</option>
          ))}
        </select>
      </Field>

      <Field
        label="Schedule"
        hint={draft.schedule === 'off'
          ? 'Run it by hand when the answer is wanted.'
          : 'Weekly runs on a Monday and monthly on the 1st, both at the hour below, UTC. A missed window is not caught up later.'}
      >
        <select
          value={draft.schedule}
          onChange={(e) => set({ schedule: e.target.value as ReportSchedule })}
        >
          {catalog.schedules.map((s) => (
            <option key={s} value={s}>
              {s === 'off' ? 'On request only' : s[0].toUpperCase() + s.slice(1)}
            </option>
          ))}
        </select>
      </Field>

      {draft.schedule !== 'off' && (
        <>
          <Field label="Hour (UTC)">
            <select
              value={draft.schedule_hour}
              onChange={(e) => set({ schedule_hour: Number(e.target.value) })}
            >
              {Array.from({ length: 24 }, (_, h) => (
                <option key={h} value={h}>{String(h).padStart(2, '0')}:00</option>
              ))}
            </select>
          </Field>

          <Field
            label="Deliver to"
            hint={
              <>
                A report is addressed, not routed: it goes to this channel and no route
                is consulted.{' '}
                {pagingHidden > 0 && (
                  <>
                    {pagingHidden} paging channel{pagingHidden === 1 ? ' is' : 's are'} not
                    offered — a report on a pager is how a pager gets muted.
                  </>
                )}
              </>
            }
          >
            <select
              value={draft.channel_id}
              onChange={(e) => set({ channel_id: e.target.value === '' ? '' : Number(e.target.value) })}
            >
              <option value="">Nobody — keep it on the server</option>
              {addressable.map((c) => (
                <option key={c.id} value={c.id}>{c.name}</option>
              ))}
            </select>
          </Field>
        </>
      )}

      <div className="field-wide">
        <Field
          label="Scope"
          hint="Nothing selected means every monitored device, which is usually what an estate-wide report wants."
        >
          <div className="stack" style={{ gap: 8 }}>
            <div className="chip-row">
              {roles.map((r) => (
                <button
                  key={r}
                  type="button"
                  className={`chip${draft.roles.includes(r) ? ' chip-on' : ''}`}
                  onClick={() => set({ roles: toggleIn(draft.roles, r) })}
                >
                  {r}
                </button>
              ))}
            </div>
            <div className="chip-row">
              {platforms.map((p) => (
                <button
                  key={p}
                  type="button"
                  className={`chip${draft.platforms.includes(p) ? ' chip-on' : ''}`}
                  onClick={() => set({ platforms: toggleIn(draft.platforms, p) })}
                >
                  {p}
                </button>
              ))}
            </div>
            <div className="low-confidence" style={{ fontSize: 12.5 }}>
              {describeScope(selectorOf(draft))}
              {draft.deviceIDs.length > 0 && ` (${draft.deviceIDs.length} device${draft.deviceIDs.length === 1 ? '' : 's'} named individually)`}
            </div>
            {draft.deviceIDs.length > 0 && (
              <button
                type="button"
                className="link-btn"
                onClick={() => set({ deviceIDs: [] })}
              >
                Clear the named devices and use the filters above
              </button>
            )}
          </div>
        </Field>
      </div>

      {draft.kind === 'availability' && (
        <>
          <Field
            label="Target (%)"
            hint="Each device is marked against this. 0 means no target, and the column stays blank rather than reporting a pass."
          >
            <input
              type="number"
              step="0.001"
              min="0"
              max="100"
              value={draft.options.sla_target ?? 0}
              onChange={(e) => setOpt({ sla_target: Number(e.target.value) })}
            />
          </Field>
          <div className="field-wide">
            <label className="field-check">
              <input
                type="checkbox"
                checked={draft.options.exclude_maintenance ?? false}
                onChange={(e) => setOpt({ exclude_maintenance: e.target.checked })}
              />
              <span>
                Take declared maintenance out of the denominator
                <div className="field-hint">
                  Only where planned work actually coincided with downtime. A window
                  declared over a period the device stayed up changes nothing, which is
                  the conservative direction.
                </div>
              </span>
            </label>
            <label className="field-check">
              <input
                type="checkbox"
                checked={draft.options.attribute_dependencies ?? false}
                onChange={(e) => setOpt({ attribute_dependencies: e.target.checked })}
              />
              <span>
                Attribute downtime to the device that actually failed
                <div className="field-hint">
                  Time a device could not be seen because something upstream had failed
                  is reported in its own column and named to the device at fault, using
                  the judgement the alerting engine recorded at the time. Without this,
                  one core failure makes forty access switches look unreliable.
                </div>
              </span>
            </label>
          </div>
        </>
      )}

      {draft.kind === 'capacity' && (
        <>
          <Field label="Metric">
            <select
              value={draft.options.metric ?? catalog.capacity_metrics[0]}
              onChange={(e) => setOpt({ metric: e.target.value })}
            >
              {catalog.capacity_metrics.map((m) => (
                <option key={m} value={m}>{m}</option>
              ))}
            </select>
          </Field>
          <Field
            label="Threshold (%)"
            hint="The level a projection counts down to."
          >
            <input
              type="number"
              step="1"
              min="1"
              max="100"
              value={draft.options.threshold_pct ?? 80}
              onChange={(e) => setOpt({ threshold_pct: Number(e.target.value) })}
            />
          </Field>
          <Field
            label="Minimum samples"
            hint="Below this the report declines to project rather than fitting a line to a handful of points."
          >
            <input
              type="number"
              step="10"
              min="0"
              value={draft.options.min_samples ?? 200}
              onChange={(e) => setOpt({ min_samples: Number(e.target.value) })}
            />
          </Field>
          <Field
            label="Minimum fit"
            hint="0 to 1: how much of the variation the trend must explain before a date is offered. A date computed from noise is a fabrication with a decimal point."
          >
            <input
              type="number"
              step="0.05"
              min="0"
              max="1"
              value={draft.options.min_fit ?? 0.5}
              onChange={(e) => setOpt({ min_fit: Number(e.target.value) })}
            />
          </Field>
          <Field
            label="Rows"
            hint="The busiest N by 95th percentile. A report over every interface in a large estate is a table nobody reads."
          >
            <input
              type="number"
              step="10"
              min="1"
              value={draft.options.top_n ?? 50}
              onChange={(e) => setOpt({ top_n: Number(e.target.value) })}
            />
          </Field>
          <div className="field-wide">
            <label className="field-check">
              <input
                type="checkbox"
                checked={draft.options.physical_only ?? false}
                onChange={(e) => setOpt({ physical_only: e.target.checked })}
              />
              <span>
                Physical interfaces only
                <div className="field-hint">
                  Excludes loopbacks, VLAN interfaces and tunnels, whose utilisation is
                  either meaningless or already counted on the interface underneath.
                </div>
              </span>
            </label>
          </div>
        </>
      )}

      {info && (
        <div className="field-wide">
          <div className="card-note" style={{ marginBottom: 0 }}>
            <strong>Columns:</strong>{' '}
            {info.columns.map((c) => c.label).join(' · ')}
            <div style={{ marginTop: 4 }}>
              {devices.length > 0 && (
                <span className="low-confidence">
                  {devices.length} device{devices.length === 1 ? '' : 's'} known to the
                  product; the run records how many it actually covered.
                </span>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

function RunsView({ canWrite }: { canWrite: boolean }) {
  const [runs, setRuns] = useState<ReportRun[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [kind, setKind] = useState<ReportKind | ''>('')
  const [confirmDelete, setConfirmDelete] = useState<number | null>(null)

  const load = () => {
    api.reportRuns({ kind: kind || undefined, limit: 100 })
      .then((r) => { setRuns(r.runs ?? []); setError('') })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    load()
    // Polled, because a run that is computing finishes without anybody acting: the list
    // has to stop saying "running" on its own or the page lies by omission.
    const t = setInterval(load, 10_000)
    return () => clearInterval(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [kind])

  const remove = async (id: number) => {
    try {
      await api.deleteReportRun(id)
      setConfirmDelete(null)
      load()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  return (
    <Card
      title="Runs"
      bodyless
      note="Each run is a stored answer: its window, its scope, its figures and the names of its subjects as they were at the time. Deleting one throws away figures that cannot be recomputed once the samples behind them have been expired."
      actions={
        <select value={kind} onChange={(e) => setKind(e.target.value as ReportKind | '')}>
          <option value="">Every kind</option>
          <option value="availability">Availability</option>
          <option value="capacity">Capacity</option>
          <option value="inventory">Inventory</option>
        </select>
      }
    >
      {error && <div className="card-body"><Banner tone="error">{error}</Banner></div>}
      {loading && runs.length === 0 ? (
        <div className="card-body"><Spinner label="Loading runs…" /></div>
      ) : runs.length === 0 ? (
        <Empty title="Nothing has been run yet">
          Run a saved report and its figures are kept here, readable long after the
          samples behind them have been expired.
        </Empty>
      ) : (
        <div className="table-scroll">
          <table className="audit-table">
            <thead>
              <tr>
                <th>Report</th>
                <th>Period</th>
                <th>State</th>
                <th>Rows</th>
                <th>Took</th>
                <th>Ran</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <Fragment key={r.id}>
                  <tr>
                    <td>
                      <Link to={`/reports/runs/${r.id}`}><strong>{r.name}</strong></Link>
                      <div className="low-confidence" style={{ fontSize: 12 }}>
                        {kindLabel(r.kind)} · {r.trigger === 'schedule' ? 'scheduled' : 'by hand'}
                        {r.created_by ? ` · ${r.created_by}` : ''}
                      </div>
                    </td>
                    <td>{dateOnly(r.period_start)} – {dateOnly(r.period_end)}</td>
                    <td>
                      <RunStateBadge state={r.state} />
                      {r.state === 'failed' && r.error && (
                        <div className="low-confidence" style={{ fontSize: 12 }}>{r.error}</div>
                      )}
                      {r.state === 'complete' && (
                        <div className="low-confidence" style={{ fontSize: 12 }}>{headline(r)}</div>
                      )}
                    </td>
                    <td className="num">{r.row_count}</td>
                    <td className="num">
                      {r.duration_ms !== undefined
                        ? `${(r.duration_ms / 1000).toFixed(1)}s`
                        : '—'}
                    </td>
                    <td>{shortTime(r.started_at)}</td>
                    <td>
                      <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                        {r.state === 'complete' && (
                          <a className="btn btn-sm" href={api.reportExportURL(r.id)}>CSV</a>
                        )}
                        {canWrite && (
                          <button className="btn btn-sm" onClick={() => setConfirmDelete(r.id)}>
                            Delete
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                  {confirmDelete === r.id && (
                    <tr>
                      <td colSpan={7} className="row-confirm row-confirm-danger">
                        <div className="row" style={{ gap: 10, flexWrap: 'wrap' }}>
                          <span>
                            Delete this run of <strong>{r.name}</strong>? Its{' '}
                            {r.row_count} row{r.row_count === 1 ? '' : 's'} go with it. If
                            the samples it was computed from have been expired, these
                            figures cannot be produced again.
                          </span>
                          <button className="btn btn-sm btn-danger" onClick={() => void remove(r.id)}>
                            Delete it
                          </button>
                          <button className="btn btn-sm" onClick={() => setConfirmDelete(null)}>
                            Keep it
                          </button>
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}
