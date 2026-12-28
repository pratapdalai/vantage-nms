import { Fragment, useCallback, useEffect, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  api, type ReportColumn, type ReportRow, type ReportRun, type User,
} from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import {
  Cell, RunStateBadge, describeScope, duration, kindLabel, percent, shortTime,
  summaryNum,
} from '../components/ReportView'

/**
 * One stored run: what the report said, and what it refused to say.
 *
 * This page is the product's evidence, so it is built to be read by somebody who did not
 * run it, months later, and to survive being screenshotted. Three consequences:
 *
 * The WINDOW is in the heading, not in a filter control, because the figures do not
 * change when the page is reloaded and a date picker would imply they might.
 *
 * The COLUMNS arrive with the run rather than from this file's own idea of them, so a
 * run stored before a column existed renders with that cell empty instead of putting
 * this year's heading over last year's number.
 *
 * ABSENCE IS DRAWN AS ABSENCE. An em dash, never a zero. The single most dishonest thing
 * an availability report can do is count time nobody measured as time the device was up,
 * and the second is to render a declined projection as a date.
 */

const PAGE = 200

export function ReportRunPage({ user }: { user: User }) {
  const { id } = useParams<{ id: string }>()
  const runID = Number(id)
  const navigate = useNavigate()
  const canWrite = user.role === 'admin' || user.role === 'operator'

  const [run, setRun] = useState<ReportRun | null>(null)
  const [columns, setColumns] = useState<ReportColumn[]>([])
  const [rows, setRows] = useState<ReportRow[]>([])
  const [total, setTotal] = useState(0)
  const [periodLabel, setPeriodLabel] = useState('')
  const [subjectNoun, setSubjectNoun] = useState('row')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [expanded, setExpanded] = useState<number | null>(null)
  const [limit, setLimit] = useState(PAGE)
  const [confirmDelete, setConfirmDelete] = useState(false)

  const load = useCallback(async () => {
    if (!Number.isFinite(runID)) return
    try {
      const res = await api.reportRun(runID, limit)
      setRun(res.run)
      setColumns(res.columns ?? [])
      setRows(res.rows ?? [])
      setTotal(res.total)
      setPeriodLabel(res.period_label)
      setSubjectNoun(res.subject_noun || 'row')
      setError('')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [runID, limit])

  useEffect(() => { void load() }, [load])

  // Polled only while the run is still computing. A finished run never changes, so
  // polling one would be a request per ten seconds that can only ever return the same
  // bytes.
  useEffect(() => {
    if (!run || run.state !== 'running') return
    const t = setInterval(() => { void load() }, 3_000)
    return () => clearInterval(t)
  }, [run, load])

  const remove = async () => {
    try {
      await api.deleteReportRun(runID)
      navigate('/reports')
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  if (loading && !run) return <Spinner label="Loading the run…" />
  if (error && !run) {
    return (
      <div className="stack">
        <Banner tone="error">{error}</Banner>
        <Link to="/reports">Back to reports</Link>
      </div>
    )
  }
  if (!run) return <Empty title="No such run" />

  const primary = columns.filter((c) => c.primary)
  const secondary = columns.filter((c) => !c.primary)

  return (
    <div className="stack">
      <div className="row" style={{ justifyContent: 'space-between', alignItems: 'baseline', flexWrap: 'wrap', gap: 10 }}>
        <div>
          <h1 style={{ marginBottom: 2 }}>{run.name}</h1>
          <div className="low-confidence">
            {kindLabel(run.kind)} · {periodLabel} ·{' '}
            {run.trigger === 'schedule' ? 'ran on a schedule' : 'run by hand'}
            {run.created_by ? ` by ${run.created_by}` : ''} · {shortTime(run.started_at)}
          </div>
        </div>
        <div className="row" style={{ gap: 8 }}>
          {run.state === 'complete' && (
            <a className="btn btn-sm btn-primary" href={api.reportExportURL(run.id)}>
              Export CSV
            </a>
          )}
          {canWrite && (
            <button className="btn btn-sm" onClick={() => setConfirmDelete(true)}>Delete run</button>
          )}
          <Link className="btn btn-sm" to="/reports">All reports</Link>
        </div>
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      {confirmDelete && (
        <Banner tone="warn">
          <strong>Delete this run?</strong> Its {run.row_count} row
          {run.row_count === 1 ? '' : 's'} go with it, and if the samples behind them have
          since been expired the figures cannot be produced again.
          <div className="row" style={{ gap: 8, marginTop: 8 }}>
            <button className="btn btn-sm btn-danger" onClick={() => void remove()}>Delete it</button>
            <button className="btn btn-sm" onClick={() => setConfirmDelete(false)}>Keep it</button>
          </div>
        </Banner>
      )}

      {run.state === 'running' && (
        <Banner tone="info">
          <strong>Still computing.</strong> The figures below are incomplete until this
          finishes; the page is watching and will fill in by itself.
        </Banner>
      )}

      {run.state === 'failed' && (
        <Banner tone="error">
          <strong>This run failed.</strong> {run.error || 'No reason was recorded.'} The
          run is kept rather than deleted so the failure is on the record beside the
          successes — a reporting subsystem that quietly drops its failures is one whose
          gaps nobody can account for.
        </Banner>
      )}

      <SummaryTiles run={run} />

      <Card
        bodyless
        title={`${total} ${subjectNoun}${total === 1 ? '' : 's'}`}
        note={
          <>
            <strong>Scope:</strong> {describeScope(run.selector)}.{' '}
            {run.kind === 'availability' && (
              <>
                A percentage is only as good as the <em>Measured</em> figure beside it:
                time nobody sampled is reported separately and is never counted as up.
              </>
            )}
            {run.kind === 'capacity' && (
              <>
                Where no date is offered, the <em>Projection</em> column says why. A date
                extrapolated from noise is a fabrication with a decimal point, so the
                report declines rather than guessing.
              </>
            )}
            {run.kind === 'inventory' && (
              <>
                Monitored devices that produced nothing at all are listed first: every
                other report in this product would describe them as healthy, because an
                absence of bad news reads as good news.
              </>
            )}
          </>
        }
      >
        {rows.length === 0 ? (
          <Empty title="No rows">
            {run.state === 'complete'
              ? 'Nothing matched this report\u2019s scope over that period.'
              : 'Nothing has been written yet.'}
          </Empty>
        ) : (
          <>
            <div className="table-scroll">
              <table className="audit-table report-table">
                <thead>
                  <tr>
                    <th>{subjectNoun[0].toUpperCase() + subjectNoun.slice(1)}</th>
                    {primary.map((c) => (
                      <th key={c.key} title={c.help}>
                        {c.label}
                        {c.help && <span className="col-help" aria-hidden="true"> ⓘ</span>}
                      </th>
                    ))}
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row) => (
                    <Fragment key={row.id}>
                      <tr>
                        <td>
                          {row.device_id ? (
                            <Link to={`/devices/${row.device_id}`}>{row.subject}</Link>
                          ) : (
                            <strong>{row.subject}</strong>
                          )}
                          {(row.site_name || row.role || row.detail) && (
                            <div className="low-confidence" style={{ fontSize: 12 }}>
                              {[row.site_name, row.role, row.detail].filter(Boolean).join(' · ')}
                            </div>
                          )}
                        </td>
                        {primary.map((c) => (
                          <td key={c.key} className={c.format === 'text' || c.format === 'bool' ? undefined : 'num'}>
                            <Cell row={row} col={c} />
                          </td>
                        ))}
                        <td style={{ textAlign: 'right' }}>
                          {secondary.length > 0 && (
                            <button
                              className="link-btn"
                              onClick={() => setExpanded(expanded === row.id ? null : row.id)}
                            >
                              {expanded === row.id ? 'Less' : 'More'}
                            </button>
                          )}
                        </td>
                      </tr>
                      {expanded === row.id && (
                        <tr>
                          <td colSpan={primary.length + 2} className="row-confirm">
                            <div className="report-detail">
                              {secondary.map((c) => (
                                <div key={c.key}>
                                  <div className="report-detail-label" title={c.help}>{c.label}</div>
                                  <div><Cell row={row} col={c} /></div>
                                  {c.help && <div className="field-hint">{c.help}</div>}
                                </div>
                              ))}
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            </div>
            {total > rows.length && (
              <div className="card-body" style={{ paddingTop: 10 }}>
                <button className="btn btn-sm" onClick={() => setLimit(limit + PAGE)}>
                  Show {Math.min(PAGE, total - rows.length)} more of {total}
                </button>
                <span className="low-confidence" style={{ marginLeft: 10 }}>
                  The CSV export contains every row whatever is shown here.
                </span>
              </div>
            )}
          </>
        )}
      </Card>

      <Card title="What this run was computed with">
        <div className="report-provenance">
          <div>
            <div className="report-detail-label">Window</div>
            <div>{periodLabel}</div>
            <div className="field-hint">
              Half-open: {shortTime(run.period_start)} up to but not including{' '}
              {shortTime(run.period_end)}, so consecutive runs tile exactly.
            </div>
          </div>
          <div>
            <div className="report-detail-label">Scope as stored</div>
            <div>{describeScope(run.selector)}</div>
            <div className="field-hint">
              Recorded with the run. The saved report may have been edited since.
            </div>
          </div>
          <div>
            <div className="report-detail-label">Options as stored</div>
            <div>{optionsSummary(run)}</div>
            <div className="field-hint">
              The settings in force when the figures were produced, not the ones in force
              now.
            </div>
          </div>
          <div>
            <div className="report-detail-label">Run</div>
            <div>
              <RunStateBadge state={run.state} />{' '}
              {run.duration_ms !== undefined && `${(run.duration_ms / 1000).toFixed(1)}s`}
            </div>
            <div className="field-hint">
              {run.def_id
                ? 'The saved report this came from still exists.'
                : 'The saved report this came from has been deleted. The run is kept: deleting the question does not retract the answer.'}
            </div>
          </div>
        </div>
      </Card>
    </div>
  )
}

function optionsSummary(run: ReportRun): string {
  const o = run.options ?? {}
  const parts: string[] = []
  if (run.kind === 'availability') {
    parts.push(o.sla_target ? `target ${percent(o.sla_target, 4)}` : 'no target')
    parts.push(o.exclude_maintenance ? 'maintenance excluded' : 'maintenance counted')
    parts.push(o.attribute_dependencies ? 'upstream failures attributed' : 'no attribution')
  } else if (run.kind === 'capacity') {
    if (o.metric) parts.push(o.metric)
    parts.push(`threshold ${o.threshold_pct ?? 80}%`)
    parts.push(`min fit ${o.min_fit ?? 0.5}`)
    parts.push(`min samples ${o.min_samples ?? 200}`)
    if (o.top_n) parts.push(`top ${o.top_n}`)
    if (o.physical_only) parts.push('physical only')
  } else {
    parts.push('the inventory as it stood at the end of the window')
  }
  return parts.join(' · ')
}

function SummaryTiles({ run }: { run: ReportRun }) {
  const s = run.summary ?? {}

  if (run.kind === 'availability') {
    const mean = summaryNum(s, 'mean_up_pct')
    const worst = summaryNum(s, 'worst_up_pct')
    const noData = summaryNum(s, 'devices_no_data') ?? 0
    const measured = summaryNum(s, 'devices_measured') ?? 0
    const target = summaryNum(s, 'sla_target')
    const missed = summaryNum(s, 'sla_missed')
    const unknown = summaryNum(s, 'unknown_sec') ?? 0
    const down = summaryNum(s, 'down_sec') ?? 0
    const dep = summaryNum(s, 'dependency_sec') ?? 0
    const maint = summaryNum(s, 'maintenance_sec') ?? 0
    return (
      <div className="grid grid-4">
        <Stat
          label="Mean availability"
          value={mean !== undefined ? percent(mean, 4) : '—'}
          sub={`across ${measured} measured device${measured === 1 ? '' : 's'}, each counted once`}
          tone={target && mean !== undefined ? (mean >= target ? 'good' : 'critical') : 'neutral'}
          glyph="◉"
        />
        <Stat
          label="Worst device"
          value={worst !== undefined ? percent(worst, 4) : '—'}
          sub={missed !== undefined
            ? `${missed} below ${target !== undefined ? percent(target, 4) : 'target'}`
            : 'no target was set'}
          tone={missed ? 'warning' : 'neutral'}
          glyph="▼"
        />
        <Stat
          label="Not measured"
          value={noData > 0 ? `${noData} device${noData === 1 ? '' : 's'}` : duration(unknown)}
          sub={noData > 0
            ? 'produced nothing at all — these have no availability figure, not a bad one'
            : unknown > 0 ? 'of unsampled time, kept out of every denominator' : 'the window was fully sampled'}
          tone={noData > 0 || unknown > 0 ? 'warning' : 'good'}
          glyph="?"
        />
        <Stat
          label="Downtime"
          value={duration(down)}
          sub={
            dep > 0 || maint > 0
              ? `plus ${duration(dep)} upstream and ${duration(maint)} planned`
              : 'their own, after attribution'
          }
          tone={down > 0 ? 'critical' : 'good'}
          glyph="✕"
        />
      </div>
    )
  }

  if (run.kind === 'capacity') {
    const over = summaryNum(s, 'over_threshold') ?? 0
    const threshold = summaryNum(s, 'threshold_pct')
    const within90 = summaryNum(s, 'within_90_days') ?? 0
    const soonest = summaryNum(s, 'soonest_days')
    const declined = summaryNum(s, 'declined_to_project') ?? 0
    const worst = summaryNum(s, 'worst_p95_pct')
    const subjects = summaryNum(s, 'subjects') ?? 0
    return (
      <div className="grid grid-4">
        <Stat
          label="Already over"
          value={over}
          sub={threshold !== undefined ? `past ${percent(threshold, 0)} at the 95th percentile` : 'past the threshold'}
          tone={over > 0 ? 'critical' : 'good'}
          glyph="▲"
        />
        <Stat
          label="Within 90 days"
          value={within90}
          sub={soonest !== undefined ? `soonest in ${Math.round(soonest)} days` : 'on the current trend'}
          tone={within90 > 0 ? 'warning' : 'neutral'}
          glyph="◷"
        />
        <Stat
          label="No projection"
          value={declined}
          sub={`of ${subjects} — not enough of a trend to put a date on`}
          tone="neutral"
          glyph="∅"
        />
        <Stat
          label="Busiest"
          value={worst !== undefined ? percent(worst, 2) : '—'}
          sub="95th percentile of the busiest subject in scope"
          glyph="▮"
        />
      </div>
    )
  }

  const devices = summaryNum(s, 'devices') ?? 0
  const monitored = summaryNum(s, 'monitored') ?? 0
  const silent = summaryNum(s, 'silent') ?? 0
  const noSerial = summaryNum(s, 'no_serial') ?? 0
  const interfaces = summaryNum(s, 'interfaces') ?? 0
  return (
    <div className="grid grid-4">
      <Stat label="Devices" value={devices} sub={`${interfaces} interfaces`} glyph="▤" />
      <Stat
        label="Monitored"
        value={monitored}
        sub={devices > monitored ? `${devices - monitored} known but not polled` : 'all of them'}
        tone={devices > monitored ? 'warning' : 'good'}
        glyph="◎"
      />
      <Stat
        label="Monitored but silent"
        value={silent}
        sub={silent > 0 ? 'produced nothing in the period' : 'every monitored device reported'}
        tone={silent > 0 ? 'critical' : 'good'}
        glyph="⚠"
      />
      <Stat
        label="No serial number"
        value={noSerial}
        sub={noSerial > 0 ? 'the device did not report one' : 'every device reported one'}
        tone={noSerial > 0 ? 'warning' : 'good'}
        glyph="#"
      />
    </div>
  )
}
