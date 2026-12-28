import { useMemo, useState } from 'react'
import type { SLACompliance, SLADevicePeriod, SLAPeriod } from '../lib/api'
import { formatBudget, formatDateTime } from '../lib/format'

/* The service level pieces.
 *
 * One editorial decision runs through all of them: THE BUDGET IS THE HEADLINE, not the
 * percentage. "99.82% against 99.9%" invites a reader to compare two nearly identical
 * numbers and conclude it is nearly fine; "3h11m of a 43m budget spent" is the same fact
 * in a form that cannot be read that way. The percentage is always shown too, because
 * that is the number written into the contract -- but it is shown second.
 *
 * Per the data-viz method: status colour never carries meaning alone (every verdict
 * ships with a glyph and a word), there is one axis, the grid is recessive, the history
 * chart has a hover tooltip and a table view, and nothing here invents a palette -- the
 * tones are the product's own status ramp. */

const TONE: Record<SLACompliance, { tone: string; glyph: string }> = {
  meeting: { tone: 'good', glyph: '✓' },
  at_risk: { tone: 'warning', glyph: '▲' },
  breached: { tone: 'critical', glyph: '✕' },
  // Not a fault and not a pass: the monitoring did not see enough of the period to say.
  // Serious rather than warning, because a gap in measurement is a worse finding than a
  // budget being spent -- one of them you can at least see.
  uncertified: { tone: 'serious', glyph: '?' },
  no_data: { tone: 'neutral', glyph: '–' },
}

const LABEL: Record<SLACompliance, string> = {
  meeting: 'Meeting',
  at_risk: 'At risk',
  breached: 'Breached',
  uncertified: 'Not certified',
  no_data: 'No data',
}

export function ComplianceBadge({ state }: { state: SLACompliance }) {
  const t = TONE[state] ?? TONE.no_data
  return (
    <span className={`state-badge sla-${state}`}>
      <span aria-hidden="true">{t.glyph}</span> {LABEL[state] ?? state}
    </span>
  )
}

/** The percentage, or an explicit absence. Never a zero standing in for "we don't know":
 *  zero per cent available and "nobody measured" are opposite findings. */
export function Attainment({ pct, places = 3 }: { pct: number | null | undefined; places?: number }) {
  if (pct === null || pct === undefined) {
    return <span className="text-tertiary">no data</span>
  }
  return <>{trim(pct, places)}%</>
}

function trim(v: number, places: number): string {
  return String(Number(v.toFixed(places)))
}

/* --- The budget bar -------------------------------------------------------
 *
 * A meter, because the question is "how much is left of a known whole" -- and a known
 * whole is the one case where a bar beats a number.
 *
 * It is allowed to overflow. A breach by three times over is a different conversation
 * from a breach by a minute, and a bar clamped at 100% hides which one happened: the
 * overflow is drawn as a distinct segment beyond the track so that the shape of the
 * month is visible at a glance. */
export function BudgetBar({ period }: { period: SLAPeriod }) {
  const { budget_sec: budget, consumed_sec: consumed } = period
  if (budget <= 0) {
    return (
      <div className="sla-budget">
        <div className="sla-budget-head">
          <span className="text-secondary">No error budget</span>
          <span className="text-tertiary">this target allows no downtime at all</span>
        </div>
      </div>
    )
  }

  const pct = (consumed / budget) * 100
  const over = consumed > budget
  const tone = over ? 'critical' : pct >= 75 ? 'warning' : 'good'
  // The fill is capped at the track; the overflow gets its own segment after it, sized
  // against the same scale up to a stop, so that a tenfold overspend does not render as
  // a bar a metre wide.
  const fill = Math.min(pct, 100)
  const overflow = over ? Math.min(pct - 100, 100) : 0

  return (
    <div className="sla-budget">
      <div className="sla-budget-head">
        <strong>
          {formatBudget(consumed)} <span className="text-secondary">of {formatBudget(budget)} spent</span>
        </strong>
        {over ? (
          <span style={{ color: 'var(--critical-ink)' }}>
            over by {formatBudget(consumed - budget)}
          </span>
        ) : (
          <span className="text-secondary">{formatBudget(period.remaining_sec)} left</span>
        )}
      </div>
      <div className="sla-budget-track" role="img"
        aria-label={`${trim(pct, 1)} per cent of the error budget spent`}>
        <div className={`sla-budget-fill tone-${tone}`} style={{ width: `${fill}%` }} />
        {overflow > 0 && (
          <div className="sla-budget-over" style={{ width: `${overflow}%` }} />
        )}
      </div>
      <div className="sla-budget-foot">
        <span>{trim(pct, 1)}% of budget</span>
        {period.burn_rate !== undefined && period.state === 'open' && (
          <span className={period.burn_rate > 1 ? 'sla-burn-hot' : undefined}>
            burning at {trim(period.burn_rate, 2)}× the sustainable rate
          </span>
        )}
        {period.exhausts_at && (
          <span className="sla-burn-hot">runs out {formatDateTime(period.exhausts_at)}</span>
        )}
      </div>
    </div>
  )
}

/* --- Where the time went --------------------------------------------------
 *
 * The denominator, beside the number, always. An availability figure without the time
 * that was excluded and the time nobody measured is not a measurement, it is a claim --
 * and an operator who cannot see the denominator cannot defend the figure in the meeting
 * it was sent to. */
export function DowntimeSplit({ period }: { period: SLAPeriod }) {
  const parts: { label: string; sec: number; note: string }[] = [
    { label: 'Charged to these devices', sec: period.down_sec,
      note: 'unplanned downtime, which is what the budget pays for' },
    { label: 'Attributed upstream', sec: period.dependency_sec,
      note: 'unreachable because something above it had failed; charged to that device instead' },
    { label: 'Declared maintenance', sec: period.maintenance_sec,
      note: 'planned work, excluded from the figure but not from the record' },
    { label: 'Nobody measured', sec: period.unknown_sec,
      note: 'no poll landed; counted as neither up nor down, and kept out of the denominator' },
  ]
  return (
    <table className="sla-table">
      <tbody>
        {parts.map((p) => (
          <tr key={p.label}>
            <th scope="row" style={{ fontWeight: 500 }}>
              {p.label}
              <div className="text-tertiary" style={{ fontWeight: 400, fontSize: 12 }}>{p.note}</div>
            </th>
            <td className="num" style={{ whiteSpace: 'nowrap' }}>
              {p.sec > 0 ? formatBudget(p.sec) : <span className="text-tertiary">none</span>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

/* --- The compliance record ------------------------------------------------
 *
 * Attainment per period against the target, oldest first. A bar per period rather than a
 * line, because periods are discrete things with names -- a line between November and
 * December implies values in between that do not exist.
 *
 * The y-axis does NOT start at zero, and that is the one place this chart departs from
 * the usual rule. An SLA chart zeroed at the origin renders every period as a full-height
 * bar with the interesting variation squashed into the top pixel; the range is instead
 * anchored just below the worst value and the target line, and the axis is labelled so
 * the truncation is explicit rather than silent. */
export function AttainmentHistory({ periods, target }: { periods: SLAPeriod[]; target: number }) {
  const [showTable, setShowTable] = useState(false)
  const [hover, setHover] = useState<number | null>(null)

  const withFigures = useMemo(
    () => periods.filter((p) => p.attained_pct !== null && p.attained_pct !== undefined),
    [periods],
  )

  if (periods.length === 0) {
    return <p className="text-secondary">No periods have been evaluated yet.</p>
  }

  const floor = (() => {
    const lowest = Math.min(target, ...withFigures.map((p) => p.attained_pct as number))
    // A little headroom under the lowest mark, rounded to something a reader can hold.
    const span = Math.max(100 - lowest, 0.05)
    return Math.max(0, 100 - span * 1.35)
  })()

  const H = 150
  const barW = 100 / Math.max(periods.length, 1)
  const y = (pct: number) => {
    const t = (pct - floor) / (100 - floor)
    return H - Math.max(0, Math.min(1, t)) * H
  }
  const targetY = y(target)
  const active = hover !== null ? periods[hover] : null

  return (
    <div className="sla-history">
      <div className="sla-history-plot" style={{ height: H + 26 }}>
        <svg viewBox={`0 0 100 ${H + 26}`} preserveAspectRatio="none"
          role="img" aria-label="Attainment per period against the target">
          {/* The target, as a reference line rather than a series: it is the one value on
              this chart that is a decision rather than a measurement. */}
          <line x1="0" x2="100" y1={targetY} y2={targetY}
            className="sla-target-line" vectorEffect="non-scaling-stroke" />
          {periods.map((p, i) => {
            const pct = p.attained_pct
            const x = i * barW
            if (pct === null || pct === undefined) {
              // A period nobody could measure is drawn as an explicit gap, not as a
              // missing bar: a gap that looks like zero is the lie this whole subsystem
              // is built to avoid.
              return (
                <rect key={p.id} x={x + barW * 0.18} y={0} width={barW * 0.64} height={H}
                  className="sla-bar-nodata"
                  onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} />
              )
            }
            const top = y(pct)
            const t = TONE[p.compliance] ?? TONE.no_data
            return (
              <rect key={p.id} x={x + barW * 0.18} y={top} width={barW * 0.64}
                height={Math.max(H - top, 1)}
                className={`sla-bar tone-${t.tone}`}
                onMouseEnter={() => setHover(i)} onMouseLeave={() => setHover(null)} />
            )
          })}
        </svg>
        <div className="sla-history-axis">
          <span>{trim(floor, 3)}%</span>
          <span className="sla-axis-target" style={{ top: targetY }}>
            target {trim(target, 3)}%
          </span>
          <span>100%</span>
        </div>
        {active && (
          <div className="sla-history-tip">
            <strong>{periodLabel(active)}</strong>
            <div><Attainment pct={active.attained_pct} /> against {trim(active.target_pct, 3)}%</div>
            <div className="text-secondary">
              {formatBudget(active.consumed_sec)} of {formatBudget(active.budget_sec)} budget
            </div>
            <div><ComplianceBadge state={active.compliance} /></div>
          </div>
        )}
      </div>

      <div className="sla-history-foot">
        <span className="text-tertiary">
          The scale starts at {trim(floor, 3)}%, not zero, so the variation is visible.
        </span>
        <button type="button" className="table-view-toggle"
          onClick={() => setShowTable((v) => !v)}>
          {showTable ? 'Hide table' : 'View as table'}
        </button>
      </div>

      {showTable && (
        <table className="sla-table">
          <thead>
            <tr>
              <th>Period</th>
              <th className="num">Attained</th>
              <th className="num">Target</th>
              <th className="num">Budget spent</th>
              <th className="num">Measured</th>
              <th>Verdict</th>
            </tr>
          </thead>
          <tbody>
            {[...periods].reverse().map((p) => (
              <tr key={p.id}>
                <td>{periodLabel(p)}</td>
                <td className="num"><Attainment pct={p.attained_pct} /></td>
                <td className="num">{trim(p.target_pct, 3)}%</td>
                <td className="num">
                  {formatBudget(p.consumed_sec)} / {formatBudget(p.budget_sec)}
                </td>
                <td className="num">{trim(p.coverage_pct, 1)}%</td>
                <td><ComplianceBadge state={p.compliance} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}

/** The period's name, from its own boundaries rather than from the objective's current
 *  window: a period computed as a month is still a month after somebody switches the
 *  objective to quarterly. */
export function periodLabel(p: SLAPeriod): string {
  const start = new Date(p.period_start)
  const end = new Date(p.period_end)
  if (p.window === 'calendar_quarter') {
    return `Q${Math.floor(start.getUTCMonth() / 3) + 1} ${start.getUTCFullYear()}`
  }
  if (p.window === 'rolling_30d') {
    const to = new Date(end.getTime() - 1000)
    return `30 days to ${to.toLocaleDateString(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' })}`
  }
  return start.toLocaleDateString(undefined, { month: 'long', year: 'numeric', timeZone: 'UTC' })
}

/* --- Which devices spent it -----------------------------------------------
 *
 * Worst first, with the unmeasured ahead of everything. A page whose first rows are the
 * devices nobody was watching is a page that gets acted on -- and it is the answer to the
 * first question anybody asks of a headline figure, which is "which ones". */
export function DeviceContributions({
  devices, target, total,
}: {
  devices: SLADevicePeriod[]
  target: number
  total: number
}) {
  if (devices.length === 0) {
    return <p className="text-secondary">No device figures were recorded for this period.</p>
  }
  return (
    <>
      {devices.length < total && (
        <p className="card-note" style={{ marginTop: 0 }}>
          The {devices.length} worst of {total} devices in scope. The rest met the target
          with more room than these did.
        </p>
      )}
      <table className="sla-table">
        <thead>
          <tr>
            <th>Device</th>
            <th>Site</th>
            <th className="num">Availability</th>
            <th className="num">Measured</th>
            <th className="num">Own downtime</th>
            <th className="num">Outages</th>
            <th className="num">Longest</th>
            <th>Blamed on</th>
          </tr>
        </thead>
        <tbody>
          {devices.map((d) => (
            <tr key={d.id}>
              <td>
                {d.device_id ? (
                  <a href={`/devices/${d.device_id}`}>{d.hostname}</a>
                ) : (
                  <>
                    {d.hostname}{' '}
                    <span className="text-tertiary" title="No longer monitored. The figure is kept.">
                      (removed)
                    </span>
                  </>
                )}
              </td>
              <td className="text-secondary">{d.site_name || '—'}</td>
              <td className="num">
                {d.up_pct === null ? (
                  <span className="text-tertiary">no data</span>
                ) : (
                  <span style={{
                    color: d.met === false ? 'var(--critical-ink)' : undefined,
                    fontWeight: d.met === false ? 600 : undefined,
                  }}>
                    {trim(d.up_pct, 4)}%
                    {/* The verdict in a word beside the colour, so the colour is never
                        the only thing carrying it. */}
                    {d.met === false && <span className="text-tertiary"> missed</span>}
                  </span>
                )}
              </td>
              <td className="num">{trim(d.coverage_pct, 1)}%</td>
              <td className="num">
                {d.down_sec > 0 ? formatBudget(d.down_sec) : <span className="text-tertiary">none</span>}
              </td>
              <td className="num">{d.outages || <span className="text-tertiary">0</span>}</td>
              <td className="num">
                {d.longest_sec > 0 ? formatBudget(d.longest_sec) : <span className="text-tertiary">—</span>}
              </td>
              <td className="text-secondary">
                {d.root_causes || <span className="text-tertiary">—</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="text-tertiary" style={{ fontSize: 12, marginBottom: 0 }}>
        A device is marked as having missed when its own availability is below {trim(target, 3)}%.
        Under whole-estate weighting that does not by itself mean the objective was missed.
      </p>
    </>
  )
}
