import { useCallback, useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, ApiError, type SLAHistory, type User } from '../lib/api'
import { Banner, Card, Spinner, Stat } from '../components/Primitives'
import {
  Attainment, AttainmentHistory, BudgetBar, ComplianceBadge,
  DeviceContributions, DowntimeSplit, periodLabel,
} from '../components/SLAView'
import { formatDateTime, formatRelative } from '../lib/format'

/* One objective, in full.
 *
 * The order of this page is the order the questions get asked in: is it being kept, how
 * much room is left, which devices are spending it, and has it been kept before. The
 * compliance record goes last not because it matters least but because it is the only
 * part nobody asks about in an incident -- it is what gets opened the week before a
 * contract review. */

export function SLAObjectivePage({ user }: { user: User }) {
  const { id } = useParams<{ id: string }>()
  const canWrite = user.role === 'admin' || user.role === 'operator'

  const [data, setData] = useState<SLAHistory | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    if (!id) return
    try {
      setData(await api.slaObjective(Number(id)))
      setError('')
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not load that objective.')
    }
  }, [id])

  useEffect(() => { void load() }, [load])

  const evaluate = async () => {
    if (!id) return
    setBusy(true)
    try {
      await api.evaluateSLAObjective(Number(id))
      await load()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not evaluate that objective.')
    } finally {
      setBusy(false)
    }
  }

  if (error && !data) return <Banner tone="error">{error}</Banner>
  if (!data) return <Spinner label="Reading the objective…" />

  const o = data.objective
  const p = data.current
  const periods = data.periods ?? []
  const devices = data.devices ?? []

  return (
    <>
      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 16 }}>
        <div>
          <div className="text-tertiary" style={{ fontSize: 12 }}>
            <Link to="/sla">Service levels</Link>
          </div>
          <h1 style={{ margin: '2px 0 0' }}>{o.name}</h1>
          <p className="text-secondary" style={{ margin: '4px 0 0' }}>
            {Number(o.target_pct.toFixed(4))}% over a {o.window === 'calendar_quarter'
              ? 'calendar quarter' : o.window === 'rolling_30d'
              ? 'rolling 30 days' : 'calendar month'}, measured across{' '}
            {o.aggregate === 'per_device' ? 'every device' : 'the whole estate'}
            {o.description && <> · {o.description}</>}
          </p>
        </div>
        {canWrite && (
          <button className="btn" onClick={evaluate} disabled={busy}>
            {busy ? 'Evaluating…' : 'Re-evaluate now'}
          </button>
        )}
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      {!o.enabled && (
        <Banner tone="warn">
          This objective is switched off. Its history is kept, but no new period is being
          computed — the figures below are as of {formatRelative(p?.evaluated_at)}.
        </Banner>
      )}

      {!p ? (
        <Card title="Nothing computed yet">
          <p className="text-secondary">
            No period has been evaluated for this objective. If it is enabled, the
            evaluator will pick it up within a few minutes; otherwise ask for it directly
            with the button above.
          </p>
        </Card>
      ) : (
        <>
          <Card
            title={`This period — ${periodLabel(p)}`}
            actions={<ComplianceBadge state={p.compliance} />}
            note={p.note || undefined}
          >
            <BudgetBar period={p} />

            <div className="grid grid-4" style={{ marginTop: 16 }}>
              <Stat label="Attained" value={<Attainment pct={p.attained_pct} />}
                sub={`against ${Number(p.target_pct.toFixed(4))}%`}
                tone={p.compliance === 'breached' ? 'critical'
                  : p.compliance === 'at_risk' ? 'warning'
                  : p.compliance === 'meeting' ? 'good' : 'neutral'} />
              <Stat label="Of the period measured" value={`${Number(p.coverage_pct.toFixed(1))}%`}
                sub={p.coverage_pct < o.min_coverage_pct
                  ? `below the ${Number(o.min_coverage_pct.toFixed(0))}% this objective certifies at`
                  : 'enough to certify the figure'}
                tone={p.coverage_pct < o.min_coverage_pct ? 'serious' : 'neutral'} />
              <Stat label="Outages" value={p.outages}
                sub={p.worst_device ? `worst: ${p.worst_device}` : 'none recorded'} />
              <Stat label="Devices"
                value={p.devices_measured}
                sub={p.devices_missing > 0
                  ? `${p.devices_missing} of ${p.devices} produced nothing`
                  : `all ${p.devices} measured`}
                tone={p.devices_missing > 0 ? 'serious' : 'neutral'} />
            </div>

            <p className="text-tertiary" style={{ fontSize: 12, marginBottom: 0, marginTop: 12 }}>
              Measured from {formatDateTime(p.period_start)} to {formatDateTime(p.period_end)} (UTC),
              last evaluated {formatRelative(p.evaluated_at)}.
              {p.breached_at && <> Breach first recorded {formatDateTime(p.breached_at)}.</>}
            </p>
          </Card>

          <div className="grid grid-2">
            <Card title="Where the time went"
              note="The denominator, beside the number. A figure without the time that was excluded and the time nobody measured is a claim, not a measurement.">
              <DowntimeSplit period={p} />
            </Card>

            <Card title="How this objective is scored">
              <dl className="sla-facts sla-facts-stacked">
                <div>
                  <dt>Declared maintenance</dt>
                  <dd>{o.exclude_maintenance
                    ? 'excluded from the figure, reported separately'
                    : 'charged against the target like any other downtime'}</dd>
                </div>
                <div>
                  <dt>Upstream failures</dt>
                  <dd>{o.attribute_dependencies
                    ? 'charged to the device that actually failed'
                    : 'charged to every device that could not be reached'}</dd>
                </div>
                <div>
                  <dt>Certified above</dt>
                  <dd>{Number(o.min_coverage_pct.toFixed(0))}% coverage</dd>
                </div>
                <div>
                  <dt>Announced to</dt>
                  <dd>{o.channel_name || <span className="text-tertiary">nowhere</span>}</dd>
                </div>
              </dl>
              <p className="text-tertiary" style={{ fontSize: 12, marginBottom: 0 }}>
                The error budget is the whole period's allowance, handed over at the start.
                Declared maintenance does not reduce it — planned work moves downtime out
                of the figure rather than spending the unplanned allowance.
              </p>
            </Card>
          </div>

          <Card
            title="Which devices spent the budget"
            actions={
              <a className="btn btn-sm" href={api.slaExportURL(p.id)}>Export CSV</a>
            }
            note="Worst first, with anything nobody measured ahead of it."
          >
            <DeviceContributions devices={devices} target={p.target_pct} total={p.devices} />
          </Card>
        </>
      )}

      <Card
        title="Compliance record"
        note={data.closed_periods > 0
          ? `${data.met_periods} of the last ${data.closed_periods} completed ${
              data.closed_periods === 1 ? 'period' : 'periods'} met this objective. Periods still running are not counted — a month in progress has not met anything yet.`
          : 'No period has completed yet, so there is nothing to compare this one against.'}
      >
        <AttainmentHistory periods={periods} target={o.target_pct} />
      </Card>
    </>
  )
}
