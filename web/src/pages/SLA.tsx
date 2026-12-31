import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  api, ApiError,
  type Channel, type SLAAggregate, type SLACatalog, type SLAObjective,
  type SLAWindow, type Selector, type User,
} from '../lib/api'
import { Banner, Card, Empty, Field, Spinner, Stat } from '../components/Primitives'
import { Attainment, BudgetBar, ComplianceBadge, periodLabel } from '../components/SLAView'
import { formatBudget, formatRelative } from '../lib/format'

/* Service levels.
 *
 * The page leads with what is wrong, not with an alphabetical list. An objective that is
 * breached or on course to be is the only thing on here anybody needs today; the ones
 * being met are a reassurance, and reassurance goes below the fold.
 *
 * The editor is opinionated in one specific way: it shows what a target BUYS, in minutes,
 * next to the field where the target is typed. A percentage is an abstraction until
 * somebody sees that three nines over a month is 43 minutes and 12 seconds -- at which
 * point the conversation about whether to promise four nines becomes a different
 * conversation. */

export function SLAPage({ user }: { user: User }) {
  const canWrite = user.role === 'admin' || user.role === 'operator'

  const [objectives, setObjectives] = useState<SLAObjective[] | null>(null)
  const [catalog, setCatalog] = useState<SLACatalog | null>(null)
  const [channels, setChannels] = useState<Channel[]>([])
  const [running, setRunning] = useState(true)
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<SLAObjective | 'new' | null>(null)
  const [busy, setBusy] = useState(0)

  const load = useCallback(async () => {
    try {
      const [list, cat] = await Promise.all([api.slaObjectives(), api.slaCatalog()])
      setObjectives(list.objectives ?? [])
      setRunning(list.evaluator_running)
      setCatalog(cat)
      setError('')
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not load service levels.')
      setObjectives([])
    }
  }, [])

  useEffect(() => { void load() }, [load])
  useEffect(() => {
    if (!canWrite) return
    // Only needed by the editor, and a reader cannot open it.
    api.channels().then((r) => setChannels(r.channels ?? [])).catch(() => setChannels([]))
  }, [canWrite])

  const evaluate = async (o: SLAObjective) => {
    setBusy(o.id)
    try {
      await api.evaluateSLAObjective(o.id)
      await load()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not evaluate that objective.')
    } finally {
      setBusy(0)
    }
  }

  const remove = async (o: SLAObjective) => {
    if (!window.confirm(
      `Delete "${o.name}"? Its recorded periods go with it — every month of evidence ` +
      `this objective has produced. The audit trail keeps a note of the deletion.`,
    )) return
    try {
      await api.deleteSLAObjective(o.id)
      await load()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not delete that objective.')
    }
  }

  const { bad, fine } = useMemo(() => {
    const list = objectives ?? []
    const rank = (o: SLAObjective) => {
      const c = o.current?.compliance
      return c === 'breached' ? 0 : c === 'at_risk' ? 1
        : c === 'no_data' || !c ? 2 : c === 'uncertified' ? 3 : 4
    }
    const sorted = [...list].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name))
    return {
      bad: sorted.filter((o) => rank(o) <= 1),
      fine: sorted.filter((o) => rank(o) > 1),
    }
  }, [objectives])

  if (objectives === null) return <Spinner label="Reading service levels…" />

  const counts = {
    breached: (objectives ?? []).filter((o) => o.current?.compliance === 'breached').length,
    atRisk: (objectives ?? []).filter((o) => o.current?.compliance === 'at_risk').length,
    uncertified: (objectives ?? []).filter((o) => o.current?.compliance === 'uncertified').length,
  }

  return (
    <>
      <div className="row" style={{ justifyContent: 'space-between', marginBottom: 16 }}>
        <div>
          <h1>Service levels</h1>
          <p className="text-secondary" style={{ margin: '4px 0 0' }}>
            What has been promised, and how much of this period's error budget is left.
          </p>
        </div>
        {canWrite && (
          <button className="btn btn-primary" onClick={() => setEditing('new')}>
            New objective
          </button>
        )}
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      {!running && objectives.length > 0 && (
        <Banner tone="warn">
          Nothing is evaluating these objectives on a schedule, so the figures below are
          only as fresh as the last time somebody asked. Set <code>reporting.enabled</code>{' '}
          on at least one server to have them recomputed every few minutes — which is the point of a budget, as
          opposed to a report.
        </Banner>
      )}

      {objectives.length > 0 && (
        <div className="grid grid-4" style={{ marginBottom: 16 }}>
          <Stat label="Objectives" value={objectives.length}
            sub={`${objectives.filter((o) => o.enabled).length} being evaluated`} />
          <Stat label="Breached" value={counts.breached} glyph="✕"
            tone={counts.breached > 0 ? 'critical' : 'neutral'}
            sub="budget already spent" />
          <Stat label="At risk" value={counts.atRisk} glyph="▲"
            tone={counts.atRisk > 0 ? 'warning' : 'neutral'}
            sub="on course to overspend" />
          <Stat label="Not certified" value={counts.uncertified} glyph="?"
            tone={counts.uncertified > 0 ? 'serious' : 'neutral'}
            sub="too little of the period measured" />
        </div>
      )}

      {editing && catalog && (
        <ObjectiveEditor
          objective={editing === 'new' ? null : editing}
          catalog={catalog}
          channels={channels}
          onClose={() => setEditing(null)}
          onSaved={async () => { setEditing(null); await load() }}
        />
      )}

      {objectives.length === 0 ? (
        <Empty title="No service level objectives yet">
          An objective turns an availability figure into something that can be acted on
          while the period is still running: a target, a scope, and an error budget that
          visibly goes down. Without one this product can tell you what last month was;
          with one it can tell you whether this month is going wrong.
        </Empty>
      ) : (
        <>
          {bad.length > 0 && (
            <Card title="Needs attention"
              note="Breached first, then on course to breach. These are the only objectives on this page that anybody has to do something about.">
              <div className="sla-cards">
                {bad.map((o) => (
                  <ObjectiveCard key={o.id} objective={o} canWrite={canWrite}
                    busy={busy === o.id} onEvaluate={() => evaluate(o)}
                    onEdit={() => setEditing(o)} onDelete={() => remove(o)} />
                ))}
              </div>
            </Card>
          )}
          <Card title={bad.length > 0 ? 'Everything else' : 'Objectives'}>
            {fine.length === 0 ? (
              <p className="text-secondary">Every objective is in the list above.</p>
            ) : (
              <div className="sla-cards">
                {fine.map((o) => (
                  <ObjectiveCard key={o.id} objective={o} canWrite={canWrite}
                    busy={busy === o.id} onEvaluate={() => evaluate(o)}
                    onEdit={() => setEditing(o)} onDelete={() => remove(o)} />
                ))}
              </div>
            )}
          </Card>
        </>
      )}
    </>
  )
}

function ObjectiveCard({
  objective: o, canWrite, busy, onEvaluate, onEdit, onDelete,
}: {
  objective: SLAObjective
  canWrite: boolean
  busy: boolean
  onEvaluate: () => void
  onEdit: () => void
  onDelete: () => void
}) {
  const p = o.current
  return (
    <section className="sla-card">
      <header className="sla-card-head">
        <div>
          <h3><Link to={`/sla/${o.id}`}>{o.name}</Link></h3>
          <div className="text-tertiary" style={{ fontSize: 12 }}>
            {trimPct(o.target_pct)}% · {windowLabel(o.window)} · {aggregateLabel(o.aggregate)}
            {!o.enabled && <> · <span style={{ color: 'var(--warning-ink)' }}>not evaluated</span></>}
          </div>
        </div>
        {p ? <ComplianceBadge state={p.compliance} />
           : <span className="state-badge sla-no_data">not yet evaluated</span>}
      </header>

      {p ? (
        <>
          <BudgetBar period={p} />
          <dl className="sla-facts">
            <div>
              <dt>Attained</dt>
              <dd><Attainment pct={p.attained_pct} /></dd>
            </div>
            <div>
              <dt>Measured</dt>
              <dd>{trimPct(p.coverage_pct)}%</dd>
            </div>
            <div>
              <dt>Devices</dt>
              <dd>
                {p.devices_measured}
                {p.devices_missing > 0 && (
                  <span className="text-tertiary"> +{p.devices_missing} unmeasured</span>
                )}
              </dd>
            </div>
            <div>
              <dt>Period</dt>
              <dd>{periodLabel(p)}</dd>
            </div>
          </dl>
          {p.worst_device && p.worst_pct !== null && p.worst_pct !== undefined && (
            <p className="sla-worst">
              Worst device: <strong>{p.worst_device}</strong> at {trimPct(p.worst_pct, 4)}%
            </p>
          )}
          {p.note && <p className="sla-note">{p.note}</p>}
        </>
      ) : (
        <p className="text-secondary">
          No period has been computed yet. {o.enabled
            ? 'The evaluator will pick it up on its next pass.'
            : 'This objective is switched off, so nothing will compute it.'}
        </p>
      )}

      <footer className="sla-card-foot">
        <Link to={`/sla/${o.id}`} className="btn btn-sm">History</Link>
        {canWrite && (
          <>
            <button className="btn btn-sm" onClick={onEvaluate} disabled={busy}>
              {busy ? 'Evaluating…' : 'Re-evaluate'}
            </button>
            <button className="btn btn-sm" onClick={onEdit}>Edit</button>
            <button className="btn btn-sm btn-danger" onClick={onDelete}>Delete</button>
          </>
        )}
        {p && (
          <span className="text-tertiary" style={{ fontSize: 12, marginLeft: 'auto' }}>
            evaluated {formatRelative(p.evaluated_at)}
          </span>
        )}
      </footer>
    </section>
  )
}

/* --- The editor ----------------------------------------------------------
 *
 * Every field that can make a missed period look like a met one is on this form, stated
 * plainly, with what it does written under it. That is deliberate: the three exclusions
 * are the quietest way in any monitoring product to improve an estate's figures without
 * improving the estate, and a form that hides them behind an "advanced" disclosure is a
 * form that invites exactly that. They are also audited, and the audit entry says so. */
function ObjectiveEditor({
  objective, catalog, channels, onClose, onSaved,
}: {
  objective: SLAObjective | null
  catalog: SLACatalog
  channels: Channel[]
  onClose: () => void
  onSaved: () => void | Promise<void>
}) {
  const base = objective ?? catalog.defaults
  const [name, setName] = useState(base.name ?? '')
  const [description, setDescription] = useState(base.description ?? '')
  const [enabled, setEnabled] = useState(base.enabled ?? true)
  const [windowKind, setWindowKind] = useState<SLAWindow>(base.window ?? 'calendar_month')
  const [aggregate, setAggregate] = useState<SLAAggregate>(base.aggregate ?? 'fleet')
  const [target, setTarget] = useState(String(base.target_pct ?? 99.9))
  const [excludeMaintenance, setExcludeMaintenance] = useState(base.exclude_maintenance ?? true)
  const [attributeDeps, setAttributeDeps] = useState(base.attribute_dependencies ?? true)
  const [coverage, setCoverage] = useState(String(base.min_coverage_pct ?? catalog.default_coverage))
  const [channelID, setChannelID] = useState<string>(base.channel_id ? String(base.channel_id) : '')
  const [roles, setRoles] = useState((base.selector?.roles ?? []).join(', '))
  const [platforms, setPlatforms] = useState((base.selector?.platforms ?? []).join(', '))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const win = catalog.windows.find((w) => w.window === windowKind)
  const targetNum = Number(target)

  // What the target actually buys, recomputed as it is typed. The single most useful
  // thing this form can tell somebody.
  const budget = useMemo(() => {
    if (!win || !isFinite(targetNum) || targetNum <= 0 || targetNum >= 100) return null
    const span = (new Date(win.end).getTime() - new Date(win.start).getTime()) / 1000
    return Math.round(span * (100 - targetNum) / 100)
  }, [win, targetNum])

  const save = async () => {
    setSaving(true)
    setError('')
    const selector: Selector = {}
    const list = (v: string) => v.split(',').map((x) => x.trim()).filter(Boolean)
    if (list(roles).length) selector.roles = list(roles)
    if (list(platforms).length) selector.platforms = list(platforms)
    try {
      await api.saveSLAObjective({
        name, description, enabled, selector,
        window: windowKind, aggregate, target_pct: targetNum,
        exclude_maintenance: excludeMaintenance,
        attribute_dependencies: attributeDeps,
        min_coverage_pct: Number(coverage),
        channel_id: channelID ? Number(channelID) : null,
      }, objective?.id)
      await onSaved()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not save that objective.')
    } finally {
      setSaving(false)
    }
  }

  return (
    <Card
      title={objective ? `Edit "${objective.name}"` : 'New service level objective'}
      actions={<button className="btn btn-sm" onClick={onClose}>Cancel</button>}
    >
      {error && <Banner tone="error">{error}</Banner>}

      <div className="grid grid-2">
        <Field label="Name" hint="What this commitment is called in the contract or the review.">
          <input value={name} onChange={(e) => setName(e.target.value)}
            placeholder="Core network availability" maxLength={120} />
        </Field>
        <Field label="Notes"
          hint="Who it is for and where it is written down. A figure gets read by people who were not in the room when the number was chosen.">
          <input value={description} onChange={(e) => setDescription(e.target.value)}
            placeholder="MSA schedule 3, clause 4.1" maxLength={2000} />
        </Field>

        <Field label="Target"
          hint={budget !== null && win
            ? `${formatBudget(budget)} of unplanned downtime allowed per ${win.label.toLowerCase()}.`
            : 'A percentage between 50 and 99.9999.'}>
          <input type="number" step="0.001" min={catalog.min_target} max={catalog.max_target}
            value={target} onChange={(e) => setTarget(e.target.value)} />
        </Field>

        <Field label="Period"
          hint={win?.rolling
            ? 'Moves with the clock and never resets, so a bad day late in the month does not disappear on the 1st. No contract is written this way; every operations team wants it.'
            : 'Resets at the period boundary, which is how contracts are written. Boundaries are UTC.'}>
          <select value={windowKind} onChange={(e) => setWindowKind(e.target.value as SLAWindow)}>
            {catalog.windows.map((w) => (
              <option key={w.window} value={w.window}>{w.label} — currently {w.period_label}</option>
            ))}
          </select>
        </Field>

        <Field label="Measured across"
          hint={aggregate === 'per_device'
            ? 'Met only if EVERY device in scope met the target, and the figure shown is the worst one. Right for a per-site or per-circuit commitment.'
            : 'Weighted by device-time across the whole scope: what "the network was 99.9% available" means. One device down all month barely moves it on a large estate, which is why the worst device is always shown beside the figure.'}>
          <select value={aggregate} onChange={(e) => setAggregate(e.target.value as SLAAggregate)}>
            {catalog.aggregates.map((a) => (
              <option key={a.aggregate} value={a.aggregate}>{a.label}</option>
            ))}
          </select>
        </Field>

        <Field label="Announce to"
          hint="Where a breach, or a budget on course to run out, is posted. Paging channels are refused: every outage that spends this budget has already paged on its own.">
          <select value={channelID} onChange={(e) => setChannelID(e.target.value)}>
            <option value="">Nowhere — show it on this page only</option>
            {channels.filter((c) => c.kind !== 'pagerduty').map((c) => (
              <option key={c.id} value={c.id}>{c.name} ({c.kind})</option>
            ))}
          </select>
        </Field>

        <Field label="Roles in scope"
          hint="Comma separated. Empty means every monitored device.">
          <input value={roles} onChange={(e) => setRoles(e.target.value)}
            placeholder="core, distribution" />
        </Field>
        <Field label="Platforms in scope" hint="Comma separated. Empty means all of them.">
          <input value={platforms} onChange={(e) => setPlatforms(e.target.value)}
            placeholder="ios-xe, nxos" />
        </Field>
      </div>

      <h3 style={{ margin: '18px 0 2px', fontSize: 14 }}>What counts against the target</h3>
      <p className="text-secondary" style={{ margin: '0 0 10px', fontSize: 13 }}>
        These three decide whether downtime is charged to this objective, and widening any
        of them turns a missed period into a met one without anything about the network
        changing. Each change is recorded in the audit log with the value before and after.
      </p>

      <label className="sla-check">
        <input type="checkbox" checked={excludeMaintenance}
          onChange={(e) => setExcludeMaintenance(e.target.checked)} />
        <span>
          <strong>Exclude declared maintenance</strong>
          <small>
            Downtime inside a maintenance window is reported but not charged. Every SLA
            contract works this way. The time is still shown beside the figure, because an
            availability number that silently excluded eleven hours is not one anybody
            should quote.
          </small>
        </span>
      </label>

      <label className="sla-check">
        <input type="checkbox" checked={attributeDeps}
          onChange={(e) => setAttributeDeps(e.target.checked)} />
        <span>
          <strong>Charge upstream failures to the upstream device</strong>
          <small>
            An access switch behind a failed core did not fail. With this off, one core
            outage makes forty access switches look unreliable while the core that actually
            broke looks no worse than they do.
          </small>
        </span>
      </label>

      <Field label="Certify only above this much coverage"
        hint="Below it the figure is still reported but no verdict is passed. A month in which the collector was down for a week is not a month anybody can certify — in either direction.">
        <input type="number" step="1" min={0} max={100}
          value={coverage} onChange={(e) => setCoverage(e.target.value)} />
      </Field>

      <label className="sla-check">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        <span>
          <strong>Evaluate this objective</strong>
          <small>Switched off, it keeps its history but no new period is computed.</small>
        </span>
      </label>

      <div className="row" style={{ gap: 8, marginTop: 16 }}>
        <button className="btn btn-primary" onClick={save} disabled={saving || !name.trim()}>
          {saving ? 'Saving…' : objective ? 'Save changes' : 'Create objective'}
        </button>
        <button className="btn" onClick={onClose}>Cancel</button>
      </div>
    </Card>
  )
}

function trimPct(v: number, places = 3): string {
  return String(Number(v.toFixed(places)))
}

function windowLabel(w: SLAWindow): string {
  return w === 'calendar_quarter' ? 'calendar quarter'
    : w === 'rolling_30d' ? 'rolling 30 days'
    : 'calendar month'
}

function aggregateLabel(a: SLAAggregate): string {
  return a === 'per_device' ? 'every device' : 'whole estate'
}
