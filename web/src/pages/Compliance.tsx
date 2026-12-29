import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import {
  api, ApiError,
  type Channel, type ComplianceCatalog, type ComplianceOverview, type CompliancePolicy,
  type ComplianceRun, type ComplianceTemplate, type Device, type User,
} from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import {
  ComplianceShare, Count, PolicySeverityBadge, shareGap, shareHelp, triggerLabel, until,
} from '../components/ComplianceView'
import { ComplianceEditor } from '../components/ComplianceEditor'
import { formatDateTime, formatRelative } from '../lib/format'

/* Configuration compliance.
 *
 * The page answers three questions in the order they are asked. How many DEVICES need
 * something done to them -- not how many verdicts, which counts one switch six times if
 * six policies mention it. How much of the estate nobody could judge, given the same size
 * of type, because a clean page over an unread estate is the failure this feature exists
 * to prevent. And which policies the work belongs to. */

const SEVERITY_RANK = { critical: 0, high: 1, medium: 2, low: 3 } as const

/** What needs somebody first: violations by severity, then the unassessed, then the rest,
 *  with anything switched off last. */
function urgency(p: CompliancePolicy): number {
  if (!p.enabled) return 100
  const ps = p.posture
  if (!ps) return 60
  if (ps.fail > 0) return SEVERITY_RANK[p.severity]
  if (ps.errored > 0) return 10
  if (ps.unknown + ps.pending > 0) return 20 + SEVERITY_RANK[p.severity]
  return 40 + SEVERITY_RANK[p.severity]
}

export function CompliancePage({ user }: { user: User }) {
  const canWrite = user.role === 'admin' || user.role === 'operator'
  const navigate = useNavigate()

  const [overview, setOverview] = useState<ComplianceOverview | null>(null)
  const [policies, setPolicies] = useState<CompliancePolicy[] | null>(null)
  const [runs, setRuns] = useState<ComplianceRun[]>([])
  const [catalog, setCatalog] = useState<ComplianceCatalog | null>(null)
  const [channels, setChannels] = useState<Channel[]>([])
  const [devices, setDevices] = useState<Device[]>([])
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<{ start?: CompliancePolicy; key: string } | null>(null)

  const load = useCallback(async () => {
    try {
      const [ov, list, rs] = await Promise.all([
        api.complianceOverview(), api.compliancePolicies(), api.complianceRuns(12),
      ])
      setOverview(ov)
      setPolicies(list.policies)
      setRuns(rs.runs)
      setError('')
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not read the compliance position.')
    }
  }, [])

  useEffect(() => {
    void load()
    api.complianceCatalog().then(setCatalog)
      .catch((e) => setError(e instanceof ApiError ? e.message : 'Could not read the compliance vocabulary.'))
  }, [load])

  // What the editor offers. Only for those who can open it.
  useEffect(() => {
    if (!canWrite) return
    api.channels().then((r) => setChannels(r.channels ?? [])).catch(() => {})
    api.devices({ limit: 1000 }).then((r) => setDevices(r.devices ?? [])).catch(() => {})
  }, [canWrite])

  // An evaluation that is owed is a page about to change. Followed until it lands, and
  // refreshed slowly otherwise: a sweep may move the figures with nobody touching this.
  const pending = overview?.pending ?? false
  useEffect(() => {
    const t = setInterval(() => void load(), pending ? 1500 : 60_000)
    return () => clearInterval(t)
  }, [load, pending])

  const ranked = useMemo(
    () => [...(policies ?? [])].sort((a, b) => urgency(a) - urgency(b) || a.name.localeCompare(b.name)),
    [policies])

  if (error && !policies) return <Banner tone="error">{error}</Banner>
  if (!policies || !overview) return <Spinner label="Reading compliance…" />

  const ov = overview.overview
  const { violating, assessed, unassessed } = overview.devices
  const expiring = ov.expiring_waivers ?? []

  const begin = (t?: ComplianceTemplate) =>
    setEditing({ start: t?.policy, key: t?.key ?? 'blank' })

  return (
    <div className="stack">
      <div className="row row-wrap" style={{ alignItems: 'flex-start' }}>
        <div style={{ flex: 1, minWidth: 260 }}>
          <h1>Compliance</h1>
          <p className="text-secondary" style={{ margin: '4px 0 0' }}>
            Whether each device is configured the way somebody decided it should be.
          </p>
        </div>
        {canWrite && policies.length > 0 && !editing && (
          <button className="btn btn-primary" onClick={() => begin()} disabled={!catalog}>
            New policy
          </button>
        )}
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      {!overview.sweep_running && policies.length > 0 && (
        <Banner tone="warn">
          This server does not evaluate policies on a schedule. Unless another one does, the
          figures below are only as fresh as the last time somebody asked, and a device
          misconfigured since then still reads as it did. Set <code>compliance.enabled</code> to have each change judged when
          it is captured.
        </Banner>
      )}

      {policies.length > 0 && (
        <div className="grid grid-4">
          <Stat label="Devices in violation" value={violating.toLocaleString()} glyph="✕"
            tone={violating > 0 ? 'critical' : 'neutral'}
            sub={`of ${assessed.toLocaleString()} that could be judged`} />
          <Stat label="Devices not assessed" value={unassessed.toLocaleString()} glyph="?"
            tone={unassessed > 0 ? 'warning' : 'neutral'}
            sub={unassessed > 0
              ? ov.posture.errored === 0 ? 'no recent configuration to read'
                : ov.posture.unknown === 0 ? 'the check failed to run'
                  : 'the check failed, or nothing recent to read'
              : ov.posture.pending > 0 || ov.posture.superseded || ov.posture.in_scope === 0
                ? shareGap(ov.posture, true) : 'every device in scope was read'} />
          <Stat label="Checks satisfied"
            value={<ComplianceShare posture={ov.posture} across />}
            sub={ov.posture.compliant_pct !== null
              ? `of ${ov.posture.assessed.toLocaleString()} device and policy ${ov.posture.assessed === 1 ? 'pair' : 'pairs'}`
              : shareGap(ov.posture, true)} />
          <Stat label="Exceptions ending" value={expiring.length} glyph="⊘"
            tone={expiring.length > 0 ? 'warning' : 'neutral'}
            sub={`within ${overview.waiver_warning_days} days`} />
        </div>
      )}

      {editing && catalog && (
        <ComplianceEditor key={editing.key} policy={null} start={editing.start}
          catalog={catalog} channels={channels} devices={devices} isAdmin={user.role === 'admin'}
          onClose={() => setEditing(null)}
          onSaved={(p) => navigate(`/compliance/${p.id}`)} />
      )}

      {policies.length === 0 && !editing && (
        <Card>
          <Empty title="No policies yet">
            A policy is a control written down as something a configuration either does or does
            not contain. None is installed for you: what your devices must look like is your
            decision, and a baseline nobody chose is a list of violations nobody will act on.
          </Empty>
        </Card>
      )}

      {policies.length > 0 && (
        <Card title="Policies" bodyless
          note="Violations first. “Not assessed” is a device with no recent configuration to read, one whose check failed, or one no sweep has reached yet: it is counted as neither compliant nor in violation, and enough of them withhold the percentage.">
          <div className="table-scroll" style={{ marginTop: 8 }}>
            <table>
              <thead>
                <tr>
                  <th>Policy</th>
                  <th>Severity</th>
                  <th className="num">In violation</th>
                  <th className="num">Waived</th>
                  <th className="num">Not assessed</th>
                  <th className="num">Compliant</th>
                  <th>Evaluated</th>
                </tr>
              </thead>
              <tbody>
                {ranked.map((p) => <PolicyRow key={p.id} policy={p} />)}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {expiring.length > 0 && (
        <Card title="Exceptions about to end" bodyless
          note="On its date each of these becomes a violation again, unless somebody renews it. That is what the date is for.">
          <div className="table-scroll" style={{ marginTop: 8 }}>
            <table>
              <thead><tr><th>Device</th><th>Policy</th><th>Reason</th><th>Granted by</th><th>Ends</th></tr></thead>
              <tbody>
                {expiring.map((w) => (
                  <tr key={w.id}>
                    <td><Link to={`/devices/${w.device_id}`}>{w.hostname}</Link></td>
                    <td><Link to={`/compliance/${w.policy_id}`}>{w.policy_name}</Link></td>
                    <td className="text-secondary">{w.reason}</td>
                    <td className="text-secondary">{w.created_by || '—'}</td>
                    <td style={{ whiteSpace: 'nowrap' }} title={formatDateTime(w.expires_at)}>
                      {until(w.expires_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {canWrite && !editing && catalog && (
        <Templates catalog={catalog} first={policies.length === 0}
          onUse={(t) => begin(t)} onBlank={() => begin()} />
      )}

      {runs.length > 0 && <Sweeps runs={runs} />}
    </div>
  )
}

function PolicyRow({ policy: p }: { policy: CompliancePolicy }) {
  const ps = p.posture
  return (
    <tr style={p.enabled ? undefined : { opacity: 0.6 }}>
      <td>
        <Link to={`/compliance/${p.id}`} style={{ fontWeight: 600 }}>{p.name}</Link>
        {p.warning_count > 0 && (
          <span className="tag cmp-tag-warning"
            title="At least one rule may never be able to fail, or never be able to pass. Open the policy to see why.">
            {p.warning_count} {p.warning_count === 1 ? 'warning' : 'warnings'}
          </span>
        )}
        <div className="text-tertiary" style={{ fontSize: 12 }}>
          {[p.standard, `${p.rules.length} ${p.rules.length === 1 ? 'rule' : 'rules'}`, p.scope,
            p.kind === 'startup' ? 'startup configuration' : '',
          ].filter(Boolean).join(' · ')}
        </div>
      </td>
      <td><PolicySeverityBadge severity={p.severity} /></td>
      {!p.enabled ? (
        <td colSpan={5} className="text-tertiary">switched off, so nothing is being checked</td>
      ) : !ps ? (
        <td colSpan={5} className="text-tertiary">
          {/* A sweep always answers a new policy, so silence after one is an empty scope. */}
          {p.evaluate_requested_at ? 'being evaluated…' : 'no device is in its scope'}
        </td>
      ) : (
        <>
          <td className="num"><Count n={ps.fail} tone="critical" /></td>
          <td className="num"><Count n={ps.waived} /></td>
          <td className="num"><Count n={ps.unknown + ps.errored + ps.pending} tone="warning" /></td>
          <td className="num" title={ps.compliant_pct === null && ps.in_scope > 0 ? shareHelp(ps) : undefined}>
            <ComplianceShare posture={ps} />
          </td>
          <td className="text-secondary" style={{ whiteSpace: 'nowrap' }}>
            {p.evaluate_requested_at ? 'being evaluated…' : formatRelative(ps.evaluated_at)}
          </td>
        </>
      )}
    </tr>
  )
}

/* Starting points, with what each does not prove written on it. The caveat is here and
 * not in a manual because the moment somebody adopts a control is the only moment they
 * will read what it leaves out. */
function Templates({
  catalog, first, onUse, onBlank,
}: {
  catalog: ComplianceCatalog
  first: boolean
  onUse: (t: ComplianceTemplate) => void
  onBlank: () => void
}) {
  const cards = (
    <div className="grid grid-2">
      {catalog.templates.map((t) => (
        <section key={t.key} className="cmp-template">
          <h3>{t.title}</h3>
          <p>{t.summary}</p>
          {t.caveat && (
            <p className="cmp-caveat"><strong>What a pass does not prove.</strong> {t.caveat}</p>
          )}
          <button className="btn btn-sm" onClick={() => onUse(t)}>Start from this</button>
        </section>
      ))}
    </div>
  )
  if (first) {
    return (
      <Card title="Somewhere to start"
        note="Each opens in the editor for you to change. Nothing is saved until you save it."
        actions={<button className="btn btn-sm" onClick={onBlank}>Start from nothing</button>}>
        {cards}
      </Card>
    )
  }
  return (
    <details className="card push-options">
      <summary>Starting points for a new policy</summary>
      <div className="card-body">{cards}</div>
    </details>
  )
}

/* Recent sweeps. A quiet one is the normal case, and it is shown because "we looked and
 * nothing had changed" must not look like "nobody looked". */
function Sweeps({ runs }: { runs: ComplianceRun[] }) {
  return (
    <Card title="Recent evaluations" bodyless
      note="“Read” is how many configurations were opened. It is zero when neither a policy nor a device has changed since the last time, because the verdicts could not have.">
      <div className="table-scroll" style={{ marginTop: 8 }}>
        <table>
          <thead>
            <tr>
              <th>When</th><th>Why</th>
              <th className="num">Policies</th><th className="num">Devices</th>
              <th className="num">Read</th><th className="num">Verdicts changed</th>
              <th className="num">Took</th>
            </tr>
          </thead>
          <tbody>
            {runs.map((r) => (
              <tr key={r.id}>
                <td title={formatDateTime(r.started_at)}>{formatRelative(r.started_at)}</td>
                <td>
                  {triggerLabel(r.trigger)}
                  {r.error && (
                    <div style={{ color: 'var(--critical-ink)', fontSize: 12 }}>{r.error}</div>
                  )}
                </td>
                <td className="num">{r.policies}</td>
                <td className="num">{r.devices.toLocaleString()}</td>
                <td className="num"><Count n={r.evaluated} /></td>
                <td className="num"><Count n={r.changed} /></td>
                <td className="num text-secondary">
                  {!r.finished_at ? 'running' : r.duration_ms ? `${r.duration_ms.toLocaleString()} ms` : 'under 1 ms'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  )
}
