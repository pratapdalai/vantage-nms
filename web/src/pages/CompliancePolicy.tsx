import { useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  api, ApiError,
  type Channel, type ComplianceCatalog, type CompliancePolicy, type CompliancePosture,
  type ComplianceResult, type ComplianceSnapshot, type ComplianceVerdict, type ComplianceWaiver,
  type Device, type User,
} from '../lib/api'
import { Banner, Card, Spinner, Stat } from '../components/Primitives'
import {
  ComplianceShare, PolicySeverityBadge, PostureHistory, RuleSummary, gapReason, shareHelp, until,
  VERDICT_ORDER, verdictLabel, VerdictBadge, WaiverBadge,
} from '../components/ComplianceView'
import { ComplianceEditor } from '../components/ComplianceEditor'
import { ComplianceResultView } from '../components/ComplianceResultView'
import { formatDateTime, formatDateTimeYear, formatRelative } from '../lib/format'

/* One policy, in full.
 *
 * Devices before rules. Whoever opens this page has usually been told something is in
 * violation and wants to know which device and which line; the rules are what they read
 * second, to decide whether they agree. */

const PAGE = 50
/** The most the server returns at once. Past it, finding a device beats scrolling to it. */
const MOST = 1000

type Loaded = {
  policy: CompliancePolicy
  history: ComplianceSnapshot[]
  waivers: ComplianceWaiver[]
  waivers_total: number
  sweep_running: boolean
}

export function CompliancePolicyPage({ user }: { user: User }) {
  const { id: raw } = useParams<{ id: string }>()
  const id = Number(raw)
  const navigate = useNavigate()
  const canWrite = user.role === 'admin' || user.role === 'operator'

  const [data, setData] = useState<Loaded | null>(null)
  const [catalog, setCatalog] = useState<ComplianceCatalog | null>(null)
  const [channels, setChannels] = useState<Channel[]>([])
  const [devices, setDevices] = useState<Device[]>([])
  const [error, setError] = useState('')
  // Apart from error, which any read that succeeds clears, and this page reads every
  // second or so for as long as it is owed an answer.
  const [notice, setNotice] = useState<{ tone: 'error' | 'info'; text: string } | null>(null)
  const [busy, setBusy] = useState(false)
  const [editing, setEditing] = useState(false)
  // Bumped whenever the verdicts may have moved, so that the device list re-reads them.
  const [generation, setGeneration] = useState(0)

  const load = useCallback(async () => {
    try {
      const got = await api.compliancePolicy(id)
      setData(got)
      setError('')
      return got
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not read that policy.')
      return null
    }
  }, [id])

  useEffect(() => { void load() }, [load])
  useEffect(() => { api.complianceCatalog().then(setCatalog).catch(() => {}) }, [])
  useEffect(() => {
    if (!canWrite) return
    api.channels().then((r) => setChannels(r.channels ?? [])).catch(() => {})
    api.devices({ limit: 1000 }).then((r) => setDevices(r.devices ?? [])).catch(() => {})
  }, [canWrite])

  const refresh = useCallback(async () => {
    const got = await load()
    setGeneration((g) => g + 1)
    return got
  }, [load])

  // Saving a policy asks for an evaluation and returns before it has happened. Followed
  // until it lands, so the page never sits on the verdicts of the rules just replaced.
  const owed = Boolean(data?.policy.enabled && data.policy.evaluate_requested_at)
  const wasOwed = useRef(false)
  useEffect(() => {
    if (wasOwed.current && !owed) {
      setGeneration((g) => g + 1)
      setNotice(null) // whatever went wrong on the way, the answer has arrived
    }
    wasOwed.current = owed
    if (!owed) return
    const t = setInterval(() => void load(), 1200)
    return () => clearInterval(t)
  }, [owed, load])

  if (error && !data) return <Banner tone="error">{error}</Banner>
  if (!data) return <Spinner label="Reading the policy…" />

  const p = data.policy
  const ps = p.posture

  const evaluate = async () => {
    setBusy(true)
    setNotice(null)
    try {
      const { run } = await api.evaluateCompliancePolicy(id)
      const now = await refresh()
      // The request can succeed and the evaluation not. The run may have taken in other
      // policies too, so what says it was this one is that it is still owed.
      if (run?.error && now?.policy.evaluate_requested_at) {
        setNotice({ tone: 'error', text: `The evaluation did not finish. ${run.error}.` })
      }
    } catch (e) {
      // A long one outlives the request and carries on. Read again, so that the page knows
      // it is owed an answer and follows it.
      const text = e instanceof ApiError ? e.message : 'Could not evaluate that policy.'
      setNotice({ tone: e instanceof ApiError && e.status === 503 ? 'info' : 'error', text })
      await refresh()
    } finally {
      setBusy(false)
    }
  }

  const remove = async () => {
    const live = data.waivers.filter((w) => w.state === 'active').length
    if (!window.confirm(
      `Delete “${p.name}”? Its verdicts and its history go with it`
      + (live > 0 ? `, and so ${live === 1 ? 'does the exception' : `do the ${live} exceptions`} in force under it` : '')
      + '. The audit log keeps a note of the deletion. To stop checking it and keep the record, switch it off instead.',
    )) return
    try {
      await api.deleteCompliancePolicy(id)
      navigate('/compliance')
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not delete that policy.')
    }
  }

  const platformName = (key: string) => catalog?.platforms.find((x) => x.key === key)?.name ?? key

  return (
    <div className="stack">
      <div className="row row-wrap" style={{ alignItems: 'flex-start' }}>
        <div style={{ flex: 1, minWidth: 280 }}>
          <div className="text-tertiary" style={{ fontSize: 12 }}>
            <Link to="/compliance">Compliance</Link>
          </div>
          <div className="row row-wrap" style={{ marginTop: 2 }}>
            <h1>{p.name}</h1>
            <PolicySeverityBadge severity={p.severity} />
          </div>
          <p className="text-secondary" style={{ margin: '4px 0 0' }}>
            {[p.standard, p.scope, p.kind === 'startup' ? 'startup configuration' : 'running configuration',
              p.channel_name ? `announced to ${p.channel_name}` : 'not announced anywhere',
            ].filter(Boolean).join(' · ')}
          </p>
          {p.description && <p style={{ margin: '6px 0 0', maxWidth: '78ch' }}>{p.description}</p>}
        </div>
        <div className="row row-wrap">
          <a className="btn" href={api.complianceExportURL(id)}>Export CSV</a>
          {canWrite && (
            <>
              {p.enabled && (
                <button className="btn" onClick={() => void evaluate()} disabled={busy}>
                  {busy ? 'Evaluating…' : 'Evaluate now'}
                </button>
              )}
              <button className="btn" onClick={() => setEditing(true)} disabled={!catalog || editing}>Edit</button>
              <button className="btn btn-danger" onClick={() => void remove()}>Delete</button>
            </>
          )}
        </div>
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {notice && (notice.tone === 'error' || owed) && <Banner tone={notice.tone}>{notice.text}</Banner>}

      {editing && catalog && (
        <ComplianceEditor policy={p} catalog={catalog} channels={channels} devices={devices}
          isAdmin={user.role === 'admin'} onClose={() => { setEditing(false); void load() }}
          onSaved={async () => { setEditing(false); setNotice(null); await refresh() }} />
      )}

      {!p.enabled && (
        <Banner tone="warn">
          This policy is switched off. Nothing is being checked against it, and it counts towards
          no figure. Its rules, exceptions and history are kept.
        </Banner>
      )}
      {owed && (
        <Banner tone="info">
          Waiting to be evaluated as it is now.
          {ps && ps.in_scope > ps.pending && ' The figures below are from before.'}
          {!data.sweep_running && ' If this does not clear, press Evaluate now: this server does not try again on its own.'}
        </Banner>
      )}
      {p.enabled && !data.sweep_running && (
        <Banner tone="warn">
          This server does not evaluate policies on a schedule. Unless another one does, these
          verdicts are only as fresh as the last time somebody asked. Set <code>compliance.enabled</code> to have each configuration
          change judged when it is captured.
        </Banner>
      )}

      {ps && p.enabled && <Position posture={ps} />}

      {p.enabled && (
        <Devices policy={p} posture={ps} generation={generation} canWrite={canWrite}
          minReason={catalog?.limits.waiver_min_reason ?? 12} onChanged={async () => { await refresh() }} />
      )}

      <Card title={p.rules.length === 1 ? 'The rule' : 'The rules'}
        note={p.warning_count > 0
          ? 'A warning means the rule may never be able to fail, or never be able to pass, whatever a device is configured to do.'
          : 'Each is tested against the stored configuration, one line at a time, with every recognised credential already masked.'}>
        <div className="stack">
          {p.rules.map((r) => <RuleSummary key={r.name} rule={r} platformName={platformName} />)}
        </div>
      </Card>

      <Card title="Is it getting better?">
        <PostureHistory history={data.history} />
      </Card>

      {data.waivers.length > 0 && <Exceptions waivers={data.waivers} total={data.waivers_total} />}
    </div>
  )
}

function Position({ posture: ps }: { posture: CompliancePosture }) {
  const unread = ps.unknown + ps.errored + ps.pending
  return (
    <div className="grid grid-4">
      <Stat label="In violation" value={ps.fail.toLocaleString()} glyph="✕"
        tone={ps.fail > 0 ? 'critical' : 'neutral'}
        sub={`of ${ps.assessed.toLocaleString()} ${ps.assessed === 1 ? 'device' : 'devices'} assessed`} />
      <Stat label="Not assessed" value={unread.toLocaleString()} glyph="?"
        tone={unread > 0 ? 'warning' : 'neutral'}
        sub={gapReason(ps)} />
      <Stat label="Waived" value={ps.waived.toLocaleString()} glyph="⊘"
        sub={ps.waived > 0 ? 'violations accepted for a time' : 'no exceptions in force'} />
      <Stat label="Compliant" value={<ComplianceShare posture={ps} />}
        sub={ps.compliant_pct === null && (ps.superseded || ps.in_scope > ps.not_applicable)
          ? shareHelp(ps)
          : `${ps.pass.toLocaleString()} outright${ps.waived > 0 ? `, ${ps.waived.toLocaleString()} by exception` : ''}`
            + (ps.not_applicable > 0 ? ` · ${ps.not_applicable.toLocaleString()} not applicable` : '')} />
    </div>
  )
}

function countOf(ps: CompliancePosture | undefined, v: ComplianceVerdict): number {
  if (!ps) return 0
  return v === 'error' ? ps.errored : ps[v]
}

function Devices({
  policy: p, posture, generation, canWrite, minReason, onChanged,
}: {
  policy: CompliancePolicy
  posture?: CompliancePosture
  generation: number
  canWrite: boolean
  minReason: number
  onChanged: () => Promise<void>
}) {
  const [filter, setFilter] = useState<ComplianceVerdict | ''>('')
  const [query, setQuery] = useState('')
  const [search, setSearch] = useState('')
  const [shown, setShown] = useState(PAGE)
  const [page, setPage] = useState<{ results: ComplianceResult[]; total: number } | null>(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState<number | null>(null)

  useEffect(() => {
    const t = setTimeout(() => setSearch(query.trim()), 250)
    return () => clearTimeout(t)
  }, [query])
  useEffect(() => { setShown(PAGE) }, [filter, search])

  useEffect(() => {
    // Answers can arrive out of order when somebody clicks through the filters, and the
    // last one to land must not be the one that wins.
    let current = true
    api.complianceResults(p.id, { verdict: filter || undefined, q: search, limit: shown })
      .then((r) => { if (current) { setPage(r); setError('') } })
      .catch((e) => {
        if (current) setError(e instanceof ApiError ? e.message : 'Could not read the devices.')
      })
    return () => { current = false }
  }, [p.id, filter, search, shown, generation])

  return (
    <Card title="Devices" bodyless
      actions={
        <input type="search" className="cfg-search" value={query} placeholder="Find a device…"
          aria-label="Find a device" style={{ width: 200 }}
          onChange={(e) => setQuery(e.target.value)} />
      }>
      <div style={{ padding: '12px 16px' }}>
        <div className="seg" role="group" aria-label="Show">
          <button type="button" className={filter === '' ? 'active' : ''} onClick={() => setFilter('')}>
            All {posture ? (posture.in_scope - posture.pending).toLocaleString() : ''}
          </button>
          {VERDICT_ORDER.filter((v) => countOf(posture, v) > 0 || v === filter).map((v) => (
            <button key={v} type="button" className={filter === v ? 'active' : ''} onClick={() => setFilter(v)}>
              {verdictLabel(v)} {countOf(posture, v).toLocaleString()}
            </button>
          ))}
        </div>
      </div>
      {error && <div style={{ padding: '0 16px 12px' }}><Banner tone="error">{error}</Banner></div>}
      {!page ? <div style={{ padding: '0 16px' }}><Spinner label="Reading the devices…" /></div> : (
        <>
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Device</th><th>Platform</th><th>Verdict</th>
                  <th className="num">Rules failed</th><th>Since</th><th>Configuration from</th>
                </tr>
              </thead>
              <tbody>
                {page.results.map((r) => (
                  <DeviceRows key={r.device_id} policy={p} row={r} open={open === r.device_id}
                    generation={generation} canWrite={canWrite} minReason={minReason} onChanged={onChanged}
                    onToggle={() => setOpen(open === r.device_id ? null : r.device_id)} />
                ))}
                {page.results.length === 0 && (
                  <tr>
                    <td colSpan={6} className="text-secondary">
                      {filter || search ? 'No device matches.'
                        : p.evaluate_requested_at ? 'Being evaluated for the first time…'
                          : 'No device is in scope of this policy.'}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {page.total > page.results.length && (
            <div className="row" style={{ padding: '10px 16px' }}>
              <span className="text-secondary" style={{ fontSize: 12.5 }}>
                {page.results.length.toLocaleString()} of {page.total.toLocaleString()}, violations first
              </span>
              <span className="spacer" />
              {shown < MOST
                ? <button className="btn btn-sm" onClick={() => setShown((n) => Math.min(n + PAGE, MOST))}>Show more</button>
                : <span className="text-tertiary" style={{ fontSize: 12.5 }}>Search for a device, or export the list, to see the rest.</span>}
            </div>
          )}
        </>
      )}
    </Card>
  )
}

function DeviceRows({
  policy, row: r, open, generation, canWrite, minReason, onToggle, onChanged,
}: {
  policy: CompliancePolicy
  row: ComplianceResult
  open: boolean
  generation: number
  canWrite: boolean
  minReason: number
  onToggle: () => void
  onChanged: () => Promise<void>
}) {
  const [detail, setDetail] = useState<{ result: ComplianceResult; outdated: boolean } | null>(null)
  const [error, setError] = useState('')

  // The list is served without findings, so the reasons are read when a row is opened --
  // and read again when the verdict may have moved underneath it.
  useEffect(() => {
    if (!open) return
    let current = true
    api.complianceResult(policy.id, r.device_id)
      .then((d) => { if (current) { setDetail(d); setError('') } })
      .catch((e) => { if (current) setError(e instanceof ApiError ? e.message : 'Could not read the findings.') })
    return () => { current = false }
  }, [open, policy.id, r.device_id, generation])

  return (
    <>
      <tr className="clickable" onClick={onToggle}>
        <td>
          <button type="button" className="cmp-expand" aria-expanded={open}
            onClick={(e) => { e.stopPropagation(); onToggle() }}>
            <span aria-hidden="true">{open ? '▾' : '▸'}</span> {r.hostname}
          </button>
        </td>
        <td className="text-secondary">{r.platform}</td>
        <td><VerdictBadge verdict={r.verdict} /></td>
        <td className="num">
          {r.checked > 0 ? `${r.failed} of ${r.checked}` : <span className="text-tertiary">—</span>}
        </td>
        <td className="text-secondary" style={{ whiteSpace: 'nowrap' }} title={formatDateTime(r.verdict_since)}>{formatRelative(r.verdict_since)}</td>
        <td className="text-secondary">
          {r.config_captured_at ? formatRelative(r.config_captured_at)
            : r.verdict === 'not_applicable' ? <span className="text-tertiary">—</span> : 'none stored'}
        </td>
      </tr>
      {open && (
        <tr className="cmp-open">
          <td colSpan={6}>
            {error ? <Banner tone="error">{error}</Banner>
              : !detail ? <Spinner label="Reading the findings…" />
              : (
                <>
                  <ComplianceResultView result={detail.result} outdated={detail.outdated}
                    canWrite={canWrite} minReason={minReason} onChanged={onChanged} />
                  <p style={{ margin: '10px 0 0', fontSize: 12.5 }}>
                    <Link to={`/devices/${r.device_id}`}>Open {r.hostname}</Link>
                  </p>
                </>
              )}
          </td>
        </tr>
      )}
    </>
  )
}

/* The register. Ended exceptions stay in it: one withdrawn in June still excused the
 * device in May, and a register that forgot it could not explain May's report. */
function Exceptions({ waivers, total }: { waivers: ComplianceWaiver[]; total: number }) {
  return (
    <Card title="Exceptions" bodyless
      note={total > waivers.length
        ? `The newest ${waivers.length.toLocaleString()} of ${total.toLocaleString()} violations accepted under this policy, by whom and why. Ended ones are kept.`
        : 'Every violation accepted under this policy, by whom and why. Ended ones are kept.'}>
      <div className="table-scroll" style={{ marginTop: 8 }}>
        <table>
          <thead>
            <tr><th>Device</th><th>State</th><th>Reason</th><th>Granted</th><th>Ends</th></tr>
          </thead>
          <tbody>
            {waivers.map((w) => (
              <tr key={w.id} style={w.state === 'active' ? undefined : { opacity: 0.7 }}>
                <td><Link to={`/devices/${w.device_id}`}>{w.hostname}</Link></td>
                <td><WaiverBadge waiver={w} /></td>
                <td className="text-secondary">{w.reason}</td>
                <td className="text-secondary" style={{ whiteSpace: 'nowrap' }}>
                  {formatDateTimeYear(w.created_at)}<br />
                  <span className="text-tertiary" style={{ fontSize: 12 }}>{w.created_by || '—'}</span>
                </td>
                <td className="text-secondary" style={{ whiteSpace: 'nowrap' }}>
                  {w.ended_at ? (
                    <>
                      {formatDateTimeYear(w.ended_at)}<br />
                      <span className="text-tertiary" style={{ fontSize: 12 }}>by {w.ended_by || '—'}</span>
                    </>
                  ) : (
                    <>
                      {formatDateTimeYear(w.expires_at)}<br />
                      <span className="text-tertiary" style={{ fontSize: 12 }}>{until(w.expires_at)}</span>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  )
}
