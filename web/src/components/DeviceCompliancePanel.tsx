import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  api, ApiError, type CompliancePosture, type ComplianceResult, type User,
} from '../lib/api'
import { formatRelative } from '../lib/format'
import { Banner, Card } from './Primitives'
import { PolicySeverityBadge, VERDICT_ORDER, VerdictBadge } from './ComplianceView'
import { ComplianceResultView } from './ComplianceResultView'

/* One device under every policy that covers it.
 *
 * Nothing at all is drawn when no policy is defined. A panel on every device page saying
 * "no policies" would teach people to skip the place where the violations will appear. */

// The server's own floor for a waiver's reason. The policy page reads it from the
// catalogue; here a request for the whole vocabulary to learn one number is not worth it,
// and the server refuses a short one either way.
const MIN_REASON = 12

export function DeviceCompliancePanel({ deviceId, user }: { deviceId: number; user: User }) {
  const [data, setData] = useState<{ results: ComplianceResult[]; posture: CompliancePosture } | null>(null)
  const [error, setError] = useState('')
  const [open, setOpen] = useState<number | null>(null)
  const canWrite = user.role !== 'viewer'

  const load = useCallback(async () => {
    try {
      setData(await api.deviceCompliance(deviceId))
      setError('')
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not read this device’s compliance.')
    }
  }, [deviceId])

  useEffect(() => { void load() }, [load])

  if (error) return <Card title="Compliance"><Banner tone="error">{error}</Banner></Card>
  if (!data || data.results.length === 0) return null

  const results = [...data.results].sort((a, b) =>
    VERDICT_ORDER.indexOf(a.verdict) - VERDICT_ORDER.indexOf(b.verdict)
    || (a.policy_name ?? '').localeCompare(b.policy_name ?? ''))
  const { fail, waived } = data.posture
  const n = data.results.length

  return (
    <Card title="Compliance" bodyless
      note={fail > 0
        ? `In violation of ${fail} of the ${n} ${n === 1 ? 'policy that covers' : 'policies that cover'} it.`
        : waived > 0 ? 'Every violation on this device has been accepted for a time.'
          : undefined}>
      <div className="table-scroll" style={{ marginTop: fail > 0 || waived > 0 ? 8 : 0 }}>
        <table>
          <thead><tr><th>Verdict</th><th>Policy</th><th>Severity</th><th className="num">Rules failed</th><th>Since</th></tr></thead>
          <tbody>
            {results.map((r) => (
              <PolicyRows key={r.policy_id} result={r} open={open === r.policy_id}
                canWrite={canWrite} onChanged={load}
                onToggle={() => setOpen(open === r.policy_id ? null : r.policy_id)} />
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

function PolicyRows({
  result: r, open, canWrite, onToggle, onChanged,
}: {
  result: ComplianceResult
  open: boolean
  canWrite: boolean
  onToggle: () => void
  onChanged: () => Promise<void>
}) {
  return (
    <>
      <tr className="clickable" onClick={onToggle}>
        <td><VerdictBadge verdict={r.verdict} /></td>
        <td>
          <button type="button" className="cmp-expand" aria-expanded={open}
            onClick={(e) => { e.stopPropagation(); onToggle() }}>
            <span aria-hidden="true">{open ? '▾' : '▸'}</span> {r.policy_name}
          </button>
        </td>
        <td>{r.severity && <PolicySeverityBadge severity={r.severity} />}</td>
        <td className="num">
          {r.checked > 0 ? `${r.failed} of ${r.checked}` : <span className="text-tertiary">—</span>}
        </td>
        <td className="text-secondary">{formatRelative(r.verdict_since)}</td>
      </tr>
      {open && (
        <tr className="cmp-open">
          <td colSpan={5}>
            <ComplianceResultView result={r} outdated={r.outdated} canWrite={canWrite} minReason={MIN_REASON}
              onChanged={onChanged} />
            <p style={{ margin: '10px 0 0', fontSize: 12.5 }}>
              <Link to={`/compliance/${r.policy_id}`}>The whole policy</Link>
            </p>
          </td>
        </tr>
      )}
    </>
  )
}
