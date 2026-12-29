import { useState } from 'react'
import { api, ApiError, type ComplianceResult } from '../lib/api'
import { formatDateTimeYear } from '../lib/format'
import { Banner } from './Primitives'
import { Findings, judgedOn, until } from './ComplianceView'

/* One device under one policy: what was found, and what may be decided about it.
 *
 * Shared by the policy page and the device page, because the decision is the same
 * decision wherever it is reached from, and a waiver form that existed in two places
 * would drift into asking two different questions. */

const TERMS = [
  { days: 14, label: '2 weeks' },
  { days: 30, label: '30 days' },
  { days: 90, label: '90 days' },
  { days: 180, label: '6 months' },
  { days: 365, label: 'A year' },
]

export function ComplianceResultView({
  result: r, outdated, canWrite, minReason, onChanged,
}: {
  result: ComplianceResult
  outdated?: boolean
  canWrite: boolean
  /** The shortest reason the server will take. */
  minReason: number
  onChanged: () => void | Promise<void>
}) {
  const [asking, setAsking] = useState<'grant' | 'revoke' | null>(null)
  const [reason, setReason] = useState('')
  const [days, setDays] = useState(30)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const act = async (what: () => Promise<unknown>, failed: string) => {
    setBusy(true)
    setError('')
    try {
      await what()
      setAsking(null)
      setReason('')
      await onChanged()
    } catch (e) {
      setError(e instanceof ApiError ? e.message : failed)
    } finally {
      setBusy(false)
    }
  }

  const ends = new Date(Date.now() + days * 86_400_000)
  const waived = r.verdict === 'waived'

  return (
    <div className="cmp-result">
      <p className="text-tertiary" style={{ margin: 0, fontSize: 12 }}>{judgedOn(r)}</p>

      {waived && (
        <Banner tone="info">
          <strong>Accepted until {formatDateTimeYear(r.waiver_expires)}</strong> ({until(r.waiver_expires)}).{' '}
          {r.waiver_reason}
          <div className="text-secondary" style={{ marginTop: 3 }}>
            The violation below is still there. It stops counting against the policy until then,
            and comes back on its own.
          </div>
        </Banner>
      )}

      <Findings result={r} outdated={outdated} />

      {error && <Banner tone="error">{error}</Banner>}

      {canWrite && (r.verdict === 'fail' || waived) && asking === null && (
        <div className="row">
          <button className="btn btn-sm" onClick={() => setAsking('grant')}>
            {waived ? 'Renew the exception…' : 'Accept this for a time…'}
          </button>
          {waived && r.waiver_id && (
            <button className="btn btn-sm" onClick={() => setAsking('revoke')}>Withdraw it…</button>
          )}
        </div>
      )}

      {asking === 'grant' && (
        <div className="row-confirm">
          <strong>{waived ? 'Renew the exception for' : 'Accept the violation on'} {r.hostname || 'this device'}</strong>
          <p className="card-note" style={{ marginTop: 2 }}>
            It covers this whole policy on this device, including rules it does not break today.
            It ends on a date you choose and becomes a violation again on that date.
          </p>
          <textarea value={reason} rows={2} autoFocus aria-label="Reason"
            style={{ fontFamily: 'inherit', minHeight: 54 }}
            placeholder="Why it is acceptable, and what ends it. Replaced in the Q2 refresh, CHG-4471."
            onChange={(e) => setReason(e.target.value)} />
          <div className="field-hint">
            The only record of why. It is kept in the audit log as well, and shown to whoever
            decides whether to renew it.
          </div>
          <div className="row row-wrap" style={{ marginTop: 8 }}>
            <select value={days} aria-label="For how long" style={{ width: 130 }}
              onChange={(e) => setDays(Number(e.target.value))}>
              {TERMS.map((t) => <option key={t.days} value={t.days}>{t.label}</option>)}
            </select>
            <span className="text-secondary" style={{ fontSize: 12.5 }}>
              until {ends.toLocaleDateString(undefined, { day: 'numeric', month: 'long', year: 'numeric' })}
            </span>
            <span className="spacer" />
            <button className="btn btn-sm btn-primary"
              disabled={busy || reason.trim().length < minReason}
              onClick={() => void act(() => api.grantComplianceWaiver({
                policy_id: r.policy_id, device_id: r.device_id, reason: reason.trim(), days,
              }), 'Could not record that exception.')}>
              {busy ? 'Recording…' : waived ? 'Renew' : 'Accept it'}
            </button>
            <button className="btn btn-sm" onClick={() => setAsking(null)}>Cancel</button>
          </div>
        </div>
      )}

      {asking === 'revoke' && r.waiver_id && (
        <div className="row-confirm">
          <strong>Withdraw the exception now?</strong>
          <p className="card-note" style={{ marginTop: 2 }}>
            The device is in violation again immediately. If the policy announces to a channel,
            the next evaluation tells it. The exception stays in the register as withdrawn, with your name on it.
          </p>
          <div className="row">
            <button className="btn btn-sm btn-primary" disabled={busy}
              onClick={() => void act(() => api.revokeComplianceWaiver(r.waiver_id!),
                'Could not withdraw that exception.')}>
              {busy ? 'Withdrawing…' : 'Withdraw it'}
            </button>
            <button className="btn btn-sm" onClick={() => setAsking(null)}>Cancel</button>
          </div>
        </div>
      )}
    </div>
  )
}
