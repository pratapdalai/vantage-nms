import { Fragment, useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type Alert, type Incident, type NoiseStats } from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import { IncidentBanner } from '../components/IncidentBanner'
import { SeverityBadge, SuppressBadge } from '../components/Status'
import { formatMetric, formatRelative } from '../lib/format'

type Tab = 'notified' | 'suppressed' | 'all' | 'resolved'

const TABS: { key: Tab; label: string; hint: string }[] = [
  { key: 'notified', label: 'Needs attention', hint: 'Open alerts that were not suppressed — what a human is actually being asked to look at.' },
  { key: 'suppressed', label: 'Suppressed', hint: 'Withheld, most often because another device is down and this is a consequence of that. Every one records why, so the decision can be audited.' },
  { key: 'all', label: 'All open', hint: 'Everything currently open, suppressed or not. This is what an uncorrelated NMS would have paged you about.' },
  { key: 'resolved', label: 'Recently resolved', hint: 'Cleared in the last window, with how long each lasted.' },
]

export function AlertsPage({ onChange }: { onChange: () => void }) {
  const [tab, setTab] = useState<Tab>('notified')
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [noise, setNoise] = useState<NoiseStats | null>(null)
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [expanded, setExpanded] = useState<number | null>(null)

  const load = useCallback(() => {
    const params: Record<string, string | number | boolean> = { limit: 300 }
    if (tab === 'notified') { params.state = 'open'; params.suppressed = false }
    if (tab === 'suppressed') { params.state = 'open'; params.suppressed = true }
    if (tab === 'all') params.state = 'open'
    if (tab === 'resolved') params.state = 'resolved'

    api.alerts(params)
      .then((r) => { setAlerts(r.alerts ?? []); setError('') })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [tab])

  useEffect(() => {
    setLoading(true)
    load()
    const t = setInterval(load, 15_000)
    return () => clearInterval(t)
  }, [load])

  useEffect(() => {
    api.noiseStats('24h').then(setNoise).catch(() => setNoise(null))
  }, [])

  // Incidents are polled alongside the alert list rather than once, because the one
  // incident this view exists to surface is raised in the same cycle that withholds
  // the alerts it replaced — and those alerts are absent from the default tab.
  useEffect(() => {
    const poll = () => api.incidents().then((r) => setIncidents(r.incidents ?? [])).catch(() => {})
    poll()
    const t = setInterval(poll, 15_000)
    return () => clearInterval(t)
  }, [])

  const [busy, setBusy] = useState<number | null>(null)

  // The alert is only read again if something was changed: reading it clears the error.
  const act = async (a: Alert, what: string, request: () => Promise<unknown>) => {
    setBusy(a.id)
    let failed = ''
    try {
      await request()
    } catch (e) {
      failed = `Could not ${what} this alert: ${e instanceof Error ? e.message : String(e)}`
    }
    setBusy(null)
    if (failed) {
      setError(failed)
      return
    }
    load()
    onChange()
  }
  const ack = (a: Alert) => act(a, 'acknowledge', () => api.ackAlert(a.id))
  const close = (a: Alert) => act(a, 'close', () => api.closeAlert(a.id))

  // The feedback loop that makes rule quality measurable. An alert nobody ever marks
  // as actioned is, by its own record, an alert that did not need to exist.
  const mark = async (a: Alert, actioned: boolean) => {
    await api.setActioned(a.id, actioned)
    load()
  }

  const active = TABS.find((t) => t.key === tab)!

  return (
    <div className="stack">
      <div className="row row-wrap">
        <div>
          <h1>Alerts</h1>
          <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>{active.hint}</div>
        </div>
      </div>

      {incidents.map((inc) => (
        <IncidentBanner key={inc.id} incident={inc} onSeeWithheld={() => setTab('suppressed')} />
      ))}

      {noise && (
        <div className="grid grid-4">
          <Stat
            label="Notified (24h)" value={noise.notified}
            sub="Reached a human" glyph="▲"
            tone={noise.notified > 0 ? 'warning' : 'good'}
          />
          <Stat
            label="Suppressed (24h)" value={noise.suppressed}
            sub="Withheld with a recorded reason" glyph="⇣"
          />
          <Stat
            label="Suppression rate" value={`${(noise.suppression_rate * 100).toFixed(0)}%`}
            sub={`of ${noise.raw_alerts} raw conditions`} glyph="↓"
            tone={noise.suppressed > 0 ? 'good' : 'neutral'}
          />
          <Stat
            label="Never actioned" value={noise.never_actioned}
            sub="Notified, then nobody did anything"
            glyph="○"
            tone={noise.never_actioned > noise.actioned ? 'serious' : 'neutral'}
          />
        </div>
      )}

      <div className="seg">
        {TABS.map((t) => (
          <button key={t.key} className={tab === t.key ? 'active' : ''} onClick={() => setTab(t.key)}>
            {t.label}
          </button>
        ))}
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      <Card bodyless>
        {loading && alerts.length === 0 ? (
          <div style={{ padding: 16 }}><Spinner /></div>
        ) : alerts.length === 0 ? (
          <Empty title={tab === 'notified' ? 'Nothing needs attention' : 'Nothing here'}>
            {tab === 'notified'
              ? 'No unsuppressed alerts are open. If devices are down, check the Suppressed tab — they may all be consequences of one fault.'
              : 'No alerts match this view.'}
          </Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Device</th>
                  <th>Condition</th>
                  <th className="num">Value</th>
                  <th>State</th>
                  <th className="num">Since</th>
                  <th className="num">Count</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <Fragment key={a.id}>
                    <tr
                      className={`clickable${a.suppress_reason ? ' suppressed-row' : ''}`}
                      onClick={() => setExpanded(expanded === a.id ? null : a.id)}
                    >
                      <td><SeverityBadge severity={a.severity} /></td>
                      <td>
                        <Link to={`/devices/${a.device_id}`} onClick={(e) => e.stopPropagation()}>
                          {a.device_hostname}
                        </Link>
                        {a.interface_name && (
                          <div style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>{a.interface_name}</div>
                        )}
                      </td>
                      <td>{a.summary || a.rule_name}</td>
                      <td className="num">{formatMetric(a.metric, a.value)}</td>
                      <td>
                        {a.suppress_reason
                          ? <SuppressBadge reason={a.suppress_reason} />
                          : <span className="tag">{a.state}</span>}
                      </td>
                      <td className="num" style={{ color: 'var(--text-secondary)' }}>
                        {formatRelative(a.fired_at ?? a.starts_at)}
                      </td>
                      <td className="num" style={{ color: 'var(--text-secondary)' }}>{a.count}</td>
                      <td className="num">
                        {!a.resolved_at && !a.acked_by && (
                          <button className="btn btn-sm" disabled={busy === a.id}
                            onClick={(e) => { e.stopPropagation(); ack(a) }}>Ack</button>
                        )}
                        {a.acked_by && <span className="tag">ack {a.acked_by}</span>}
                        {!a.resolved_at && waitsForAPerson(a) && (
                          <button className="btn btn-sm" style={{ marginLeft: 6 }} disabled={busy === a.id}
                            title="Nothing else ends this alert. Close it when it has been dealt with."
                            onClick={(e) => { e.stopPropagation(); close(a) }}>Close</button>
                        )}
                      </td>
                    </tr>
                    {expanded === a.id && (
                      <tr>
                        <td colSpan={8} style={{ background: 'var(--surface-2)' }}>
                          <AlertDetail alert={a} busy={busy === a.id} onMark={mark} onClose={close} />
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
    </div>
  )
}

/** How the rule of an event alert closes it: 'window', 'match' or 'manual'. */
function closesBy(a: Alert): string {
  return a.enrichment?.kind === 'event_rule' ? String(a.enrichment.closes ?? '') : ''
}

function waitsForAPerson(a: Alert): boolean {
  return closesBy(a) === 'manual'
}

/** What closing an alert by hand means, which depends on what else would end it. */
function closingMeans(a: Alert): string {
  switch (closesBy(a)) {
    case 'manual':
      return 'Nothing else ends this alert. Once it is closed, only a new event raises another one.'
    case 'match':
      return 'This alert ends by itself when the device reports that the fault is over. Close it if that ' +
        'message was lost. Only a new event raises another one.'
  }
  return 'This alert ends by itself when its condition is over. If you close it before that, a new alert is ' +
    'raised, and announced, within a minute or after the time its rule waits.'
}

function AlertDetail({
  alert, busy, onMark, onClose,
}: {
  alert: Alert
  busy: boolean
  onMark: (a: Alert, actioned: boolean) => void
  onClose: (a: Alert) => void
}) {
  const e = (alert.enrichment ?? {}) as Record<string, unknown>
  const explanation = typeof e.explanation === 'string' ? e.explanation : ''
  const blast = typeof e.blast_radius === 'string' ? e.blast_radius : ''

  return (
    <div className="stack-sm" style={{ padding: '4px 2px' }}>
      {explanation && (
        <div style={{ fontSize: 13, lineHeight: 1.55 }}>{explanation}</div>
      )}

      {!alert.resolved_at && alert.suppress_reason === 'dependency_down' && alert.root_cause_hostname && (
        <Banner tone="info">
          Withheld: the fault originates at{' '}
          <Link to={`/devices/${alert.root_cause_device_id}`}>{alert.root_cause_hostname}</Link>.
          This alert is a consequence of it — fixing {alert.root_cause_hostname} should
          clear it as well.
        </Banner>
      )}

      {alert.resolved_at && alert.ended_because && (
        <Banner tone="info">Why it ended: {alert.ended_because}</Banner>
      )}

      <div className="grid grid-3">
        <dl className="kv" style={{ fontSize: 12 }}>
          <dt>Rule</dt><dd>{alert.rule_name}</dd>
          <dt>Metric</dt><dd className="mono">{alert.metric}</dd>
          <dt>Threshold</dt><dd>{formatMetric(alert.metric, alert.threshold)}</dd>
        </dl>
        <dl className="kv" style={{ fontSize: 12 }}>
          <dt>First seen</dt><dd>{formatRelative(alert.starts_at)}</dd>
          <dt>Last seen</dt><dd>{formatRelative(alert.last_seen_at)}</dd>
          <dt>Observations</dt><dd>{alert.count}</dd>
        </dl>
        <dl className="kv" style={{ fontSize: 12 }}>
          <dt>Blast radius</dt><dd>{blast || '—'}</dd>
          <dt>Platform</dt><dd>{typeof e.platform === 'string' ? e.platform : '—'}</dd>
          <dt>Fingerprint</dt><dd className="mono" style={{ fontSize: 11 }}>{alert.fingerprint.slice(0, 16)}…</dd>
        </dl>
      </div>

      <div className="row" style={{ gap: 9, paddingTop: 4 }}>
        <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
          Did this alert require work?
        </span>
        <button
          className={`btn btn-sm${alert.actioned ? ' btn-primary' : ''}`}
          onClick={() => onMark(alert, true)}
        >
          Yes, I acted on it
        </button>
        <button className="btn btn-sm" onClick={() => onMark(alert, false)}>No, it was noise</button>
        <span style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>
          This answer feeds rule quality scoring on the Rules page.
        </span>
      </div>

      {!alert.resolved_at && (
        <div className="row" style={{ gap: 9 }}>
          <button className="btn btn-sm" disabled={busy} onClick={() => onClose(alert)}>Close this alert</button>
          <span style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>{closingMeans(alert)}</span>
        </div>
      )}
    </div>
  )
}
