import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api, COLLECTOR_SCOPE_TITLE, type IncidentDetail } from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import { SeverityBadge, SuppressBadge } from '../components/Status'
import { formatDuration, formatMetric, formatRelative } from '../lib/format'

// VisibilityBar shows what share of the estate the collector can still read.
//
// One bar rather than a chart, because there is one quantity worth seeing here and the
// honest shape of it is a proportion: how much of the estate went quiet, and how much
// of that the topology already accounts for. The segments carry their own labels, so
// the reading never depends on telling two colours apart.
function VisibilityBar({ monitored, unseen, unexplained }: {
  monitored: number
  unseen: number
  unexplained: number
}) {
  if (monitored <= 0) return null
  const seen = Math.max(0, monitored - unseen)
  const pct = (n: number) => `${((n / monitored) * 100).toFixed(1)}%`
  const explained = Math.max(0, unseen - unexplained)

  return (
    <div className="vis-wrap">
      <div className="vis-bar" role="img"
           aria-label={`${seen} of ${monitored} devices still readable, ${unseen} unseen, ${unexplained} of those with nothing failed upstream`}>
        {seen > 0 && <div className="vis-seg vis-seen" style={{ flexGrow: seen }} />}
        {explained > 0 && <div className="vis-seg vis-explained" style={{ flexGrow: explained }} />}
        {unexplained > 0 && <div className="vis-seg vis-unexplained" style={{ flexGrow: unexplained }} />}
      </div>
      <div className="vis-legend">
        <span><i className="vis-key vis-seen" aria-hidden="true" />Readable {seen} ({pct(seen)})</span>
        {explained > 0 && (
          <span><i className="vis-key vis-explained" aria-hidden="true" />Unseen, explained upstream {explained}</span>
        )}
        <span><i className="vis-key vis-unexplained" aria-hidden="true" />Unseen, nothing explains it {unexplained} ({pct(unexplained)})</span>
      </div>
    </div>
  )
}

export function IncidentDetailPage() {
  const { id } = useParams<{ id: string }>()
  const [data, setData] = useState<IncidentDetail | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    if (!id) return
    const load = () => api.incident(Number(id)).then(setData).catch((e) => setError(e.message))
    load()
    const t = setInterval(load, 15_000)
    return () => clearInterval(t)
  }, [id])

  if (error) return <Banner tone="error">{error}</Banner>
  if (!data) return <Spinner />

  const inc = data.incident
  const ev = inc.enrichment ?? {}
  const collectorScope = inc.title === COLLECTOR_SCOPE_TITLE || ev.kind === 'collector_scope'
  const end = inc.resolved_at ? new Date(inc.resolved_at) : new Date()
  const ran = formatDuration(Math.max(0, (end.getTime() - new Date(inc.starts_at).getTime()) / 1000))
  const checks = Array.isArray(ev.what_to_check) ? ev.what_to_check : []

  return (
    <div className="stack">
      <div>
        <Link to="/incidents" style={{ fontSize: 12.5 }}>← Incidents</Link>
        <div className="incident-title">
          <SeverityBadge severity={inc.severity} />
          <h1 style={{ margin: 0 }}>{inc.title}</h1>
          <span className={`badge badge-${inc.resolved_at ? 'good' : 'critical'}`}>
            {inc.resolved_at ? 'resolved' : inc.state}
          </span>
        </div>
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 4 }}>
          Started {formatRelative(inc.starts_at)} · ran {ran}
          {inc.resolved_at && <> · closed {formatRelative(inc.resolved_at)}</>}
          {inc.root_cause_hostname && inc.root_cause_device_id && (
            <> · attributed to <Link to={`/devices/${inc.root_cause_device_id}`}>{inc.root_cause_hostname}</Link></>
          )}
        </div>
      </div>

      {/* The finding comes first and in words, because a correlation is an argument
          before it is a number. The counts below are what the argument rests on. */}
      {typeof ev.finding === 'string' && ev.finding !== '' && (
        <Card title="What was concluded">
          <p style={{ margin: 0, fontSize: 13, lineHeight: 1.65, maxWidth: '82ch' }}>{ev.finding}</p>
        </Card>
      )}

      <div className="grid grid-3">
        <Stat
          label="Alerts absorbed" value={inc.suppressed_count}
          sub="Withheld from notification, every one still on record" glyph="⇣"
          tone={inc.suppressed_count > 0 ? 'warning' : 'neutral'}
        />
        <Stat
          label="Devices unseen"
          value={typeof ev.unseen_devices === 'number' ? ev.unseen_devices : '—'}
          sub={typeof ev.monitored_devices === 'number' ? `of ${ev.monitored_devices} monitored` : undefined}
          tone={ev.unseen_devices ? 'critical' : 'neutral'} glyph="○"
        />
        <Stat
          label="Nothing explains them"
          value={typeof ev.without_upstream_cause === 'number' ? ev.without_upstream_cause : '—'}
          sub="No failed device above them in the dependency tree"
          tone={ev.without_upstream_cause ? 'critical' : 'neutral'} glyph="▲"
        />
      </div>

      {typeof ev.monitored_devices === 'number' && typeof ev.unseen_devices === 'number' && (
        <Card
          title="What the collector could see"
          note="A device fault can only affect what depends on it, so a real outage leaves its victims explained. The segment on the right is what no device failure accounts for — the reason this is an incident and not a list of alerts."
        >
          <VisibilityBar
            monitored={ev.monitored_devices}
            unseen={ev.unseen_devices}
            unexplained={ev.without_upstream_cause ?? 0}
          />
        </Card>
      )}

      {checks.length > 0 && (
        <Card title="Where to look first" note="In order. The first three are one change each, affecting every device at once.">
          <ol className="check-list">
            {checks.map((c, i) => <li key={i}>{c}</li>)}
          </ol>
        </Card>
      )}

      {collectorScope && !inc.root_cause_device_id && (
        <Banner tone="warn">
          <strong>No device is named, deliberately.</strong> The whole finding is that no
          single device failure accounts for this, so attributing it to one would send
          someone to the wrong rack. If the collector, its credentials and its path all
          prove healthy, treat the alerts below as a genuine outage of that size.
        </Banner>
      )}

      <Card
        title={`Alerts this incident stands in for (${data.alert_total})`}
        note="Withheld, not discarded. Each one still names its own device, metric and value, so the correlation can be disbelieved and checked."
        bodyless
      >
        {data.alerts.length === 0 ? (
          <Empty title="No alerts are filed under this incident">
            Alerts are attached as they are withheld. An incident that absorbed nothing
            either has only just been raised, or its alerts have aged out of retention —
            the finding above is kept on the incident itself for exactly that reason.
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
                  <th>Withheld as</th>
                  <th className="num">Since</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {data.alerts.map((a) => (
                  <tr key={a.id}>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td>
                      <Link to={`/devices/${a.device_id}`}>{a.device_hostname}</Link>
                      {a.interface_name && <span className="mono" style={{ color: 'var(--text-tertiary)' }}> · {a.interface_name}</span>}
                    </td>
                    <td style={{ fontSize: 12.5 }}>{a.summary || a.rule_name}</td>
                    <td className="num mono">{formatMetric(a.metric, a.value)}</td>
                    <td>{a.suppress_reason ? <SuppressBadge reason={a.suppress_reason} /> : '—'}</td>
                    <td className="num">{formatRelative(a.starts_at)}</td>
                    <td>
                      <span className={`badge badge-${a.resolved_at ? 'good' : 'warning'}`}>
                        {a.resolved_at ? 'resolved' : a.state}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}
