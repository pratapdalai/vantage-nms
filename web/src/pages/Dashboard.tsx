import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type DashboardSummary, type Incident } from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import { IncidentBanner } from '../components/IncidentBanner'
import { SeverityBadge, SuppressBadge } from '../components/Status'
import { formatRelative } from '../lib/format'

export function DashboardPage() {
  const [data, setData] = useState<DashboardSummary | null>(null)
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [error, setError] = useState('')

  useEffect(() => {
    const load = () => api.dashboard().then(setData).catch((e) => setError(e.message))
    load()
    const t = setInterval(load, 20_000)
    return () => clearInterval(t)
  }, [])

  // A device that answers ICMP but cannot be polled is counted up by every tile below,
  // because it is up. During an estate-wide loss of visibility that makes this the most
  // misleading screen in the product unless the incident is stated on it.
  useEffect(() => {
    const poll = () => api.incidents().then((r) => setIncidents(r.incidents ?? [])).catch(() => {})
    poll()
    const t = setInterval(poll, 20_000)
    return () => clearInterval(t)
  }, [])

  if (error) return <Banner tone="error">{error}</Banner>
  if (!data) return <Spinner />

  const d = data.devices
  const sev = data.alerts_by_severity ?? {}
  const noise = data.noise

  if (d.total === 0) {
    return (
      <Card>
        <Empty
          title="No devices yet"
          action={<Link className="btn btn-primary" to="/discovery">Run discovery</Link>}
        >
          Add an SNMP credential, then point discovery at a seed address or subnet.
          It will identify each device, read its interfaces, follow LLDP and CDP
          neighbours, and build the topology and dependency tree for you.
        </Empty>
      </Card>
    )
  }

  const health = d.total > 0 ? (d.up / d.total) * 100 : 0

  return (
    <div className="stack">
      {incidents.map((inc) => <IncidentBanner key={inc.id} incident={inc} />)}

      <div className="grid grid-4">
        <Stat
          label="Devices up"
          value={`${d.up}/${d.total}`}
          sub={`${health.toFixed(1)}% of the estate`}
          tone={health >= 99 ? 'good' : health >= 95 ? 'warning' : 'critical'}
          glyph="●"
        />
        <Stat
          label="Down"
          value={d.down}
          sub={d.down > 0 ? 'Root causes, not symptoms' : 'Nothing is failing'}
          tone={d.down > 0 ? 'critical' : 'neutral'}
          glyph={d.down > 0 ? '✕' : '●'}
        />
        {/* The whole point of dependency analysis: these devices are victims, and
            counting them as failures is what produces a false four-hundred-alert
            incident out of one broken switch. */}
        <Stat
          label="Unreachable"
          value={d.unreachable}
          sub="Another device on the way is down"
          tone={d.unreachable > 0 ? 'warning' : 'neutral'}
          glyph="⇡"
        />
        <Stat
          label="Open alerts"
          value={data.open_alerts}
          sub={`${sev.critical ?? 0} critical · ${sev.major ?? 0} major`}
          tone={(sev.critical ?? 0) > 0 ? 'critical' : data.open_alerts > 0 ? 'warning' : 'neutral'}
          glyph="⚠"
        />
      </div>

      <div className="grid grid-2">
        <Card
          title="Alert noise reduction"
          note={
            <>
              Suppression over the last {noise.window_hours} hours. Every suppressed alert
              was a notification a human did not have to read, and each one records why
              it was withheld.
            </>
          }
        >
          {noise.raw_alerts === 0 ? (
            <div className="chart-empty">Nothing has alerted yet, so there is nothing to suppress.</div>
          ) : (
            <>
              <div className="hero" style={{ padding: 0 }}>
                <div className="hero-value" style={{ color: noise.suppressed > 0 ? 'var(--good)' : undefined }}>
                  {(noise.suppression_rate * 100).toFixed(0)}%
                </div>
                <div className="hero-label">
                  {noise.suppressed} of {noise.raw_alerts} alerts withheld as symptoms rather than causes
                </div>
              </div>

              <div className="kv" style={{ marginTop: 18 }}>
                <dt>Notified</dt>
                <dd className="num" style={{ textAlign: 'left' }}>{noise.notified}</dd>
                <dt>Suppressed</dt>
                <dd className="num" style={{ textAlign: 'left' }}>{noise.suppressed}</dd>
                <dt>Acted on</dt>
                <dd className="num" style={{ textAlign: 'left' }}>{noise.actioned}</dd>
                <dt>Fired, never acted on</dt>
                <dd className="num" style={{ textAlign: 'left' }}>
                  {noise.never_actioned}
                  {noise.never_actioned > 0 && (
                    <>
                      {' '}
                      <Link to="/rules" style={{ fontSize: 12 }}>review rule quality →</Link>
                    </>
                  )}
                </dd>
              </div>
            </>
          )}
        </Card>

        <Card title="Estate">
          <div className="kv">
            <dt>Devices monitored</dt><dd className="num" style={{ textAlign: 'left' }}>{d.total}</dd>
            <dt>Interfaces</dt>
            <dd className="num" style={{ textAlign: 'left' }}>
              {data.interfaces.total}
              <span style={{ color: 'var(--text-tertiary)' }}>
                {' '}({data.interfaces.up} up, {data.interfaces.down} down, {data.interfaces.admin_down} shut)
              </span>
            </dd>
            <dt>Topology links</dt><dd className="num" style={{ textAlign: 'left' }}>{data.links}</dd>
            <dt>Degraded</dt><dd className="num" style={{ textAlign: 'left' }}>{d.degraded}</dd>
            <dt>In maintenance</dt><dd className="num" style={{ textAlign: 'left' }}>{d.maintenance}</dd>
            <dt>Never polled</dt><dd className="num" style={{ textAlign: 'left' }}>{d.unknown}</dd>
          </div>

          <div style={{ marginTop: 16 }}>
            <div className="row" style={{ fontSize: 12, color: 'var(--text-secondary)', marginBottom: 5 }}>
              <span>Interface availability</span>
              <span className="spacer" />
              <span className="num">
                {data.interfaces.total > 0
                  ? `${((data.interfaces.up / data.interfaces.total) * 100).toFixed(1)}%`
                  : '—'}
              </span>
            </div>
            <div className="progress-track">
              <div
                className="progress-fill"
                style={{
                  width: `${data.interfaces.total > 0 ? (data.interfaces.up / data.interfaces.total) * 100 : 0}%`,
                  background: 'var(--good)',
                }}
              />
            </div>
          </div>
        </Card>
      </div>

      <Card
        title="Recent alerts"
        actions={<Link className="btn btn-sm" to="/alerts">All alerts</Link>}
        bodyless
      >
        {data.recent_alerts.length === 0 ? (
          <Empty title="Nothing is alerting">
            Every monitored device and interface is inside its thresholds.
          </Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Device</th>
                  <th>Summary</th>
                  <th>State</th>
                  <th className="num">Seen</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_alerts.map((a) => (
                  <tr key={a.id} className={a.state === 'suppressed' ? 'suppressed-row' : undefined}>
                    <td><SeverityBadge severity={a.severity} /></td>
                    <td>
                      <Link to={`/devices/${a.device_id}`}>{a.device_hostname}</Link>
                      {a.interface_name && (
                        <div style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>{a.interface_name}</div>
                      )}
                    </td>
                    <td>{a.summary}</td>
                    <td>
                      {a.suppress_reason
                        ? <SuppressBadge reason={a.suppress_reason} />
                        : <span className="badge badge-neutral">{a.state}</span>}
                    </td>
                    <td className="num" style={{ color: 'var(--text-secondary)' }}>
                      {formatRelative(a.last_seen_at)}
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
