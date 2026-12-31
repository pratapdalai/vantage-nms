import { useEffect, useState } from 'react'
import { api, type ClusterNode, type ClusterOverview } from '../lib/api'
import { Banner, Card, Empty, Spinner } from '../components/Primitives'
import { compactNumber, formatDateTime, formatRelative } from '../lib/format'

const LEADS: Record<string, string> = {
  alerting: 'evaluates alerts',
  reporting: 'runs reports',
  housekeeping: 'tidies up old data',
}

const ROLES: Record<string, string> = {
  poller: 'polling', alerting: 'alerts', discovery: 'discovery', notify: 'notifications',
  reporting: 'reports', backup: 'backups', push: 'changes', compliance: 'compliance',
  syslog: 'syslog', trap: 'traps', flow: 'traffic',
}

function StateBadge({ n }: { n: ClusterNode }) {
  if (n.alive && n.status.draining) return <span className="badge badge-warning">▲ stopping</span>
  if (n.alive && n.polling_off_until) return <span className="badge badge-warning" title={n.polling_off_reason}>▲ not polling</span>
  if (n.alive) return <span className="badge badge-good">● running</span>
  if (n.stopped_at) return <span className="badge badge-neutral">○ stopped</span>
  return <span className="badge badge-critical">✕ lost</span>
}

const clock = (ms: number) => {
  const s = Math.abs(ms) / 1000
  if (s < 1) return 'in step'
  return `${s < 10 ? s.toFixed(1) : Math.round(s)} s ${ms > 0 ? 'ahead' : 'behind'}`
}

// Which servers there are, what each one does and what is wrong with them together. One
// server is the ordinary case, and is not presented as something missing.
export function ServersPage() {
  const [data, setData] = useState<ClusterOverview | null>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    const load = () => api.nodes()
      .then((r) => { setData(r); setError('') })
      .catch((e) => setError(e.message))
    load()
    const t = setInterval(load, 5000)
    return () => clearInterval(t)
  }, [])

  if (!data) return error ? <Banner tone="error">{error}</Banner> : <Spinner label="Loading servers" />

  const alive = data.nodes.filter((n) => n.alive)
  return (
    <div className="stack">
      {error && <Banner tone="error">{error}</Banner>}
      {data.problems.map((p) => (
        <Banner key={p.text} tone={p.level === 'error' ? 'error' : p.level === 'warning' ? 'warn' : 'info'}>{p.text}</Banner>
      ))}
      <Card
        title="Servers"
        note={alive.length > 1 ? `${alive.length} running, sharing the work` : '1 running'}
        bodyless
      >
        {data.nodes.length === 0 ? <Empty title="No server has reported yet" /> : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Server</th><th>State</th><th>Works for all</th><th>Set up for</th>
                  <th className="num">Last poll</th><th>Clock</th><th>Version</th><th>Started</th>
                </tr>
              </thead>
              <tbody>
                {data.nodes.map((n) => (
                  <tr key={n.id}>
                    <td>
                      <div className="row row-wrap" style={{ fontWeight: 600, gap: '2px 7px' }}>{n.name}{n.this && <span className="tag">this one</span>}</div>
                      <div className="text-tertiary" style={{ fontSize: 12 }}>{n.hostname !== n.name && `${n.hostname} `}{n.listen}</div>
                    </td>
                    <td>
                      <StateBadge n={n} />
                      {!n.alive && (
                        <div className="text-tertiary" style={{ fontSize: 12, marginTop: 2 }}>
                          {n.stopped_at ? 'stopped' : 'last heard from'} {formatRelative(n.stopped_at ?? n.last_seen_at)}
                        </div>
                      )}
                    </td>
                    <td>{n.leads.length > 0 ? n.leads.map((l) => LEADS[l] ?? l).join(', ') : <span className="text-tertiary">—</span>}</td>
                    <td style={{ maxWidth: 260 }}>{n.roles.length > 0 ? n.roles.map((r) => ROLES[r] ?? r).join(', ') : <span className="text-tertiary">requests only</span>}</td>
                    <td className="num">
                      {n.alive && n.status.poller ? `${compactNumber(n.status.poller.last_cycle_devices)} device${n.status.poller.last_cycle_devices === 1 ? '' : 's'}` : <span className="text-tertiary">—</span>}
                    </td>
                    <td>{n.alive ? clock(n.clock_offset_ms) : <span className="text-tertiary">—</span>}</td>
                    <td>{n.version}</td>
                    <td title={formatDateTime(n.started_at)}>{formatRelative(n.started_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {alive.length === 1 && data.nodes.length === 1 && (
        <Banner tone="info">
          There is one server. If it stops, nothing is monitored until it is running again. To add another,
          start it with the same configuration, database and driver files and a copy of the key file; it
          then takes its share of the work and takes over if this one stops. Syslog, traps and flow data
          only reach the server that a device sends them to.
        </Banner>
      )}
    </div>
  )
}
