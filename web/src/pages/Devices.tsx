import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, type Device } from '../lib/api'
import { Banner, Card, Empty, Spinner } from '../components/Primitives'
import { DeviceStatusBadge } from '../components/Status'
import { formatRelative, titleCase } from '../lib/format'

export function DevicesPage() {
  const nav = useNavigate()
  const [devices, setDevices] = useState<Device[]>([])
  const [total, setTotal] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [q, setQ] = useState('')
  const [status, setStatus] = useState('')
  const [platform, setPlatform] = useState('')

  useEffect(() => {
    setLoading(true)
    const handle = setTimeout(() => {
      api.devices({ q, status, platform, limit: 500 })
        .then((r) => {
          setDevices(r.devices ?? [])
          setTotal(r.total)
          setError('')
        })
        .catch((e) => setError(e.message))
        .finally(() => setLoading(false))
    }, 200)
    return () => clearTimeout(handle)
  }, [q, status, platform])

  const platforms = Array.from(new Set(devices.map((d) => d.platform))).sort()

  return (
    <div className="stack">
      {/* Filters sit in one row above the content, never interleaved with it. */}
      <div className="row row-wrap">
        <input
          type="text" placeholder="Search hostname or IP…" value={q}
          onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 260 }}
        />
        <select value={status} onChange={(e) => setStatus(e.target.value)} style={{ maxWidth: 170 }}>
          <option value="">Any status</option>
          <option value="up">Up</option>
          <option value="down">Down</option>
          <option value="unreachable">Unreachable</option>
          <option value="degraded">Degraded</option>
          <option value="maintenance">Maintenance</option>
          <option value="unknown">Never polled</option>
        </select>
        <select value={platform} onChange={(e) => setPlatform(e.target.value)} style={{ maxWidth: 190 }}>
          <option value="">Any platform</option>
          {platforms.map((p) => <option key={p} value={p}>{titleCase(p)}</option>)}
        </select>
        <div className="spacer" />
        <span style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
          {total} device{total === 1 ? '' : 's'}
        </span>
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      <Card bodyless>
        {loading && devices.length === 0 ? (
          <div style={{ padding: 16 }}><Spinner /></div>
        ) : devices.length === 0 ? (
          <Empty
            title="No devices match"
            action={<Link className="btn btn-primary" to="/discovery">Run discovery</Link>}
          >
            Either nothing has been discovered yet, or the filters above exclude everything.
          </Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Hostname</th>
                  <th>Management IP</th>
                  <th>Platform</th>
                  <th>Model</th>
                  <th>Role</th>
                  <th className="num">Last polled</th>
                </tr>
              </thead>
              <tbody>
                {devices.map((d) => (
                  <tr key={d.id} className="clickable" onClick={() => nav(`/devices/${d.id}`)}>
                    <td><DeviceStatusBadge status={d.status} /></td>
                    <td style={{ fontWeight: 600 }}>{d.hostname}</td>
                    <td className="mono">{d.mgmt_ip}</td>
                    <td>
                      {titleCase(d.platform)}
                      {d.os_version && (
                        <div style={{ fontSize: 11.5, color: 'var(--text-tertiary)' }}>{d.os_version}</div>
                      )}
                    </td>
                    <td style={{ color: 'var(--text-secondary)' }}>{d.model || '—'}</td>
                    <td style={{ color: 'var(--text-secondary)' }}>{titleCase(d.role)}</td>
                    <td className="num" style={{ color: 'var(--text-secondary)' }}>
                      {formatRelative(d.last_polled)}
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
