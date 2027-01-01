import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import {
  api, type Dependency, type Device, type Interface, type SeriesPoint, type User,
} from '../lib/api'
import { Banner, Card, Spinner } from '../components/Primitives'
import { DeviceStatusBadge, InterfaceStatusBadge } from '../components/Status'
import { TimeSeriesChart, type Series } from '../components/Chart'
import { DeviceConfigPanel } from '../components/DeviceConfigPanel'
import { DeviceCompliancePanel } from '../components/DeviceCompliancePanel'
import { formatDateTime, formatRelative, formatSpeed, titleCase } from '../lib/format'

const RANGES = [
  { label: '1h', value: '1h' },
  { label: '6h', value: '6h' },
  { label: '24h', value: '24h' },
  { label: '7d', value: '168h' },
]

export function DeviceDetailPage({ user }: { user: User }) {
  const { id } = useParams()
  const deviceId = Number(id)

  const [device, setDevice] = useState<Device | null>(null)
  const [dependency, setDependency] = useState<Dependency | null>(null)
  const [upstream, setUpstream] = useState<{ id: number; hostname: string; status: string } | null>(null)
  const [rootCause, setRootCause] = useState<{ id: number; hostname: string } | null>(null)
  const [driver, setDriver] = useState<{ display_name: string; vendor: string } | null>(null)
  const [interfaces, setInterfaces] = useState<Interface[]>([])
  const [error, setError] = useState('')
  const [range, setRange] = useState('6h')

  const [cpu, setCpu] = useState<SeriesPoint[]>([])
  const [mem, setMem] = useState<SeriesPoint[]>([])
  const [rtt, setRtt] = useState<SeriesPoint[]>([])
  const [selectedIf, setSelectedIf] = useState<Interface | null>(null)
  const [ifIn, setIfIn] = useState<SeriesPoint[]>([])
  const [ifOut, setIfOut] = useState<SeriesPoint[]>([])

  useEffect(() => {
    if (!Number.isFinite(deviceId)) return
    api.device(deviceId)
      .then((r) => {
        setDevice(r.device)
        setDependency(r.dependency ?? null)
        setUpstream(r.upstream ?? null)
        setRootCause(r.root_cause ?? null)
        setDriver(r.driver ?? null)
      })
      .catch((e) => setError(e.message))
    api.deviceInterfaces(deviceId)
      .then((r) => setInterfaces(r.interfaces ?? []))
      .catch(() => setInterfaces([]))
  }, [deviceId])

  useEffect(() => {
    if (!Number.isFinite(deviceId)) return
    const load = () => {
      api.deviceSeries(deviceId, 'cpu.util_pct', range).then((r) => setCpu(r.points ?? [])).catch(() => setCpu([]))
      api.deviceSeries(deviceId, 'mem.util_pct', range).then((r) => setMem(r.points ?? [])).catch(() => setMem([]))
      api.deviceSeries(deviceId, 'icmp.rtt_ms', range).then((r) => setRtt(r.points ?? [])).catch(() => setRtt([]))
    }
    load()
    const t = setInterval(load, 30_000)
    return () => clearInterval(t)
  }, [deviceId, range])

  useEffect(() => {
    if (!selectedIf) {
      setIfIn([]); setIfOut([])
      return
    }
    api.interfaceSeries(selectedIf.id, 'if.util_in_pct', range).then((r) => setIfIn(r.points ?? [])).catch(() => setIfIn([]))
    api.interfaceSeries(selectedIf.id, 'if.util_out_pct', range).then((r) => setIfOut(r.points ?? [])).catch(() => setIfOut([]))
  }, [selectedIf, range])

  if (error) return <Banner tone="error">{error}</Banner>
  if (!device) return <Spinner />

  const ifSeries: Series[] = [
    { name: 'Inbound', points: ifIn, colorVar: '--series-1' },
    { name: 'Outbound', points: ifOut, colorVar: '--series-2' },
  ]

  return (
    <div className="stack">
      <div className="row row-wrap">
        <div>
          <div className="row" style={{ gap: 10 }}>
            <h1>{device.hostname}</h1>
            <DeviceStatusBadge status={device.status} />
          </div>
          <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
            <span className="mono">{device.mgmt_ip}</span>
            {device.model && <> · {device.model}</>}
            {driver && <> · {driver.display_name}</>}
          </div>
        </div>
        <div className="spacer" />
        <Link className="btn btn-sm" to={`/traffic?device_id=${deviceId}`}>Traffic</Link>
        <div className="row" style={{ gap: 4 }}>
          {RANGES.map((r) => (
            <button
              key={r.value}
              className={`btn btn-sm${range === r.value ? ' btn-primary' : ''}`}
              onClick={() => setRange(r.value)}
            >
              {r.label}
            </button>
          ))}
        </div>
      </div>

      {device.status === 'unreachable' && rootCause && (
        <Banner tone="warn">
          This device is unreachable because <Link to={`/devices/${rootCause.id}`}>{rootCause.hostname}</Link> is
          down. Its own alerts are being suppressed as symptoms — fixing {rootCause.hostname} should
          restore both.
        </Banner>
      )}

      <div className="grid grid-2">
        <Card title="Identity">
          <dl className="kv">
            <dt>Vendor</dt><dd>{device.vendor || '—'}</dd>
            <dt>Platform</dt><dd>{titleCase(device.platform)}</dd>
            <dt>OS version</dt><dd>{device.os_version || '—'}</dd>
            <dt>Serial</dt><dd className="mono">{device.serial_number || '—'}</dd>
            <dt>Role</dt><dd>{titleCase(device.role)}</dd>
            <dt>Location</dt><dd>{device.sys_location || '—'}</dd>
            <dt>Poll interval</dt><dd>{device.poll_interval_sec}s</dd>
            <dt>Last polled</dt><dd>{formatRelative(device.last_polled)}</dd>
            <dt>First seen</dt><dd>{formatDateTime(device.first_seen)}</dd>
          </dl>
        </Card>

        <Card
          title="Dependency position"
          note="Where this device sits on the path back from the collector. The blast radius is what separates an access switch from the thing a whole floor depends on."
        >
          {dependency ? (
            <dl className="kv">
              <dt>Upstream device</dt>
              <dd>
                {upstream
                  ? <Link to={`/devices/${upstream.id}`}>{upstream.hostname}</Link>
                  : <span style={{ color: 'var(--text-secondary)' }}>none — this is a topology root</span>}
              </dd>
              <dt>Depth from root</dt><dd>{dependency.depth}</dd>
              <dt>Blast radius</dt>
              <dd style={{ fontWeight: dependency.downstream_count > 0 ? 600 : 400 }}>
                {dependency.downstream_count === 0
                  ? 'Nothing depends on this device'
                  : `${dependency.downstream_count} device${dependency.downstream_count === 1 ? '' : 's'} reachable only through it`}
              </dd>
            </dl>
          ) : (
            <div className="chart-empty">
              No dependency data. Run a topology rebuild from the Topology page.
            </div>
          )}
        </Card>
      </div>

      <div className="grid grid-3">
        <Card title="CPU utilisation">
          <TimeSeriesChart
            series={[{ name: 'CPU', points: cpu, colorVar: '--series-1' }]}
            metric="cpu.util_pct" percentScale
            emptyMessage="No CPU data. This platform may not expose a CPU OID this driver knows."
          />
        </Card>
        <Card title="Memory utilisation">
          <TimeSeriesChart
            series={[{ name: 'Memory', points: mem, colorVar: '--series-1' }]}
            metric="mem.util_pct" percentScale
            emptyMessage="No memory data for this platform."
          />
        </Card>
        <Card title="Round-trip time">
          <TimeSeriesChart
            series={[{ name: 'RTT', points: rtt, colorVar: '--series-3' }]}
            metric="icmp.rtt_ms"
            emptyMessage="No ICMP data. The server may lack raw-socket privileges, in which case SNMP alone proves reachability."
          />
        </Card>
      </div>

      {selectedIf && (
        <Card
          title={`${selectedIf.name} utilisation`}
          actions={
            <>
              <Link className="btn btn-sm" to={`/traffic?device_id=${deviceId}&if_index=${selectedIf.ifindex}`}>
                What is using it
              </Link>
              <button className="btn btn-sm" onClick={() => setSelectedIf(null)}>Close</button>
            </>
          }
          note={
            <>
              {selectedIf.alias && <>{selectedIf.alias} · </>}
              {formatSpeed(selectedIf.speed_bps)}bps link.
              Inbound and outbound share one axis because they share a unit.
            </>
          }
        >
          <TimeSeriesChart series={ifSeries} metric="if.util_in_pct" percentScale height={210} />
        </Card>
      )}

      <DeviceConfigPanel deviceId={deviceId} user={user} />

      {/* Keyed: following a link to another device must not carry this one's verdicts, or a
          half-written exception for it, across. */}
      <DeviceCompliancePanel key={deviceId} deviceId={deviceId} user={user} />

      <Card
        title={`Interfaces (${interfaces.length})`}
        note="Select a row to chart its utilisation."
        bodyless
      >
        <div className="table-scroll" style={{ maxHeight: 460, overflowY: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>State</th>
                <th>Name</th>
                <th>Description</th>
                <th className="num">Speed</th>
                <th>Addresses</th>
                <th className="num">ifIndex</th>
              </tr>
            </thead>
            <tbody>
              {interfaces.map((i) => (
                <tr
                  key={i.id}
                  className="clickable"
                  onClick={() => setSelectedIf(i)}
                  style={selectedIf?.id === i.id ? { background: 'var(--accent-wash)' } : undefined}
                >
                  <td><InterfaceStatusBadge oper={i.oper_status} admin={i.admin_status} /></td>
                  <td style={{ fontWeight: 600 }}>{i.name}</td>
                  <td style={{ color: 'var(--text-secondary)' }}>{i.alias || i.description || '—'}</td>
                  <td className="num">{formatSpeed(i.speed_bps)}</td>
                  <td className="mono" style={{ fontSize: 12 }}>
                    {i.addresses?.length ? i.addresses.join(', ') : '—'}
                  </td>
                  <td className="num" style={{ color: 'var(--text-tertiary)' }}>{i.ifindex}</td>
                </tr>
              ))}
              {interfaces.length === 0 && (
                <tr><td colSpan={6} style={{ color: 'var(--text-secondary)' }}>No interfaces collected yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  )
}
