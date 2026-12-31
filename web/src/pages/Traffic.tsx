import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import {
  api, type Device, type FlowBreakdown, type FlowExporter, type FlowInterfaces, type FlowLine,
  type FlowRecord, type FlowStatus, type Interface, type User,
} from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import { TrafficChart, type TrafficPart } from '../components/TrafficChart'
import { compactNumber, formatBps, formatBytes, formatDateTime, formatDuration, formatRelative, formatTime } from '../lib/format'

/* Who used which link.
 *
 * What is being looked at is all in the address bar: a link to "what filled this
 * interface yesterday" is the thing that gets pasted into a ticket. It says the same a day
 * later if it has a time in it, and is about now if not. */

const WINDOWS = [
  { value: '15m', label: '15m' },
  { value: '1h', label: '1h' },
  { value: '6h', label: '6h' },
  { value: '24h', label: '24h' },
  { value: '168h', label: '7d' },
  { value: '720h', label: '30d' },
]

const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'conversations', label: 'Conversations' },
  { id: 'interfaces', label: 'Interfaces' },
  { id: 'exporters', label: 'Exporters' },
]

// What a request can be narrowed by. The names are the API's own.
const FILTERS = ['to', 'device_id', 'if_index', 'side', 'src', 'dst', 'host', 'proto', 'port'] as const

// What to ask next after picking one line: broken down the same way again, there would be
// one line left.
const NEXT: Record<string, string> = {
  application: 'conversation', conversation: 'conversation', source: 'destination', destination: 'source',
  host: 'conversation', protocol: 'application', device: 'application', in_interface: 'application',
  out_interface: 'application',
}

const SLOTS = 5

// As many as the API gives at once.
const DEVICES = 1000

export function TrafficPage({ user }: { user: User }) {
  const [params, setParams] = useSearchParams()
  const [status, setStatus] = useState<FlowStatus | null>(null)
  const [devices, setDevices] = useState<Device[]>([])
  const [error, setError] = useState('')
  const [unlisted, setUnlisted] = useState(0)

  const tab = TABS.some((t) => t.id === params.get('tab')) ? params.get('tab')! : 'overview'
  const window = params.get('window') || '1h'

  const change = useCallback((patch: Record<string, string | null>) => {
    setParams((old) => {
      const next = new URLSearchParams(old)
      for (const [k, v] of Object.entries(patch)) {
        if (v === null || v === '') next.delete(k)
        else next.set(k, v)
      }
      return next
    })
  }, [setParams])

  const refreshStatus = useCallback(() => {
    api.flowStatus().then((s) => { setStatus(s); setError('') }).catch((e) => setError(e.message))
  }, [])
  useEffect(() => {
    refreshStatus()
    const t = setInterval(refreshStatus, 30_000)
    return () => clearInterval(t)
  }, [refreshStatus])
  useEffect(() => {
    api.devices({ limit: DEVICES }).then((r) => {
      setDevices(r.devices ?? [])
      setUnlisted(Math.max(0, r.total - (r.devices ?? []).length))
    }).catch(() => {})
  }, [])

  // The request, without what is only about this page. A string, so that it can be
  // compared.
  const query = useMemo(() => {
    const q = new URLSearchParams({ window })
    for (const f of FILTERS) {
      const v = params.get(f)
      if (v) q.set(f, v)
    }
    return q.toString()
  }, [params, window])

  if (!status) return error ? <Banner tone="error">{error}</Banner> : <Spinner />

  if (!status.enabled && status.exporters.length === 0) {
    return (
      <Card>
        <Empty title="Flow collection is off">
          Turn it on with <code>flow.enabled</code> in a server's configuration, or{' '}
          <code>VANTAGE_FLOW_ENABLED=true</code>, and have routers and switches send NetFlow, IPFIX or sFlow to
          that server. It is off by default because it opens UDP ports that have no authentication.
        </Empty>
      </Card>
    )
  }

  // Which interface traffic came in on is a question about one device.
  const asked = status.dimensions.find((d) => d.id === params.get('by'))
  const by = asked && (!asked.needs_device || params.get('device_id')) ? asked.id : 'application'
  const attention = status.exporters.filter((e) => e.notes.some((n) => n.attention)).length

  return (
    <div className="stack">
      {error && <Banner tone="error">{error}</Banner>}
      {!status.enabled && (
        <Banner tone="warn">No running server receives flow data. What was stored before can still be read, but nothing new arrives.</Banner>
      )}
      <div className="row row-wrap">
        <div className="seg" role="group" aria-label="View">
          {TABS.map((t) => (
            <button key={t.id} className={tab === t.id ? 'active' : ''} aria-pressed={tab === t.id}
              onClick={() => change({ tab: t.id === 'overview' ? null : t.id })}>
              {t.label}{t.id === 'exporters' && attention > 0 ? ` · ${attention} to look at` : ''}
            </button>
          ))}
        </div>
        <div className="spacer" />
        {tab !== 'exporters' && (
          <div className="seg" role="group" aria-label="Time">
            {WINDOWS.map((w) => (
              <button key={w.value} className={window === w.value ? 'active' : ''} aria-pressed={window === w.value}
                onClick={() => change({ window: w.value })}>
                {w.label}
              </button>
            ))}
          </div>
        )}
        {tab !== 'exporters' && <Until value={params.get('to')} onChange={(to) => change({ to })} />}
      </div>

      {tab === 'exporters'
        ? <Exporters status={status} devices={devices} unlisted={unlisted} canWrite={user.role !== 'viewer'} onChanged={refreshStatus} />
        : (
          <>
            <Filters params={params} devices={devices} unlisted={unlisted} change={change} onlyDevice={tab === 'interfaces'} once={tab === 'overview'} />
            {tab === 'overview' && <Overview status={status} query={query} by={by} change={change} />}
            {tab === 'conversations' && <Conversations query={query} window={window} minutesFrom={status.minutes_from} />}
            {tab === 'interfaces' && <Interfaces query={query} window={window} minutesFrom={status.minutes_from} change={change} />}
          </>
        )}
    </div>
  )
}

/* ---- What is asked for ---------------------------------------------------- */

/** Until is the end of the time that is looked at: now, unless somebody has said when. */
function Until({ value, onChange }: { value: string | null; onChange: (iso: string | null) => void }) {
  // The control speaks the reader's own time and the address bar everybody's.
  const local = (iso: string | null) => {
    const at = iso ? new Date(iso) : null
    if (!at || isNaN(at.getTime())) return ''
    return new Date(at.getTime() - at.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
  }
  const [text, setText] = useState(local(value))
  useEffect(() => setText(local(value)), [value])
  // Only when it is finished: while it is typed it is one valid time after another, and each
  // would be asked about and be a step in the browser's history.
  const apply = () => {
    if (text === local(value)) return
    const at = new Date(text)
    if (!(at.getFullYear() >= 2000)) return setText(local(value))
    const iso = at.toISOString().replace('.000Z', 'Z')
    setText(local(iso)) // when the clocks go forward there is an hour that does not exist
    if (!value || new Date(value).getTime() !== at.getTime()) onChange(iso)
  }
  return (
    <div className="row traffic-until">
      <label className="row">
        <span>Until</span>
        <input type="datetime-local" value={text}
          onChange={(e) => setText(e.target.value)} onBlur={apply}
          onKeyDown={(e) => { if (e.key === 'Enter') apply() }} />
      </label>
      {/* Always there, and the same size. A time is applied when the pointer goes down
          somewhere else, and what is there must not move away before it comes up. */}
      <button className="btn btn-sm" disabled={!value} onClick={() => onChange(null)}>Now</button>
    </div>
  )
}

function DeviceOptions({ devices, unlisted, address }: { devices: Device[]; unlisted: number; address?: boolean }) {
  return (
    <>
      {devices.map((d) => <option key={d.id} value={d.id}>{d.hostname}{address ? ` (${d.mgmt_ip})` : ''}</option>)}
      {unlisted > 0 && <option disabled>{unlisted} more are not listed: {address ? 'use the API for those' : 'open the device and choose Traffic there'}</option>}
    </>
  )
}

function Filters({ params, devices, unlisted, change, onlyDevice, once }: {
  params: URLSearchParams
  devices: Device[]
  unlisted: number
  change: (p: Record<string, string | null>) => void
  onlyDevice: boolean
  /** Every device together counts a conversation once, which only the overview does. */
  once: boolean
}) {
  const deviceID = params.get('device_id') ?? ''
  const [interfaces, setInterfaces] = useState<Interface[]>([])
  const [address, setAddress] = useState('')
  const [end, setEnd] = useState('host')

  useEffect(() => {
    setInterfaces([])
    if (!deviceID) return
    let current = true
    api.deviceInterfaces(Number(deviceID)).then((r) => { if (current) setInterfaces(r.interfaces ?? []) }).catch(() => {})
    return () => { current = false }
  }, [deviceID])

  const ifIndex = params.get('if_index')
  const chips: { label: string; clear: Record<string, null> }[] = []
  for (const [key, text] of [['host', 'Either end'], ['src', 'From'], ['dst', 'To']] as const) {
    const v = params.get(key)
    if (v) chips.push({ label: `${text} ${v}`, clear: { [key]: null } })
  }
  const proto = params.get('proto')
  const port = params.get('port')
  if (proto || port) {
    const name = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }[Number(proto)] ?? (proto ? `IP protocol ${proto}` : '')
    // Port 0 is what the API calls every port that has no name, for a protocol with ports.
    const which = !port ? '' : port !== '0' ? ` port ${port}` : ['6', '17', '33', '132', '136'].includes(proto ?? '') ? ', other ports' : ''
    chips.push({ label: `${name}${which}`.trim() || 'Other ports', clear: { proto: null, port: null } })
  }
  const known = interfaces.some((i) => String(i.ifindex) === ifIndex)

  return (
    <Card>
      <div className="traffic-filters">
        <label className="field">
          <span>Device</span>
          <select value={deviceID} onChange={(e) => change({ device_id: e.target.value, if_index: null, side: null })}>
            <option value="">{once ? 'All of them, each conversation once' : 'All of them'}</option>
            <DeviceOptions devices={devices} unlisted={unlisted} />
            {deviceID && !devices.some((d) => String(d.id) === deviceID) && <option value={deviceID}>Device {deviceID}</option>}
          </select>
        </label>
        {!onlyDevice && (
          <>
            <label className="field">
              <span>Interface</span>
              <select value={ifIndex ?? ''} disabled={!deviceID}
                onChange={(e) => change({ if_index: e.target.value, side: e.target.value ? params.get('side') : null })}>
                <option value="">{deviceID ? 'All of them' : 'Choose a device first'}</option>
                {interfaces.map((i) => (
                  <option key={i.id} value={i.ifindex}>{i.name}{i.alias ? ` (${i.alias})` : ''}</option>
                ))}
                {ifIndex && !known && <option value={ifIndex}>{ifIndex === '0' ? 'Not stated' : `Interface ${ifIndex}`}</option>}
              </select>
            </label>
            {ifIndex && (
              <label className="field">
                <span>Direction</span>
                <select value={params.get('side') ?? ''} onChange={(e) => change({ side: e.target.value })}>
                  <option value="">In and out together</option>
                  <option value="in">Came in on it</option>
                  <option value="out">Went out on it</option>
                </select>
              </label>
            )}
            <form className="field" style={{ gridColumn: 'span 2' }} onSubmit={(e) => {
              e.preventDefault()
              if (address.trim()) { change({ [end]: address.trim() }); setAddress('') }
            }}>
              <label htmlFor="traffic-address">Address or network</label>
              <div className="row">
                <select aria-label="Which end" style={{ width: 'auto' }} value={end} onChange={(e) => setEnd(e.target.value)}>
                  <option value="host">Either end</option>
                  <option value="src">From</option>
                  <option value="dst">To</option>
                </select>
                <input id="traffic-address" type="text" value={address} placeholder="10.1.0.0/16"
                  onChange={(e) => setAddress(e.target.value)} />
                <button className="btn" type="submit" disabled={!address.trim()}>Add</button>
              </div>
            </form>
          </>
        )}
      </div>
      {!onlyDevice && chips.length > 0 && (
        <div className="traffic-chips">
          <span className="chip-label">Only</span>
          {chips.map((c) => (
            <button key={c.label} className="chip chip-on" onClick={() => change(c.clear)} aria-label={`Remove: ${c.label}`}>
              {c.label} <span aria-hidden="true">✕</span>
            </button>
          ))}
        </div>
      )}
    </Card>
  )
}

/** useQuery asks again whenever the question changes and every half minute. A question that
 *  has been replaced is taken back: the server stops working on it. */
function useQuery<T>(ask: ((signal: AbortSignal) => Promise<T>) | null, key: string) {
  const [state, setState] = useState<{ key: string; data?: T; error?: string } | null>(null)
  const latest = useRef(ask)
  latest.current = ask
  useEffect(() => {
    if (!latest.current) { setState(null); return }
    let current = true
    let timer = 0
    const abort = new AbortController()
    const load = async () => {
      if (!latest.current) return
      try {
        const data = await latest.current(abort.signal)
        if (current) setState({ key, data })
      } catch (e) {
        // What is on the screen stays there, if it answers the same question.
        if (current) setState((s) => ({ key, data: s?.key === key ? s.data : undefined, error: e instanceof Error ? e.message : 'That did not work' }))
      }
      if (current) timer = globalThis.setTimeout(load, 30_000) as unknown as number
    }
    void load()
    return () => { current = false; clearTimeout(timer); abort.abort() }
  }, [key])
  return { data: state?.data, error: state?.key === key ? state.error : undefined, loading: state?.key !== key }
}

/* ---- Overview --------------------------------------------------------------- */

function Overview({ status, query, by, change }: {
  status: FlowStatus
  query: string
  by: string
  change: (p: Record<string, string | null>) => void
}) {
  const key = `${query}&by=${by}&limit=25`
  const { data, error, loading } = useQuery((signal) => api.flowBreakdown(new URLSearchParams(key), signal), key)
  const dimension = status.dimensions.find((d) => d.id === by)
  const parts = useParts(data)

  const q = new URLSearchParams(query)
  // There is one filter for an interface and one for a host. Where it is taken, a line about
  // another one would replace it, and show traffic that is not part of what is on the screen.
  const canPick = (l: FlowLine) => !!l.filter && Object.keys(l.filter).length > 0 &&
    !('if_index' in l.filter && q.has('if_index')) && !('host' in l.filter && q.has('host'))
  const pick = (l: FlowLine) => change({
    ...l.filter, by: NEXT[by] ?? 'application',
    ...(by === 'conversation' && !tooLong(q.get('window')!) && kept(query, status.minutes_from) === 'all' ? { tab: 'conversations' } : {}),
  })

  const totals = data?.total.series ?? []
  const device = q.get('device_id')
  const silentDevice = device && !status.exporters.some((e) => String(e.device_id) === device)
  const peak = totals.length ? totals.indexOf(Math.max(...totals)) : -1

  return (
    <>
      {error && <Banner tone="error">{error}</Banner>}
      {data?.notes.map((n) => <Banner key={n} tone="info">{n}</Banner>)}
      {!data || (loading && data.total.flows === 0) ? !error && <Card><Spinner label="Adding up" /></Card>
        : data.total.flows === 0 && data.total.bytes === 0 && data.unplaced.bytes === 0 ? (
        <Card>
          <Empty title="No traffic recorded for this">
            {silentDevice
              ? 'This device has not sent flow data. Turn on NetFlow, IPFIX or sFlow on it, towards the server that receives it.'
              : status.exporters.some((e) => e.state === 'resolved')
              ? 'Nothing that was stored matches. Try a longer time, or fewer filters.'
              : 'No device in inventory sends flow data yet. The Exporters tab lists every address that does, and says why it is not taken.'}
          </Empty>
        </Card>
      ) : (
        <div className="stack" style={{ opacity: loading ? 0.6 : 1 }} aria-busy={loading}>
          <div className="grid grid-4">
            <Stat label="Volume" value={formatBytes(data.total.bytes)} sub={`${compactNumber(data.total.packets)} packets`} />
            <Stat label="On average" value={formatBps(data.total.bps)} />
            <Stat label={`Busiest ${interval(data.step_sec)}`} value={peak >= 0 ? formatBps(totals[peak]) : '—'}
              sub={peak >= 0 ? `on average, from ${formatDateTime(data.times[peak])}` : undefined} />
            {data.unplaced.bytes > 0
              ? <Stat label="Could be missing" value={`up to ${formatBytes(data.unplaced.bytes)}`}
                  sub="Small conversations, added up without the address or port asked for" />
              : <Stat label="Added up without addresses" value={`${round(data.not_kept_apart.pct)}%`}
                  sub="Conversations too small to keep apart. They are in the total." />}
          </div>

          <Card
            title="Over time"
            actions={
              <label className="row" style={{ margin: 0 }}>
                <span>By</span>
                <select value={by} onChange={(e) => change({ by: e.target.value })} style={{ width: 'auto' }}>
                  {status.dimensions.map((d) => (
                    <option key={d.id} value={d.id} disabled={d.needs_device && !device}>
                      {d.label}{d.needs_device && !device ? ' (choose a device)' : ''}
                    </option>
                  ))}
                </select>
              </label>
            }
          >
            <TrafficChart data={data} parts={parts} />
            {data.resolution === 'hour' && (
              <p className="card-note">
                Read by the hour, as everything longer than six hours{status.minutes_from ? ` or from before ${formatDateTime(status.minutes_from)}` : ''} is. More of
                the small conversations have been added up without their addresses than in a shorter time.
              </p>
            )}
          </Card>

          <Card title={dimension?.label ?? by} note={dimension?.note} bodyless>
            <div className="table-scroll">
              <table className="traffic-table">
                <thead>
                  <tr>
                    <th>{dimension?.label ?? by}</th>
                    <th className="num">Average</th>
                    <th className="num">Volume</th>
                    <th className="num">Packets</th>
                    <th className="num">Flows</th>
                    <th>Share</th>
                  </tr>
                </thead>
                <tbody>
                  {data.top.map((l) => {
                    const part = parts.find((p) => p.key === l.key)
                    return (
                      <tr key={l.key}>
                        <td>
                          <div className="traffic-name">
                            <span className="traffic-swatch" style={{ background: part ? `var(${part.colorVar})` : 'transparent' }} />
                            <div>
                              {canPick(l)
                                ? <button className="link-btn" title="Look at only this" onClick={() => pick(l)}>{l.label}</button>
                                : <span style={{ fontWeight: 600 }}>{l.label}</span>}
                              {l.note && <div className="text-secondary" style={{ fontSize: 12 }}>{l.note}</div>}
                            </div>
                          </div>
                        </td>
                        <Figures line={l} />
                      </tr>
                    )
                  })}
                  {data.not_kept_apart.bytes > 0 && needsAddress(by) && (
                    <tr>
                      <td>
                        <div className="traffic-name">
                          <span className="traffic-swatch" />
                          <span className="text-secondary">{data.not_kept_apart.label}</span>
                        </div>
                      </td>
                      <Figures line={data.not_kept_apart} />
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </Card>
        </div>
      )}
    </>
  )
}

/** interval names one, as in "busiest minute" and "busiest 4 minutes". */
function interval(seconds: number) {
  const [n, unit] = seconds < 3600 ? [seconds / 60, 'minute'] : [seconds / 3600, 'hour']
  return n === 1 ? unit : `${n} ${unit}s`
}

/** long is how long, without minutes that are not there. */
function long(seconds: number) { return formatDuration(seconds).replace(' 0m', '') }

function needsAddress(by: string) {
  return ['source', 'destination', 'host', 'conversation', 'source_as', 'destination_as', 'dscp'].includes(by)
}

function round(pct: number) { return pct >= 10 || pct === 0 ? Math.round(pct) : pct < 0.1 ? '<0.1' : pct.toFixed(1) }

function Figures({ line: l }: { line: FlowLine }) {
  return (
    <>
      <td className="num">{formatBps(l.bps)}</td>
      <td className="num">{formatBytes(l.bytes)}</td>
      <td className="num">{compactNumber(l.packets)}</td>
      <td className="num">{compactNumber(l.flows)}</td>
      <td className="traffic-share">
        <span className="mono">{round(l.pct)}%</span>
        <div className="bar-track">
          <div className="bar-fill" style={{ width: `${Math.min(l.pct, 100)}%`, background: 'var(--accent)' }} />
        </div>
      </td>
    </>
  )
}

/** useParts gives the largest lines a colour, and the same one for as long as they stay
 *  among the largest. A colour that followed the rank would change hands every time two of
 *  them overtook each other. */
function useParts(data: FlowBreakdown | undefined): TrafficPart[] {
  const slots = useRef<{ by: string; keys: (string | null)[] }>({ by: '', keys: [] })
  return useMemo(() => {
    if (!data) return []
    const totals = data.total.series ?? []
    // Every byte has two hosts. Drawn on top of each other, they would come to twice the
    // traffic.
    if (data.by === 'host') {
      return [{ key: '', label: 'All traffic', colorVar: '--series-1', values: totals }]
    }
    const s = slots.current
    if (s.by !== data.by) { s.by = data.by; s.keys = [] }
    const top = data.top.slice(0, SLOTS)
    const keys = Array.from({ length: SLOTS }, (_, i) => {
      const k = s.keys[i] ?? null
      return top.some((l) => l.key === k) ? k : null
    })
    for (const l of top) {
      if (!keys.includes(l.key)) keys[keys.indexOf(null)] = l.key
    }
    s.keys = keys
    const parts: TrafficPart[] = []
    keys.forEach((k, i) => {
      const l = top.find((t) => t.key === k)
      if (l) parts.push({ key: l.key, label: l.label, colorVar: `--series-${i + 1}`, values: l.series ?? [] })
    })
    const rest = totals.map((v, i) => Math.max(0, v - parts.reduce((n, p) => n + (p.values[i] ?? 0), 0)))
    // Each figure is rounded to a whole bit, so parts that are everything can miss it by one each.
    if (rest.some((v) => v > parts.length + 1)) {
      parts.push({ key: '\u0000rest', label: 'Everything else', colorVar: '--series-rest', values: rest })
    }
    return parts
  }, [data])
}

/* ---- Conversations ---------------------------------------------------------- */

function tooLong(window: string) { return window === '168h' || window === '720h' }

/** kept is how much of the time that is asked about there are conversations for. */
function kept(query: string, minutesFrom?: string): 'all' | 'part' | 'none' {
  const q = new URLSearchParams(query)
  const [, n, unit] = /^(\d+)([mh])$/.exec(q.get('window') ?? '') ?? []
  if (!minutesFrom || !unit) return 'all'
  const from = new Date(minutesFrom).getTime()
  const to = q.has('to') ? new Date(q.get('to')!).getTime() : Date.now()
  if (to <= from) return 'none'
  return to - Number(n) * (unit === 'h' ? 3_600_000 : 60_000) < from ? 'part' : 'all'
}

function Gone({ from, part }: { from: string; part?: boolean }) {
  return (
    <Banner tone="info">
      Conversations are kept to the minute from {formatDateTime(from)} on. {part ? 'What this time has from before that is missing here, and' : 'What is older'} can
      be read on the Overview, by the hour.
    </Banner>
  )
}

/** seen says from when to when, with the date unless it is today's. */
function seen(first: string, last: string) {
  const today = new Date().toDateString()
  const on = (iso: string) => new Date(iso).toDateString()
  const from = on(first) === today ? formatTime(first) : formatDateTime(first)
  if (first === last) return from
  return `${from} – ${on(last) === on(first) ? formatTime(last) : on(last) === today ? `today ${formatTime(last)}` : formatDateTime(last)}`
}

function Conversations({ query, window, minutesFrom }: { query: string; window: string; minutesFrom?: string }) {
  const there = kept(query, minutesFrom)
  const ask = tooLong(window) || there === 'none' ? null : (signal: AbortSignal) => api.flowRecords(new URLSearchParams(`${query}&limit=200`), signal)
  const { data, error, loading } = useQuery<{ records: FlowRecord[]; more: boolean }>(ask, `records:${query}`)
  if (tooLong(window)) {
    return <Banner tone="info">Conversations are kept to the minute for a few days and listed for a day at most. Choose 24 hours or less.</Banner>
  }
  if (there === 'none') return <Gone from={minutesFrom!} />
  const end = (ip: string, port: number) => (port ? (ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`) : ip)
  return (
    <>
    {there === 'part' && <Gone from={minutesFrom!} part />}
    <Card title="Conversations" bodyless
      note="As each device reported them, largest first. One that crosses several devices is listed once for each.">
      {error && <Banner tone="error">{error}</Banner>}
      {!data || (loading && data.records.length === 0) ? !error && <div className="card-body"><Spinner /></div> : data.records.length === 0
        ? <Empty title="None in this time">Nothing that was stored matches.</Empty>
        : (
          <div className="table-scroll" style={{ opacity: loading ? 0.6 : 1 }}>
            <table>
              <thead>
                <tr>
                  <th>Seen</th><th>From</th><th>To</th><th>Application</th><th>Device</th><th>In, then out</th>
                  <th className="num">Volume</th><th className="num">Packets</th><th>Marking</th>
                </tr>
              </thead>
              <tbody>
                {data.records.map((r, i) => (
                  <tr key={i}>
                    <td style={{ whiteSpace: 'nowrap' }}>{seen(r.first, r.last)}</td>
                    <td className="mono">{end(r.src, r.src_port)}</td>
                    <td className="mono">{end(r.dst, r.dst_port)}</td>
                    <td>
                      {r.app}{r.app !== r.proto && <span className="muted"> {r.proto}</span>}
                      {r.tcp_flags && <div className="text-secondary mono" style={{ fontSize: 11.5 }} title="TCP flags seen">{r.tcp_flags}</div>}
                    </td>
                    <td style={{ whiteSpace: 'nowrap' }}>{r.device ? <Link to={`/devices/${r.device_id}`}>{r.device}</Link> : `device ${r.device_id}`}</td>
                    <td title={`Observed ${r.observed}`} style={{ whiteSpace: 'nowrap' }}>
                      <div>{r.in_name || r.in_if || '?'}</div>
                      <div>→ {r.out_name || r.out_if || '?'}</div>
                    </td>
                    <td className="num">{formatBytes(r.bytes)}</td>
                    <td className="num">{compactNumber(r.packets)}</td>
                    <td style={{ whiteSpace: 'nowrap' }}>{r.dscp}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      {data?.more && <p className="card-note card-note-inset" style={{ paddingBottom: 12 }}>There are more. Narrow it down to see them.</p>}
    </Card>
    </>
  )
}

/* ---- Interfaces against their counters ---------------------------------------- */

function Interfaces({ query, window, minutesFrom, change }: {
  query: string
  window: string
  minutesFrom?: string
  change: (p: Record<string, string | null>) => void
}) {
  // Only the device applies here: a part of the traffic cannot be held against a counter
  // of all of it.
  const q = new URLSearchParams(query)
  const only = new URLSearchParams({ window, limit: '100' })
  for (const k of ['device_id', 'to']) if (q.get(k)) only.set(k, q.get(k)!)
  const key = only.toString()
  const there = kept(query, minutesFrom)
  const ask = tooLong(window) || there === 'none' ? null : (signal: AbortSignal) => api.flowInterfaces(new URLSearchParams(key), signal)
  const { data, error, loading } = useQuery<FlowInterfaces>(ask, `interfaces:${key}`)
  if (tooLong(window)) {
    return <Banner tone="info">Interfaces are compared for a day at most. Choose 24 hours or less.</Banner>
  }
  if (there === 'none') return <Gone from={minutesFrom!} />
  const seconds = data ? (new Date(data.to).getTime() - new Date(data.from).getTime()) / 1000 : 0
  const name = (i: { device_id: number; hostname: string; if_index: number; name: string }) =>
    `${i.hostname || `device ${i.device_id}`} ${i.name || `interface ${i.if_index}`}`
  return (
    <>
    <Card title="Flow data against the interface counters" bodyless note={
      <>
        An interface counts every byte, and flow data should account for most of them. Far below 100% means a sampling
        rate that is not known, or that only one direction or only IPv4 is exported; far above, a rate that is too high.
        A few per cent below is normal: counters include the Ethernet header, and traffic that is not IP.
      </>
    }>
      {error && <Banner tone="error">{error}</Banner>}
      {!data || (loading && data.interfaces.length === 0) ? !error && <div className="card-body"><Spinner /></div> : data.interfaces.length === 0
        ? <Empty title="No interface has flow data in this time" />
        : (
          <div className="table-scroll" style={{ opacity: loading ? 0.6 : 1 }}>
            <table>
              <thead>
                <tr>
                  <th>Interface</th>
                  <th className="num">In, by flows</th><th className="num">In, counted</th><th className="num">Explained</th>
                  <th className="num">Out, by flows</th><th className="num">Out, counted</th><th className="num">Explained</th>
                </tr>
              </thead>
              <tbody>
                {data.interfaces.map((i) => (
                  <tr key={`${i.device_id}.${i.if_index}`}>
                    <td>
                      <button className="link-btn" title="What is using it" onClick={() => change({
                        tab: null, device_id: String(i.device_id), if_index: String(i.if_index), by: 'application', side: null,
                        // What is not applied here is not what the figures in this row are about.
                        src: null, dst: null, host: null, proto: null, port: null,
                      })}>
                        {name(i)}
                      </button>
                      {i.alias && <div className="text-secondary" style={{ fontSize: 12 }}>{i.alias}</div>}
                      {/* The first and the last ten minutes are left out, being seldom whole. */}
                      {i.compared_sec < (seconds - Math.min(1200, seconds / 3)) * 0.9 && (
                        <div className="text-secondary" style={{ fontSize: 12 }}>
                          about {long(i.compared_sec)} of the {long(seconds)}, as far as there are figures for it
                        </div>
                      )}
                    </td>
                    <td className="num">{formatBps(i.in_bps)}</td>
                    <td className="num">{i.in_counted_bps === null ? '—' : formatBps(i.in_counted_bps)}</td>
                    <td className="num"><Explained pct={i.in_explained_pct} /></td>
                    <td className="num">{formatBps(i.out_bps)}</td>
                    <td className="num">{i.out_counted_bps === null ? '—' : formatBps(i.out_counted_bps)}</td>
                    <td className="num"><Explained pct={i.out_explained_pct} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </Card>
    {data && data.unseen.length > 0 && (
      <Card title="Busy, and not in the flow data" bodyless note={
        <>
          These are on devices that send flow data, which says nothing about them: export is most likely not turned on
          there. A member of a bundle is meant to be here, if the bundle itself is above.
        </>
      }>
        <div className="table-scroll" style={{ opacity: loading ? 0.6 : 1 }}>
          <table>
            <thead><tr><th>Interface</th><th className="num">In, counted</th><th className="num">Out, counted</th></tr></thead>
            <tbody>
              {data.unseen.map((i) => (
                <tr key={`${i.device_id}.${i.if_index}`}>
                  <td>
                    <Link to={`/devices/${i.device_id}`}>{name(i)}</Link>
                    {i.alias && <div className="text-secondary" style={{ fontSize: 12 }}>{i.alias}</div>}
                  </td>
                  <td className="num">{i.in_counted_bps === null ? '—' : formatBps(i.in_counted_bps)}</td>
                  <td className="num">{i.out_counted_bps === null ? '—' : formatBps(i.out_counted_bps)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    )}
    </>
  )
}

function Explained({ pct }: { pct: number | null }) {
  if (pct === null) return <span className="muted" title="Not polled, or too little traffic to compare">—</span>
  const off = pct < 70 || pct > 130
  return (
    <span style={off ? { color: 'var(--warning-ink)', fontWeight: 600 } : undefined}
      title={off ? 'The two do not agree' : undefined}>
      {off && <span aria-hidden="true">▲ </span>}{Math.round(pct)}%
    </span>
  )
}

/* ---- Exporters ---------------------------------------------------------------- */

const FORMATS: Record<string, string> = { netflow5: 'NetFlow v5', netflow9: 'NetFlow v9', ipfix: 'IPFIX', sflow: 'sFlow v5' }

function Exporters({ status, devices, unlisted, canWrite, onChanged }: {
  status: FlowStatus
  devices: Device[]
  unlisted: number
  canWrite: boolean
  onChanged: () => void
}) {
  const [open, setOpen] = useState<string | null>(null)
  return (
    <Card title="What sends flow data here" bodyless note={
      <>
        {status.enabled ? <>Listening on {status.listening?.length ? status.listening.join(', ') : 'nothing yet'}. </> : null}
        Figures are for the last 24 hours. Conversations are kept to the minute for {days(status.minute_days)}, and
        by the hour for {days(status.hour_days)}.
      </>
    }>
      {status.exporters.length === 0 ? (
        <Empty title="Nothing has arrived yet">
          Point a router or switch at one of the ports above. It is recognised by the address it sends from, which has
          to be its management address or one on an interface that has been discovered.
        </Empty>
      ) : (
        <div className="table-scroll">
          <table className="traffic-table">
            <thead>
              <tr>
                <th>Address</th><th>Device</th><th>Format</th><th>Sampling</th>
                <th className="num">Records</th><th className="num">Lost</th><th>Last heard</th><th>Notes</th>{canWrite && <th />}
              </tr>
            </thead>
            <tbody>
              {status.exporters.map((e) => (
                <ExporterRows key={e.source_ip} e={e} devices={devices} unlisted={unlisted} canWrite={canWrite} open={open === e.source_ip}
                  toggle={() => setOpen(open === e.source_ip ? null : e.source_ip)}
                  onChanged={() => { setOpen(null); onChanged() }} />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

function days(n: number) { return n === 0 ? 'ever' : n === 1 ? 'a day' : `${n} days` }

function ExporterRows({ e, devices, unlisted, canWrite, open, toggle, onChanged }: {
  e: FlowExporter
  devices: Device[]
  unlisted: number
  canWrite: boolean
  open: boolean
  toggle: () => void
  onChanged: () => void
}) {
  const effective = e.sampling_override || e.sampling

  return (
    <>
      <tr>
        <td className="mono">{e.source_ip}{e.agent_ip && <div className="text-secondary">calls itself {e.agent_ip}</div>}</td>
        <td>
          {e.state === 'ignored' ? <span className="muted">Ignored</span>
            : e.state === 'unknown' || !e.device_id ? <span className="muted">Not known</span>
              : <Link to={`/devices/${e.device_id}`}>{e.hostname}</Link>}
          {e.decided && e.state === 'resolved' && <div className="text-secondary" style={{ fontSize: 12 }}>set by hand</div>}
        </td>
        <td>{FORMATS[e.format ?? ''] ?? '—'}</td>
        <td>
          {effective > 1 ? `1 in ${effective.toLocaleString()}` : effective === 1 ? 'Every packet' : 'Not stated'}
          {e.sampling_override > 0 && <div className="text-secondary" style={{ fontSize: 12 }}>set by hand</div>}
        </td>
        <td className="num">{compactNumber(e.records)}</td>
        <td className="num">{e.records > 0 ? `${e.lost_pct}%` : '—'}</td>
        <td style={{ whiteSpace: 'nowrap' }}>{formatRelative(e.last_seen)}</td>
        <td style={{ minWidth: 260 }}>
          <ul className="traffic-notes">
            {e.notes.map((n) => <li key={n.text} className={n.attention ? 'attention' : ''}>{n.text}</li>)}
          </ul>
        </td>
        {canWrite && (
          <td><button className="btn btn-sm" aria-expanded={open} onClick={toggle}>{open ? 'Close' : 'Change'}</button></td>
        )}
      </tr>
      {open && (
        <tr>
          <td colSpan={9} style={{ background: 'var(--surface-2)' }}>
            <Decide e={e} devices={devices} unlisted={unlisted} onChanged={onChanged} />
          </td>
        </tr>
      )}
    </>
  )
}

/** Decide is there only while it is open, so that it begins with what holds then and not
 *  with what held when the page was loaded, or what somebody typed and gave up. */
function Decide({ e, devices, unlisted, onChanged }: {
  e: FlowExporter
  devices: Device[]
  unlisted: number
  onChanged: () => void
}) {
  const [device, setDevice] = useState(e.device_id ? String(e.device_id) : '')
  const [rate, setRate] = useState(e.sampling_override ? String(e.sampling_override) : '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const decide = async (body: { state?: string; device_id?: number; sampling?: number }) => {
    setBusy(true)
    setError('')
    try {
      await api.decideFlowExporter({ source_ip: e.source_ip, ...body })
      onChanged()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'That did not work')
      setBusy(false)
    }
  }

  return (
    <>
      <div className="traffic-decide">
        <label className="field">
          <span>It is this device</span>
          <select value={device} onChange={(ev) => setDevice(ev.target.value)}>
            <option value="">Choose a device</option>
            <DeviceOptions devices={devices} unlisted={unlisted} address />
            {e.device_id && !devices.some((d) => d.id === e.device_id) && <option value={e.device_id}>{e.hostname}</option>}
          </select>
        </label>
        <button className="btn btn-primary" disabled={busy || !device}
          onClick={() => void decide({ state: 'resolved', device_id: Number(device) })}>Assign</button>
        <label className="field">
          <span>It samples one packet in</span>
          <input type="number" min={0} max={16777216} value={rate} placeholder="as it says itself"
            onChange={(ev) => setRate(ev.target.value)} />
        </label>
        <button className="btn" disabled={busy} onClick={() => void decide({ sampling: Number(rate || 0) })}>Set rate</button>
        <div className="spacer" />
        {e.decided && <button className="btn" disabled={busy} onClick={() => void decide({ state: 'unknown' })}>Let inventory decide</button>}
        {e.state !== 'ignored' && <button className="btn btn-danger" disabled={busy} onClick={() => void decide({ state: 'ignored' })}>Ignore</button>}
      </div>
      <p className="card-note">
        Applies to what arrives from now on. A rate set here is believed over anything the device says; leave it
        empty to go back to what it says.
      </p>
      {error && <Banner tone="error">{error}</Banner>}
    </>
  )
}
