import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  api, EventBucket, EventFilters, EventSource, IngestHealth, NetEvent,
} from '../lib/api'
import { Card, Empty, Spinner, Stat } from '../components/Primitives'
import { SeverityBadge } from '../components/Status'
import { compactNumber, formatDateTime, formatRelative } from '../lib/format'

// Severity choices are expressed as "this and worse", because that is the only
// question anyone asks of a log. The numbers run backwards -- 0 is emergency and 7 is
// debug -- so the labels say which way round it is rather than making the reader
// remember.
const SEVERITY_CHOICES: { value: string; label: string }[] = [
  { value: '', label: 'Any severity' },
  { value: '2', label: 'Critical and worse' },
  { value: '3', label: 'Error and worse' },
  { value: '4', label: 'Warning and worse' },
  { value: '5', label: 'Notice and worse' },
  { value: '6', label: 'Info and worse' },
]

const WINDOWS = [
  { value: '1h', label: 'Last hour' },
  { value: '6h', label: 'Last 6 hours' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '168h', label: 'Last 7 days' },
  { value: '720h', label: 'Last 30 days' },
]

export function EventsPage() {
  const [filters, setFilters] = useState<EventFilters>({ window: '24h', limit: 100 })
  const [page, setPage] = useState<{ events: NetEvent[]; total: number } | null>(null)
  const [buckets, setBuckets] = useState<EventBucket[]>([])
  const [health, setHealth] = useState<IngestHealth | null>(null)
  const [sources, setSources] = useState<EventSource[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [selected, setSelected] = useState<NetEvent | null>(null)
  const [search, setSearch] = useState('')

  // The search box is debounced so that typing does not issue a query per keystroke
  // against a partitioned table. The generation guard discards a slow response that
  // arrives after a newer one, which otherwise repaints the list with stale rows.
  const generation = useRef(0)

  const load = useCallback(async (f: EventFilters) => {
    const gen = ++generation.current
    setLoading(true)
    try {
      const [p, h] = await Promise.all([api.events(f), api.ingestHealth()])
      if (gen !== generation.current) return
      setPage({ events: p.events ?? [], total: p.total })
      setHealth(h)
      setError(null)
    } catch (e) {
      if (gen !== generation.current) return
      setError(e instanceof Error ? e.message : 'Could not load events')
    } finally {
      if (gen === generation.current) setLoading(false)
    }
  }, [])

  useEffect(() => { void load(filters) }, [filters, load])

  useEffect(() => {
    const t = setTimeout(() => {
      setFilters(f => (f.q === search ? f : { ...f, q: search || undefined, offset: 0 }))
    }, 350)
    return () => clearTimeout(t)
  }, [search])

  useEffect(() => {
    api.eventHistogram(filters.window ?? '24h')
      .then(r => setBuckets(r.buckets ?? []))
      .catch(() => setBuckets([]))
  }, [filters.window])

  const refreshSources = useCallback(() => {
    api.eventSources('unknown')
      .then(r => setSources(r.sources ?? []))
      .catch(() => setSources([]))
  }, [])
  useEffect(() => { refreshSources() }, [refreshSources])

  const set = (patch: Partial<EventFilters>) =>
    setFilters(f => ({ ...f, ...patch, offset: 0 }))

  const events = page?.events ?? []

  return (
    <div className="page">
      <header className="page-head">
        <div>
          <h1>Events</h1>
          <p className="page-sub">
            What the network said, as it said it. Syslog and SNMP traps arrive when the
            device decides, not when the poller next looks.
          </p>
        </div>
      </header>

      <IngestBanner health={health} />

      {sources.length > 0 && (
        <UnknownSenders sources={sources} onDecided={() => { refreshSources(); void load(filters) }} />
      )}

      <EventVolume buckets={buckets} window={filters.window ?? '24h'} />

      <Card>
        <div className="event-filters">
          <label className="field">
            <span>Search</span>
            <input
              type="search"
              value={search}
              placeholder="message text or tag"
              onChange={e => setSearch(e.target.value)}
            />
          </label>

          <label className="field">
            <span>Window</span>
            <select value={filters.window ?? '24h'} onChange={e => set({ window: e.target.value })}>
              {WINDOWS.map(w => <option key={w.value} value={w.value}>{w.label}</option>)}
            </select>
          </label>

          <label className="field">
            <span>Severity</span>
            <select
              value={filters.min_severity ?? ''}
              onChange={e => set({ min_severity: e.target.value || undefined })}
            >
              {SEVERITY_CHOICES.map(c => <option key={c.value} value={c.value}>{c.label}</option>)}
            </select>
          </label>

          <label className="field">
            <span>Kind</span>
            <select
              value={filters.kind ?? ''}
              onChange={e => set({ kind: (e.target.value || undefined) as EventFilters['kind'] })}
            >
              <option value="">Syslog and traps</option>
              <option value="syslog">Syslog only</option>
              <option value="trap">Traps only</option>
            </select>
          </label>

          <label className="field field-check">
            <input
              type="checkbox"
              checked={filters.unresolved ?? false}
              onChange={e => set({ unresolved: e.target.checked || undefined })}
            />
            <span>Unattributed senders only</span>
          </label>
        </div>

        {error && <p className="form-error" role="alert">{error}</p>}

        {loading && !page ? <Spinner label="Loading events" /> : (
          events.length === 0 ? (
            <Empty title="No events in this window">
              {health?.enabled
                ? 'Either nothing has been sent, or the devices are not configured to log here. The listener counters above say which.'
                : 'No running server listens for events. Set syslog.enabled or trap.enabled in the configuration of the one that the devices send to.'}
            </Empty>
          ) : (
            <EventTable events={events} onSelect={setSelected} />
          )
        )}

        {page && page.total > events.length && (
          <p className="table-foot">
            Showing {events.length} of {compactNumber(page.total)} matching events.
            {' '}Narrow the window or the severity to see fewer.
          </p>
        )}
      </Card>

      {selected && <EventDetail event={selected} onClose={() => setSelected(null)} />}
    </div>
  )
}

/**
 * IngestBanner answers the question an empty event list cannot: is anything arriving?
 *
 * Three states look identical from the list alone -- nothing is being sent, the
 * listener is not running, and everything being sent is refused -- and they call for
 * three different actions. A UDP listener has no sender to return an error to, so
 * these counters are the only evidence any of them leaves.
 */
function IngestBanner({ health }: { health: IngestHealth | null }) {
  if (!health) return null

  if (!health.enabled) {
    return (
      <div className="banner banner-info">
        <strong>Push ingestion is off.</strong> No running server has a syslog or a trap
        listener, so nothing on this page will ever populate. They are disabled by
        default because binding ports 514 and 162 opens unauthenticated inputs, which
        is a decision for the operator rather than the installer.
      </div>
    )
  }

  const listeners = health.listeners ?? []
  const totals = listeners.reduce((acc, l) => ({
    received: acc.received + l.received,
    stored: acc.stored + l.stored,
    refused: acc.refused + l.rate_limited + l.unauthorised + l.queue_dropped,
    unauthorised: acc.unauthorised + l.unauthorised,
    dropped: acc.dropped + l.queue_dropped,
    limited: acc.limited + l.rate_limited,
  }), { received: 0, stored: 0, refused: 0, unauthorised: 0, dropped: 0, limited: 0 })

  const queuePct = health.queue_used_pct ?? 0

  return (
    <div className="ingest-health">
      <Stat label="Received" value={compactNumber(totals.received)} sub="accepted by the listeners" />
      <Stat label="Stored" value={compactNumber(totals.stored)} />
      <Stat
        label="Refused"
        value={compactNumber(totals.refused)}
        tone={totals.refused > 0 ? 'warning' : 'neutral'}
        sub={totals.refused === 0 ? undefined : [
          totals.limited ? `${compactNumber(totals.limited)} over a sender's rate budget` : '',
          totals.unauthorised ? `${compactNumber(totals.unauthorised)} with an unaccepted community` : '',
          totals.dropped ? `${compactNumber(totals.dropped)} dropped because the writer was behind` : '',
        ].filter(Boolean).join('; ')}
      />
      <Stat
        label="Queue"
        value={`${queuePct}%`}
        tone={queuePct > 50 ? 'warning' : 'neutral'}
        sub={queuePct > 50
          ? 'The writer is losing a race with the listeners. Events are dropped next.'
          : 'Depth of the buffer between the listeners and the database'}
      />
    </div>
  )
}

/**
 * UnknownSenders is the review queue for addresses no device claims.
 *
 * These are kept rather than dropped because the commonest cause is a device logging
 * here before it was added to monitoring -- the normal order of events at a new site.
 * They are not auto-adopted because the listener is unauthenticated, and creating
 * inventory from an unauthenticated datagram would let anyone who can reach the port
 * write rows that every other subsystem trusts.
 */
function UnknownSenders({ sources, onDecided }: {
  sources: EventSource[]
  onDecided: () => void
}) {
  const [busy, setBusy] = useState<string | null>(null)

  const ignore = async (ip: string) => {
    setBusy(ip)
    try {
      await api.decideEventSource(ip, 'ignored')
      onDecided()
    } finally {
      setBusy(null)
    }
  }

  return (
    <Card
      title={`${sources.length} sender${sources.length === 1 ? '' : 's'} no device claims`}
      note="Their events are stored but attributed to nobody. Adopt one onto a device from its page, or ignore it to stop storing what it sends."
    >
      <table className="table">
        <thead>
          <tr>
            <th>Address</th>
            <th>Calls itself</th>
            <th className="num">Events</th>
            <th className="num">Refused</th>
            <th>Last seen</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {sources.map(s => (
            <tr key={s.source_ip}>
              <td className="mono">{s.source_ip}</td>
              <td>{s.claimed_hostname || <span className="muted">said nothing</span>}</td>
              <td className="num">{compactNumber(s.event_count)}</td>
              <td className="num">{s.dropped_count ? compactNumber(s.dropped_count) : '—'}</td>
              <td>{formatRelative(s.last_seen)}</td>
              <td className="row-actions">
                <button
                  className="btn btn-small"
                  disabled={busy === s.source_ip}
                  onClick={() => void ignore(s.source_ip)}
                >
                  Ignore
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  )
}

/**
 * EventVolume is a severity-stacked column chart of event arrivals.
 *
 * Stacked by severity rather than plotted as a bare count, because the count alone
 * inverts the signal: an hour with two thousand info messages looks busier than an
 * hour with three criticals, and the second hour is the one that needs a person.
 */
function EventVolume({ buckets, window }: { buckets: EventBucket[]; window: string }) {
  const max = useMemo(
    () => buckets.reduce((m, b) => Math.max(m, b.count), 0),
    [buckets],
  )
  if (buckets.length === 0 || max === 0) return null

  // Severity order worst-first, so the colours stack with the urgent ones at the
  // bottom where the eye lands on the axis.
  const order: { key: string; token: string; label: string }[] = [
    { key: 'critical', token: 'critical', label: 'Critical' },
    { key: 'major', token: 'serious', label: 'Major' },
    { key: 'warning', token: 'warning', label: 'Warning' },
    { key: 'minor', token: 'good', label: 'Minor' },
    { key: 'info', token: 'unknown', label: 'Info' },
  ]

  const total = buckets.reduce((n, b) => n + b.count, 0)

  return (
    <Card
      title="Event volume"
      note={`${compactNumber(total)} events over the ${WINDOWS.find(w => w.value === window)?.label.toLowerCase() ?? 'window'}, by severity`}
    >
      <div className="event-volume" role="img"
        aria-label={`Event volume by severity. ${compactNumber(total)} events, peak ${compactNumber(max)} in one bucket.`}>
        {buckets.map(b => (
          <div className="event-col" key={b.bucket} title={`${formatDateTime(b.bucket)} — ${compactNumber(b.count)} events`}>
            <div className="event-col-stack" style={{ height: `${(b.count / max) * 100}%` }}>
              {order.map(o => {
                const n = b.by_severity?.[o.key] ?? 0
                if (!n) return null
                return (
                  <span
                    key={o.key}
                    className="event-col-seg"
                    style={{
                      height: `${(n / b.count) * 100}%`,
                      background: `var(--${o.token})`,
                    }}
                  />
                )
              })}
            </div>
          </div>
        ))}
      </div>
      <ul className="chart-legend">
        {order.map(o => (
          <li key={o.key}>
            <span className="legend-swatch" style={{ background: `var(--${o.token})` }} />
            {o.label}
          </li>
        ))}
      </ul>
    </Card>
  )
}

function EventTable({ events, onSelect }: {
  events: NetEvent[]
  onSelect: (e: NetEvent) => void
}) {
  return (
    <table className="table event-table">
      <thead>
        <tr>
          <th>Time</th>
          <th>Severity</th>
          <th>Device</th>
          <th>Tag</th>
          <th>Message</th>
        </tr>
      </thead>
      <tbody>
        {events.map(e => (
          <tr key={e.id} className="event-row" onClick={() => onSelect(e)} tabIndex={0}
            onKeyDown={ev => { if (ev.key === 'Enter') onSelect(e) }}>
            <td className="event-time">
              {formatDateTime(e.time)}
              {/* A clock more than a minute out is reported, not hidden. It means
                  NTP is broken on the sender, and it means every correlation
                  involving this device's events is working from a wrong timestamp. */}
              {Math.abs(e.clock_skew_sec) > 60 && (
                <span className="event-skew" title={
                  `The sender's clock is ${formatSkew(e.clock_skew_sec)} ` +
                  `${e.clock_skew_sec > 0 ? 'behind' : 'ahead of'} this collector. ` +
                  `Received ${formatDateTime(e.received_at)}.`
                }>
                  clock {formatSkew(e.clock_skew_sec)} out
                </span>
              )}
            </td>
            <td><SeverityBadge severity={e.severity} /></td>
            <td>
              {e.device_id
                ? <Link to={`/devices/${e.device_id}`} onClick={ev => ev.stopPropagation()}>
                    {e.hostname || `device ${e.device_id}`}
                  </Link>
                : <span className="event-unattributed" title="No device in inventory claims this address">
                    {e.source_ip}
                  </span>}
            </td>
            <td className="mono event-tag">
              {e.kind === 'trap'
                ? (e.trap_name || e.trap_oid || 'trap')
                : (e.app_name || <span className="muted">—</span>)}
            </td>
            <td className="event-message">{e.summary}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function formatSkew(sec: number): string {
  const s = Math.abs(sec)
  if (s < 120) return `${s}s`
  if (s < 7200) return `${Math.round(s / 60)}m`
  if (s < 172800) return `${Math.round(s / 3600)}h`
  return `${Math.round(s / 86400)}d`
}

function EventDetail({ event, onClose }: { event: NetEvent; onClose: () => void }) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  const varbinds = Object.entries(event.varbinds ?? {})

  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <aside className="drawer" onClick={e => e.stopPropagation()} role="dialog" aria-label="Event detail">
        <header className="drawer-head">
          <div>
            <SeverityBadge severity={event.severity} />
            <h2>{event.kind === 'trap' ? (event.trap_name || 'SNMP trap') : (event.app_name || 'Syslog message')}</h2>
          </div>
          <button className="btn btn-small" onClick={onClose}>Close</button>
        </header>

        <p className="drawer-message">{event.summary}</p>

        <dl className="drawer-facts">
          <dt>Event time</dt>
          <dd>{formatDateTime(event.time)}</dd>

          <dt>Received</dt>
          <dd>
            {formatDateTime(event.received_at)}
            {event.clock_skew_sec !== 0 && (
              <>
                {' '}<span className="muted">
                  (sender's clock {formatSkew(event.clock_skew_sec)}{' '}
                  {event.clock_skew_sec > 0 ? 'behind' : 'ahead'})
                </span>
              </>
            )}
          </dd>

          <dt>Source address</dt>
          <dd className="mono">{event.source_ip}</dd>

          <dt>Device</dt>
          <dd>
            {event.device_id
              ? <Link to={`/devices/${event.device_id}`}>{event.hostname || `device ${event.device_id}`}</Link>
              : <span className="muted">
                  Not attributed — no device in inventory claims this address
                </span>}
          </dd>

          {event.kind === 'syslog' && (
            <>
              <dt>Facility</dt>
              <dd>{event.facility >= 0 ? `${event.facility_name} (${event.facility})` : '—'}</dd>
              <dt>Severity</dt>
              <dd>{event.severity_word} ({event.severity_num})</dd>
            </>
          )}

          {event.hostname && (
            <>
              <dt>Sender called itself</dt>
              <dd className="mono">{event.hostname}</dd>
            </>
          )}

          {event.proc_id && (<><dt>Process</dt><dd className="mono">{event.proc_id}</dd></>)}
          {event.msg_id && (<><dt>Message ID</dt><dd className="mono">{event.msg_id}</dd></>)}

          {event.trap_oid && (
            <>
              <dt>Trap OID</dt>
              <dd className="mono">
                {event.trap_oid}
                {!event.trap_name && (
                  <span className="muted"> — this build has no name for it</span>
                )}
              </dd>
            </>
          )}
        </dl>

        {event.truncated && (
          <p className="drawer-note">
            This message was longer than the stored limit and has been clipped.
          </p>
        )}

        {varbinds.length > 0 && (
          <>
            <h3>Variable bindings</h3>
            <table className="table varbind-table">
              <tbody>
                {varbinds.map(([oid, value]) => (
                  <tr key={oid}>
                    <th className="mono">{oid}</th>
                    <td className="mono">{value === null ? <span className="muted">no value</span> : String(value)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </aside>
    </div>
  )
}
