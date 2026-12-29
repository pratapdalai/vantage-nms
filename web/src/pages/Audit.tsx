import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import {
  api, ApiError,
  type AuditActionInfo, type AuditBucket, type AuditEntry, type AuditFilters, type User,
} from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import { formatDateTime, formatDateTimeYear, formatRelative, titleCase } from '../lib/format'

type Range = '24h' | '7d' | '30d' | '90d' | 'custom' | 'all'

const RANGES: { key: Range; label: string; window?: string }[] = [
  { key: '24h', label: '24 hours', window: '24h' },
  { key: '7d', label: '7 days', window: '168h' },
  { key: '30d', label: '30 days', window: '720h' },
  { key: '90d', label: '90 days', window: '2160h' },
  { key: 'custom', label: 'Custom' },
  { key: 'all', label: 'All time' },
]

const PAGE_SIZE = 100

// Which day a bucket belongs to, in the reader's own timezone. The server buckets in
// its own, which is near enough for the shape of activity but wrong for the label.
function dayKey(iso: string): string {
  const d = new Date(iso)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

function parseDayKey(key: string): Date {
  const [y, m, d] = key.split('-').map(Number)
  return new Date(y, m - 1, d)
}

// ---------------------------------------------------------------------------
// Activity
// ---------------------------------------------------------------------------

// Daily counts, as one series of bars. Its job is navigation and absence: it says where
// in time the activity is so the reader can jump there, and -- because every day in the
// window gets a slot whether or not it has rows -- it shows days with nothing recorded
// as gaps rather than closing up around them. On an append-only log that distinction
// matters: a run of empty days on a system with active operators is either a quiet week
// or a trail that stopped being written, and those need to look different.
function ActivityBars({
  buckets, days, onPickDay,
}: {
  buckets: AuditBucket[]
  days: number
  onPickDay: (day: string) => void
}) {
  const [hover, setHover] = useState<number | null>(null)

  const series = useMemo(() => {
    const counts = new Map<string, number>()
    for (const b of buckets) counts.set(dayKey(b.bucket), b.count)

    const out: { key: string; label: string; count: number }[] = []
    const today = new Date()
    today.setHours(0, 0, 0, 0)
    for (let i = days - 1; i >= 0; i--) {
      const d = new Date(today)
      d.setDate(d.getDate() - i)
      const key = `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
      out.push({
        key,
        label: d.toLocaleDateString([], { month: 'short', day: 'numeric' }),
        count: counts.get(key) ?? 0,
      })
    }
    return out
  }, [buckets, days])

  const peak = Math.max(1, ...series.map((s) => s.count))
  const total = series.reduce((n, s) => n + s.count, 0)
  const quiet = series.filter((s) => s.count === 0).length

  if (total === 0) {
    return (
      <div style={{ color: 'var(--text-secondary)', fontSize: 12.5 }}>
        Nothing recorded in the last {days} days.
      </div>
    )
  }

  return (
    <div className="audit-activity">
      <div className="audit-bars" role="img"
        aria-label={`Audit entries per day over ${days} days: ${total} in total, ${quiet} days with none.`}>
        {series.map((s, i) => (
          <button
            key={s.key}
            type="button"
            className={`audit-bar${s.count === 0 ? ' audit-bar-empty' : ''}`}
            style={{ ['--h' as string]: `${Math.max(s.count === 0 ? 0 : 6, (s.count / peak) * 100)}%` }}
            onMouseEnter={() => setHover(i)}
            onMouseLeave={() => setHover(null)}
            onFocus={() => setHover(i)}
            onBlur={() => setHover(null)}
            onClick={() => onPickDay(s.key)}
            title={`${s.label}: ${s.count} ${s.count === 1 ? 'entry' : 'entries'}`}
            aria-label={`${s.label}, ${s.count} entries. Show this day.`}
          >
            <span className="audit-bar-fill" />
          </button>
        ))}
      </div>
      <div className="audit-activity-foot">
        <span>
          {hover !== null
            ? <><strong>{series[hover].label}</strong> · {series[hover].count} {series[hover].count === 1 ? 'entry' : 'entries'} · click to show that day</>
            : <>{total} entries over {days} days{quiet > 0 ? ` · ${quiet} ${quiet === 1 ? 'day' : 'days'} with none` : ''}</>}
        </span>
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Detail
// ---------------------------------------------------------------------------

// A selector with nothing in it matched the whole estate. Rendering it as a row of
// empty fields would bury the single most consequential fact an audit row can carry,
// so it is named outright.
function isEmptySelector(v: Record<string, unknown>): boolean {
  const keys = ['device_ids', 'site_ids', 'platforms', 'roles']
  return keys.every((k) => !Array.isArray(v[k]) || (v[k] as unknown[]).length === 0)
    && !(isObject(v.labels) && Object.keys(v.labels).length > 0)
}

const isObject = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)

/** A value on one line. */
function plain(v: unknown): string {
  if (v === null || v === undefined) return 'not set'
  if (Array.isArray(v)) return v.map(plain).join('/')
  if (isObject(v)) return Object.entries(v).map(([k, x]) => `${k}=${plain(x)}`).join(', ')
  return String(v)
}

/** One entry of a list of things that were added, removed or changed. A change is recorded
 *  as what the thing was and what it is, whole; what somebody reading it wants is the part
 *  that differs, so that is what is shown. */
function renderItem(v: unknown): ReactNode {
  if (!isObject(v)) return plain(v)
  const { name, was, now, ...rest } = v
  const facts: ReactNode[] = Object.entries(rest).map(([k, x]) => (
    <div key={k}><span className="text-tertiary">{titleCase(k)}</span> <span className="mono">{plain(x)}</span></div>
  ))
  if (isObject(was) && isObject(now)) {
    for (const k of new Set([...Object.keys(was), ...Object.keys(now)])) {
      if (JSON.stringify(was[k]) === JSON.stringify(now[k])) continue
      facts.push(
        <div key={`changed-${k}`}>
          <span className="text-tertiary">{titleCase(k)}</span>{' '}
          <del className="mono">{plain(was[k])}</del> <span aria-hidden="true">→</span>{' '}
          <ins className="mono">{plain(now[k])}</ins>
        </div>,
      )
    }
  }
  return <>{name !== undefined && <strong>{plain(name)}</strong>}{facts}</>
}

function renderValue(key: string, v: unknown): ReactNode {
  if (v === null || v === undefined) return <em style={{ color: 'var(--text-tertiary)' }}>not set</em>
  if (Array.isArray(v)) {
    if (v.length === 0) return <em style={{ color: 'var(--text-tertiary)' }}>none</em>
    if (v.some((x) => x !== null && typeof x === 'object')) {
      return (
        <ul className="audit-items">
          {v.map((x, i) => <li key={i}>{renderItem(x)}</li>)}
        </ul>
      )
    }
    return v.map(String).join(', ')
  }
  if (typeof v === 'object') {
    const obj = v as Record<string, unknown>
    if (key === 'selector' && isEmptySelector(obj)) {
      return <strong style={{ color: 'var(--warning)' }}>every device — nothing was excluded</strong>
    }
    const inner = Object.entries(obj).filter(([, x]) => !(Array.isArray(x) && x.length === 0))
    if (inner.length === 0) return <em style={{ color: 'var(--text-tertiary)' }}>empty</em>
    return (
      <span className="mono" style={{ fontSize: 12 }}>
        {inner.map(([k, x]) => `${k}: ${plain(x)}`).join('  ·  ')}
      </span>
    )
  }
  if (typeof v === 'boolean') return v ? 'yes' : 'no'
  if (typeof v === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(v)) return formatDateTimeYear(v)
  return String(v)
}

function DetailTable({ entry }: { entry: AuditEntry }) {
  const detail = entry.detail ?? {}
  const keys = Object.keys(detail)

  return (
    <div className="audit-detail">
      {keys.length === 0 ? (
        <div style={{ color: 'var(--text-tertiary)', fontSize: 12.5 }}>
          This action records no further detail — the action, the actor and the object are the whole record.
        </div>
      ) : (
        <dl className="kv">
          {keys.map((k) => (
            <div key={k} style={{ display: 'contents' }}>
              <dt>{titleCase(k)}</dt>
              <dd>{renderValue(k, detail[k])}</dd>
            </div>
          ))}
        </dl>
      )}
      <div className="audit-detail-foot">
        <span className="mono">{entry.action}</span>
        <span>·</span>
        <span>entry #{entry.id}</span>
        <span>·</span>
        <span title={new Date(entry.at).toISOString()}>
          {new Date(entry.at).toISOString().replace('T', ' ').replace(/\.\d+Z$/, 'Z')}
        </span>
        {entry.source_ip && <><span>·</span><span>from <span className="mono">{entry.source_ip}</span></span></>}
      </div>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Page
// ---------------------------------------------------------------------------

// The audit log answers three questions, and they are all asked after the fact: what
// happened to this thing, what did this person do, and what happened during that hour.
// None of them is "what happened most recently", which is the only question a plain
// reverse-chronological list can answer -- so the filters are the feature here and the
// table is what they produce.
export function AuditPage({ user }: { user: User }) {
  const [range, setRange] = useState<Range>('7d')
  const [since, setSince] = useState('')
  const [until, setUntil] = useState('')
  const [category, setCategory] = useState('')
  const [action, setAction] = useState('')
  const [actor, setActor] = useState('')
  const [query, setQuery] = useState('')
  const [debouncedQuery, setDebouncedQuery] = useState('')
  const [onlySilencing, setOnlySilencing] = useState(false)
  const [onlySecurity, setOnlySecurity] = useState(false)

  const [entries, setEntries] = useState<AuditEntry[]>([])
  const [cursor, setCursor] = useState<string | undefined>()
  const [hasMore, setHasMore] = useState(false)
  const [loading, setLoading] = useState(true)
  const [loadingMore, setLoadingMore] = useState(false)
  const [error, setError] = useState('')
  const [expanded, setExpanded] = useState<number | null>(null)

  const [catalog, setCatalog] = useState<AuditActionInfo[]>([])
  const [categories, setCategories] = useState<string[]>([])
  const [buckets, setBuckets] = useState<AuditBucket[]>([])

  const isAdmin = user.role === 'admin'

  // Each filter change starts a new read. The generation counter makes a response from
  // a superseded filter unable to append to the list it no longer belongs to -- without
  // it, a slow page-two answer can land under a freshly filtered table and present rows
  // that do not match what the controls say.
  const generation = useRef(0)

  useEffect(() => {
    const t = setTimeout(() => setDebouncedQuery(query.trim()), 300)
    return () => clearTimeout(t)
  }, [query])

  useEffect(() => {
    if (!isAdmin) return
    api.auditCatalog()
      .then((c) => { setCatalog(c.actions ?? []); setCategories(c.categories ?? []) })
      .catch(() => {})
  }, [isAdmin])

  const filters = useMemo<AuditFilters>(() => {
    const f: AuditFilters = { limit: PAGE_SIZE }
    const r = RANGES.find((x) => x.key === range)
    if (range === 'custom') {
      if (since) f.since = new Date(since).toISOString()
      if (until) f.until = new Date(until).toISOString()
    } else if (r?.window) {
      f.window = r.window
    }
    if (category) f.category = category
    if (action) f.action = action
    if (actor.trim()) f.actor = actor.trim()
    if (debouncedQuery) f.q = debouncedQuery
    if (onlySilencing) f.silences = true
    if (onlySecurity) f.security = true
    return f
  }, [range, since, until, category, action, actor, debouncedQuery, onlySilencing, onlySecurity])

  useEffect(() => {
    if (!isAdmin) { setLoading(false); return }
    const gen = ++generation.current
    setLoading(true)
    api.audit(filters)
      .then((p) => {
        if (generation.current !== gen) return
        setEntries(p.entries ?? [])
        setCursor(p.next_cursor)
        setHasMore(p.has_more)
        setError('')
      })
      .catch((e) => {
        if (generation.current !== gen) return
        setEntries([])
        setHasMore(false)
        setError(e instanceof ApiError && e.status === 403
          ? 'The audit trail is restricted to administrators.'
          : e.message)
      })
      .finally(() => { if (generation.current === gen) setLoading(false) })
  }, [filters, isAdmin])

  const activityDays = range === '24h' ? 7 : range === '7d' ? 14 : range === '90d' || range === 'all' ? 90 : 30
  useEffect(() => {
    if (!isAdmin) return
    api.auditActivity(activityDays)
      .then((r) => setBuckets(r.buckets ?? []))
      .catch(() => setBuckets([]))
  }, [isAdmin, activityDays])

  const loadMore = useCallback(() => {
    if (!cursor) return
    const gen = generation.current
    setLoadingMore(true)
    api.audit({ ...filters, cursor })
      .then((p) => {
        if (generation.current !== gen) return
        setEntries((prev) => [...prev, ...(p.entries ?? [])])
        setCursor(p.next_cursor)
        setHasMore(p.has_more)
      })
      .catch((e) => setError(e.message))
      .finally(() => { if (generation.current === gen) setLoadingMore(false) })
  }, [cursor, filters])

  const pickDay = useCallback((day: string) => {
    const start = parseDayKey(day)
    const end = new Date(start)
    end.setDate(end.getDate() + 1)
    const local = (d: Date) =>
      `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}T${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`
    setSince(local(start))
    setUntil(local(end))
    setRange('custom')
  }, [])

  const clearFilters = () => {
    setRange('7d'); setSince(''); setUntil('')
    setCategory(''); setAction(''); setActor(''); setQuery(''); setDebouncedQuery('')
    setOnlySilencing(false); setOnlySecurity(false)
  }

  const narrowed = Boolean(category || action || actor.trim() || debouncedQuery || onlySilencing || onlySecurity)
  const visibleActions = category ? catalog.filter((a) => a.category === category) : catalog

  const failedSignins = entries.filter((e) => e.action === 'auth.login.failed').length
  const silencing = entries.filter((e) => e.silences).length

  if (!isAdmin) {
    return (
      <div className="stack">
        <h1>Audit log</h1>
        <Banner tone="warn">
          The audit trail is restricted to administrators. It names who signed in, who
          changed device configuration, and who stopped the product reporting — which is
          both a record of accountability and, read the other way, a map of this estate's
          blind spots.
        </Banner>
      </div>
    )
  }

  return (
    <div className="stack">
      <div>
        <h1>Audit log</h1>
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
          Every privileged action, append-only. An NMS holds credentials for every device
          on the network and can be told to stop reporting faults, so both of those leave
          a record naming who did it.
        </div>
      </div>

      <div className="grid grid-3">
        <Stat
          label="Entries in view" value={entries.length + (hasMore ? '+' : '')}
          sub={narrowed ? 'Matching the current filters' : 'Newest first'}
          glyph="▤"
        />
        <Stat
          label="Reduced what is reported" value={silencing}
          sub={silencing === 0
            ? 'Nothing in view hid a fault'
            : 'Windows opened, rules or devices removed'}
          tone={silencing > 0 ? 'warning' : 'neutral'}
          glyph="⊘"
        />
        <Stat
          label="Failed sign-ins" value={failedSignins}
          sub={failedSignins === 0 ? 'None in view' : 'Each records the address it came from'}
          tone={failedSignins > 0 ? 'serious' : 'neutral'}
          glyph="✕"
        />
      </div>

      <Card title="Activity" note={`Entries per day. Click a day to show it.`}>
        <ActivityBars buckets={buckets} days={activityDays} onPickDay={pickDay} />
      </Card>

      <Card
        title="Filters"
        actions={
          <div className="row" style={{ gap: 8 }}>
            {narrowed && (
              <button className="btn btn-sm" onClick={clearFilters}>Clear</button>
            )}
            <a
              className="btn btn-sm"
              href={api.auditExportUrl({ ...filters, limit: 5000 })}
              // The export carries the filters, so what arrives in the spreadsheet is
              // what was on screen. download is advisory; the server sets the filename.
              download
            >
              Export CSV
            </a>
          </div>
        }
      >
        <div className="audit-filters">
          <div className="seg">
            {RANGES.map((r) => (
              <button
                key={r.key}
                className={range === r.key ? 'active' : ''}
                onClick={() => setRange(r.key)}
              >
                {r.label}
              </button>
            ))}
          </div>

          {range === 'custom' && (
            <div className="row row-wrap" style={{ gap: 10 }}>
              <label className="audit-inline-field">
                <span>From</span>
                <input type="datetime-local" value={since} onChange={(e) => setSince(e.target.value)} />
              </label>
              <label className="audit-inline-field">
                <span>To</span>
                <input type="datetime-local" value={until} onChange={(e) => setUntil(e.target.value)} />
              </label>
            </div>
          )}

          <div className="audit-filter-grid">
            <label className="audit-inline-field">
              <span>Area</span>
              <select
                value={category}
                onChange={(e) => { setCategory(e.target.value); setAction('') }}
              >
                <option value="">All areas</option>
                {categories.map((c) => (
                  <option key={c} value={c}>{titleCase(c)}</option>
                ))}
              </select>
            </label>

            <label className="audit-inline-field">
              <span>Action</span>
              <select value={action} onChange={(e) => setAction(e.target.value)}>
                <option value="">Any action</option>
                {visibleActions.map((a) => (
                  <option key={a.code} value={a.code}>{a.label}</option>
                ))}
              </select>
            </label>

            <label className="audit-inline-field">
              <span>Who</span>
              <input
                type="text" placeholder="name or address"
                value={actor} onChange={(e) => setActor(e.target.value)}
              />
            </label>

            <label className="audit-inline-field">
              <span>Contains</span>
              <input
                type="search" placeholder="hostname, window name, CIDR…"
                value={query} onChange={(e) => setQuery(e.target.value)}
              />
            </label>
          </div>

          <div className="chip-row" style={{ marginBottom: 0 }}>
            <span className="chip-label">Show only</span>
            <button
              className={`chip${onlySilencing ? ' chip-on' : ''}`}
              onClick={() => setOnlySilencing((v) => !v)}
              aria-pressed={onlySilencing}
            >
              actions that hid a fault
            </button>
            <button
              className={`chip${onlySecurity ? ' chip-on' : ''}`}
              onClick={() => setOnlySecurity((v) => !v)}
              aria-pressed={onlySecurity}
            >
              sign-ins and credentials
            </button>
          </div>
        </div>
      </Card>

      {error && <Banner tone="error">{error}</Banner>}

      <Card bodyless>
        {loading && entries.length === 0 ? (
          <div style={{ padding: 16 }}><Spinner /></div>
        ) : entries.length === 0 ? (
          <Empty title={narrowed ? 'Nothing matches these filters' : 'Nothing recorded in this period'}>
            {narrowed
              ? 'No entry in this period matches. Widen the period or clear a filter before concluding it did not happen — the trail only holds what this installation recorded.'
              : 'No privileged action was recorded in this period. Sign-ins, device changes, rule edits and maintenance windows all appear here.'}
          </Empty>
        ) : (
          <>
            <div className="table-scroll">
              <table className="audit-table">
                <thead>
                  <tr>
                    <th className="num">When</th>
                    <th>Who</th>
                    <th>What</th>
                    <th>Object</th>
                    <th>From</th>
                    <th aria-label="Detail" />
                  </tr>
                </thead>
                <tbody>
                  {entries.map((e) => {
                    const open = expanded === e.id
                    return (
                      <Fragment key={e.id}>
                        <tr
                          className={`clickable${e.silences ? ' audit-silencing' : ''}`}
                          onClick={() => setExpanded(open ? null : e.id)}
                        >
                          {/* Absolute time, not "3h ago". Whoever is reading this is
                              reconciling it against something else -- a change ticket,
                              another system's log -- and a relative time cannot be
                              compared with anything. */}
                          <td className="num" style={{ whiteSpace: 'nowrap', color: 'var(--text-secondary)' }}>
                            <div>{formatDateTime(e.at)}</div>
                            <div style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>{formatRelative(e.at)}</div>
                          </td>
                          <td style={{ maxWidth: 200, overflow: 'hidden', textOverflow: 'ellipsis' }}>
                            {e.actor || <em style={{ color: 'var(--text-tertiary)' }}>system</em>}
                          </td>
                          <td>
                            <div className="row" style={{ gap: 7 }}>
                              <span>{e.label}</span>
                              {e.silences && <span className="badge badge-warning" title="This action reduced what the product reports">⊘ hid a fault</span>}
                              {e.security && <span className="badge badge-info" title="Concerns who may get in, or the secrets that let the product in">access</span>}
                              {!e.known && <span className="badge badge-neutral" title="Recorded by a different version of the product">unrecognised</span>}
                            </div>
                          </td>
                          <td style={{ color: 'var(--text-secondary)', fontSize: 12.5 }}>
                            {e.object_kind
                              ? <>{titleCase(e.object_kind)} <span className="mono">{e.object_id}</span></>
                              : <span style={{ color: 'var(--text-tertiary)' }}>—</span>}
                          </td>
                          <td className="mono" style={{ color: 'var(--text-tertiary)', fontSize: 12 }}>
                            {e.source_ip || '—'}
                          </td>
                          <td style={{ textAlign: 'right', color: 'var(--text-tertiary)', width: 28 }}>
                            <span aria-hidden="true">{open ? '▾' : '▸'}</span>
                          </td>
                        </tr>
                        {open && (
                          <tr className="audit-detail-row">
                            <td colSpan={6}><DetailTable entry={e} /></td>
                          </tr>
                        )}
                      </Fragment>
                    )
                  })}
                </tbody>
              </table>
            </div>

            <div className="audit-foot">
              {hasMore ? (
                <button className="btn btn-sm" onClick={loadMore} disabled={loadingMore}>
                  {loadingMore ? 'Loading…' : 'Load older entries'}
                </button>
              ) : (
                <span style={{ color: 'var(--text-tertiary)', fontSize: 12.5 }}>
                  End of the trail for this period.
                </span>
              )}
            </div>
          </>
        )}
      </Card>
    </div>
  )
}
