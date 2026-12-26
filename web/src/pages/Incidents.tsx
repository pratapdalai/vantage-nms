import { useCallback, useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, COLLECTOR_SCOPE_TITLE, type Incident } from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import { SeverityBadge } from '../components/Status'
import { formatDuration, formatRelative } from '../lib/format'

type Tab = 'open' | 'resolved' | 'all'

const TABS: { key: Tab; label: string; hint: string }[] = [
  { key: 'open', label: 'Open', hint: 'Faults the product is currently explaining as one event rather than many.' },
  { key: 'resolved', label: 'Resolved', hint: 'Closed incidents, with how long each ran and what it absorbed.' },
  { key: 'all', label: 'All', hint: 'Every incident on record, newest first.' },
]

function lasted(inc: Incident): string {
  const end = inc.resolved_at ? new Date(inc.resolved_at) : new Date()
  const secs = Math.max(0, (end.getTime() - new Date(inc.starts_at).getTime()) / 1000)
  return formatDuration(secs)
}

// An incident is a claim that several alerts are one event. This page is where that
// claim is put on the record: what was concluded, what it rests on, and exactly which
// alerts it absorbed. Every row leads to the evidence, because correlation an operator
// cannot check is correlation an operator will not trust — and an NMS whose grouping is
// not trusted gets its grouping turned off, which is how products in this market end up
// paging per device again.
export function IncidentsPage() {
  const nav = useNavigate()
  const [tab, setTab] = useState<Tab>('open')
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = useCallback(() => {
    api.incidents(tab)
      .then((r) => { setIncidents(r.incidents ?? []); setError('') })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false))
  }, [tab])

  useEffect(() => {
    setLoading(true)
    load()
    const t = setInterval(load, 15_000)
    return () => clearInterval(t)
  }, [load])

  const active = TABS.find((t) => t.key === tab)!
  const open = incidents.filter((i) => !i.resolved_at)
  const absorbed = incidents.reduce((n, i) => n + i.suppressed_count, 0)

  return (
    <div className="stack">
      <div>
        <h1>Incidents</h1>
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>{active.hint}</div>
      </div>

      <div className="grid grid-3">
        <Stat
          label="Open incidents" value={open.length}
          sub={open.length === 0 ? 'Nothing is being explained away' : 'Each stands for several alerts'}
          tone={open.length > 0 ? 'critical' : 'good'}
          glyph={open.length > 0 ? '✕' : '●'}
        />
        <Stat
          label="Alerts absorbed" value={absorbed}
          sub="Withheld from notification, not discarded" glyph="⇣"
        />
        <Stat
          label="Pages avoided"
          value={incidents.length > 0 ? `${Math.max(0, absorbed - incidents.length)}` : '0'}
          sub={incidents.length > 0 ? `${absorbed} conditions became ${incidents.length}` : 'No incidents on record'}
          glyph="↓"
          tone={absorbed > incidents.length ? 'good' : 'neutral'}
        />
      </div>

      <div className="seg">
        {TABS.map((t) => (
          <button key={t.key} className={tab === t.key ? 'active' : ''} onClick={() => setTab(t.key)}>
            {t.label}
          </button>
        ))}
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      <Card bodyless>
        {loading && incidents.length === 0 ? (
          <div style={{ padding: 16 }}><Spinner /></div>
        ) : incidents.length === 0 ? (
          <Empty title={tab === 'open' ? 'No open incidents' : 'Nothing here'}>
            {tab === 'open'
              ? 'An incident is raised when several alerts turn out to be one event and no single device explains it. None is open, which means every alert currently standing is being reported on its own merits.'
              : 'No incidents match this view.'}
          </Empty>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Incident</th>
                  <th>Attributed to</th>
                  <th className="num">Alerts absorbed</th>
                  <th className="num">Started</th>
                  <th className="num">Lasted</th>
                  <th>State</th>
                </tr>
              </thead>
              <tbody>
                {incidents.map((inc) => (
                  <tr key={inc.id} className="clickable" onClick={() => nav(`/incidents/${inc.id}`)}>
                    <td><SeverityBadge severity={inc.severity} /></td>
                    <td><strong>{inc.title}</strong></td>
                    {/* Naming the device, not its id. An operator reading "device 14"
                        has been handed the lookup this product exists to do. */}
                    <td style={{ color: 'var(--text-secondary)', fontSize: 12.5 }}>
                      {inc.root_cause_hostname
                        ? inc.root_cause_hostname
                        : inc.title === COLLECTOR_SCOPE_TITLE
                          ? 'no device — this collector'
                          : 'no single device'}
                    </td>
                    <td className="num">{inc.suppressed_count}</td>
                    <td className="num">{formatRelative(inc.starts_at)}</td>
                    <td className="num">{lasted(inc)}</td>
                    <td>
                      <span className={`badge badge-${inc.resolved_at ? 'good' : 'critical'}`}>
                        {inc.resolved_at ? 'resolved' : inc.state}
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
