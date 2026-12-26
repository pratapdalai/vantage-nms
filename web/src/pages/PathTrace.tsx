import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type PathHop, type PathResult } from '../lib/api'
import { Banner, Card, Field } from '../components/Primitives'
import { DeviceStatusBadge } from '../components/Status'
import { formatDuration, titleCase } from '../lib/format'

/* Path trace walks the routing tables Vantage already collected, rather than
 * running traceroute.
 *
 * That difference matters: this answers "where would this traffic go" without
 * sending a packet, so it works for a flow nobody is generating, for a destination
 * behind a firewall that drops probes, and — crucially — after an outage, against
 * the state as it was collected. It also says how old each route is, because a
 * confident answer from a stale table is worse than an honest one. */

const KIND_LABEL: Record<PathHop['kind'], { label: string; tone: string; glyph: string }> = {
  forward: { label: 'Forwards', tone: 'var(--text-secondary)', glyph: '→' },
  delivered: { label: 'Destination attached here', tone: 'var(--good)', glyph: '✓' },
  no_route: { label: 'No matching route', tone: 'var(--critical)', glyph: '✕' },
  unknown_next_hop: { label: 'Next hop is not in inventory', tone: 'var(--warning)', glyph: '?' },
  loop: { label: 'Routing loop', tone: 'var(--critical)', glyph: '↻' },
}

export function PathTracePage() {
  const [src, setSrc] = useState('')
  const [dst, setDst] = useState('')
  const [result, setResult] = useState<PathResult | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const run = async () => {
    setBusy(true)
    setError('')
    setResult(null)
    try {
      setResult(await api.pathTrace(src.trim(), dst.trim()))
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const hops = result?.hops ?? []

  return (
    <div className="stack">
      <div>
        <h1>Path trace</h1>
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
          Computed from collected routing tables, not from live probes. No packet is
          sent, so it answers for traffic that does not exist yet and for destinations
          that drop traceroute.
        </div>
      </div>

      <Card>
        <div className="row row-wrap" style={{ gap: 14, alignItems: 'flex-end' }}>
          <div style={{ minWidth: 200 }}>
            <Field label="Source address">
              <input
                value={src} onChange={(e) => setSrc(e.target.value)}
                placeholder="10.10.20.55"
                style={{ fontFamily: 'var(--mono)' }}
                onKeyDown={(e) => { if (e.key === 'Enter' && src && dst) run() }}
              />
            </Field>
          </div>
          <div style={{ minWidth: 200 }}>
            <Field label="Destination address">
              <input
                value={dst} onChange={(e) => setDst(e.target.value)}
                placeholder="172.16.4.10"
                style={{ fontFamily: 'var(--mono)' }}
                onKeyDown={(e) => { if (e.key === 'Enter' && src && dst) run() }}
              />
            </Field>
          </div>
          <button className="btn btn-primary" onClick={run} disabled={busy || !src || !dst}>
            {busy ? 'Tracing…' : 'Trace path'}
          </button>
        </div>
      </Card>

      {error && <Banner tone="error">{error}</Banner>}

      {result && (
        <>
          {result.complete ? (
            <Banner tone="good">
              Path resolved in {hops.length} hop{hops.length === 1 ? '' : 's'}. {result.outcome}
            </Banner>
          ) : (
            <Banner tone="warn">
              Path is incomplete. {result.outcome}
              {result.broken_at_hop != null && <> It stops at hop {result.broken_at_hop}.</>}
            </Banner>
          )}

          {result.oldest_route_seconds > 3600 && (
            <Banner tone="warn">
              The oldest route on this path was collected{' '}
              {formatDuration(result.oldest_route_seconds)} ago. The answer reflects the
              network as it was then, not necessarily as it is now.
            </Banner>
          )}

          <Card
            title={`${result.source} → ${result.destination}`}
            note={`VRF ${result.vrf || 'default'} · computed ${new Date(result.computed_at).toLocaleTimeString()}`}
          >
            <div className="stack-sm">
              {hops.map((h, i) => (
                <div key={`${h.index}-${h.device_id}`}>
                  <HopCard hop={h} broken={result.broken_at_hop === h.index} />
                  {i < hops.length - 1 && <div className="hop-arrow">↓</div>}
                </div>
              ))}
              {hops.length === 0 && (
                <div style={{ color: 'var(--text-secondary)', fontSize: 13 }}>
                  No hops were produced. The source address does not resolve to any
                  device or subnet Vantage knows about.
                </div>
              )}
            </div>
          </Card>
        </>
      )}
    </div>
  )
}

function HopCard({ hop, broken }: { hop: PathHop; broken: boolean }) {
  const k = KIND_LABEL[hop.kind] ?? KIND_LABEL.forward
  return (
    <div className={`path-hop${broken ? ' broken' : ''}`}>
      <div className="path-index">{hop.index}</div>
      <div style={{ flex: 1, minWidth: 0 }}>
        <div className="row row-wrap" style={{ gap: 9 }}>
          <Link to={`/devices/${hop.device_id}`} style={{ fontWeight: 600 }}>{hop.hostname}</Link>
          <span className="mono" style={{ color: 'var(--text-tertiary)' }}>{hop.mgmt_ip}</span>
          <DeviceStatusBadge status={hop.status as never} />
          <span className="tag">{titleCase(hop.role)}</span>
          <div className="spacer" />
          <span style={{ color: k.tone, fontSize: 12.5, fontWeight: 600 }}>
            <span aria-hidden="true">{k.glyph}</span> {k.label}
          </span>
        </div>

        <div
          className="row row-wrap"
          style={{ gap: 16, marginTop: 7, fontSize: 12.5, color: 'var(--text-secondary)' }}
        >
          {hop.in_interface && <span>in <span className="mono">{hop.in_interface}</span></span>}
          {hop.out_interface && (
            <span>
              out <span className="mono">{hop.out_interface}</span>
              {hop.out_interface_status && hop.out_interface_status !== 'up' && (
                <strong style={{ color: 'var(--critical)' }}> ({hop.out_interface_status})</strong>
              )}
            </span>
          )}
          {hop.matched_prefix && <span>via <span className="mono">{hop.matched_prefix}</span></span>}
          {hop.next_hop && <span>next hop <span className="mono">{hop.next_hop}</span></span>}
          {hop.protocol && <span className="tag">{hop.protocol}</span>}
          {hop.route_age_seconds != null && hop.route_age_seconds > 0 && (
            <span style={{ color: hop.route_age_seconds > 3600 ? 'var(--warning)' : undefined }}>
              route {formatDuration(hop.route_age_seconds)} old
            </span>
          )}
        </div>

        {hop.note && (
          <div style={{ fontSize: 12.5, marginTop: 6, color: broken ? 'var(--critical)' : 'var(--text-tertiary)' }}>
            {hop.note}
          </div>
        )}
      </div>
    </div>
  )
}
