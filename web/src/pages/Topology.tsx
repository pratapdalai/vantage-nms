import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, type TopoEdge, type TopoNode, type Topology } from '../lib/api'
import { Banner, Card, Empty, Spinner } from '../components/Primitives'
import { DeviceStatusBadge } from '../components/Status'
import { titleCase } from '../lib/format'

/* Topology is drawn as a dependency hierarchy, not a force-directed cloud.
 *
 * A force layout looks impressive and tells an operator nothing: the thing they need
 * to know at 03:00 is what sits above a device on the path back to the collector,
 * because that is what decides whether an outage is one fault or four hundred
 * symptoms. So the y-axis is dependency depth and nothing else. */

const NODE_W = 132
const NODE_H = 42
const X_GAP = 26
const Y_GAP = 96

interface Placed extends TopoNode {
  x: number
  y: number
}

function layout(nodes: TopoNode[]): { placed: Placed[]; width: number; height: number } {
  const byDepth = new Map<number, TopoNode[]>()
  for (const n of nodes) {
    const list = byDepth.get(n.depth) ?? []
    list.push(n)
    byDepth.set(n.depth, list)
  }
  const depths = Array.from(byDepth.keys()).sort((a, b) => a - b)

  // Within a level, order by parent so edges stay short and do not cross more than
  // the graph itself forces them to. Secondary sort is hostname, so the picture is
  // stable between reloads — a topology that reshuffles on refresh cannot be learned.
  let width = 0
  const placed: Placed[] = []
  depths.forEach((depth, row) => {
    const level = (byDepth.get(depth) ?? []).slice().sort((a, b) => {
      const pa = a.parent_id ?? -1
      const pb = b.parent_id ?? -1
      if (pa !== pb) return pa - pb
      return a.hostname.localeCompare(b.hostname)
    })
    const rowWidth = level.length * NODE_W + (level.length - 1) * X_GAP
    width = Math.max(width, rowWidth)
    level.forEach((n, i) => {
      placed.push({ ...n, x: i * (NODE_W + X_GAP), y: row * Y_GAP })
    })
  })

  // Centre each row against the widest one.
  const rows = new Map<number, Placed[]>()
  for (const p of placed) {
    const list = rows.get(p.y) ?? []
    list.push(p)
    rows.set(p.y, list)
  }
  for (const list of rows.values()) {
    const rowWidth = list.length * NODE_W + (list.length - 1) * X_GAP
    const shift = (width - rowWidth) / 2
    for (const p of list) p.x += shift
  }

  return { placed, width, height: depths.length * Y_GAP }
}

function statusStroke(status: string): string {
  switch (status) {
    case 'up': return 'var(--good)'
    case 'down': return 'var(--critical)'
    case 'degraded': return 'var(--serious)'
    case 'unreachable': return 'var(--warning)'
    case 'maintenance': return 'var(--accent)'
    default: return 'var(--unknown)'
  }
}

export function TopologyPage() {
  const [topo, setTopo] = useState<Topology | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [selected, setSelected] = useState<number | null>(null)
  const [view, setView] = useState({ x: 0, y: 0, k: 1 })
  const drag = useRef<{ x: number; y: number; vx: number; vy: number } | null>(null)

  const load = () => {
    api.topology()
      .then((t) => { setTopo(t); setError('') })
      .catch((e) => setError(e.message))
  }

  useEffect(load, [])

  const { placed, width, height } = useMemo(
    () => layout(topo?.nodes ?? []),
    [topo],
  )
  const pos = useMemo(() => {
    const m = new Map<number, Placed>()
    for (const p of placed) m.set(p.id, p)
    return m
  }, [placed])

  const rebuild = async () => {
    setBusy(true)
    setNotice('')
    try {
      const r = await api.rebuildTopology()
      setNotice(`Rebuilt: ${r.links_resolved} links resolved, ${r.dependencies_computed} dependencies computed.`)
      load()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  const pin = async (id: number) => {
    setBusy(true)
    try {
      const existing = topo?.explicit_roots ?? []
      const next = existing.includes(id) ? existing.filter((x) => x !== id) : [...existing, id]
      const r = await api.setRoots(next)
      setNotice(`Roots set. ${r.dependencies_computed} dependencies recomputed from the new anchor.`)
      load()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
    }
  }

  if (error && !topo) return <Banner tone="error">{error}</Banner>
  if (!topo) return <Spinner />

  const sel = selected != null ? topo.nodes.find((n) => n.id === selected) ?? null : null
  const selEdges: TopoEdge[] = sel
    ? topo.edges.filter((e) => e.source === sel.id || e.target === sel.id)
    : []

  const onWheel = (e: React.WheelEvent) => {
    e.preventDefault()
    setView((v) => ({ ...v, k: Math.min(2.4, Math.max(0.35, v.k * (e.deltaY < 0 ? 1.12 : 0.89))) }))
  }
  const onDown = (e: React.PointerEvent) => {
    drag.current = { x: e.clientX, y: e.clientY, vx: view.x, vy: view.y }
    ;(e.target as Element).setPointerCapture?.(e.pointerId)
  }
  const onMove = (e: React.PointerEvent) => {
    const d = drag.current
    if (!d) return
    setView((v) => ({ ...v, x: d.vx + (e.clientX - d.x), y: d.vy + (e.clientY - d.y) }))
  }
  const onUp = () => { drag.current = null }

  return (
    <div className="stack">
      <div className="row row-wrap">
        <div>
          <h1>Topology</h1>
          <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
            {topo.nodes.length} devices, {topo.edges.length} links. Vertical position is dependency
            depth from the topology root, which is exactly what suppression reasons about.
          </div>
        </div>
        <div className="spacer" />
        <button className="btn" onClick={() => setView({ x: 0, y: 0, k: 1 })}>Reset view</button>
        <button className="btn btn-primary" onClick={rebuild} disabled={busy}>
          {busy ? 'Rebuilding…' : 'Rebuild topology'}
        </button>
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}

      <Card bodyless>
        {topo.nodes.length === 0 ? (
          <Empty
            title="No topology yet"
            action={<Link className="btn btn-primary" to="/discovery">Run discovery</Link>}
          >
            Topology is built from LLDP and CDP neighbour tables collected during
            discovery. Discover some devices and it will draw itself.
          </Empty>
        ) : (
          <div className="topo-frame">
            <svg
              className="topo-canvas"
              onWheel={onWheel}
              onPointerDown={onDown}
              onPointerMove={onMove}
              onPointerUp={onUp}
              onPointerCancel={onUp}
            >
              <g transform={`translate(${view.x + 40} ${view.y + 30}) scale(${view.k})`}>
                {topo.edges.map((e) => {
                  const a = pos.get(e.source)
                  const b = pos.get(e.target)
                  if (!a || !b) return null
                  const cls = [
                    'topo-link',
                    e.degraded ? 'degraded' : '',
                    e.confidence < 0.9 ? 'low-confidence' : '',
                  ].filter(Boolean).join(' ')
                  return (
                    <line
                      key={e.id}
                      className={cls}
                      x1={a.x + NODE_W / 2} y1={a.y + NODE_H / 2}
                      x2={b.x + NODE_W / 2} y2={b.y + NODE_H / 2}
                    >
                      <title>
                        {`${e.source_if ?? '?'} ↔ ${e.target_if ?? '?'} · ${e.layer} · found by ${e.discovered_by}`
                          + ` · confidence ${(e.confidence * 100).toFixed(0)}%`
                          + (e.degraded ? ' · an end of this link is down' : '')}
                      </title>
                    </line>
                  )
                })}

                {placed.map((n) => (
                  <g
                    key={n.id}
                    className={`topo-node${selected === n.id ? ' selected' : ''}`}
                    transform={`translate(${n.x} ${n.y})`}
                    onClick={(ev) => { ev.stopPropagation(); setSelected(n.id === selected ? null : n.id) }}
                  >
                    <rect
                      className="topo-node-box"
                      width={NODE_W} height={NODE_H} rx={6}
                      style={{ stroke: statusStroke(n.status) }}
                    />
                    {/* The left bar restates status as position+thickness, not hue alone. */}
                    <rect x={0} y={0} width={4} height={NODE_H} rx={2} fill={statusStroke(n.status)} />
                    <text className="topo-label" x={11} y={17}>
                      {n.hostname.length > 17 ? `${n.hostname.slice(0, 16)}…` : n.hostname}
                    </text>
                    <text className="topo-sublabel" x={11} y={31}>
                      {titleCase(n.role)}
                      {n.downstream_count > 0 ? ` · ${n.downstream_count} behind` : ''}
                    </text>
                    {n.open_alerts > 0 && (
                      <>
                        <circle cx={NODE_W - 13} cy={13} r={8} fill="var(--critical)" />
                        <text x={NODE_W - 13} y={16.5} textAnchor="middle" fontSize={10} fontWeight={700} fill="#fff">
                          {n.open_alerts > 9 ? '9+' : n.open_alerts}
                        </text>
                      </>
                    )}
                    <title>{`${n.hostname} (${n.mgmt_ip}) — ${n.status}, depth ${n.depth}`}</title>
                  </g>
                ))}
                <rect width={Math.max(width, 1)} height={Math.max(height, 1)} fill="none" />
              </g>
            </svg>

            {topo?.truncated && (
              /* Say that the picture is partial. An operator reading a map that simply
                 stops has no way to know whether the network ends there. */
              <div className="topo-truncated">
                Showing {topo.nodes.length} of {topo.device_total} devices — this map is
                capped at {topo.node_limit}. Dependency analysis and alert suppression
                still cover every device; only the drawing is limited.
              </div>
            )}

            <div className="topo-legend">
              <div><span style={{ color: 'var(--good)' }}>●</span> up &nbsp; <span style={{ color: 'var(--critical)' }}>✕</span> down &nbsp; <span style={{ color: 'var(--warning)' }}>⇡</span> unreachable</div>
              <div>Dashed red link = one end is down · faint dashed = inferred, not bidirectional</div>
              <div>Scroll to zoom, drag to pan, click a device to inspect</div>
            </div>

            {sel && (
              <div className="topo-inspector">
                <h3>{sel.hostname}</h3>
                <div style={{ color: 'var(--text-tertiary)', fontSize: 11.5, marginBottom: 9 }} className="mono">
                  {sel.mgmt_ip}
                </div>
                <div style={{ marginBottom: 10 }}><DeviceStatusBadge status={sel.status} /></div>
                <dl className="kv" style={{ fontSize: 12 }}>
                  <dt>Role</dt><dd>{titleCase(sel.role)}</dd>
                  <dt>Platform</dt><dd>{titleCase(sel.platform)}</dd>
                  <dt>Depth</dt><dd>{sel.depth}{sel.is_root ? ' (root)' : ''}</dd>
                  <dt>Blast radius</dt><dd>{sel.downstream_count}</dd>
                  <dt>Links</dt><dd>{selEdges.length}</dd>
                  <dt>Open alerts</dt><dd>{sel.open_alerts}</dd>
                </dl>
                <div className="row" style={{ gap: 6, marginTop: 11 }}>
                  <Link className="btn btn-sm" to={`/devices/${sel.id}`}>Open</Link>
                  <button className="btn btn-sm" onClick={() => pin(sel.id)} disabled={busy}>
                    {(topo.explicit_roots ?? []).includes(sel.id) ? 'Unpin root' : 'Pin as root'}
                  </button>
                </div>
                <div style={{ fontSize: 11, color: 'var(--text-tertiary)', marginTop: 8, lineHeight: 1.45 }}>
                  Pinning a root tells the dependency tree where the network is observed
                  from. Get it wrong and suppression blames the wrong device.
                </div>
              </div>
            )}
          </div>
        )}
      </Card>
    </div>
  )
}
