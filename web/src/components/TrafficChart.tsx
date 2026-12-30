import { useCallback, useMemo, useRef, useState } from 'react'
import type { FlowBreakdown } from '../lib/api'
import { formatBps, formatTime } from '../lib/format'
import { niceTicks, shortNumber } from './Chart'

/* Who used the link, over time.
 *
 * Stacked columns, because the question is both how much there was and who it was, and
 * the parts add up to the whole. Everything that has no colour of its own is the grey on
 * top, so the height of a column is always all of the traffic. */

export interface TrafficPart {
  key: string
  label: string
  colorVar: string
  values: number[]
}

const PAD = { top: 10, right: 10, bottom: 22, left: 48 }

export function TrafficChart({ data, parts, height = 230 }: {
  data: FlowBreakdown
  parts: TrafficPart[]
  height?: number
}) {
  const [width, setWidth] = useState(900)
  const [hover, setHover] = useState<number | null>(null)
  const [showTable, setShowTable] = useState(false)
  const observer = useRef<ResizeObserver | null>(null)
  const attach = useCallback((el: HTMLDivElement | null) => {
    observer.current?.disconnect()
    if (!el) return
    const measure = () => setWidth(Math.max(el.clientWidth, 240))
    measure()
    observer.current = new ResizeObserver(measure)
    observer.current.observe(el)
  }, [])

  const totals = data.total.series ?? []
  const n = data.times.length
  const geom = useMemo(() => {
    const top = Math.max(...totals, 1) * 1.06
    const innerW = width - PAD.left - PAD.right
    const innerH = height - PAD.top - PAD.bottom
    return {
      step: innerW / Math.max(n, 1),
      y: (v: number) => PAD.top + innerH - (v / top) * innerH,
      ticks: niceTicks(0, top, 4),
    }
  }, [totals, n, width, height])

  const long = data.step_sec * n > 26 * 3600
  const label = (iso: string) => long
    ? new Date(iso).toLocaleDateString([], { month: 'short', day: 'numeric' })
    : formatTime(iso)
  const labels = width > 600 ? 6 : 3
  const gap = geom.step >= 5 ? 1.5 : geom.step >= 3 ? 1 : 0

  const move = (e: React.MouseEvent<SVGSVGElement>) => {
    const box = e.currentTarget.getBoundingClientRect()
    const i = Math.floor((e.clientX - box.left - PAD.left) / geom.step)
    setHover(i >= 0 && i < n ? i : null)
  }
  const x = (i: number) => PAD.left + i * geom.step

  return (
    <div>
      <div className="chart-wrap" ref={attach}>
        <svg
          className="chart-svg" width={width} height={height} viewBox={`0 0 ${width} ${height}`}
          role="img" onMouseMove={move} onMouseLeave={() => setHover(null)}
          aria-label={`Traffic over time, ${formatBps(data.total.bps)} on average, ${formatBps(Math.max(...totals, 0))} at most. The table below has the figures.`}
        >
          <g className="chart-grid">
            {geom.ticks.map((v) => <line key={v} x1={PAD.left} x2={width - PAD.right} y1={geom.y(v)} y2={geom.y(v)} />)}
          </g>
          {hover !== null && (
            <rect x={x(hover)} width={geom.step} y={PAD.top} height={height - PAD.top - PAD.bottom}
              fill="var(--text-primary)" opacity={0.08} />
          )}
          {data.times.map((t, i) => {
            let sum = 0
            return (
              <g key={t}>
                {parts.map((p) => {
                  const v = p.values[i]
                  if (!v) return null
                  const bottom = geom.y(sum)
                  sum += v
                  const tall = bottom - geom.y(sum)
                  // A line of surface between two parts, unless a part is hardly more than that.
                  const line = tall > 4 ? 1 : 0
                  return (
                    <rect key={p.key} x={x(i) + gap / 2} width={Math.max(geom.step - gap, 0.5)}
                      y={geom.y(sum) + line} height={Math.max(tall - line, 0.3)} fill={`var(${p.colorVar})`} />
                  )
                })}
              </g>
            )
          })}
          <g className="chart-axis">
            {geom.ticks.map((v) => (
              <text key={v} x={PAD.left - 7} y={geom.y(v) + 3.5} textAnchor="end">{shortNumber(v)}</text>
            ))}
            {Array.from({ length: Math.min(labels, n) }, (_, k) => {
              const i = Math.round((k * (n - 1)) / Math.max(Math.min(labels, n) - 1, 1))
              return (
                <text key={k} y={height - 6} x={x(i) + (k === 0 ? 0 : k === labels - 1 ? geom.step : geom.step / 2)}
                  textAnchor={k === 0 ? 'start' : k === labels - 1 ? 'end' : 'middle'}>
                  {label(data.times[i])}
                </text>
              )
            })}
            <line x1={PAD.left} x2={width - PAD.right} y1={geom.y(0)} y2={geom.y(0)} />
          </g>
        </svg>
        {hover !== null && (
          <div className="tooltip" style={x(hover) > width / 2
            ? { right: width - x(hover) + 10, top: 4 }
            : { left: x(hover) + geom.step + 10, top: 4 }}>
            <div className="tooltip-time">
              {new Date(data.times[hover]).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}
            </div>
            {/* From the top down, as they are drawn. */}
            {[...parts].reverse().map((p) => (
              <div className="tooltip-row" key={p.key}>
                <span className="traffic-swatch" style={{ background: `var(${p.colorVar})` }} />
                <span>{p.label}</span>
                <span className="tooltip-value" style={{ paddingLeft: 14 }}>{formatBps(p.values[hover])}</span>
              </div>
            ))}
            {parts.length > 1 && (
              <div className="tooltip-row">
                <span style={{ width: 10 }} />
                <span>Together</span>
                <span className="tooltip-value">{formatBps(totals[hover] ?? 0)}</span>
              </div>
            )}
          </div>
        )}
      </div>

      <div className="row row-wrap" style={{ marginTop: 8 }}>
        {parts.length > 1 && (
          <div className="legend">
            {parts.map((p) => (
              <span className="legend-item" key={p.key}>
                <span className="traffic-swatch" style={{ background: `var(${p.colorVar})` }} />
                {p.label}
              </span>
            ))}
          </div>
        )}
        <div className="spacer" />
        <span className="text-secondary" style={{ fontSize: 11.5 }}>
          Bits a second, averaged over {data.step_sec < 3600 ? `${data.step_sec / 60} min` : `${data.step_sec / 3600} h`}
        </span>
        <button className="table-view-toggle" onClick={() => setShowTable((v) => !v)}>
          {showTable ? 'Hide table' : 'View as table'}
        </button>
      </div>

      {showTable && (
        <div className="table-scroll" style={{ marginTop: 10, maxHeight: 260, overflowY: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>From</th>
                {parts.map((p) => <th key={p.key} className="num">{p.label}</th>)}
                {parts.length > 1 && <th className="num">Together</th>}
              </tr>
            </thead>
            <tbody>
              {data.times.map((t, i) => (
                <tr key={t}>
                  <td className="mono">{new Date(t).toLocaleString()}</td>
                  {parts.map((p) => <td key={p.key} className="num">{formatBps(p.values[i])}</td>)}
                  {parts.length > 1 && <td className="num">{formatBps(totals[i] ?? 0)}</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
