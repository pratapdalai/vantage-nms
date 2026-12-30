import { useMemo, useRef, useState } from 'react'
import type { SeriesPoint } from '../lib/api'
import { formatMetric, formatTime, metricUnit } from '../lib/format'

/* Time-series chart.
 *
 * Deliberate choices, per the data-viz method:
 *  - 2px lines, recessive hairline grid, secondary-ink axis labels: the data is the
 *    only prominent mark on the surface.
 *  - One y-axis, always. Two measures of different scale get two charts.
 *  - A crosshair and tooltip ship by default — an SVG chart in a browser is
 *    interactive, so not wiring hover is leaving the chart half-built.
 *  - A table view is always reachable, so the numbers are never only a picture.
 *  - Series colours come from the validated categorical slots in fixed order. */

export interface Series {
  name: string
  points: SeriesPoint[]
  /** CSS custom property holding this series' colour, e.g. "--series-1". */
  colorVar: string
}

interface ChartProps {
  series: Series[]
  metric: string
  height?: number
  /** Forces the y-axis to 0..100, correct for any percentage metric. */
  percentScale?: boolean
  emptyMessage?: string
}

const PAD = { top: 10, right: 14, bottom: 22, left: 44 }

export function TimeSeriesChart({
  series,
  metric,
  height = 180,
  percentScale = false,
  emptyMessage = 'No data in this window yet.',
}: ChartProps) {
  const wrapRef = useRef<HTMLDivElement | null>(null)
  const [hover, setHover] = useState<{ x: number; idx: number } | null>(null)
  const [showTable, setShowTable] = useState(false)
  const [width, setWidth] = useState(640)

  const ro = useRef<ResizeObserver | null>(null)
  const attach = (el: HTMLDivElement | null) => {
    wrapRef.current = el
    if (!el) {
      ro.current?.disconnect()
      return
    }
    setWidth(el.clientWidth || 640)
    ro.current?.disconnect()
    ro.current = new ResizeObserver(() => setWidth(el.clientWidth || 640))
    ro.current.observe(el)
  }

  const withData = series.filter((s) => s.points.length > 0)

  const geom = useMemo(() => {
    if (withData.length === 0) return null

    const allTimes = withData.flatMap((s) => s.points.map((p) => new Date(p.t).getTime()))
    const tMin = Math.min(...allTimes)
    const tMax = Math.max(...allTimes)

    let vMax = Math.max(...withData.flatMap((s) => s.points.map((p) => p.max)))
    let vMin = Math.min(...withData.flatMap((s) => s.points.map((p) => p.min)))

    if (percentScale) {
      vMin = 0
      vMax = 100
    } else {
      // Bar-like metrics must start at zero or the shape lies about magnitude.
      vMin = Math.min(0, vMin)
      if (vMax === vMin) vMax = vMin + 1
      vMax += (vMax - vMin) * 0.08
    }

    const w = Math.max(width, 240)
    const innerW = w - PAD.left - PAD.right
    const innerH = height - PAD.top - PAD.bottom

    const xOf = (t: number) =>
      PAD.left + (tMax === tMin ? innerW / 2 : ((t - tMin) / (tMax - tMin)) * innerW)
    const yOf = (v: number) =>
      PAD.top + innerH - ((v - vMin) / (vMax - vMin)) * innerH

    const paths = withData.map((s) => ({
      ...s,
      d: s.points
        .map((p, i) => `${i === 0 ? 'M' : 'L'}${xOf(new Date(p.t).getTime()).toFixed(1)},${yOf(p.avg).toFixed(1)}`)
        .join(' '),
    }))

    const yTicks = niceTicks(vMin, vMax, 4)
    const xTickCount = innerW > 420 ? 5 : 3
    const xTicks: number[] = []
    for (let i = 0; i < xTickCount; i++) {
      xTicks.push(tMin + ((tMax - tMin) * i) / (xTickCount - 1))
    }

    return { w, innerW, innerH, xOf, yOf, paths, yTicks, xTicks, tMin, tMax, vMin, vMax }
  }, [withData, width, height, percentScale])

  if (!geom) {
    return <div className="chart-empty">{emptyMessage}</div>
  }

  const base = withData[0].points
  const unit = metricUnit(metric)

  function onMove(e: React.MouseEvent<SVGSVGElement>) {
    if (!geom) return
    const rect = e.currentTarget.getBoundingClientRect()
    const px = ((e.clientX - rect.left) / rect.width) * geom.w
    // Snap to the nearest sample rather than interpolating, so the tooltip always
    // reports a value that was actually measured.
    let best = 0
    let bestDist = Infinity
    base.forEach((p, i) => {
      const d = Math.abs(geom.xOf(new Date(p.t).getTime()) - px)
      if (d < bestDist) {
        bestDist = d
        best = i
      }
    })
    setHover({ x: geom.xOf(new Date(base[best].t).getTime()), idx: best })
  }

  const hoverPoint = hover ? base[hover.idx] : null
  const tooltipLeft = hover
    ? Math.min(Math.max((hover.x / geom.w) * 100, 6), 78)
    : 0

  return (
    <div>
      <div className="chart-wrap" ref={attach}>
        <svg
          className="chart-svg"
          viewBox={`0 0 ${geom.w} ${height}`}
          height={height}
          role="img"
          aria-label={`${metric} over time`}
          onMouseMove={onMove}
          onMouseLeave={() => setHover(null)}
        >
          <g className="chart-grid">
            {geom.yTicks.map((v) => (
              <line key={v} x1={PAD.left} x2={geom.w - PAD.right} y1={geom.yOf(v)} y2={geom.yOf(v)} />
            ))}
          </g>

          <g className="chart-axis">
            {geom.yTicks.map((v) => (
              <text key={v} x={PAD.left - 7} y={geom.yOf(v) + 3.5} textAnchor="end">
                {shortNumber(v)}{unit}
              </text>
            ))}
            {geom.xTicks.map((t, i) => (
              <text
                key={t}
                x={geom.xOf(t)}
                y={height - 6}
                textAnchor={i === 0 ? 'start' : i === geom.xTicks.length - 1 ? 'end' : 'middle'}
              >
                {formatTime(new Date(t).toISOString())}
              </text>
            ))}
            <line x1={PAD.left} x2={geom.w - PAD.right} y1={geom.yOf(geom.vMin)} y2={geom.yOf(geom.vMin)} />
          </g>

          {geom.paths.map((s) => (
            <path key={s.name} className="chart-line" d={s.d} stroke={`var(${s.colorVar})`} />
          ))}

          {hover && hoverPoint && (
            <g>
              <line
                className="chart-crosshair"
                x1={hover.x} x2={hover.x}
                y1={PAD.top} y2={height - PAD.bottom}
              />
              {withData.map((s) => {
                const p = s.points[hover.idx]
                if (!p) return null
                return (
                  <circle
                    key={s.name}
                    cx={geom.xOf(new Date(p.t).getTime())}
                    cy={geom.yOf(p.avg)}
                    r={4}
                    fill={`var(${s.colorVar})`}
                    stroke="var(--surface-1)"
                    strokeWidth={2}
                  />
                )
              })}
            </g>
          )}
        </svg>

        {hover && hoverPoint && (
          <div className="tooltip" style={{ left: `${tooltipLeft}%`, top: 4 }}>
            <div className="tooltip-time">{new Date(hoverPoint.t).toLocaleString()}</div>
            {withData.map((s) => {
              const p = s.points[hover.idx]
              if (!p) return null
              return (
                <div className="tooltip-row" key={s.name}>
                  <span className="tooltip-swatch" style={{ background: `var(${s.colorVar})` }} />
                  <span>{s.name}</span>
                  <span className="tooltip-value">{formatMetric(metric, p.avg)}</span>
                </div>
              )
            })}
          </div>
        )}
      </div>

      <div className="row" style={{ marginTop: 8 }}>
        {withData.length > 1 && (
          <div className="legend">
            {withData.map((s) => (
              <span className="legend-item" key={s.name}>
                <span className="legend-swatch" style={{ background: `var(${s.colorVar})` }} />
                {s.name}
              </span>
            ))}
          </div>
        )}
        <div className="spacer" />
        <button className="table-view-toggle" onClick={() => setShowTable((v) => !v)}>
          {showTable ? 'Hide table' : 'View as table'}
        </button>
      </div>

      {showTable && (
        <div className="table-scroll" style={{ marginTop: 10, maxHeight: 240, overflowY: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>Time</th>
                {withData.map((s) => <th key={s.name} className="num">{s.name}</th>)}
              </tr>
            </thead>
            <tbody>
              {base.map((p, i) => (
                <tr key={p.t}>
                  <td className="mono">{new Date(p.t).toLocaleString()}</td>
                  {withData.map((s) => (
                    <td key={s.name} className="num">
                      {s.points[i] ? formatMetric(metric, s.points[i].avg) : '—'}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/** Produces axis ticks at round numbers rather than at arbitrary data extremes. */
export function niceTicks(min: number, max: number, count: number): number[] {
  if (max <= min) return [min]
  const raw = (max - min) / count
  const mag = Math.pow(10, Math.floor(Math.log10(raw)))
  const norm = raw / mag
  const step = (norm >= 7.5 ? 10 : norm >= 3.5 ? 5 : norm >= 1.5 ? 2 : 1) * mag

  const out: number[] = []
  for (let v = Math.ceil(min / step) * step; v <= max + step * 0.001; v += step) {
    out.push(Math.round(v * 1e6) / 1e6)
  }
  return out.length > 0 ? out : [min, max]
}

export function shortNumber(v: number): string {
  const abs = Math.abs(v)
  if (abs >= 1e9) return `${(v / 1e9).toFixed(abs >= 1e10 ? 0 : 1)}G`
  if (abs >= 1e6) return `${(v / 1e6).toFixed(abs >= 1e7 ? 0 : 1)}M`
  if (abs >= 1e3) return `${(v / 1e3).toFixed(abs >= 1e4 ? 0 : 1)}k`
  if (abs >= 10 || v === 0) return String(Math.round(v))
  return v.toFixed(1)
}
