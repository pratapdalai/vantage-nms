import type { ReportColumn, ReportKind, ReportRow, ReportRunState } from '../lib/api'

/**
 * How a report's cells are drawn.
 *
 * Kept apart from the pages because the same formatting has to serve three places --
 * the run table, the summary tiles and the row detail -- and a figure that reads as
 * "99.9%" in one and "99.93" in another is two different claims about precision.
 *
 * The one rule everything here follows: AN ABSENT VALUE IS NOT A ZERO. A device with no
 * samples has no availability; it does not have 0% availability, and a capacity row the
 * report declined to project has no date rather than a date of today. Both would be
 * false statements rendered in the same type as the true ones, so an absent metric is
 * drawn as an em dash in the muted ink and never as a number.
 */

/** The em dash, in the colour that means "the product is not telling you this". */
export function Absent({ why }: { why?: string }) {
  return <span className="low-confidence" title={why}>—</span>
}

/** Seconds as something a person reads, to at most two units.
 *
 *  Two units because the third never changes a decision: "4h 12m 9s" of downtime is
 *  read as "about four hours" by everybody, and the seconds only make the column wide
 *  enough to push the next one off the screen. */
export function duration(sec: number): string {
  if (sec <= 0) return '0'
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const s = Math.floor(sec % 60)
  if (d > 0) return h > 0 ? `${d}d ${h}h` : `${d}d`
  if (h > 0) return m > 0 ? `${h}h ${m}m` : `${h}h`
  if (m > 0) return s > 0 ? `${m}m ${s}s` : `${m}m`
  return `${s}s`
}

/** Bits per second in the unit the interface would be sold in. */
export function bits(bps: number): string {
  if (bps <= 0) return '—'
  const units: [number, string][] = [
    [1e12, 'Tbit/s'], [1e9, 'Gbit/s'], [1e6, 'Mbit/s'], [1e3, 'kbit/s'],
  ]
  for (const [scale, unit] of units) {
    if (bps >= scale) {
      const v = bps / scale
      return `${v >= 10 ? Math.round(v) : v.toFixed(1).replace(/\.0$/, '')} ${unit}`
    }
  }
  return `${bps} bit/s`
}

/** An availability percentage, at the precision the figure is actually quoted to.
 *
 *  Four decimal places for availability and two for utilisation is not fussiness: the
 *  difference between 99.95% and 99.9% is the difference between meeting a contract and
 *  missing it, and rounding it to "100%" on screen while the CSV says otherwise is how a
 *  product loses an argument it was right about. */
export function percent(v: number, dp = 2): string {
  const s = v.toFixed(dp)
  return `${s.replace(/\.?0+$/, (m) => (m.includes('.') ? '' : m))}%`
}

/** A number trimmed of trailing zeros, signed where a sign carries meaning. */
export function num(v: number, signed = false): string {
  const rounded = Math.abs(v) >= 100 ? Math.round(v) : Number(v.toFixed(3))
  const s = String(rounded)
  return signed && rounded > 0 ? `+${s}` : s
}

export function shortTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  })
}

export function dateOnly(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' })
}

/** One cell.
 *
 *  The column's declared format decides the rendering, not its name -- which is what
 *  lets a column be added to the computation without this file being touched, and what
 *  stops a page inventing a unit for a figure it does not recognise. */
export function Cell({ row, col }: { row: ReportRow; col: ReportColumn }) {
  const raw = row.metrics[col.key]
  if (raw === undefined || raw === null || raw === '') {
    return <Absent why={`No ${col.label.toLowerCase()} for this row`} />
  }

  switch (col.format) {
    case 'percent': {
      const v = Number(raw)
      if (!Number.isFinite(v)) return <Absent />
      // Availability is quoted to four places; everything else to two. The key is read
      // here rather than in the computation because precision is a presentation
      // decision -- the stored number keeps all of it either way.
      const dp = col.key === 'up_pct' || col.key === 'measured_pct' ? 4 : 2
      return <span className="num">{percent(v, dp)}</span>
    }
    case 'duration': {
      const v = Number(raw)
      if (!Number.isFinite(v)) return <Absent />
      return (
        <span className={v > 0 ? 'num' : 'num low-confidence'}>{duration(v)}</span>
      )
    }
    case 'bits': {
      const v = Number(raw)
      if (!Number.isFinite(v) || v <= 0) return <Absent why="The speed was never read" />
      return <span className="num">{bits(v)}</span>
    }
    case 'number': {
      const v = Number(raw)
      if (!Number.isFinite(v)) return <Absent />
      const signed = col.key === 'trend_per_day'
      return <span className="num">{num(v, signed)}</span>
    }
    case 'time':
      return <span>{shortTime(String(raw))}</span>
    case 'bool':
      return raw === true
        ? <span className="badge badge-good">Yes</span>
        : <span className="badge">No</span>
    default:
      return <span>{String(raw)}</span>
  }
}

export function RunStateBadge({ state }: { state: ReportRunState }) {
  if (state === 'complete') return <span className="badge badge-good">Complete</span>
  if (state === 'failed') return <span className="badge badge-critical">Failed</span>
  return <span className="badge badge-warning">Running</span>
}

export function kindLabel(kind: ReportKind): string {
  if (kind === 'availability') return 'Availability'
  if (kind === 'capacity') return 'Capacity'
  return 'Inventory'
}

/** Describes a scope the way an operator would say it, and says "everything" out loud.
 *
 *  An empty selector covers the whole estate. Rendering it as a blank cell makes the
 *  widest possible report look like the narrowest. */
export function describeScope(sel: {
  roles?: string[]; platforms?: string[]; device_ids?: number[]; site_ids?: number[]
  physical_only?: boolean
}): string {
  const parts: string[] = []
  if (sel.roles?.length) parts.push(sel.roles.join(', '))
  if (sel.platforms?.length) parts.push(`platform ${sel.platforms.join(', ')}`)
  if (sel.site_ids?.length) parts.push(`${sel.site_ids.length} site(s)`)
  if (sel.device_ids?.length) parts.push(`${sel.device_ids.length} named`)
  if (sel.physical_only) parts.push('physical interfaces only')
  return parts.length ? parts.join(' · ') : 'every monitored device'
}

/** Reads a number out of a run summary.
 *
 *  Summaries are JSONB and a key that was not written is absent rather than zero, so
 *  this returns undefined and the caller decides what an absence means. The tiles
 *  deliberately do not substitute a zero: "0 devices below target" and "no target was
 *  set" are different reports. */
export function summaryNum(
  summary: Record<string, unknown>, key: string,
): number | undefined {
  const v = summary[key]
  if (typeof v === 'number') return v
  if (typeof v === 'string' && v !== '' && Number.isFinite(Number(v))) return Number(v)
  return undefined
}

export function summaryBool(summary: Record<string, unknown>, key: string): boolean {
  return summary[key] === true
}
