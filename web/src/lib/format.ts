// Display formatting shared across the UI.

export function formatBps(bps: number): string {
  if (!isFinite(bps) || bps < 0) return '—'
  if (bps >= 1e9) return `${(bps / 1e9).toFixed(2)} Gbps`
  if (bps >= 1e6) return `${(bps / 1e6).toFixed(2)} Mbps`
  if (bps >= 1e3) return `${(bps / 1e3).toFixed(1)} Kbps`
  return `${Math.round(bps)} bps`
}

/** A volume of traffic, in the powers of ten that link speeds are given in too. */
export function formatBytes(n: number): string {
  if (!isFinite(n) || n < 0) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB', 'EB']
  let i = 0
  while (n >= 999.5 && i < units.length - 1) {
    n /= 1000
    i++
  }
  return `${i === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)} ${units[i]}`
}

export function formatSpeed(bps: number): string {
  if (!bps) return '—'
  if (bps >= 1e9) return `${Math.round(bps / 1e9)}G`
  if (bps >= 1e6) return `${Math.round(bps / 1e6)}M`
  return `${bps}`
}

export function formatDuration(seconds: number): string {
  if (!isFinite(seconds) || seconds < 0) return '—'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  if (d > 0) return `${d}d ${h}h`
  if (h > 0) return `${h}h ${m}m`
  if (m > 0) return `${m}m`
  return `${Math.floor(seconds)}s`
}

/** An error budget, rendered the way a budget is talked about: the two largest units
 *  that matter and no more. 43m12s, 4h12m, 2d 6h.
 *
 *  This deliberately mirrors model.ShortDuration in Go character for character, because
 *  the same budget is quoted on this page and in the chat message announcing a breach,
 *  and two renderings of one number is two numbers as far as the reader is concerned.
 *  formatDuration is not used: it drops the seconds above a minute, which turns a
 *  43m12s budget into "43m" and loses the figure people check against the contract. */
export function formatBudget(seconds: number): string {
  if (!isFinite(seconds)) return '—'
  if (seconds < 0) return `-${formatBudget(-seconds)}`
  const s = Math.floor(seconds)
  if (s === 0) return '0s'
  if (s < 60) return `${s}s`
  if (s < 3600) {
    const m = Math.floor(s / 60)
    const rem = s % 60
    return rem === 0 ? `${m}m` : `${m}m${rem}s`
  }
  if (s < 86400) {
    const h = Math.floor(s / 3600)
    const m = Math.floor((s % 3600) / 60)
    return m === 0 ? `${h}h` : `${h}h${m}m`
  }
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  return h === 0 ? `${d}d` : `${d}d ${h}h`
}

export function formatRelative(iso?: string): string {
  if (!iso) return 'never'
  const then = new Date(iso).getTime()
  if (!isFinite(then)) return '—'
  const secs = Math.floor((Date.now() - then) / 1000)
  if (secs < 0) return 'just now'
  if (secs < 60) return `${secs}s ago`
  if (secs < 3600) return `${Math.floor(secs / 60)}m ago`
  if (secs < 86400) return `${Math.floor(secs / 3600)}h ago`
  return `${Math.floor(secs / 86400)}d ago`
}

export function formatTime(iso: string): string {
  const d = new Date(iso)
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
}

export function formatDateTime(iso?: string): string {
  if (!iso) return '—'
  return new Date(iso).toLocaleString([], {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  })
}

/** With the year, for a date that may be a year away: an exception granted today for a
 *  year otherwise reads as ending the moment it began. */
export function formatDateTimeYear(iso: string | null | undefined): string {
  if (!iso) return '—'
  return new Date(iso).toLocaleString(undefined, {
    year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  })
}

/** Formats a metric value using the unit implied by its name. */
export function formatMetric(metric: string, value: number): string {
  if (metric.endsWith('_pct')) return `${value.toFixed(1)}%`
  if (metric.endsWith('_ms')) return `${value.toFixed(1)} ms`
  if (metric.endsWith('_bps')) return formatBps(value)
  if (metric === 'icmp.reachable' || metric === 'if.oper_status') {
    return value >= 1 ? 'up' : 'down'
  }
  if (metric === 'sys.uptime_sec') return formatDuration(value)
  if (metric.endsWith('_octets')) return compactNumber(value)
  return value % 1 === 0 ? String(value) : value.toFixed(2)
}

/** Returns the axis unit suffix for a metric, used on chart ticks. */
export function metricUnit(metric: string): string {
  if (metric.endsWith('_pct')) return '%'
  if (metric.endsWith('_ms')) return 'ms'
  return ''
}

export function compactNumber(n: number): string {
  if (!isFinite(n)) return '—'
  const abs = Math.abs(n)
  if (abs >= 1e12) return `${(n / 1e12).toFixed(1)}T`
  if (abs >= 1e9) return `${(n / 1e9).toFixed(1)}B`
  if (abs >= 1e6) return `${(n / 1e6).toFixed(1)}M`
  if (abs >= 1e3) return `${(n / 1e3).toFixed(1)}K`
  return String(Math.round(n))
}

export function titleCase(s: string): string {
  return s.replace(/[_-]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase())
}
