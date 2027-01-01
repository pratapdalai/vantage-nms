import type { DeviceStatus, Severity, SuppressReason } from '../lib/api'

/* Status is never carried by colour alone.
 *
 * Every badge pairs a glyph with a text label, which keeps state legible to a
 * colour-blind reader, in print, and in forced-colors mode. Four of these hues sit
 * below 3:1 against a light surface, so the label is the mitigation, not a nicety. */

type Tone = 'good' | 'warning' | 'serious' | 'critical' | 'neutral' | 'info'

const deviceStatusMap: Record<DeviceStatus, { tone: Tone; glyph: string; label: string }> = {
  up: { tone: 'good', glyph: '●', label: 'Up' },
  down: { tone: 'critical', glyph: '✕', label: 'Down' },
  degraded: { tone: 'serious', glyph: '▲', label: 'Degraded' },
  // "Unreachable" is the crux of dependency suppression: this device is a victim of
  // something upstream, not a fault of its own. Naming it differently from "down" is
  // what stops a dashboard claiming 400 failures when one switch broke.
  unreachable: { tone: 'warning', glyph: '⇡', label: 'Unreachable' },
  maintenance: { tone: 'info', glyph: '⚒', label: 'Maintenance' },
  unknown: { tone: 'neutral', glyph: '?', label: 'Unknown' },
}

export function DeviceStatusBadge({ status }: { status: DeviceStatus }) {
  const s = deviceStatusMap[status] ?? deviceStatusMap.unknown
  return (
    <span className={`badge badge-${s.tone}`} title={statusExplanation(status)}>
      <span className="glyph" aria-hidden="true">{s.glyph}</span>
      {s.label}
    </span>
  )
}

export function statusExplanation(status: DeviceStatus): string {
  switch (status) {
    case 'up': return 'Responding to collection'
    case 'down': return 'Not responding, and no other device that is down explains it'
    case 'degraded': return 'Reachable but not fully collectable, or losing packets'
    case 'unreachable': return 'Cannot be reached because another device, on the way to it, is down'
    case 'maintenance': return 'In a maintenance window; alerting is suppressed'
    default: return 'Not yet polled'
  }
}

const severityMap: Record<Severity, { tone: Tone; glyph: string }> = {
  critical: { tone: 'critical', glyph: '✕' },
  major: { tone: 'serious', glyph: '▲' },
  minor: { tone: 'warning', glyph: '▲' },
  warning: { tone: 'warning', glyph: '!' },
  info: { tone: 'neutral', glyph: 'i' },
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const s = severityMap[severity] ?? severityMap.info
  return (
    <span className={`badge badge-${s.tone}`}>
      <span className="glyph" aria-hidden="true">{s.glyph}</span>
      {severity}
    </span>
  )
}

export function StatusDot({ status }: { status: DeviceStatus }) {
  const tone = deviceStatusMap[status]?.tone ?? 'neutral'
  return (
    <span
      className={`dot dot-${tone}`}
      role="img"
      aria-label={deviceStatusMap[status]?.label ?? 'Unknown'}
      title={statusExplanation(status)}
    />
  )
}

export function InterfaceStatusBadge({ oper, admin }: { oper: string; admin: string }) {
  if (admin !== 'up') {
    return (
      <span className="badge badge-neutral" title="Administratively shut; this is deliberate and never alerts">
        <span className="glyph" aria-hidden="true">⊘</span>Shut
      </span>
    )
  }
  if (oper === 'up') {
    return (
      <span className="badge badge-good">
        <span className="glyph" aria-hidden="true">●</span>Up
      </span>
    )
  }
  return (
    <span className="badge badge-critical">
      <span className="glyph" aria-hidden="true">✕</span>{oper === 'lowerLayerDown' ? 'Lower down' : 'Down'}
    </span>
  )
}

const suppressLabels: Record<Exclude<SuppressReason, ''>, string> = {
  dependency_down: 'Another device is down',
  maintenance_window: 'Maintenance',
  flapping: 'Flapping',
  correlated_into_parent: 'Correlated',
  collector_scope_suspected: 'Collector suspected',
}

/** Explains why an alert was withheld. Suppression nobody can audit is suppression
 *  nobody trusts, so the reason is always on screen rather than in a log. */
export function SuppressBadge({ reason }: { reason: SuppressReason }) {
  if (!reason) return null
  return (
    <span className="badge badge-info" title={`Suppressed: ${suppressLabels[reason]}`}>
      <span className="glyph" aria-hidden="true">⇣</span>
      {suppressLabels[reason] ?? reason}
    </span>
  )
}
