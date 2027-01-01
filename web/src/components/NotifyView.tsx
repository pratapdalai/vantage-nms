import type { Channel, ChannelKind, Delivery, DeliveryOutcome, NotifyKind, OutboxState } from '../lib/api'

/**
 * Shared renderings for notification channels.
 *
 * Two rules run through all of them.
 *
 * The first is that nothing here ever shows a credential, and the screen has to say so
 * rather than leaving the reader to wonder. A channel's target is its password -- a
 * Slack webhook URL is not a location that needs one, it IS one -- so what is drawn is
 * the display endpoint and a six-character keyed fingerprint of the secret. The
 * fingerprint is what makes a rotation visible: a constant mask renders a rotation and
 * a no-op identically, and then nobody can confirm a rotation actually took. Its title
 * attribute says all of that, because a short hex string next to a URL otherwise looks
 * like a truncated secret, which is exactly the wrong conclusion.
 *
 * The second is that an outcome is never colour alone. Every badge below carries a
 * glyph and a word, and the colour is an accent on a thing that already said itself.
 * That matters more on this page than most: the whole page is a list of states, and a
 * reader who cannot distinguish the hues would otherwise be reading a list of
 * identically-shaped rows.
 */

const KIND_LABEL: Record<ChannelKind, string> = {
  webhook: 'Webhook',
  slack: 'Slack',
  email: 'Email',
  pagerduty: 'PagerDuty',
}

const KIND_GLYPH: Record<ChannelKind, string> = {
  webhook: '⇥',
  slack: '#',
  email: '✉',
  pagerduty: '☎',
}

export function channelKindLabel(kind: ChannelKind): string {
  return KIND_LABEL[kind] ?? kind
}

export function ChannelKindBadge({ kind }: { kind: ChannelKind }) {
  return (
    <span className="tag">
      <span aria-hidden="true">{KIND_GLYPH[kind] ?? '•'}</span> {channelKindLabel(kind)}
    </span>
  )
}

/**
 * The health of one channel, in the operator's terms rather than the database's.
 *
 * "Never tested" is the state this is really for. A channel that has never delivered
 * anything and a channel that is working look identical on every other reading -- both
 * have no error -- and the difference only surfaces during an incident, which is the
 * worst moment to discover it.
 */
export function ChannelHealthBadge({ channel }: { channel: Channel }) {
  if (!channel.enabled) {
    return (
      <span
        className="badge badge-neutral"
        title="Disabled. Nothing is sent. When it is enabled again, it is told of recent alerts that are still firing, and of those it had announced that ended recently (notify.reconcile_window, two hours unless changed). Incidents at a paging service that ended earlier have to be closed there."
      >
        <span className="glyph" aria-hidden="true">⏸</span> off
      </span>
    )
  }
  if (channel.consec_failures > 0) {
    const tone = channel.consec_failures >= 3 ? 'critical' : 'warning'
    return (
      <span
        className={`badge badge-${tone}`}
        title={`${channel.consec_failures} consecutive failures. Last error: ${channel.last_error ?? 'not recorded'}`}
      >
        <span className="glyph" aria-hidden="true">✕</span> failing
      </span>
    )
  }
  if (!channel.last_success_at) {
    return (
      <span
        className="badge badge-warning"
        title={
          'Nothing has ever been delivered through this channel. It may be configured ' +
          'correctly; nothing has proved it. Send a test.'
        }
      >
        <span className="glyph" aria-hidden="true">?</span> never tested
      </span>
    )
  }
  return (
    <span
      className="badge badge-good"
      title={`Last delivered ${new Date(channel.last_success_at).toLocaleString()}`}
    >
      <span className="glyph" aria-hidden="true">✓</span> working
    </span>
  )
}

const OUTCOME: Record<DeliveryOutcome, { tone: string; glyph: string; title: string }> = {
  sent: { tone: 'good', glyph: '✓', title: 'The far end accepted it.' },
  retrying: {
    tone: 'warning', glyph: '↻',
    title: 'The attempt failed in a way that may not fail again, so it is scheduled for another try.',
  },
  failed: {
    tone: 'critical', glyph: '✕',
    title: 'Given up on. Either the attempt budget ran out, or the far end refused in a way retrying cannot fix.',
  },
  dropped: {
    tone: 'neutral', glyph: '⊘',
    title: 'Not a failure: there was nothing to send.',
  },
  blocked: {
    tone: 'serious', glyph: '⛔',
    title:
      'This product refused to make the request, because the address resolves somewhere ' +
      'a monitoring server must not be made to reach. Check the channel’s URL, not your network.',
  },
}

export function OutcomeBadge({ outcome }: { outcome: DeliveryOutcome }) {
  const o = OUTCOME[outcome] ?? { tone: 'neutral', glyph: '•', title: outcome }
  return (
    <span className={`badge badge-${o.tone}`} title={o.title}>
      <span className="glyph" aria-hidden="true">{o.glyph}</span> {outcome}
    </span>
  )
}

const STATE: Record<OutboxState, { tone: string; glyph: string; title: string }> = {
  pending: { tone: 'info', glyph: '◷', title: 'Still owed. Waiting for its grouping window or its next attempt.' },
  sent: { tone: 'good', glyph: '✓', title: 'Delivered.' },
  failed: { tone: 'critical', glyph: '✕', title: 'Given up. It was refused for good, or all attempts are used up.' },
  dropped: { tone: 'neutral', glyph: '⊘', title: 'Not sent, because it was no longer wanted.' },
}

/** The state of a message, and in words what the server has noted as the reason for it. */
export function OutboxStateBadge({ state, reason }: { state: OutboxState; reason?: string }) {
  const s = STATE[state] ?? { tone: 'neutral', glyph: '•', title: state }
  return (
    <>
      <span className={`badge badge-${s.tone}`} title={s.title}>
        <span className="glyph" aria-hidden="true">{s.glyph}</span> {state}
      </span>
      {reason ? <div className="low-confidence">{reason}</div> : null}
    </>
  )
}

const KIND_WORDS: Record<NotifyKind, string> = {
  'alert.fire': 'fired',
  'alert.withheld': 'withheld',
  'alert.resolve': 'resolved',
  'alert.ack': 'acknowledged',
  'incident.open': 'incident opened',
  'incident.resolve': 'incident resolved',
  'report.ready': 'report ready',
  'push.finished': 'change finished',
  'sla.breach': 'service level breached',
  'sla.at_risk': 'service level at risk',
  'compliance.violation': 'compliance violation',
  'node.lost': 'server lost',
  'node.back': 'server back',
  test: 'test',
}

export function NotifyKindTag({ kind }: { kind: NotifyKind }) {
  return <span className="tag">{KIND_WORDS[kind] ?? kind}</span>
}

/**
 * The secret's fingerprint, with the explanation attached.
 *
 * Shown as a token rather than bare text so it cannot be mistaken for a truncated
 * credential, which is the reading a reader would otherwise reach for. The same
 * treatment, and the same reasoning, as a masked secret inside a stored configuration.
 */
export function SecretFingerprint({ channel }: { channel: Channel }) {
  if (!channel.has_secret) {
    return (
      <span className="tag" title="No credential is stored for this channel.">
        none stored
      </span>
    )
  }
  if (!channel.secret_fp) {
    return <span className="tag">stored</span>
  }
  return (
    <span
      className="secret-token"
      title={
        'A keyed fingerprint of the stored credential, not the credential itself and not ' +
        'part of it. It is here so a rotation is visible: the same secret always ' +
        'fingerprints the same way, and a different one never does. There is no way to ' +
        'read the credential back through this product.'
      }
    >
      [secret:{channel.secret_fp}]
    </span>
  )
}

/** How long ago, in the units a person would say. */
export function ago(iso?: string): string {
  if (!iso) return 'never'
  const then = new Date(iso).getTime()
  if (Number.isNaN(then)) return 'never'
  const secs = Math.round((Date.now() - then) / 1000)
  if (secs < 0) return 'in the future'
  if (secs < 60) return `${secs}s ago`
  if (secs < 3600) return `${Math.round(secs / 60)}m ago`
  if (secs < 86400) return `${Math.round(secs / 3600)}h ago`
  return `${Math.round(secs / 86400)}d ago`
}

/** A grouping window, rendered the way an operator set it. */
export function windowLabel(nanos: number): string {
  const secs = Math.round(nanos / 1e9)
  if (secs <= 0) return 'immediately'
  if (secs < 60) return `${secs}s`
  if (secs % 60 === 0) return `${secs / 60}m`
  return `${Math.floor(secs / 60)}m ${secs % 60}s`
}

/**
 * One delivery attempt, or what is said together about several messages: that they were not
 * tried because the endpoint had just turned out to be away, or that they were given up.
 *
 * batched is printed whenever it is above one, because it is the only place the
 * grouping is visible as a fact rather than a claim: "12 notifications in 1 message" is
 * the product's main argument for itself, and an operator who cannot see it has to take
 * it on trust.
 */
export function DeliveryRow({ d }: { d: Delivery }) {
  return (
    <tr>
      <td className="mono" title={new Date(d.started_at).toLocaleString()}>
        {ago(d.started_at)}
      </td>
      <td>
        {d.channel_name}
        {d.channel_kind && <> <ChannelKindBadge kind={d.channel_kind} /></>}
      </td>
      <td><OutcomeBadge outcome={d.outcome} /></td>
      <td className="num">
        {d.batched > 1 ? (
          <span title={`${d.batched} notifications ${d.outcome === 'sent' ? 'were collapsed into this one message' : 'were waiting for this'}`}>
            {d.batched}
          </span>
        ) : (
          <span className="low-confidence">1</span>
        )}
      </td>
      <td className="num">{d.attempt > 1 ? `#${d.attempt}` : ''}</td>
      <td className="num">{d.status_code ? d.status_code : ''}</td>
      <td className="num">{d.duration_ms}&thinsp;ms</td>
      <td className="notify-detail">
        {d.error ? <span className="cfg-error">{d.error}</span> : null}
        {!d.error && d.response ? <span className="low-confidence mono">{d.response}</span> : null}
      </td>
    </tr>
  )
}
