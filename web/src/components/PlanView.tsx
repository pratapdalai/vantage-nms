import type {
  PushJobState, PushPlan, PushPlanLine, PushRisk, PushTaskState, PushVerification,
} from '../lib/api'

/**
 * How a configuration change is drawn.
 *
 * One rule governs every component in this file: THE PLAN IS THE COMMANDS. An operator
 * approving a change is approving the exact bytes that will be sent to a production
 * device, so the plan is rendered as a monospaced listing of those bytes in the order
 * they will go — including the product's own scaffolding, which is marked as such but
 * never hidden. A page that summarised the change into prose and put the commands
 * behind a "details" link would be asking somebody to approve a description.
 *
 * The second rule follows from the first: nothing here makes a change look routine.
 * There is no green tick on a dangerous plan, no "success" on an unverified one, and no
 * progress bar that implies a push is the kind of thing you watch rather than read.
 */

/** The risk badge. Colour AND a word, never colour alone. */
export function RiskBadge({ risk, title }: { risk: PushRisk; title?: string }) {
  const label: Record<PushRisk, string> = {
    safe: 'ordinary',
    sensitive: 'sensitive',
    dangerous: 'dangerous',
    refused: 'refused',
  }
  return <span className={`risk-badge risk-${risk}`} title={title}>{label[risk]}</span>
}

/** A job's state, as a word somebody can act on rather than a colour. */
export function JobStateBadge({ state, waiting }: { state: PushJobState; waiting?: boolean }) {
  const label: Record<PushJobState, string> = {
    planning: 'reading the devices',
    planned: 'waiting to be applied',
    applying: 'applying',
    paused: 'paused for review',
    applied: 'applied',
    partial: 'partly applied',
    failed: 'failed',
    cancelled: 'cancelled',
  }
  return <span className={`state-badge push-state-${state}`}>{waiting ? 'waiting for a server' : label[state]}</span>
}

/** One device's outcome. */
export function TaskStateBadge({ state }: { state: PushTaskState }) {
  const label: Record<PushTaskState, string> = {
    pending: 'waiting',
    planning: 'reading',
    planned: 'ready',
    no_change: 'already correct',
    blocked: 'blocked',
    applying: 'applying',
    applied: 'applied',
    unverified: 'unverified',
    drifted: 'not as intended',
    reverted: 'reverted',
    failed: 'failed',
    stale: 'plan is stale',
    skipped: 'not attempted',
    cancelled: 'cancelled',
  }
  return <span className={`state-badge push-task-${state}`}>{label[state]}</span>
}

/**
 * The notes, as banners above the plan.
 *
 * Ordered by what changes a decision rather than by how the plan was built, and two of
 * them are deliberately loud: whether the device can undo this by itself, and whether
 * the plan touches the block carrying the address the collector reaches it on. Those
 * are the two facts that decide whether somebody should press the button at all.
 */
export function PlanNotes({ notes }: { notes?: string[] | null }) {
  if (!notes || notes.length === 0) return null
  const severity = (n: string): string => {
    if (n.includes('cannot undo') || n.includes('carries the address')) return 'banner-warn'
    if (n.includes('derived from a diff') || n.includes('not be saved')) return 'banner-info'
    if (n.includes('atomically')) return 'banner-good'
    return 'banner-info'
  }
  return (
    <div className="plan-notes">
      {notes.map((n, i) => (
        <div key={i} className={`banner ${severity(n)}`}>{sentence(n)}</div>
      ))}
    </div>
  )
}

/** A note, as a sentence: the vocabulary is written lower-case so it reads inside
 *  other sentences too, and a banner wants a capital. */
function sentence(s: string): string {
  if (!s) return s
  return s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?]$/.test(s) ? '' : '.')
}

/**
 * The plan itself: every line, in order, as it will be sent.
 *
 * Control lines are dimmed rather than removed. An operator should be able to count the
 * commands that will reach the device, and a listing that silently omits "configure
 * terminal" and "write memory" is a listing that does not account for what happens.
 */
export function PlanListing({ plan, limit }: { plan: PushPlan; limit?: number }) {
  const lines = plan.lines ?? []
  if (lines.length === 0) {
    return <p className="muted">Nothing would be sent to this device.</p>
  }
  const shown = limit && lines.length > limit ? lines.slice(0, limit) : lines
  return (
    <div className="plan-listing">
      <pre>
        {shown.map((l, i) => <PlanLine key={i} line={l} />)}
      </pre>
      {limit && lines.length > limit && (
        <p className="muted">
          {lines.length - limit} more line{lines.length - limit === 1 ? '' : 's'} not shown
          here. Open the device to read the whole plan — and if nobody is going to read
          it, that is itself a reason to narrow the change.
        </p>
      )}
      {plan.truncated && (
        <div className="banner banner-warn">
          This plan was larger than the product will send and has been cut off. What is
          shown is not the whole change, so it must not be approved as if it were.
        </div>
      )}
    </div>
  )
}

function PlanLine({ line }: { line: PushPlanLine }) {
  const cls = [
    'plan-line',
    `plan-${line.op}`,
    line.risk && line.risk !== 'safe' ? `plan-risk-${line.risk}` : '',
  ].filter(Boolean).join(' ')

  // The gutter marks what the line does, so the shape of a change is readable at a
  // glance without relying on colour: a restore that is mostly "-" is a removal, and
  // that is worth seeing before reading a word.
  const mark = line.op === 'remove' ? '-' : line.op === 'add' ? '+' : line.op === 'control' ? '·' : ' '

  return (
    <div className={cls} title={line.why || undefined}>
      <span className="plan-gutter">{mark}</span>
      <span className="plan-text">{line.text}</span>
      {line.risk && line.risk !== 'safe' && (
        <span className={`plan-flag risk-${line.risk}`}>{line.why || line.risk}</span>
      )}
      {line.secret && <span className="low-confidence plan-flag">credential, masked here</span>}
    </div>
  )
}

/**
 * What the device holds, against what was asked for.
 *
 * The strongest claim this product makes and the one most worth rendering carefully:
 * "not verified" and "verified, no difference" must never look alike, because one of
 * them means nobody looked.
 */
export function VerificationCard({ v }: { v: PushVerification }) {
  const cls = !v.checked ? 'banner-warn' : v.matches ? 'banner-good' : 'banner-warn'
  return (
    <div className="verification">
      <div className={`banner ${cls}`}>
        {!v.checked
          ? `Not verified — ${v.reason || 'nobody read the configuration back'}`
          : v.matches
            ? 'The configuration was read back over a new connection and holds what was intended.'
            : verdictOf(v)}
      </div>
      {v.checked && !!v.unclear && (
        <p className="muted">
          The configuration does not show whether {v.unclear} of the lines sent took
          effect: a default the device leaves out, a credential it stores in another form,
          or a command that is not part of a configuration.
        </p>
      )}
      {v.residual && v.residual.length > 0 && (
        <>
          <h4>What still differs</h4>
          <div className="plan-listing">
            <pre>{v.residual.map((l, i) => <PlanLine key={i} line={l} />)}</pre>
          </div>
          <p className="muted">
            A line marked <code>+</code> was intended and is not on the device. One marked{' '}
            <code>-</code> is on the device and was not intended.
          </p>
        </>
      )}
    </div>
  )
}

function verdictOf(v: PushVerification): string {
  const parts: string[] = []
  if (v.residual_adds > 0) {
    parts.push(`${v.residual_adds} intended line${v.residual_adds === 1 ? ' is' : 's are'} missing`)
  }
  if (v.residual_removes > 0) {
    parts.push(`${v.residual_removes} unintended line${v.residual_removes === 1 ? ' is' : 's are'} present`)
  }
  return `The configuration read back is not what was intended: ${parts.join(', ')}.`
}

/** A one-line summary of a plan, for a device list. */
export function planSummary(plan: PushPlan): string {
  if (plan.adds === 0 && plan.removes === 0) return 'nothing to send'
  const parts: string[] = []
  if (plan.adds > 0) parts.push(`${plan.adds} to add`)
  if (plan.removes > 0) parts.push(`${plan.removes} to remove`)
  return parts.join(', ')
}

/** How a restore will be carried out, in the words that say how much to trust it. */
export function strategyLabel(strategy: string): string {
  switch (strategy) {
    case 'replace': return 'whole-configuration replace'
    case 'diff': return 'derived from a diff'
    case 'snippet': return 'lines as written'
    case 'none': return 'no strategy'
    default: return strategy || '—'
  }
}

/** A timestamp, short. */
export function shortTime(s?: string | null): string {
  if (!s) return '—'
  const d = new Date(s)
  if (Number.isNaN(d.getTime())) return '—'
  return d.toLocaleString(undefined, {
    month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
  })
}

/** How long ago, for the armed-device banner where minutes are what matter. */
export function since(s?: string | null): string {
  if (!s) return '—'
  const then = new Date(s).getTime()
  if (Number.isNaN(then)) return '—'
  const sec = Math.max(0, Math.round((Date.now() - then) / 1000))
  if (sec < 60) return `${sec}s ago`
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`
  return `${Math.round(sec / 3600)}h ago`
}
