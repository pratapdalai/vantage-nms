import { useMemo, useState } from 'react'
import type {
  ComplianceFinding, CompliancePosture, ComplianceResult, ComplianceRule, ComplianceRuleKind,
  ComplianceSeverity, ComplianceSnapshot, ComplianceTrigger, ComplianceVerdict, ComplianceWaiver,
  ConfigCitation, WaiverState,
} from '../lib/api'
import { formatDateTime, formatRelative } from '../lib/format'
import { RedactedText } from './ConfigView'
import { Banner } from './Primitives'

/* The compliance pieces.
 *
 * One rule runs through all of them: NOT KNOWING IS NEVER DRAWN AS GOOD NEWS. A device
 * with no stored configuration, a percentage too thinly supported to quote, a day on
 * which nothing ran -- each has its own word and its own mark, because on a page whose
 * purpose is reassurance the default reading of anything blank is "fine".
 *
 * Status colour never carries meaning alone: every verdict ships with a glyph and a
 * word, and the history has a table view. */

const VERDICT: Record<ComplianceVerdict, { glyph: string; label: string; help: string }> = {
  fail: {
    glyph: '✕', label: 'Violation',
    help: 'At least one rule that applies to this platform was violated.',
  },
  error: {
    glyph: '!', label: 'Check failed',
    help: 'The check could not be run. A fault in the policy or the product, not a finding about the device.',
  },
  unknown: {
    glyph: '?', label: 'Not assessed',
    help: 'There is no stored configuration recent enough to speak for this device.',
  },
  waived: {
    glyph: '⊘', label: 'Waived',
    help: 'The configuration violates the policy, and an unexpired waiver accepts it.',
  },
  pass: {
    glyph: '✓', label: 'Compliant',
    help: 'Every rule that applies to this platform was checked and satisfied.',
  },
  not_applicable: {
    glyph: '–', label: 'Not applicable',
    help: 'No rule in this policy applies to this device’s platform, so nothing was checked.',
  },
}

/** The verdicts in the order a page lists them: what needs doing first. */
export const VERDICT_ORDER: ComplianceVerdict[] =
  ['fail', 'error', 'unknown', 'waived', 'pass', 'not_applicable']

export function verdictLabel(v: ComplianceVerdict): string {
  return VERDICT[v]?.label ?? v
}

export function VerdictBadge({ verdict }: { verdict: ComplianceVerdict }) {
  const v = VERDICT[verdict] ?? VERDICT.unknown
  return (
    <span className={`state-badge cmp-${verdict}`} title={v.help}>
      <span aria-hidden="true">{v.glyph}</span>&nbsp;{v.label}
    </span>
  )
}

/** How much a violation matters, on the policy's own four-step scale. Not the alert
 *  severity badge: "critical" there means something is down, and nothing here is. */
export function PolicySeverityBadge({ severity }: { severity: ComplianceSeverity }) {
  return <span className={`state-badge cmp-sev-${severity}`}>{severity}</span>
}

const KIND: Record<ComplianceRuleKind, string> = {
  forbidden: 'must not appear',
  required: 'must appear',
  block_required: 'in every matching block',
  block_forbidden: 'in no matching block',
  weak_secret: 'no default credential',
}

const TRIGGER: Record<ComplianceTrigger, string> = {
  schedule: 'The regular sweep',
  change: 'A configuration changed',
  manual: 'Somebody asked for it',
  policy: 'A policy was edited',
}

export function triggerLabel(t: ComplianceTrigger): string {
  return TRIGGER[t] ?? t
}

/* --- The figure -----------------------------------------------------------
 *
 * A percentage, or the reason there is not one. The server withholds it when under nine
 * tenths of the scope could be read, and this never substitutes a number of its own:
 * "100% compliant" over the three devices that happened to have a backup is the single
 * most persuasive wrong thing this product could put on a screen. */
export function ComplianceShare({ posture, across }: {
  posture?: CompliancePosture
  /** The posture sums several policies, and so counts pairs rather than devices. */
  across?: boolean
}) {
  if (!posture || (posture.in_scope === 0 && !posture.superseded)) {
    return <span className="text-tertiary">no devices</span>
  }
  if (posture.compliant_pct !== null) return <>{posture.compliant_pct}%</>
  if (!posture.superseded && posture.in_scope === posture.not_applicable) {
    return <span className="text-tertiary">not applicable</span>
  }
  return (
    <span className="text-tertiary" title={shareHelp(posture, across)}>withheld</span>
  )
}

export function shareHelp(p: CompliancePosture, across = false): string {
  if (across) {
    // Several policies at once: what is counted is a device under a policy, and calling
    // those devices would give a number larger than the estate.
    if (p.superseded) return 'A policy has not been evaluated in full as it is now.'
    return tooLittle(p, `${p.in_scope.toLocaleString()} device and policy ${p.in_scope === 1 ? 'pair' : 'pairs'}`)
  }
  if (p.superseded) {
    return 'Not every device has been checked against the policy as it is now.'
  }
  if (p.in_scope === 1) {
    return p.pending > 0 ? 'The one device in scope has not been checked yet.'
      : 'The one device in scope could not be checked.'
  }
  if (p.pending > 0) {
    return `${p.pending.toLocaleString()} of the ${p.in_scope.toLocaleString()} devices in scope ${p.pending === 1 ? 'has' : 'have'} not been checked yet.`
  }
  return tooLittle(p, `the ${p.in_scope.toLocaleString()} devices in scope`)
}

function tooLittle(p: CompliancePosture, of: string): string {
  const covered = p.assessed + p.not_applicable
  if (covered === 0) return `None of ${of} could be checked.`
  return `Only ${covered.toLocaleString()} of ${of} could be checked. `
    + 'A percentage of the ones that could would describe the backups, not the estate.'
}

/** Why there is no percentage, in the few words that fit under one. Each cause sends the
 *  reader somewhere different, and the wrong one sends them to look for a backup fault. */
export function shareGap(p: CompliancePosture, across = false): string {
  if (p.superseded) return 'a policy is waiting to be evaluated'
  if (p.in_scope === 0) return 'no policy in force covers a device'
  if (p.in_scope === p.not_applicable) return 'no rule applies to any device'
  if (p.pending > 0) {
    return `${p.pending.toLocaleString()} ${across ? `device and policy ${p.pending === 1 ? 'pair' : 'pairs'} ` : ''}not reached yet`
  }
  return 'too little could be read to say'
}

/** What "not assessed" is made of, most useful cause first. */
export function gapReason(p: CompliancePosture): string {
  if (p.errored > 0) return `${p.errored.toLocaleString()} because the check failed to run`
  if (p.pending > 0) return `${p.pending.toLocaleString()} not reached yet`
  if (p.unknown > 0) return 'no recent configuration to read'
  return 'every device in scope was read'
}

/** A count that is quiet at zero, and carries its meaning in ink only when it is not. */
export function Count({ n, tone }: { n: number; tone?: 'critical' | 'serious' | 'warning' }) {
  if (n === 0) return <span className="text-tertiary">0</span>
  return (
    <span style={{ fontWeight: 600, color: tone ? `var(--${tone}-ink)` : undefined }}>
      {n.toLocaleString()}
    </span>
  )
}

/* --- Findings -------------------------------------------------------------
 *
 * What was wrong, where, and what to do about it, in that order. The checks that passed
 * are listed as well, folded: an audit asks what was looked at, and a page showing only
 * failures cannot say. */
export function Findings({ result, outdated }: { result: ComplianceResult; outdated?: boolean }) {
  const findings = result.findings ?? []
  const wrong = findings.filter((f) => f.verdict === 'fail' || f.verdict === 'error')
  const fine = findings.filter((f) => f.verdict === 'pass')

  if (result.verdict === 'unknown' && result.error) {
    // It was read once, and the rules hold on what was read. The date is the finding.
    return (
      <p className="text-secondary" style={{ margin: 0 }}>
        Not counted as compliant: {result.error}. Find out why its backups stopped; the next
        capture that succeeds settles it, whether or not anything has changed.
      </p>
    )
  }
  if (result.verdict === 'unknown' && result.config_kind === 'startup') {
    return (
      <p className="text-secondary" style={{ margin: 0 }}>
        Nothing was checked, because no startup configuration is stored for this device. If its
        running configuration is, the device has most likely never been saved: it would lose
        everything on a reload. Save it on the device and capture it again.
      </p>
    )
  }
  if (result.verdict === 'unknown') {
    return (
      <p className="text-secondary" style={{ margin: 0 }}>
        Nothing was checked, because no configuration has ever been stored for this device.
        That is a gap in the backups, not a clean result: attach an SSH credential to the
        device and capture it.
      </p>
    )
  }
  if (result.verdict === 'not_applicable') {
    return (
      <p className="text-secondary" style={{ margin: 0 }}>
        No rule in this policy speaks to {result.platform || 'this platform'}, so nothing was
        checked and the device is left out of the policy’s figures.
      </p>
    )
  }

  return (
    <div className="stack-sm">
      {outdated && (
        <Banner tone="info">
          The policy has been edited since this verdict was reached, and the next evaluation
          has not caught up. What follows describes the rules as they were.
        </Banner>
      )}
      {result.evidence_stale && wrong.length > 0 && (
        <Banner tone="warn">
          The stored configuration this was judged on has been rewritten or removed, so the
          lines it cited can no longer be shown. Evaluate the policy again to cite the
          current one.
        </Banner>
      )}
      {result.error && <Banner tone="error">{result.error}</Banner>}

      {wrong.map((f) => <Finding key={f.rule} finding={f} />)}

      {wrong.length === 0 && !result.error && (
        <p className="text-secondary" style={{ margin: 0 }}>
          {result.checked === 1 ? 'The one rule' : `All ${result.checked} rules`} that
          {result.checked === 1 ? ' applies' : ' apply'} to this device{' '}
          {result.checked === 1 ? 'was' : 'were'} checked and satisfied.
        </p>
      )}

      {fine.length > 0 && (
        <details className="cmp-passed" open={wrong.length === 0}>
          <summary>
            {fine.length} {fine.length === 1 ? 'check' : 'checks'} passed
            {result.skipped > 0 && ` · ${result.skipped} not for this platform`}
          </summary>
          <ul>
            {fine.map((f) => (
              <li key={f.rule}>
                <span aria-hidden="true" style={{ color: 'var(--good-ink)' }}>✓</span>{' '}
                {f.rule}
                {f.detail && <span className="text-tertiary"> — {f.detail}</span>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}

function Finding({ finding: f }: { finding: ComplianceFinding }) {
  const evidence = f.evidence ?? []
  const more = (f.matches ?? 0) - evidence.length
  return (
    <section className={`cmp-finding cmp-finding-${f.verdict}`}>
      <header>
        <strong>{f.rule}</strong>
        <span className="tag">{KIND[f.kind] ?? f.kind}</span>
        {f.verdict === 'error' && <VerdictBadge verdict="error" />}
      </header>
      {f.detail && <p className="cmp-finding-detail">{f.detail}</p>}
      {evidence.length > 0 && <Evidence lines={evidence} />}
      {evidence.length > 0 && more > 0 && (
        <p className="text-tertiary" style={{ margin: '4px 0 0', fontSize: 12 }}>
          The first {evidence.length} of {f.matches}.
        </p>
      )}
      {f.remediation && (
        <div className="cmp-fix">
          <span>To fix it</span>
          <pre>{f.remediation}</pre>
        </div>
      )}
    </section>
  )
}

/** The cited lines, under the block each sits in. The text is the stored rendering, in
 *  which every credential the product recognised is already a fingerprint. */
function Evidence({ lines }: { lines: ConfigCitation[] }) {
  return (
    <div className="cmp-evidence">
      {lines.map((c, i) => {
        // The block, when the line does not already say it: a citation of the header
        // itself would otherwise print "line vty 0 4" twice, one above the other.
        const section = c.section && c.section !== c.text && c.section !== lines[i - 1]?.section
          ? c.section : ''
        return (
          <div key={`${c.line}-${i}`}>
            {section && <div className="cmp-evidence-section">{section}</div>}
            <div className="cmp-evidence-line">
              <span className="cfg-text-no">{c.line}</span>
              <span className="diff-text">
                {c.text
                  ? <RedactedText text={c.text} />
                  : <span className="text-tertiary">line {c.line} of the configuration it was judged on</span>}
              </span>
            </div>
          </div>
        )
      })}
    </div>
  )
}

/* --- Rules ---------------------------------------------------------------- */

/** One rule, as the policy page states it: the claim, how it is tested, and any reason
 *  the test might never fail. */
export function RuleSummary({
  rule: r, platformName,
}: {
  rule: ComplianceRule
  platformName: (key: string) => string
}) {
  const warnings = r.warnings ?? []
  return (
    <div className="cmp-rule">
      <div className="cmp-rule-head">
        <strong>{r.name}</strong>
        <span className="tag">{KIND[r.kind] ?? r.kind}</span>
        <span className="text-tertiary" style={{ fontSize: 12 }}>
          {r.platforms?.length ? r.platforms.map(platformName).join(', ') : 'every platform'}
        </span>
      </div>
      {r.kind === 'weak_secret' ? (
        <p className="cmp-rule-test">
          Compares {r.classes?.length ? `every stored ${r.classes.join(' or ')}` : 'every stored credential'}{' '}
          with {r.candidates ?? r.wordlist?.length ?? 0} listed ones, by fingerprint. Which one
          matched is never shown.
        </p>
      ) : (
        <p className="cmp-rule-test">
          {r.within && <>In each block headed <code>{r.within}</code>, a line matching </>}
          <code>{r.pattern}</code>
        </p>
      )}
      {warnings.map((w) => <RuleWarningLine key={w} text={w} />)}
    </div>
  )
}

export function RuleWarningLine({ text }: { text: string }) {
  return (
    <div className="rule-warning" style={{ color: 'var(--text-secondary)' }}>
      <span className="rule-warning-glyph" aria-hidden="true" style={{ color: 'var(--warning-ink)' }}>!</span>
      <span><span className="sr-only">Warning: </span>{text}</span>
    </div>
  )
}

/* --- Waivers -------------------------------------------------------------- */

const WAIVER: Record<WaiverState, { tone: string; label: string }> = {
  active: { tone: 'info', label: 'In force' },
  expired: { tone: 'neutral', label: 'Expired' },
  revoked: { tone: 'neutral', label: 'Withdrawn' },
  renewed: { tone: 'neutral', label: 'Renewed' },
}

export function WaiverBadge({ waiver }: { waiver: ComplianceWaiver }) {
  const w = WAIVER[waiver.state ?? 'active'] ?? WAIVER.active
  return <span className={`badge badge-${w.tone}`}>{w.label}</span>
}

/** "in 12 days", for a date that has not arrived. formatRelative only looks back. */
export function until(iso?: string): string {
  if (!iso) return '—'
  const ms = new Date(iso).getTime() - Date.now()
  if (!isFinite(ms)) return '—'
  if (ms <= 0) return formatRelative(iso)
  const days = Math.floor(ms / 86_400_000)
  if (days >= 1) return `in ${days} ${days === 1 ? 'day' : 'days'}`
  const hours = Math.floor(ms / 3_600_000)
  return hours >= 1 ? `in ${hours} ${hours === 1 ? 'hour' : 'hours'}` : 'within the hour'
}

/* --- Is it getting better? ------------------------------------------------
 *
 * A column a day: devices in violation, and on top of them the devices nobody could
 * assess. Both are drawn because the pair is the finding. A violation count that falls
 * while the unassessed count rises is not an estate improving, it is an estate going
 * unread, and a chart of violations alone draws that as good news.
 *
 * Columns rather than a line, because a day on which no sweep ran has no value and a
 * line would supply one. Such a day keeps its slot and shows a baseline tick. */
export function PostureHistory({ history }: { history: ComplianceSnapshot[] }) {
  const [hover, setHover] = useState<number | null>(null)
  const [showTable, setShowTable] = useState(false)

  const days = useMemo(() => fillDays(history), [history])
  const measured = days.filter((d) => d.posture)

  if (measured.length < 2) {
    return (
      <p className="text-secondary" style={{ margin: 0 }}>
        {measured.length === 0
          ? 'Nothing has been recorded yet.'
          : 'One day has been recorded so far.'}{' '}
        A figure is kept for each day the policy is evaluated, and the trend appears from the
        second.
      </p>
    )
  }

  const outstanding = (p?: CompliancePosture) => (p ? p.fail + p.unknown + p.errored : 0)
  const top = niceCeiling(Math.max(...measured.map((d) => outstanding(d.posture))))
  const active = hover !== null ? days[hover] : null

  return (
    <div className="cmp-history">
      <div className="cmp-history-plot">
        <div className="cmp-history-axis" aria-hidden="true">
          <span>{top.toLocaleString()}</span>
          {top >= 2 && <span>{(top / 2).toLocaleString()}</span>}
          <span>0</span>
        </div>
        <div className="cmp-history-cols" role="img"
          aria-label={`Devices in violation and not assessed, per day over ${days.length} days. The table view lists the figures.`}
          onMouseLeave={() => setHover(null)}>
          {days.map((d, i) => {
            const p = d.posture
            const open = p ? p.unknown + p.errored : 0
            return (
              <div key={d.key} className={`cmp-day${hover === i ? ' cmp-day-on' : ''}`}
                onMouseEnter={() => setHover(i)}>
                {!p && <span className="cmp-day-gap" />}
                {p && open > 0 && (
                  <span className="cmp-day-seg cmp-day-open" style={{ height: `${(open / top) * 100}%` }} />
                )}
                {p && p.fail > 0 && (
                  <span className="cmp-day-seg cmp-day-fail" style={{ height: `${(p.fail / top) * 100}%` }} />
                )}
              </div>
            )
          })}
        </div>
        {active && (
          <div className="cmp-history-tip" style={hover! > days.length / 2 ? { left: 48 } : { right: 6 }}>
            <strong>{active.label}</strong>
            {active.posture ? (
              <>
                <div>{active.posture.fail} in violation</div>
                <div>{active.posture.unknown + active.posture.errored} not assessed</div>
                <div className="text-secondary">
                  {active.posture.pass} compliant · {active.posture.waived} waived
                </div>
              </>
            ) : <div className="text-secondary">nothing was evaluated</div>}
          </div>
        )}
      </div>
      <div className="cmp-history-days" aria-hidden="true">
        <span>{days[0].label}</span><span>{days[days.length - 1].label}</span>
      </div>

      <div className="sla-history-foot">
        <ul className="chart-legend" style={{ margin: 0 }}>
          <li><span className="legend-swatch cmp-day-fail" /> In violation</li>
          <li><span className="legend-swatch cmp-day-open" /> Not assessed</li>
        </ul>
        <button type="button" className="table-view-toggle" onClick={() => setShowTable((v) => !v)}>
          {showTable ? 'Hide table' : 'View as table'}
        </button>
      </div>

      {showTable && (
        <div className="table-scroll" style={{ maxHeight: 280, overflowY: 'auto' }}>
          <table className="sla-table">
            <thead>
              <tr>
                <th>Day</th>
                <th className="num">In violation</th>
                <th className="num">Not assessed</th>
                <th className="num">Waived</th>
                <th className="num">Compliant</th>
                <th className="num">Share</th>
              </tr>
            </thead>
            <tbody>
              {[...days].reverse().map((d) => (
                <tr key={d.key}>
                  <td>{d.label}</td>
                  {d.posture ? (
                    <>
                      <td className="num">{d.posture.fail}</td>
                      <td className="num">{d.posture.unknown + d.posture.errored}</td>
                      <td className="num">{d.posture.waived}</td>
                      <td className="num">{d.posture.pass}</td>
                      <td className="num"><ComplianceShare posture={d.posture} /></td>
                    </>
                  ) : <td colSpan={5} className="text-tertiary">nothing was evaluated</td>}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

type Day = { key: string; label: string; posture?: CompliancePosture }

/** One entry per calendar day from the first snapshot to the last, in UTC, which is how
 *  the server dates them. */
function fillDays(history: ComplianceSnapshot[]): Day[] {
  if (history.length === 0) return []
  const byDay = new Map(history.map((h) => [h.day.slice(0, 10), h.posture]))
  const keys = [...byDay.keys()].sort()
  const out: Day[] = []
  const end = Date.parse(`${keys[keys.length - 1]}T00:00:00Z`)
  for (let t = Date.parse(`${keys[0]}T00:00:00Z`); t <= end; t += 86_400_000) {
    const d = new Date(t)
    const key = d.toISOString().slice(0, 10)
    out.push({
      key, posture: byDay.get(key),
      label: d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' }),
    })
  }
  return out
}

/** The axis top: a round number no smaller than the tallest column, and even, so that
 *  the middle tick is a whole number of devices. */
function niceCeiling(max: number): number {
  if (max <= 1) return Math.max(max, 1)
  const mag = Math.pow(10, Math.floor(Math.log10(max)))
  for (const step of [1, 2, 4, 6, 8, 10]) {
    const top = step * mag
    if (top >= max && top % 2 === 0) return top
  }
  return 10 * mag
}

/** When and why a verdict was last reached, in one line. */
export function judgedOn(r: ComplianceResult): string {
  // Nothing was read, and nothing needed to be: whether one is stored is beside the point.
  if (r.verdict === 'not_applicable') return `Judged ${formatRelative(r.evaluated_at)}.`
  const captured = r.config_captured_at
    ? `on the configuration captured ${formatDateTime(r.config_captured_at)}`
    : 'with no configuration to read'
  return `Judged ${formatRelative(r.evaluated_at)}, ${captured}.`
}
