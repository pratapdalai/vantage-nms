import { useMemo, useState } from 'react'
import {
  api, ApiError,
  type Channel, type ComplianceCatalog, type CompliancePolicy, type CompliancePreview,
  type ComplianceRule, type ComplianceRuleKind, type ComplianceSeverity, type ConfigKind,
  type Device, type Selector,
} from '../lib/api'
import { Banner, Card, Field } from './Primitives'
import { Findings, RuleWarningLine, VerdictBadge } from './ComplianceView'

/* The policy editor.
 *
 * It is built around one failure. A pattern that is one character out matches nothing,
 * and on a "must not appear" rule matching nothing is a pass on every device -- so a
 * broken rule and a clean estate look exactly alike, and the broken one looks better.
 * Nothing about typing a regular expression into a box reveals which has happened.
 *
 * So the form sits beside a trial that runs the draft against the configurations already
 * stored, and says what to make of a trial that finds nothing. It is pressed rather than
 * automatic: it reads up to a few hundred configurations, and for an administrator trying
 * a credential of their own it is an audited act, neither of which should happen once per
 * keystroke. */

interface RuleDraft {
  /** Identity for React only. Rules are edited, removed and renamed; the index and the
   *  name both change under a row while somebody is typing in it. */
  key: number
  name: string
  kind: ComplianceRuleKind
  pattern: string
  within: string
  platforms: string[]
  words: string
  classes: string[]
  remediation: string
}

interface Draft {
  name: string
  standard: string
  description: string
  severity: ComplianceSeverity
  kind: ConfigKind
  enabled: boolean
  selector: Selector
  channelID: string
  rules: RuleDraft[]
}

let nextKey = 1

function ruleDraft(r?: ComplianceRule): RuleDraft {
  return {
    key: nextKey++,
    name: r?.name ?? '',
    kind: r?.kind ?? 'required',
    pattern: r?.pattern ?? '',
    within: r?.within ?? '',
    platforms: r?.platforms ?? [],
    words: (r?.wordlist ?? []).join('\n'),
    classes: r?.classes ?? [],
    remediation: r?.remediation ?? '',
  }
}

function draftOf(p: CompliancePolicy): Draft {
  return {
    name: p.name ?? '',
    standard: p.standard ?? '',
    description: p.description ?? '',
    severity: p.severity,
    kind: p.kind,
    enabled: p.enabled,
    selector: p.selector ?? {},
    channelID: p.channel_id ? String(p.channel_id) : '',
    rules: (p.rules ?? []).length ? p.rules.map(ruleDraft) : [ruleDraft()],
  }
}

const wordsOf = (text: string) => text.split('\n').map((w) => w.trim()).filter(Boolean)

/** The wire form, used for both the trial and the save, so that what was tried is what
 *  is saved. Fields the rule's kind does not use are left out rather than sent empty:
 *  switching a rule from a block check to a line check must not leave the old block
 *  header behind in the stored policy. */
function wireOf(d: Draft, scoped: (k: ComplianceRuleKind) => boolean): Record<string, unknown> {
  return {
    name: d.name.trim(),
    standard: d.standard.trim(),
    description: d.description.trim(),
    severity: d.severity,
    kind: d.kind,
    enabled: d.enabled,
    selector: d.selector,
    channel_id: d.channelID ? Number(d.channelID) : null,
    rules: d.rules.map((r) => ({
      name: r.name.trim(),
      kind: r.kind,
      ...(r.kind === 'weak_secret'
        ? { wordlist: wordsOf(r.words), classes: r.classes }
        // Not trimmed. Leading whitespace in a pattern is how a rule says "inside a block".
        : { pattern: r.pattern }),
      ...(scoped(r.kind) ? { within: r.within } : {}),
      platforms: r.platforms,
      remediation: r.remediation.trim(),
    })),
  }
}

const toggle = <T,>(list: T[], v: T) => (list.includes(v) ? list.filter((x) => x !== v) : [...list, v])

export function ComplianceEditor({
  policy, start, catalog, channels, devices, isAdmin, onClose, onSaved,
}: {
  /** The policy being edited, or null for a new one. */
  policy: CompliancePolicy | null
  /** What a new one starts from: a template, or the server's defaults. */
  start?: CompliancePolicy
  catalog: ComplianceCatalog
  channels: Channel[]
  devices: Device[]
  isAdmin: boolean
  onClose: () => void
  onSaved: (p: CompliancePolicy) => void | Promise<void>
}) {
  const [d, setD] = useState<Draft>(() => draftOf(policy ?? start ?? catalog.defaults))
  // The stamp of the copy this draft was made from, taken once. The page behind goes on
  // re-reading the policy while the form is open, and sending the newest stamp with the
  // older draft would overwrite somebody's edit while claiming to have seen it.
  const [readAt] = useState(policy?.updated_at)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const [trying, setTrying] = useState(false)
  const [tryError, setTryError] = useState('')
  const [trial, setTrial] = useState<{ of: string; preview: CompliancePreview; policy: CompliancePolicy } | null>(null)

  const scoped = (k: ComplianceRuleKind) => catalog.rule_kinds.find((x) => x.kind === k)?.scoped ?? false
  const wire = wireOf(d, scoped)
  const fingerprint = JSON.stringify([wire.rules, wire.selector, wire.kind])
  // A trial of a draft that has since been changed describes a policy nobody is about to
  // save. It stays on screen, because comparing against it is useful, and is marked.
  const stale = trial !== null && trial.of !== fingerprint

  // Warnings are the server's, recomputed for whatever it was last shown: the last trial,
  // or the stored policy until something is changed.
  const [untouched] = useState(fingerprint)
  const warningsAt = (i: number): string[] => {
    if (trial && !stale) return trial.policy.rules[i]?.warnings ?? []
    if (policy && fingerprint === untouched) return policy.rules[i]?.warnings ?? []
    return []
  }

  const setRule = (key: number, change: Partial<RuleDraft>) =>
    setD({ ...d, rules: d.rules.map((r) => (r.key === key ? { ...r, ...change } : r)) })

  const tryIt = async () => {
    setTrying(true)
    setTryError('')
    try {
      const r = await api.previewCompliancePolicy(
        { ...wire, name: wire.name || 'Unnamed draft' }, policy?.id)
      setTrial({ of: fingerprint, ...r })
    } catch (e) {
      setTryError(e instanceof ApiError ? e.message : 'Could not try that draft.')
    } finally {
      setTrying(false)
    }
  }

  const save = async () => {
    setSaving(true)
    setError('')
    try {
      const r = await api.saveCompliancePolicy(
        readAt ? { ...wire, updated_at: readAt } : wire, policy?.id)
      await onSaved(r.policy)
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Could not save that policy.')
      setSaving(false)
    }
  }

  const defaultWords = useMemo(() => {
    const words = new Set<string>()
    for (const t of catalog.templates) {
      for (const r of t.policy.rules) for (const w of r.wordlist ?? []) words.add(w)
    }
    return [...words]
  }, [catalog])

  return (
    <Card
      title={policy ? `Edit “${policy.name}”` : 'New compliance policy'}
      actions={<button className="btn btn-sm" onClick={onClose}>Cancel</button>}
    >
      {error && <div style={{ marginBottom: 14 }}><Banner tone="error">{error}</Banner></div>}

      <div className="rule-editor">
        <div>
          <div className="grid grid-2">
            <Field label="Name" hint="The control, as you would say it to an auditor.">
              <input value={d.name} maxLength={catalog.limits.max_name} autoFocus={!policy}
                aria-label="Policy name" placeholder="Management access"
                onChange={(e) => setD({ ...d, name: e.target.value })} />
            </Field>
            <Field label="Reference"
              hint="The clause this answers to, if there is one. Quoted in the export; the product does not check it means anything.">
              <input value={d.standard} maxLength={catalog.limits.max_name}
                aria-label="Reference" placeholder="CIS IOS 17.x, 1.2"
                onChange={(e) => setD({ ...d, standard: e.target.value })} />
            </Field>
            <Field label="How much a violation matters"
              hint="Orders the page and sets how loudly a violation is announced.">
              <select value={d.severity} aria-label="Severity"
                onChange={(e) => setD({ ...d, severity: e.target.value as ComplianceSeverity })}>
                {[...catalog.severities].reverse().map((s) => (
                  <option key={s.severity} value={s.severity}>{s.label}</option>
                ))}
              </select>
            </Field>
            <Field label="Announce to"
              hint="One message when devices fall into violation, naming them and quoting nothing. Channels that page are not offered: nothing is down, and it will be exactly as misconfigured in the morning.">
              <select value={d.channelID} aria-label="Announce to"
                onChange={(e) => setD({ ...d, channelID: e.target.value })}>
                <option value="">Nowhere — show it on this page only</option>
                {channels.filter((c) => c.kind !== 'pagerduty').map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} ({c.kind}){c.enabled ? '' : ' — switched off'}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Configuration read"
              hint={d.kind === 'startup'
                ? 'What the device will be after a reload. Platforms that keep no separate startup configuration are reported as not applicable.'
                : 'What the device is doing now.'}>
              <select value={d.kind} aria-label="Configuration read"
                onChange={(e) => setD({ ...d, kind: e.target.value as ConfigKind })}>
                {catalog.config_kinds.map((k) => <option key={k} value={k}>{k}</option>)}
              </select>
            </Field>
            <Field label="Notes" hint="Why this is a rule here, for whoever inherits it.">
              <input value={d.description} maxLength={catalog.limits.max_text}
                aria-label="Notes"
                onChange={(e) => setD({ ...d, description: e.target.value })} />
            </Field>
          </div>

          <Scope selector={d.selector} devices={devices}
            onChange={(selector) => setD({ ...d, selector })} />

          <h3 style={{ margin: '20px 0 2px' }}>Rules</h3>
          <p className="card-note" style={{ margin: '0 0 10px' }}>
            A device is compliant when every rule that applies to its platform holds. A rule
            for another platform is skipped, never counted as passed.
          </p>
          <div className="stack">
            {d.rules.map((r, i) => (
              <RuleFields key={r.key} rule={r} index={i} catalog={catalog} isAdmin={isAdmin}
                defaultWords={defaultWords} warnings={warningsAt(i)}
                onChange={(change) => setRule(r.key, change)}
                onRemove={d.rules.length > 1
                  ? () => setD({ ...d, rules: d.rules.filter((x) => x.key !== r.key) })
                  : undefined} />
            ))}
          </div>
          <button className="btn btn-sm" style={{ marginTop: 10 }}
            disabled={d.rules.length >= catalog.limits.max_rules}
            onClick={() => setD({ ...d, rules: [...d.rules, ruleDraft()] })}>
            Add a rule
          </button>

          <label className="sla-check" style={{ marginTop: 16 }}>
            <input type="checkbox" checked={d.enabled}
              onChange={(e) => setD({ ...d, enabled: e.target.checked })} />
            <span>
              <strong>Check this policy</strong>
              <small>
                Switched off, it keeps its rules, its exceptions and its history, but holds no
                verdicts and counts towards nothing.
              </small>
            </span>
          </label>

          <div className="row" style={{ marginTop: 14 }}>
            <button className="btn btn-primary" onClick={() => void save()}
              disabled={saving || !d.name.trim()}>
              {saving ? 'Saving…' : policy ? 'Save changes' : 'Create policy'}
            </button>
            <button className="btn" onClick={onClose}>Cancel</button>
          </div>
        </div>

        <Trial trial={trial} stale={stale} busy={trying} error={tryError}
          max={catalog.limits.preview_max_devices} onTry={() => void tryIt()} />
      </div>
    </Card>
  )
}

/* --- Which devices --------------------------------------------------------- */

function Scope({
  selector: s, devices, onChange,
}: {
  selector: Selector
  devices: Device[]
  onChange: (s: Selector) => void
}) {
  const roles = useMemo(() => [...new Set(devices.map((x) => x.role).filter(Boolean))].sort(), [devices])
  const platforms = useMemo(() => [...new Set(devices.map((x) => x.platform).filter(Boolean))].sort(), [devices])
  const set = (key: 'roles' | 'platforms' | 'device_ids', next: string[] | number[]) =>
    onChange({ ...s, [key]: next.length ? next : undefined })

  // Criteria this form has no control for, set through the API. Kept and shown: an editor
  // that silently dropped them would widen the policy to the whole estate on the next
  // save, by somebody who never saw they were there.
  const other: string[] = []
  if (s.site_ids?.length) other.push(`${s.site_ids.length} ${s.site_ids.length === 1 ? 'site' : 'sites'}`)
  if (s.labels && Object.keys(s.labels).length) {
    other.push(Object.entries(s.labels).map(([k, v]) => `${k}=${v}`).join(', '))
  }

  // Roles and platforms already chosen are offered even when no device has them now, or
  // the choice could be seen in the summary and not undone.
  const offered = (known: string[], chosen?: string[]) => [...new Set([...known, ...(chosen ?? [])])]

  return (
    <div style={{ marginTop: 6 }}>
      <h3 style={{ margin: '14px 0 2px' }}>Devices in scope</h3>
      <p className="card-note" style={{ margin: '0 0 10px' }}>
        With nothing chosen, every device. That is usually right: the rules say which platforms
        they are for, and a device none of them speaks to is reported as not applicable.
      </p>
      {roles.length > 0 && (
        <div className="chip-row">
          <span className="chip-label">Roles</span>
          {offered(roles, s.roles).map((r) => (
            <button key={r} type="button" aria-pressed={s.roles?.includes(r) ?? false}
              className={`chip${s.roles?.includes(r) ? ' chip-on' : ''}`}
              onClick={() => set('roles', toggle(s.roles ?? [], r))}>{r}</button>
          ))}
        </div>
      )}
      {platforms.length > 0 && (
        <div className="chip-row">
          <span className="chip-label">Platforms</span>
          {offered(platforms, s.platforms).map((p) => (
            <button key={p} type="button" aria-pressed={s.platforms?.includes(p) ?? false}
              className={`chip${s.platforms?.includes(p) ? ' chip-on' : ''}`}
              onClick={() => set('platforms', toggle(s.platforms ?? [], p))}>{p}</button>
          ))}
        </div>
      )}
      <div className="chip-row">
        <span className="chip-label">Devices</span>
        <select value="" aria-label="Add a device to the scope" style={{ width: 210 }}
          onChange={(e) => {
            const id = Number(e.target.value)
            if (id) set('device_ids', [...(s.device_ids ?? []), id])
          }}>
          <option value="">Add a device…</option>
          {devices.filter((x) => !s.device_ids?.includes(x.id))
            .map((x) => <option key={x.id} value={x.id}>{x.hostname}</option>)}
        </select>
        {(s.device_ids ?? []).map((id) => {
          const name = devices.find((x) => x.id === id)?.hostname ?? `device ${id}`
          return (
            <button key={id} type="button" className="chip chip-on" aria-label={`Remove ${name}`}
              onClick={() => set('device_ids', (s.device_ids ?? []).filter((x) => x !== id))}>
              {name} ×
            </button>
          )
        })}
      </div>
      {other.length > 0 && (
        <p className="card-note" style={{ marginBottom: 0 }}>
          Also limited to {other.join(' and ')}, which was set through the API and is kept as it is.
        </p>
      )}
    </div>
  )
}

/* --- One rule -------------------------------------------------------------- */

const PATTERN_LABEL: Record<ComplianceRuleKind, string> = {
  forbidden: 'No line may match',
  required: 'Some line must match',
  block_required: 'Each block must contain a line matching',
  block_forbidden: 'No block may contain a line matching',
  weak_secret: '',
}

function RuleFields({
  rule: r, index, catalog, isAdmin, defaultWords, warnings, onChange, onRemove,
}: {
  rule: RuleDraft
  index: number
  catalog: ComplianceCatalog
  isAdmin: boolean
  defaultWords: string[]
  warnings: string[]
  onChange: (change: Partial<RuleDraft>) => void
  onRemove?: () => void
}) {
  const kind = catalog.rule_kinds.find((k) => k.kind === r.kind)
  const n = index + 1
  return (
    <fieldset className="cmp-rule-edit">
      <legend>Rule {n}</legend>
      <div className="grid grid-2">
        <Field label="What it says" hint="Shown against every device that breaks it.">
          <input value={r.name} aria-label={`Rule ${n} name`} maxLength={catalog.limits.max_name}
            placeholder="Remote sessions use SSH only"
            onChange={(e) => onChange({ name: e.target.value })} />
        </Field>
        <Field label="How it is checked" hint={kind?.describe}>
          <select value={r.kind} aria-label={`Rule ${n} check`}
            onChange={(e) => onChange({ kind: e.target.value as ComplianceRuleKind })}>
            {catalog.rule_kinds.map((k) => <option key={k.kind} value={k.kind}>{k.label}</option>)}
          </select>
        </Field>
      </div>

      {kind?.scoped && (
        <Field label="In every block whose header matches">
          <input className="mono" value={r.within} aria-label={`Rule ${n} block header`}
            spellCheck={false} maxLength={catalog.limits.max_pattern} placeholder="^line vty\b"
            onChange={(e) => onChange({ within: e.target.value })} />
        </Field>
      )}

      {r.kind === 'weak_secret' ? (
        <>
          <Field label="Credentials to look for"
            hint={<>
              One per line, matched exactly.{' '}
              {isAdmin
                ? 'Trying or saving one that is not a well-known default is recorded in the audit log, without the credential, because the answer says whether a device uses it.'
                : 'Any well-known default may be listed. Adding another is an administrator’s action, because the answer says whether a device uses it.'}
              {' '}A finding never says which one matched.
            </>}>
            <textarea value={r.words} rows={5} spellCheck={false} aria-label={`Rule ${n} credentials`}
              onChange={(e) => onChange({ words: e.target.value })} />
          </Field>
          {defaultWords.length > 0 && (
            <button type="button" className="btn btn-sm" style={{ marginBottom: 12 }}
              onClick={() => onChange({ words: [...new Set([...wordsOf(r.words), ...defaultWords])].join('\n') })}>
              Add the well-known defaults
            </button>
          )}
          <div className="chip-row">
            <span className="chip-label">Kinds</span>
            {catalog.secret_classes.map((c) => (
              <button key={c.class} type="button" title={c.describe}
                aria-pressed={r.classes.includes(c.class)}
                className={`chip${r.classes.includes(c.class) ? ' chip-on' : ''}`}
                onClick={() => onChange({ classes: toggle(r.classes, c.class) })}>{c.class}</button>
            ))}
            {r.classes.length === 0 && <span className="text-tertiary" style={{ fontSize: 12 }}>all of them</span>}
          </div>
        </>
      ) : (
        <Field label={PATTERN_LABEL[r.kind]}
          hint="A regular expression, tried against one line at a time. Lines inside a block begin with spaces, so a pattern anchored with ^ has to allow for them. Credentials are stored masked and cannot be matched, and what a banner says is read only by a block rule for ^banner. Text in quotes that runs over several lines, as FortiOS allows, is not read at all.">
          <input className="mono" value={r.pattern} aria-label={`Rule ${n} pattern`}
            spellCheck={false} maxLength={catalog.limits.max_pattern}
            placeholder={kind?.scoped ? '^\\s+transport input ssh\\s*$' : '^service password-encryption\\s*$'}
            onChange={(e) => onChange({ pattern: e.target.value })} />
        </Field>
      )}

      <div className="chip-row">
        <span className="chip-label">For</span>
        {catalog.platforms.map((p) => (
          <button key={p.key} type="button" title={p.key} aria-pressed={r.platforms.includes(p.key)}
            className={`chip${r.platforms.includes(p.key) ? ' chip-on' : ''}`}
            onClick={() => onChange({ platforms: toggle(r.platforms, p.key) })}>{p.name}</button>
        ))}
        {r.platforms.length === 0 && (
          <span className="text-tertiary" style={{ fontSize: 12 }}>every platform</span>
        )}
      </div>

      <Field label="How to fix it" hint="Shown beside each violation. The commands, if it comes down to commands.">
        <textarea value={r.remediation} rows={2} spellCheck={false} aria-label={`Rule ${n} remediation`}
          maxLength={catalog.limits.max_text} style={{ minHeight: 52 }}
          onChange={(e) => onChange({ remediation: e.target.value })} />
      </Field>

      {warnings.map((w) => <RuleWarningLine key={w} text={w} />)}
      {onRemove && (
        <button type="button" className="btn btn-sm btn-danger" onClick={onRemove}>
          Remove rule {n}
        </button>
      )}
    </fieldset>
  )
}

/* --- The trial ------------------------------------------------------------- */

function Trial({
  trial, stale, busy, error, max, onTry,
}: {
  trial: { preview: CompliancePreview; policy: CompliancePolicy } | null
  stale: boolean
  busy: boolean
  error: string
  max: number
  onTry: () => void
}) {
  const p = trial?.preview
  const ps = p?.posture
  return (
    <aside className="rule-preview" aria-live="polite">
      <div className="row" style={{ marginBottom: 6 }}>
        <h3 style={{ flex: 1 }}>What it would find</h3>
        <button className="btn btn-sm" onClick={onTry} disabled={busy}>
          {busy ? 'Trying…' : trial ? 'Try again' : 'Try it'}
        </button>
      </div>
      <p className="card-note" style={{ marginTop: 0 }}>
        Runs this draft against the configurations already stored. Nothing is saved, nobody
        is told, and no device is contacted.
      </p>
      {error && <Banner tone="error">{error}</Banner>}

      {trial && p && ps && (
        <div className="stack-sm" style={{ marginTop: 10, opacity: stale ? 0.6 : 1 }}>
          {stale && (
            <Banner tone="info">The draft has changed since this was run. Try it again.</Banner>
          )}
          {p.in_scope === 0 ? (
            <Banner tone="warn">No device is in scope, so this policy would check nothing.</Banner>
          ) : (
            <>
              <dl className="cmp-tally">
                <div><dt>In violation</dt><dd style={{ color: ps.fail ? 'var(--critical-ink)' : undefined }}>{ps.fail}</dd></div>
                <div><dt>Compliant</dt><dd>{ps.pass}</dd></div>
                {ps.waived > 0 && <div><dt>Waived</dt><dd>{ps.waived}</dd></div>}
                <div><dt>Not assessed</dt><dd>{ps.unknown}</dd></div>
                {ps.errored > 0 && <div><dt>Check failed</dt><dd>{ps.errored}</dd></div>}
                <div><dt>Not applicable</dt><dd>{ps.not_applicable}</dd></div>
              </dl>
              <p className="card-note" style={{ marginTop: 0 }}>
                {p.sampled
                  ? `${p.evaluated} of the ${p.in_scope.toLocaleString()} devices in scope, spread evenly by hostname. A trial reads at most ${max}; saving checks them all.`
                  : `${p.in_scope} ${p.in_scope === 1 ? 'device' : 'devices'} in scope, and the draft was tried on ${p.in_scope === 1 ? 'it' : 'all of them'}.`}
                {ps.unknown + ps.errored > 0 && ` ${ps.unknown + ps.errored} could not be judged${p.omitted === 0 ? '; each says why below' : ''}.`}
              </p>
              {ps.assessed === 0 && ps.unknown === 0 && ps.errored === 0 && (
                <Banner tone="warn">
                  No rule applies to any device in scope, so this policy would never say
                  anything. Check the platforms each rule is for.
                </Banner>
              )}
              {ps.fail === 0 && ps.pass > 0 && (
                <Banner tone="info">
                  Nothing {ps.unknown + ps.errored > 0 ? 'that could be judged ' : ''}is in violation. A pattern that is one character out looks exactly
                  like this, so before trusting it, try the rule against a device you know
                  breaks it.
                </Banner>
              )}
            </>
          )}

          {p.results.filter((r) => r.verdict !== 'not_applicable').map((r) => (
            <details key={r.device_id} className="cmp-trial-device">
              <summary>
                <VerdictBadge verdict={r.verdict} /> <strong>{r.hostname}</strong>{' '}
                <span className="text-tertiary">{r.platform}</span>
              </summary>
              <Findings result={r} />
            </details>
          ))}
          {p.omitted > 0 && (
            <p className="card-note">
              {p.omitted.toLocaleString()} more {p.omitted === 1 ? 'is' : 'are'} counted above and not listed. Violations are
              listed first.
            </p>
          )}
        </div>
      )}
    </aside>
  )
}
