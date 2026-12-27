import { Fragment } from 'react'
import type { BackupOutcome, ConfigDiff, ConfigHealth } from '../lib/api'

/* Shared renderings for stored configuration.
 *
 * Everything drawn here is the REDACTED copy: each credential in a stored
 * configuration has already been replaced, server-side, by a keyed fingerprint of
 * the form [secret:class:abc123]. The real bytes are reachable only through the
 * audited administrator download, so nothing in this file needs to handle them --
 * and deliberately cannot.
 *
 * The fingerprint is why a masked secret is still useful. A secret blanked to a
 * constant makes a rotation invisible; a keyed fingerprint renders identically while
 * the value is unchanged and differently once it is rotated, which is exactly the
 * question an operator asks of a configuration diff. */

// Matches the product's own masking. "unknown" appears where a secret was recognised
// but its value could not be fingerprinted, which is rare and still a mask.
const SECRET_TOKEN = /(\[secret:[a-z]+:(?:[0-9a-f]{6}|unknown)\])/g

const CLASS_HELP: Record<string, string> = {
  password: 'A password or shared secret in a form the device can reverse.',
  hash: 'A password hash. Not reversible, but crackable offline, so it is still a secret.',
  community: 'An SNMP community string — a password that grants read or write access.',
  key: 'A routing, management or authentication key.',
  psk: 'A pre-shared key for a VPN or wireless network.',
  cert: 'A certificate or private key block.',
  token: 'An API token or bearer credential.',
}

function tokenTitle(token: string): string {
  const cls = token.slice('[secret:'.length).split(':')[0]
  return `${CLASS_HELP[cls] ?? 'A credential.'} The six characters are a keyed fingerprint of the value, not the value itself: an unchanged secret always renders the same way, and a rotated one renders differently.`
}

/** Renders a line of stored configuration, marking the product's own masking. */
export function RedactedText({ text }: { text: string }) {
  const parts = text.split(SECRET_TOKEN)
  return (
    <>
      {parts.map((part, i) =>
        i % 2 === 1
          ? <span key={i} className="secret-token" title={tokenTitle(part)}>{part}</span>
          : <Fragment key={i}>{part}</Fragment>,
      )}
    </>
  )
}

const HEALTH: Record<ConfigHealth, { tone: string; glyph: string; label: string; help: string }> = {
  ok: {
    tone: 'good', glyph: '●', label: 'Current',
    help: 'Backed up, and the last attempt succeeded.',
  },
  never: {
    tone: 'neutral', glyph: '?', label: 'Never run',
    help: 'Backups are on for this device but nothing has been attempted yet.',
  },
  failing: {
    tone: 'critical', glyph: '✕', label: 'Failing',
    help: 'Three or more consecutive failures. Whatever is wrong is not transient.',
  },
  failed: {
    tone: 'serious', glyph: '▲', label: 'Last failed',
    help: 'The last attempt failed. Earlier versions, if any, are still held.',
  },
  // Skipped is kept apart from failed throughout the product. An estate where two
  // hundred devices have no SSH credential is a setup problem; reporting it as two
  // hundred failures buries the three devices that are actually broken.
  skipped: {
    tone: 'warning', glyph: '⊘', label: 'Skipped',
    help: 'Never attempted — no SSH credential, or this build has no configuration commands for the platform.',
  },
  off: {
    tone: 'neutral', glyph: '⊘', label: 'Off',
    help: 'Configuration backup is turned off for this device.',
  },
  empty: {
    tone: 'warning', glyph: '!', label: 'Nothing stored',
    help: 'The device answered but no configuration has been stored.',
  },
}

export function ConfigHealthBadge({ health }: { health: ConfigHealth }) {
  const h = HEALTH[health] ?? HEALTH.never
  return (
    <span className={`badge badge-${h.tone}`} title={h.help}>
      <span className="glyph" aria-hidden="true">{h.glyph}</span>
      {h.label}
    </span>
  )
}

const OUTCOME: Record<BackupOutcome, { tone: string; glyph: string; label: string; help: string }> = {
  stored: { tone: 'good', glyph: '✓', label: 'Stored', help: 'Something changed, so a new version was written.' },
  unchanged: {
    tone: 'neutral', glyph: '=', label: 'Unchanged',
    help: 'The device answered and matched the version already held. Recorded, because "we checked and it is the same" must not look like "we never checked".',
  },
  failed: { tone: 'critical', glyph: '✕', label: 'Failed', help: 'Tried, and did not yield a usable configuration.' },
  skipped: { tone: 'warning', glyph: '⊘', label: 'Skipped', help: 'Not attempted. See the reason beside it.' },
}

export function OutcomeBadge({ outcome }: { outcome: BackupOutcome }) {
  const o = OUTCOME[outcome] ?? OUTCOME.skipped
  return (
    <span className={`badge badge-${o.tone}`} title={o.help}>
      <span className="glyph" aria-hidden="true">{o.glyph}</span>
      {o.label}
    </span>
  )
}

/* Unsaved work has three states, not two.
 *
 * A device whose running configuration differs from its startup configuration will
 * lose the difference on the next reload — that is a finding. A device with no
 * separate startup configuration has nothing to compare, which is neither saved nor
 * unsaved; rendering it as "saved" would report every Juniper and FortiGate in the
 * estate as safe on no evidence at all. */
export function UnsavedBadge({ unsaved }: { unsaved: boolean | null | undefined }) {
  if (unsaved === null || unsaved === undefined) {
    return <span className="tag" title="This platform commits configuration as it is entered; there is no separate startup configuration to compare.">n/a</span>
  }
  if (unsaved) {
    return (
      <span className="badge badge-warning" title="The running configuration differs from the startup configuration. This work will be lost on reload.">
        <span className="glyph" aria-hidden="true">!</span>Unsaved
      </span>
    )
  }
  return (
    <span className="badge badge-good" title="The running and startup configurations matched at the last capture.">
      <span className="glyph" aria-hidden="true">✓</span>Saved
    </span>
  )
}

/** Renders a configuration diff, hunk by hunk, with the block each change sits in. */
export function DiffView({ diff, kind }: { diff: ConfigDiff; kind?: string }) {
  const hunks = diff.hunks ?? []

  if (diff.identical) {
    return (
      <div className="chart-empty">
        These two versions are identical once volatile lines are stripped.
        {diff.from_version === 0 && ' There is no earlier version to compare against.'}
      </div>
    )
  }
  if (hunks.length === 0) {
    return <div className="chart-empty">No changes to show.</div>
  }

  return (
    <div className="stack-sm">
      <div className="diff-summary">
        <span className="diff-count diff-count-add">+{diff.added}</span>
        <span className="diff-count diff-count-del">−{diff.removed}</span>
        <span style={{ color: 'var(--text-secondary)' }}>
          {hunks.length} change{hunks.length === 1 ? '' : 's'}
          {kind ? ` in the ${kind} configuration` : ''}
          {diff.from_version > 0
            ? `, v${diff.from_version} → v${diff.to_version}`
            : `, first stored version`}
        </span>
        {diff.secrets_changed > 0 && (
          <span
            className="badge badge-warning"
            title="A masked credential differs between these two versions. The product can tell you that it rotated without showing you either value — that is what the keyed fingerprint is for."
          >
            <span className="glyph" aria-hidden="true">⚿</span>
            {diff.secrets_changed} credential{diff.secrets_changed === 1 ? '' : 's'} rotated
          </span>
        )}
      </div>

      {diff.truncated && (
        <div className="diff-clipped">
          This comparison was larger than the display cap and has been clipped. The
          counts above are the full totals; the hunks below are a prefix of them. A
          whole-configuration replacement produces tens of thousands of edits, and
          sending them all is how a change page becomes a way to hang a browser.
        </div>
      )}

      <div className="diff">
        {hunks.map((h, i) => (
          <div className="diff-hunk" key={i}>
            <div className="diff-section">
              <span className="mono diff-range">
                @@ −{h.old_start},{h.old_count} +{h.new_start},{h.new_count} @@
              </span>
              {h.section
                ? <span className="diff-section-name mono">{h.section}</span>
                : <span className="diff-section-name diff-section-top">top level</span>}
            </div>
            {h.lines.map((l, j) => (
              <div
                key={j}
                className={`diff-line ${l.op === '+' ? 'diff-add' : l.op === '-' ? 'diff-del' : 'diff-ctx'}`}
              >
                <span className="diff-no" aria-hidden="true">{l.old_no || ''}</span>
                <span className="diff-no" aria-hidden="true">{l.new_no || ''}</span>
                <span className="diff-op">{l.op === '=' ? ' ' : l.op}</span>
                <span className="diff-text">
                  <RedactedText text={l.text} />
                  {l.secret && (
                    <span className="sr-only">
                      {' '}(this line contains a masked credential)
                    </span>
                  )}
                </span>
              </div>
            ))}
          </div>
        ))}
      </div>
    </div>
  )
}
