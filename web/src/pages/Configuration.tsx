import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  api, type ConfigDiff, type ConfigKind, type ConfigMatch, type ConfigState,
  type ConfigSummary, type ConfigVersion, type MaskingBacklog, type User,
} from '../lib/api'
import { Banner, Card, Empty, Spinner, Stat } from '../components/Primitives'
import { ConfigHealthBadge, DiffView, RedactedText, UnsavedBadge } from '../components/ConfigView'
import { compactNumber, formatDateTime, formatRelative, titleCase } from '../lib/format'

/* The configuration page answers three questions, and they are different enough to be
 * separate views rather than one table with more columns:
 *
 *   - Is every device actually backed up?  (estate)
 *   - What changed, where, and who did it? (changes)
 *   - Which devices still have this line?  (search)
 *
 * The third is the one that justifies keeping configurations at all, and it is
 * answered over the redacted copy -- so a search for a password finds nothing, which
 * is the point rather than a limitation. */

const HEALTH_FILTERS: { value: string; label: string; help: string }[] = [
  { value: '', label: 'All', help: 'Every monitored device' },
  { value: 'ok', label: 'Current', help: 'Backed up and succeeding' },
  { value: 'never', label: 'Never run', help: 'Enabled but never attempted' },
  { value: 'failing', label: 'Failing', help: 'Three or more consecutive failures' },
  { value: 'failed', label: 'Last failed', help: 'The most recent attempt failed' },
  { value: 'skipped', label: 'Skipped', help: 'Not attempted — missing a credential, or an unsupported platform' },
  { value: 'unsaved', label: 'Unsaved work', help: 'Running differs from startup; the difference is lost on reload' },
  { value: 'off', label: 'Off', help: 'Backup turned off for the device' },
]

type Tab = 'estate' | 'changes' | 'search'

export function ConfigurationPage({ user }: { user: User }) {
  const [tab, setTab] = useState<Tab>('estate')
  const [summary, setSummary] = useState<ConfigSummary | null>(null)
  const [scheduled, setScheduled] = useState(true)
  const [baselineRules, setBaselineRules] = useState(0)
  const [waiting, setWaiting] = useState<MaskingBacklog | null>(null)
  const [error, setError] = useState('')

  // Three states, not two: open-and-loading is its own, or clicking a row in the change
  // list does nothing visible until the server answers.
  const [diffOpen, setDiffOpen] = useState(false)
  const [diff, setDiff] = useState<
    { diff: ConfigDiff; hostname: string; kind: string } | null
  >(null)
  const [diffError, setDiffError] = useState('')

  const loadSummary = useCallback(() => {
    api.configSummary()
      .then((r) => {
        setSummary(r.summary)
        setScheduled(r.scheduler_enabled)
        setBaselineRules(r.redaction_baseline_rules)
        setWaiting(r.masking.total > 0 ? r.masking.waiting : null)
        setError('')
      })
      .catch((e) => setError(e.message))
  }, [])

  useEffect(() => {
    loadSummary()
    const t = setInterval(loadSummary, 60_000)
    return () => clearInterval(t)
  }, [loadSummary])

  const closeDiff = useCallback(() => {
    setDiffOpen(false)
    setDiff(null)
    setDiffError('')
  }, [])

  // Escape closes the diff, as it does the event drawer: a panel that can only be
  // dismissed with the mouse is a panel somebody will fight with.
  useEffect(() => {
    if (!diffOpen) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') closeDiff() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [diffOpen, closeDiff])

  const openDiff = useCallback((versionId: number) => {
    setDiffOpen(true)
    setDiffError('')
    setDiff(null)
    api.configDiff(versionId)
      .then((r) => setDiff({ diff: r.diff, hostname: r.device.hostname, kind: r.kind }))
      .catch((e) => setDiffError(e.message))
  }, [])

  if (error) return <Banner tone="error">{error}</Banner>
  if (!summary) return <Spinner />

  return (
    <div className="stack">
      {!scheduled && (
        <Banner tone="info">
          No running server backs up on a schedule, so nothing is captured automatically. Set{' '}
          <span className="mono">backup.enabled: true</span> in the configuration of at
          least one (or <span className="mono">VANTAGE_BACKUP_ENABLED=1</span>) to
          turn it on. <strong>Back up now</strong> still works device by device without it.
        </Banner>
      )}

      {summary.host_key_alerts > 0 && (
        <Banner tone="error">
          {summary.host_key_alerts} device{summary.host_key_alerts === 1 ? '' : 's'} presented
          an SSH host key that does not match the one first recorded, and {summary.host_key_alerts === 1 ? 'its' : 'their'}{' '}
          backup was refused. That is what a replaced device looks like — and also what an
          interception looks like. Open the device and clear the recorded key once you know
          which it was.
        </Banner>
      )}

      {waiting && <MaskingBanner waiting={waiting} />}

      <div className="grid grid-4">
        <Stat
          label="Devices backed up"
          value={`${summary.with_backup} / ${summary.devices}`}
          sub={`${summary.enabled} enabled for backup`}
          tone={summary.with_backup < summary.enabled ? 'warning' : 'good'}
        />
        <Stat
          label="Never run"
          value={compactNumber(summary.never_run)}
          sub="Enabled, not yet attempted"
          tone={summary.never_run > 0 ? 'warning' : undefined}
          glyph={summary.never_run > 0 ? '?' : undefined}
        />
        <Stat
          label="Failing"
          value={compactNumber(summary.failing)}
          sub={`${summary.skipped} skipped for a known reason`}
          tone={summary.failing > 0 ? 'critical' : 'good'}
          glyph={summary.failing > 0 ? '✕' : undefined}
        />
        <Stat
          label="Unsaved work"
          value={compactNumber(summary.unsaved)}
          sub="Running differs from startup"
          tone={summary.unsaved > 0 ? 'warning' : undefined}
          glyph={summary.unsaved > 0 ? '!' : undefined}
        />
        <Stat
          label="Changes, 24h"
          value={compactNumber(summary.changes_24h)}
          sub={`${summary.changes_7d} in 7 days`}
        />
        <Stat
          label="Unattributed, 24h"
          value={compactNumber(summary.unattributed_24h)}
          sub="Changed with nobody named"
          tone={summary.unattributed_24h > 0 ? 'warning' : undefined}
        />
        <Stat
          label="Versions held"
          value={compactNumber(summary.versions)}
          sub="Across every device and kind"
        />
        <Stat
          label="Redaction rules"
          value={baselineRules}
          sub="Baseline no driver can lower"
        />
      </div>

      <div className="seg" role="tablist" aria-label="Configuration views">
        {([
          ['estate', 'Estate'],
          ['changes', 'Changes'],
          ['search', 'Search configurations'],
        ] as [Tab, string][]).map(([v, label]) => (
          <button
            key={v}
            role="tab"
            aria-selected={tab === v}
            className={tab === v ? 'active' : undefined}
            onClick={() => setTab(v)}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'estate' && <EstateView onBackedUp={loadSummary} />}
      {tab === 'changes' && <ChangesView onOpenDiff={openDiff} />}
      {tab === 'search' && <SearchView />}

      {user.role === 'admin' && <MaskAgain onQueued={loadSummary} />}

      {diffOpen && (
        <div
          className="drawer-backdrop"
          onClick={closeDiff}
          role="presentation"
        >
          <aside
            className="drawer"
            role="dialog"
            aria-label="Configuration diff"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="drawer-head">
              <div>
                <div style={{ color: 'var(--text-secondary)', fontSize: 12 }}>
                  Configuration change
                </div>
                <h2>{diff?.hostname ?? 'Diff'}</h2>
              </div>
              <button className="btn btn-sm" onClick={closeDiff}>Close</button>
            </div>
            {diffError && <Banner tone="error">{diffError}</Banner>}
            {!diff && !diffError && <Spinner />}
            {diff && (
              <>
                <DiffView diff={diff.diff} kind={diff.kind} />
                <p className="drawer-note" style={{ marginTop: 16 }}>
                  Credentials are shown as a keyed fingerprint, so this copy is not
                  restorable. An administrator can download the device's real bytes from
                  the device page; that read is recorded in the audit log.
                </p>
              </>
            )}
          </aside>
        </div>
      )}

      {user.role === 'viewer' && (
        <p className="card-note">
          Your account can read stored configurations but cannot trigger a backup or
          turn one off.
        </p>
      )}
    </div>
  )
}

/* Shown only while something is withheld. On a working node that is the few minutes after
 * an upgrade; if it does not go away, the text is sealed under a key this node lacks. */
function MaskingBanner({ waiting }: { waiting: MaskingBacklog }) {
  const parts = [
    [waiting.versions, 'configuration version'],
    [waiting.templates, 'template'],
    [waiting.jobs + waiting.tasks, 'change record'],
  ].filter(([n]) => (n as number) > 0)
    .map(([n, what]) => `${n} ${what}${n === 1 ? '' : 's'}`)
  return (
    <Banner tone="warn">
      {parts.join(', ')} still to be masked again under the current rules. Each is
      hidden until then, or masked first when somebody opens it. If this number stops
      falling, the server log says why.
    </Banner>
  )
}

function MaskAgain({ onQueued }: { onQueued: () => void }) {
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState('')
  const [error, setError] = useState('')

  const run = async () => {
    if (!window.confirm(
      'Mask every stored configuration, template, change and event message again?\n\n'
      + 'Configurations, templates and changes are hidden until each has been done, which on '
      + 'a large estate can take a while. Event messages have no sealed original, so what is '
      + 'masked in one cannot be brought back.',
    )) return
    setBusy(true)
    setNote('')
    setError('')
    try {
      const { queued: q } = await api.remaskConfigs()
      setNote(`Queued ${q.versions} configuration version${q.versions === 1 ? '' : 's'}, `
        + `${q.templates} template${q.templates === 1 ? '' : 's'} and `
        + `${q.jobs + q.tasks} change record${q.jobs + q.tasks === 1 ? '' : 's'}.`)
      onQueued()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'It could not be queued')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="row row-wrap" style={{ gap: 10 }}>
      <button className="btn btn-sm" onClick={() => void run()} disabled={busy}>
        {busy ? 'Queueing…' : 'Mask everything again'}
      </button>
      <span className="card-note">
        {note || 'Needed after you add a masking pattern to a driver file and restart every collector. An upgrade does it by itself.'}
      </span>
      {error && <Banner tone="error">{error}</Banner>}
    </div>
  )
}

function EstateView({ onBackedUp }: { onBackedUp: () => void }) {
  const [health, setHealth] = useState('')
  const [q, setQ] = useState('')
  const [rows, setRows] = useState<ConfigState[] | null>(null)
  const [busy, setBusy] = useState<number | null>(null)
  const [note, setNote] = useState('')
  const [error, setError] = useState('')

  const load = useCallback(() => {
    api.configState({ health: health || undefined, q: q || undefined })
      .then((r) => { setRows(r.devices ?? []); setError('') })
      .catch((e) => setError(e.message))
  }, [health, q])

  useEffect(() => {
    const t = setTimeout(load, q ? 300 : 0)
    return () => clearTimeout(t)
  }, [load, q])

  const backupNow = async (d: ConfigState) => {
    setBusy(d.device_id)
    setNote('')
    try {
      const r = await api.backupNow(d.device_id)
      // The outcome is reported in the operator's own words. "Unchanged" is a success
      // and has to read like one, or the next person will press the button again.
      setNote(
        r.outcome === 'stored' ? `${d.hostname}: a new version was stored.`
          : r.outcome === 'unchanged' ? `${d.hostname}: answered, and matched the version already held.`
          : r.outcome === 'skipped' ? `${d.hostname}: not attempted. See the reason in the device's backup history.`
          : r.outcome === 'failed' ? `${d.hostname}: the attempt failed. The reason is on the device page.`
          : `${d.hostname}: queued.`,
      )
      load()
      onBackedUp()
    } catch (e) {
      setNote(e instanceof Error ? `${d.hostname}: ${e.message}` : 'Backup failed')
    } finally {
      setBusy(null)
    }
  }

  const toggle = async (d: ConfigState) => {
    try {
      await api.setBackupEnabled(d.device_id, !d.enabled)
      load()
      onBackedUp()
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not change the setting')
    }
  }

  return (
    <Card
      title="Backup position"
      note="One row per monitored device. A device that was never attempted and a device that was checked and found unchanged are different states, and they are never drawn the same way here."
      actions={
        <input
          className="cfg-search"
          placeholder="Filter by hostname or address"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          aria-label="Filter devices"
        />
      }
      bodyless
    >
      <div className="card-body" style={{ paddingBottom: 0 }}>
        <div className="chip-row">
          <span className="chip-label">Show</span>
          {HEALTH_FILTERS.map((f) => (
            <button
              key={f.value}
              className={`chip${health === f.value ? ' chip-on' : ''}`}
              title={f.help}
              onClick={() => setHealth(f.value)}
            >
              {f.label}
            </button>
          ))}
        </div>
        {error && <Banner tone="error">{error}</Banner>}
        {note && <div className="cfg-note">{note}</div>}
      </div>

      {rows === null ? <div className="card-body"><Spinner /></div> : rows.length === 0 ? (
        <Empty title="No devices match">
          {health
            ? 'Nothing in the estate is in that state right now.'
            : 'Add a device and attach an SSH credential to start backing up configurations.'}
        </Empty>
      ) : (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Device</th>
                <th>Backup</th>
                <th>Saved</th>
                <th>Last checked</th>
                <th>Last change</th>
                <th className="num">Versions</th>
                <th>Next due</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rows.map((d) => (
                <tr key={d.device_id}>
                  <td>
                    <Link to={`/devices/${d.device_id}`} style={{ fontWeight: 600 }}>
                      {d.hostname}
                    </Link>
                    <div style={{ color: 'var(--text-tertiary)', fontSize: 11.5 }}>
                      {titleCase(d.platform)}
                      {!d.supported && ' · no configuration commands in this build'}
                      {d.supported && !d.has_credential && ' · no SSH credential'}
                    </div>
                  </td>
                  <td>
                    <ConfigHealthBadge health={d.health} />
                    {d.last_error && (
                      <div className="cfg-error" title={d.last_error}>{d.last_error}</div>
                    )}
                  </td>
                  <td><UnsavedBadge unsaved={d.unsaved} /></td>
                  <td title={formatDateTime(d.last_checked_at)}>
                    {formatRelative(d.last_checked_at)}
                  </td>
                  <td title={formatDateTime(d.last_changed_at)}>
                    {d.last_changed_at ? formatRelative(d.last_changed_at) : '—'}
                  </td>
                  <td className="num">
                    {d.running_versions}
                    {d.has_startup && (
                      <span style={{ color: 'var(--text-tertiary)' }}> / {d.startup_versions}</span>
                    )}
                  </td>
                  <td style={{ color: 'var(--text-secondary)' }}>
                    {d.enabled ? formatDateTime(d.next_due_at) : 'off'}
                  </td>
                  <td>
                    <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                      <button
                        className="btn btn-sm"
                        disabled={busy === d.device_id || !d.supported || !d.has_credential}
                        title={
                          !d.supported ? 'This build has no configuration commands for the platform'
                            : !d.has_credential ? 'Attach an SSH credential to this device first'
                            : 'Capture now, without waiting for the schedule'
                        }
                        onClick={() => backupNow(d)}
                      >
                        {busy === d.device_id ? 'Working…' : 'Back up now'}
                      </button>
                      <button
                        className="btn btn-sm"
                        onClick={() => toggle(d)}
                        title={d.enabled
                          ? 'Stop backing this device up. Versions already stored are kept.'
                          : 'Include this device in the backup schedule.'}
                      >
                        {d.enabled ? 'Turn off' : 'Turn on'}
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  )
}

function ChangesView({ onOpenDiff }: { onOpenDiff: (versionId: number) => void }) {
  const [changes, setChanges] = useState<ConfigVersion[] | null>(null)
  const [attributedOnly, setAttributedOnly] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    api.configChanges({ attributed: attributedOnly || undefined, limit: 200 })
      .then((r) => { setChanges(r.changes ?? []); setError('') })
      .catch((e) => setError(e.message))
  }, [attributedOnly])

  if (error) return <Banner tone="error">{error}</Banner>

  const unattributed = (changes ?? []).filter((c) => !c.attributed).length

  return (
    <Card
      title="What changed"
      note="Every stored version after the first. Who made the change is read from the device's own configuration-change log message, which is why it is sometimes blank — and blank is reported as blank rather than as the product."
      actions={
        <label className="field-check">
          <input
            type="checkbox"
            checked={attributedOnly}
            onChange={(e) => setAttributedOnly(e.target.checked)}
          />
          Attributed only
        </label>
      }
      bodyless
    >
      {changes === null ? <div className="card-body"><Spinner /></div> : changes.length === 0 ? (
        <Empty title="No configuration changes recorded">
          Either nothing has changed since the first capture of each device, or only one
          version is held so far. A first capture is not a change.
        </Empty>
      ) : (
        <>
          {unattributed > 0 && !attributedOnly && (
            <div className="card-body" style={{ paddingBottom: 0 }}>
              <div className="cfg-note">
                {unattributed} of these {changes.length} changes name nobody. A device only
                reports an author if it logs one, so an unattributed change usually means the
                syslog message never arrived — not that somebody hid their tracks.
              </div>
            </div>
          )}
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>When</th>
                  <th>Device</th>
                  <th>Version</th>
                  <th className="num">Lines</th>
                  <th>Changed by</th>
                  <th>From</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {changes.map((c) => (
                  <tr key={c.id} className="clickable" onClick={() => onOpenDiff(c.id)}>
                    <td className="event-time" title={formatDateTime(c.captured_at)}>
                      {formatRelative(c.captured_at)}
                    </td>
                    <td>
                      <Link
                        to={`/devices/${c.device_id}`}
                        onClick={(e) => e.stopPropagation()}
                        style={{ fontWeight: 600 }}
                      >
                        {c.hostname ?? `device ${c.device_id}`}
                      </Link>
                    </td>
                    <td>
                      <span className="tag">{c.kind}</span>{' '}
                      <span className="mono">v{c.version_no}</span>
                    </td>
                    <td className="num">
                      <span className="diff-count diff-count-add">+{c.lines_added}</span>{' '}
                      <span className="diff-count diff-count-del">−{c.lines_removed}</span>
                    </td>
                    <td>
                      {c.attributed
                        ? <span style={{ fontWeight: 600 }}>{c.changed_by}</span>
                        : <span className="event-unattributed">nobody named</span>}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>{c.changed_from || '—'}</td>
                    <td style={{ textAlign: 'right' }}>
                      <span style={{ color: 'var(--text-tertiary)', fontSize: 12 }}>
                        view diff →
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </Card>
  )
}

function SearchView() {
  const [pattern, setPattern] = useState('')
  const [kind, setKind] = useState<ConfigKind>('running')
  const [result, setResult] = useState<
    { matches: ConfigMatch[]; devices: number; notSearched: number; note: string } | null
  >(null)
  const [searching, setSearching] = useState(false)
  const [error, setError] = useState('')

  const run = async () => {
    if (!pattern.trim()) return
    setSearching(true)
    setError('')
    try {
      const r = await api.configSearch(pattern.trim(), kind)
      setResult({ matches: r.matches ?? [], devices: r.devices, notSearched: r.not_searched, note: r.note })
    } catch (e) {
      setResult(null)
      setError(e instanceof Error ? e.message : 'Search failed')
    } finally {
      setSearching(false)
    }
  }

  return (
    <Card
      title="Search stored configurations"
      note="A POSIX regular expression, matched line by line against the newest stored configuration of every device. This is the question that justifies keeping configurations at all: which devices still have this line."
    >
      <div className="row row-wrap" style={{ gap: 8, marginBottom: 12 }}>
        <input
          className="cfg-pattern mono"
          placeholder="ip http server"
          value={pattern}
          onChange={(e) => setPattern(e.target.value)}
          onKeyDown={(e) => { if (e.key === 'Enter') void run() }}
          aria-label="Search pattern"
        />
        <div className="seg">
          <button
            className={kind === 'running' ? 'active' : undefined}
            onClick={() => setKind('running')}
          >
            Running
          </button>
          <button
            className={kind === 'startup' ? 'active' : undefined}
            onClick={() => setKind('startup')}
          >
            Startup
          </button>
        </div>
        <button className="btn btn-sm btn-primary" onClick={() => void run()} disabled={searching || !pattern.trim()}>
          {searching ? 'Searching…' : 'Search'}
        </button>
      </div>

      <div className="cfg-note" style={{ marginBottom: 12 }}>
        Searched over the redacted copy, so a search for a password, community or key
        matches the mask and never the value. Try{' '}
        <button className="link-btn" onClick={() => setPattern('snmp-server community')}>
          snmp-server community
        </button>{' '}
        to see what that looks like.
      </div>

      {error && <Banner tone="error">{error}</Banner>}

      {result && result.notSearched > 0 && (
        <Banner tone="warn">
          {result.notSearched} device{result.notSearched === 1 ? ' was' : 's were'} not
          searched: {result.notSearched === 1 ? 'its' : 'their'} newest configuration could
          not be masked under the current rules, so it is hidden. The server log says why.
        </Banner>
      )}

      {result && (
        result.matches.length === 0 ? (
          <Empty title="No matches">
            Nothing in the newest {kind} configuration of any device searched matches that pattern.
          </Empty>
        ) : (
          <>
            <p className="card-note" style={{ marginBottom: 8 }}>
              {result.matches.length} line{result.matches.length === 1 ? '' : 's'} across{' '}
              {result.devices} device{result.devices === 1 ? '' : 's'}.
            </p>
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Device</th>
                    <th className="num">Line</th>
                    <th>Match</th>
                    <th>Captured</th>
                  </tr>
                </thead>
                <tbody>
                  {result.matches.map((m, i) => (
                    <tr key={`${m.version_id}-${m.line_no}-${i}`}>
                      <td>
                        <Link to={`/devices/${m.device_id}`} style={{ fontWeight: 600 }}>
                          {m.hostname}
                        </Link>
                        <div style={{ color: 'var(--text-tertiary)', fontSize: 11.5 }}>
                          {titleCase(m.platform)} · v{m.version_no}
                        </div>
                      </td>
                      <td className="num" style={{ color: 'var(--text-tertiary)' }}>{m.line_no}</td>
                      <td className="mono cfg-match"><RedactedText text={m.line} /></td>
                      <td style={{ color: 'var(--text-secondary)' }} title={formatDateTime(m.captured_at)}>
                        {formatRelative(m.captured_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )
      )}
    </Card>
  )
}
