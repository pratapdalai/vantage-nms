import { useCallback, useEffect, useState } from 'react'
import {
  api, type ConfigDiff, type ConfigKind, type ConfigVersion, type DeviceConfig,
  type User,
} from '../lib/api'
import { Banner, Card, Empty, Spinner } from './Primitives'
import { ConfigHealthBadge, DiffView, OutcomeBadge, RedactedText, UnsavedBadge } from './ConfigView'
import { formatDateTime, formatRelative } from '../lib/format'

/* The device's own configuration history.
 *
 * Three things share this panel because an operator reads them together: what is
 * stored, whether the last few attempts worked, and which SSH host key the device
 * presented. The last of those is not decoration -- a device that answers with a key
 * other than the one first recorded is either a replacement or an interception, and
 * the product refuses the backup until somebody says which. */

type View = 'diff' | 'text'

export function DeviceConfigPanel({ deviceId, user }: { deviceId: number; user: User }) {
  const [data, setData] = useState<DeviceConfig | null>(null)
  const [error, setError] = useState('')
  const [kind, setKind] = useState<ConfigKind>('running')
  const [selected, setSelected] = useState<ConfigVersion | null>(null)
  const [view, setView] = useState<View>('diff')
  const [diff, setDiff] = useState<ConfigDiff | null>(null)
  const [text, setText] = useState<string | null>(null)
  const [viewError, setViewError] = useState('')
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState('')

  const load = useCallback(() => {
    api.deviceConfig(deviceId)
      .then((r) => { setData(r); setError('') })
      .catch((e) => setError(e.message))
  }, [deviceId])

  useEffect(() => { load() }, [load])

  // Loading the selected version is split from loading the panel so that clicking
  // through the history does not refetch the whole device.
  useEffect(() => {
    if (!selected) { setDiff(null); setText(null); return }
    setViewError('')
    if (view === 'diff') {
      setDiff(null)
      api.configDiff(selected.id)
        .then((r) => setDiff(r.diff))
        .catch((e) => setViewError(e.message))
    } else {
      setText(null)
      api.configVersion(selected.id)
        .then((r) => setText(r.text))
        .catch((e) => setViewError(e.message))
    }
  }, [selected, view])

  const backupNow = async () => {
    setBusy(true)
    setNote('')
    try {
      const r = await api.backupNow(deviceId)
      setNote(
        r.outcome === 'stored' ? 'A new version was stored.'
          : r.outcome === 'unchanged' ? 'The device answered and matched the version already held.'
          : r.outcome === 'skipped' ? 'Not attempted. The reason is in the attempt history below.'
          : r.outcome === 'failed' ? 'The attempt failed. The reason is in the attempt history below.'
          : 'Queued.',
      )
      load()
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Backup failed')
    } finally {
      setBusy(false)
    }
  }

  const toggle = async () => {
    if (!data?.state) return
    try {
      await api.setBackupEnabled(deviceId, !data.state.enabled)
      load()
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not change the setting')
    }
  }

  const forgetKey = async () => {
    try {
      const r = await api.forgetHostKey(deviceId)
      setNote(r.note)
      load()
    } catch (e) {
      setNote(e instanceof Error ? e.message : 'Could not clear the recorded key')
    }
  }

  if (error) return <Card title="Configuration"><Banner tone="error">{error}</Banner></Card>
  if (!data) return <Card title="Configuration"><Spinner /></Card>

  const cap = data.capability
  const state = data.state
  const versions = (kind === 'running' ? data.running : data.startup) ?? []
  const runs = data.runs ?? []
  const hk = data.host_key
  const canWrite = user.role !== 'viewer'

  if (cap && !cap.supported) {
    return (
      <Card title="Configuration">
        <Empty title="This build has no configuration commands for the platform">
          Nothing is captured from a {data.platform} device because no driver in this
          build knows how to read its configuration. That is a gap in the product, not a
          fault on the device, and it is reported as “skipped” rather than as a failure
          so it does not hide the devices that are genuinely broken.
        </Empty>
      </Card>
    )
  }

  return (
    <Card
      title="Configuration"
      actions={
        <div className="row" style={{ gap: 6 }}>
          {canWrite && (
            <button className="btn btn-sm" onClick={() => void backupNow()} disabled={busy}>
              {busy ? 'Capturing…' : 'Back up now'}
            </button>
          )}
          {canWrite && state && (
            <button className="btn btn-sm" onClick={() => void toggle()}>
              {state.enabled ? 'Turn off' : 'Turn on'}
            </button>
          )}
        </div>
      }
      note="Stored configurations are sealed with the same envelope encryption as the device's credentials. Everything shown here is the redacted rendering, in which each secret is replaced by a keyed fingerprint of its value."
    >
      {note && <div className="cfg-note" style={{ marginBottom: 12 }}>{note}</div>}

      {state && (
        <div className="cfg-facts">
          <div>
            <div className="cfg-fact-label">Backup</div>
            <ConfigHealthBadge health={state.health} />
          </div>
          <div>
            <div className="cfg-fact-label">Saved to startup</div>
            <UnsavedBadge unsaved={state.unsaved} />
          </div>
          <div>
            <div className="cfg-fact-label">Last checked</div>
            <div title={formatDateTime(state.last_checked_at)}>
              {formatRelative(state.last_checked_at)}
            </div>
          </div>
          <div>
            <div className="cfg-fact-label">Last change</div>
            <div title={formatDateTime(state.last_changed_at)}>
              {state.last_changed_at ? formatRelative(state.last_changed_at) : 'none recorded'}
            </div>
          </div>
          <div>
            <div className="cfg-fact-label">Next due</div>
            <div>{state.enabled ? formatDateTime(state.next_due_at) : 'backup is off'}</div>
          </div>
          <div>
            <div className="cfg-fact-label">Versions held</div>
            <div>
              {state.running_versions} running
              {cap?.has_startup && <> · {state.startup_versions} startup</>}
            </div>
          </div>
        </div>
      )}

      {state?.last_error && (
        <Banner tone="warn">
          Last attempt: {state.last_error}
          {state.consec_failures > 1 && <> ({state.consec_failures} in a row)</>}
        </Banner>
      )}

      {state && !state.has_credential && (
        <Banner tone="warn">
          This device has no SSH credential attached, so a configuration backup has
          nothing to log in with. Attach one under Settings → Credentials, then set it on
          the device.
        </Banner>
      )}

      {cap && (
        <p className="card-note" style={{ marginBottom: 14 }}>
          Captured with <span className="mono">{cap.running_command}</span>
          {cap.has_startup
            ? <> and <span className="mono">{cap.startup_command}</span>.</>
            : <>. This platform has no separate startup configuration.</>}
          {' '}{cap.volatile_rules} volatile line{cap.volatile_rules === 1 ? '' : 's'} are
          stripped before anything is compared, so a timestamp the device rewrites on
          every read is not reported as a change.
          {cap.attributable
            ? ' Changes are attributed from the device’s own configuration-change log message.'
            : ' This platform does not log a configuration-change message, so changes here will name nobody.'}
        </p>
      )}

      <div className="row row-wrap" style={{ gap: 8, marginBottom: 10 }}>
        <div className="seg">
          <button
            className={kind === 'running' ? 'active' : undefined}
            onClick={() => { setKind('running'); setSelected(null) }}
          >
            Running ({(data.running ?? []).length})
          </button>
          <button
            className={kind === 'startup' ? 'active' : undefined}
            onClick={() => { setKind('startup'); setSelected(null) }}
            disabled={!cap?.has_startup}
            title={cap?.has_startup ? undefined : 'This platform has no separate startup configuration'}
          >
            Startup ({(data.startup ?? []).length})
          </button>
        </div>
      </div>

      {versions.length === 0 ? (
        <Empty title="No versions stored yet">
          {state?.enabled
            ? 'Nothing has been captured yet. Press “Back up now” to try without waiting for the schedule.'
            : 'Configuration backup is off for this device.'}
        </Empty>
      ) : (
        <div className="table-scroll" style={{ maxHeight: 260, overflowY: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>Version</th>
                <th>Captured</th>
                <th className="num">Lines</th>
                <th className="num">Change</th>
                <th>Changed by</th>
                <th className="num">Secrets</th>
              </tr>
            </thead>
            <tbody>
              {versions.map((v) => (
                <tr
                  key={v.id}
                  className="clickable"
                  onClick={() => { setSelected(v); setView('diff') }}
                  style={selected?.id === v.id ? { background: 'var(--accent-wash)' } : undefined}
                >
                  <td className="mono">v{v.version_no}</td>
                  <td title={formatDateTime(v.captured_at)}>{formatRelative(v.captured_at)}</td>
                  <td className="num">{v.lines}</td>
                  <td className="num">
                    {v.version_no === 1 ? (
                      <span style={{ color: 'var(--text-tertiary)' }}>first</span>
                    ) : (
                      <>
                        <span className="diff-count diff-count-add">+{v.lines_added}</span>{' '}
                        <span className="diff-count diff-count-del">−{v.lines_removed}</span>
                      </>
                    )}
                  </td>
                  <td>
                    {v.attributed
                      ? v.changed_by
                      : <span className="event-unattributed">nobody named</span>}
                  </td>
                  <td className="num" title="Masked credentials in this version">
                    {v.secret_count}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {selected && (
        <div className="cfg-viewer">
          <div className="row row-wrap" style={{ gap: 8, marginBottom: 10 }}>
            <div className="seg">
              <button
                className={view === 'diff' ? 'active' : undefined}
                onClick={() => setView('diff')}
              >
                What changed
              </button>
              <button
                className={view === 'text' ? 'active' : undefined}
                onClick={() => setView('text')}
              >
                Full text
              </button>
            </div>
            <div className="spacer" />
            <span style={{ color: 'var(--text-secondary)', fontSize: 12.5 }}>
              v{selected.version_no} · {formatDateTime(selected.captured_at)} ·{' '}
              <span className="mono" title="Hash of the normalised, redacted text — the same text a diff is computed from, so “the hash differs” and “the diff is non-empty” are one statement.">
                {selected.content_hash.slice(0, 12)}
              </span>
            </span>
            {user.role === 'admin' && (
              <a
                className="btn btn-sm"
                href={api.configRawURL(selected.id)}
                download
                title="Download the device's real bytes, credentials included. This read is written to the audit log before the file is served."
              >
                Download unredacted
              </a>
            )}
            <button className="btn btn-sm" onClick={() => setSelected(null)}>Close</button>
          </div>

          {viewError && <Banner tone="error">{viewError}</Banner>}

          {view === 'diff' && !viewError && (
            diff ? <DiffView diff={diff} kind={kind} /> : <Spinner />
          )}

          {view === 'text' && !viewError && (
            text === null ? <Spinner /> : (
              <>
                <div className="cfg-note" style={{ marginBottom: 8 }}>
                  Secrets are replaced by a keyed fingerprint, so this copy is not
                  restorable. The stored artifact is the device's raw configuration — a
                  backup you normalised is not a backup you can restore — and it is served
                  only through the audited download above.
                </div>
                <pre className="cfg-text">
                  {text.split('\n').map((line, i) => (
                    <div className="cfg-text-line" key={i}>
                      <span className="cfg-text-no" aria-hidden="true">{i + 1}</span>
                      <span><RedactedText text={line} /></span>
                    </div>
                  ))}
                </pre>
              </>
            )
          )}
        </div>
      )}

      <h3 className="cfg-subhead">SSH host key</h3>
      {hk ? (
        <>
          <dl className="kv">
            <dt>Fingerprint</dt>
            <dd className="mono" style={{ overflowWrap: 'anywhere' }}>{hk.fingerprint}</dd>
            <dt>Key type</dt><dd>{hk.key_type}</dd>
            <dt>First seen</dt><dd>{formatDateTime(hk.first_seen)}</dd>
            <dt>Last seen</dt><dd>{formatDateTime(hk.last_seen)}</dd>
          </dl>
          {hk.rejected_fingerprint && (
            <Banner tone="error">
              On {formatDateTime(hk.rejected_at)} this device presented{' '}
              <span className="mono">{hk.rejected_fingerprint}</span> instead, and the
              backup was refused. If the device was replaced or re-imaged, clear the
              recorded key and the next capture will record the new one. If it was not,
              do not clear it — something is answering on its address.
              {user.role === 'admin' && (
                <div style={{ marginTop: 8 }}>
                  <button className="btn btn-sm btn-danger" onClick={() => void forgetKey()}>
                    Clear the recorded key
                  </button>
                </div>
              )}
            </Banner>
          )}
        </>
      ) : (
        <p className="card-note">
          No host key recorded yet. The first successful capture records whichever key
          the device presents, and every capture after that refuses a different one.
        </p>
      )}

      <h3 className="cfg-subhead">Recent attempts</h3>
      {runs.length === 0 ? (
        <p className="card-note">No backup has been attempted for this device yet.</p>
      ) : (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Outcome</th>
                <th>Trigger</th>
                <th>Saved</th>
                <th className="num">Took</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((r) => (
                <tr key={r.id}>
                  <td title={formatDateTime(r.started_at)}>{formatRelative(r.started_at)}</td>
                  <td><OutcomeBadge outcome={r.outcome} /></td>
                  <td><span className="tag">{r.trigger}</span></td>
                  <td>
                    {r.outcome === 'stored' || r.outcome === 'unchanged'
                      ? <UnsavedBadge unsaved={r.unsaved ?? null} />
                      : <span style={{ color: 'var(--text-tertiary)' }}>—</span>}
                  </td>
                  <td className="num">{(r.duration_ms / 1000).toFixed(1)}s</td>
                  <td style={{ color: 'var(--text-secondary)', overflowWrap: 'anywhere' }}>
                    {r.error || '—'}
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
