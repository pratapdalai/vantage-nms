import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  api, type AuditEntry, type Credential, type Driver, type SystemStats, type User,
} from '../lib/api'
import { Banner, Card, Field, Spinner, Stat } from '../components/Primitives'
import { formatDateTime, formatDuration, formatRelative, compactNumber } from '../lib/format'

type CredKind = 'snmp_v2c' | 'snmp_v3'

interface CredDraft {
  name: string
  kind: CredKind
  community: string
  username: string
  auth_protocol: string
  auth_password: string
  priv_protocol: string
  priv_password: string
}

const emptyCred = (): CredDraft => ({
  name: '', kind: 'snmp_v2c', community: '', username: '',
  auth_protocol: 'SHA', auth_password: '', priv_protocol: 'AES', priv_password: '',
})

export function SettingsPage({ user }: { user: User }) {
  const [stats, setStats] = useState<SystemStats | null>(null)
  const [credentials, setCredentials] = useState<Credential[]>([])
  const [drivers, setDrivers] = useState<Driver[]>([])
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [draft, setDraft] = useState<CredDraft | null>(null)
  const [saving, setSaving] = useState(false)
  const [pw, setPw] = useState({ current: '', next: '', confirm: '' })
  const [pwBusy, setPwBusy] = useState(false)

  const loadCreds = () => {
    api.credentials().then((r) => setCredentials(r.credentials ?? [])).catch(() => setCredentials([]))
  }

  useEffect(() => {
    const load = () => api.systemStats().then(setStats).catch((e) => setError(e.message))
    load()
    const t = setInterval(load, 15_000)
    loadCreds()
    api.drivers().then((r) => setDrivers(r.drivers ?? [])).catch(() => setDrivers([]))
    if (user.role === 'admin') {
      api.audit({ limit: 8 }).then((r) => setAudit(r.entries ?? [])).catch(() => setAudit([]))
    }
    return () => clearInterval(t)
  }, [user.role])

  const changePassword = async () => {
    setError(''); setNotice(''); setPwBusy(true)
    try {
      await api.changePassword(pw.current, pw.next)
      setPw({ current: '', next: '', confirm: '' })
      setNotice('Password changed. Any other session signed in with the old password has been ended; this one stays open.')
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setPwBusy(false)
    }
  }

  const saveCred = async () => {
    if (!draft) return
    setSaving(true)
    setError('')
    try {
      const body: Record<string, unknown> = { name: draft.name, kind: draft.kind }
      if (draft.kind === 'snmp_v2c') {
        body.community = draft.community
      } else {
        body.username = draft.username
        body.auth_protocol = draft.auth_protocol
        body.auth_password = draft.auth_password
        body.priv_protocol = draft.priv_protocol
        body.priv_password = draft.priv_password
      }
      await api.createCredential(body)
      setNotice(`Credential "${draft.name}" sealed. The secret is encrypted with a per-secret data key and is never returned by the API.`)
      setDraft(null)
      loadCreds()
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setSaving(false)
    }
  }

  const deleteCred = async (c: Credential) => {
    try {
      await api.deleteCredential(c.id)
      setNotice(`Deleted "${c.name}".`)
      loadCreds()
    } catch (e) {
      setError((e as Error).message)
    }
  }

  const poller = stats?.poller
  const alerting = stats?.alerting
  const metrics = stats?.metrics

  return (
    <div className="stack">
      <div>
        <h1>Settings</h1>
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
          Signed in as {user.display_name || user.email} ({user.role}).
        </div>
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}

      {/* Somebody who signs in through a provider has no password here to change. */}
      {user.has_password && <Card
        title="Your password"
        note="Changing it ends every other session signed in with the old one, and leaves this one open. The current password is asked for because a session is not proof that the person at the keyboard owns it."
      >
        <div className="rule-form">
          <Field label="Current password">
            <input
              type="password" autoComplete="current-password" value={pw.current}
              onChange={(e) => setPw({ ...pw, current: e.target.value })}
            />
          </Field>
          <Field label="New password" hint="At least 12 characters.">
            <input
              type="password" autoComplete="new-password" value={pw.next}
              onChange={(e) => setPw({ ...pw, next: e.target.value })}
            />
          </Field>
          <Field
            label="Confirm new password"
            hint={pw.confirm && pw.confirm !== pw.next ? 'These do not match.' : undefined}
          >
            <input
              type="password" autoComplete="new-password" value={pw.confirm}
              onChange={(e) => setPw({ ...pw, confirm: e.target.value })}
            />
          </Field>
        </div>
        <button
          className="btn btn-primary"
          style={{ marginTop: 4 }}
          disabled={
            pwBusy || !pw.current || pw.next.length < 12 || pw.next !== pw.confirm ||
            pw.next === pw.current
          }
          onClick={changePassword}
        >
          {pwBusy ? 'Changing…' : 'Change password'}
        </button>
      </Card>}

      <Card
        title="Collector health"
        note="The monitoring system monitors itself. A collector that has silently stopped polling is the failure mode nobody notices until an outage goes unreported."
      >
        {!stats ? <Spinner /> : (
          <>
            <div className="grid grid-4">
              <Stat
                label="Uptime" value={formatDuration(stats.uptime_seconds)}
                sub={`version ${stats.version}`} glyph="●" tone="good"
              />
              <Stat
                label="Poll cycles" value={compactNumber(poller?.cycles_run ?? 0)}
                sub={poller ? `last took ${(poller.last_cycle_ms / 1000).toFixed(1)}s for ${poller.last_cycle_devices} devices` : '—'}
                glyph="↻"
              />
              <Stat
                label="Samples written" value={compactNumber(poller?.samples_written ?? 0)}
                sub={metrics ? `${compactNumber(metrics.samples_last_hour)} in the last hour` : '—'}
                glyph="▪"
              />
              <Stat
                label="Failed polls" value={compactNumber(poller?.polls_failed ?? 0)}
                sub={poller && poller.devices_polled > 0
                  ? `${((poller.polls_failed / poller.devices_polled) * 100).toFixed(1)}% of attempts`
                  : '—'}
                glyph={poller && poller.polls_failed > 0 ? '▲' : '✓'}
                tone={poller && poller.polls_failed > 0 ? 'warning' : 'good'}
              />
            </div>

            {poller && !poller.icmp_available && (
              <div style={{ marginTop: 14 }}>
                <Banner tone="warn">
                  This server may not send pings, so it watches devices by SNMP alone. Devices
                  without an SNMP credential are not watched at all, alert rules about loss and
                  round-trip time never fire, and a rule about ping goes by whether the device
                  answers over SNMP. To change that, give the program the capability cap_net_raw rather than running it as root.
                </Banner>
              </div>
            )}

            <div className="grid grid-2" style={{ marginTop: 16 }}>
              <dl className="kv" style={{ fontSize: 12.5 }}>
                <dt>Drivers loaded</dt><dd>{stats.drivers_loaded}</dd>
                <dt>Devices polled</dt><dd>{compactNumber(poller?.devices_polled ?? 0)}</dd>
                <dt>Average poll</dt><dd>{poller ? `${poller.avg_poll_ms.toFixed(0)} ms` : '—'}</dd>
                <dt>Counters cached</dt><dd>{compactNumber(poller?.counters_cached ?? 0)}</dd>
                <dt>Poller running</dt><dd>{poller?.running ? 'yes' : 'no'}</dd>
              </dl>
              <dl className="kv" style={{ fontSize: 12.5 }}>
                <dt>Rules evaluated</dt><dd>{compactNumber(alerting?.rules_evaluated ?? 0)}</dd>
                <dt>Alerts opened</dt><dd>{compactNumber(alerting?.opened ?? 0)}</dd>
                <dt>Alerts suppressed</dt><dd>{compactNumber(alerting?.suppressed ?? 0)}</dd>
                <dt>Alerts resolved</dt><dd>{compactNumber(alerting?.resolved ?? 0)}</dd>
                <dt>Metric partitions</dt>
                <dd>
                  {metrics?.partitions ?? 0}
                  {metrics?.timescale
                    ? ' (TimescaleDB active)'
                    : ' (native PostgreSQL partitioning)'}
                </dd>
              </dl>
            </div>
          </>
        )}
      </Card>

      <Card
        title="Credentials"
        actions={
          user.role !== 'viewer' && !draft
            ? <button className="btn btn-sm btn-primary" onClick={() => setDraft(emptyCred())}>Add credential</button>
            : undefined
        }
        note="Secrets are sealed with a per-secret AES-256-GCM data key, itself wrapped by the key-encryption key. Nothing here can be read back — not by this page, not by the API, not by an operator with database access alone."
      >
        {draft && (
          <div className="rule-form" style={{ marginBottom: 18 }}>
            <Field label="Name">
              <input
                value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                placeholder="Campus read-only"
              />
            </Field>
            <Field label="Type">
              <select
                value={draft.kind}
                onChange={(e) => setDraft({ ...draft, kind: e.target.value as CredKind })}
              >
                <option value="snmp_v2c">SNMP v2c</option>
                <option value="snmp_v3">SNMP v3</option>
              </select>
            </Field>

            {draft.kind === 'snmp_v2c' ? (
              <div className="field-wide">
                <Field label="Community" hint="Sent in cleartext by the protocol itself. Use v3 on anything reachable from outside a management VLAN.">
                  <input
                    type="password" value={draft.community}
                    onChange={(e) => setDraft({ ...draft, community: e.target.value })}
                    autoComplete="off"
                  />
                </Field>
              </div>
            ) : (
              <>
                <Field label="Username">
                  <input
                    value={draft.username} autoComplete="off"
                    onChange={(e) => setDraft({ ...draft, username: e.target.value })}
                  />
                </Field>
                <Field label="Auth protocol">
                  <select
                    value={draft.auth_protocol}
                    onChange={(e) => setDraft({ ...draft, auth_protocol: e.target.value })}
                  >
                    <option value="SHA">SHA-1</option>
                    <option value="SHA256">SHA-256</option>
                    <option value="SHA384">SHA-384</option>
                    <option value="SHA512">SHA-512</option>
                    <option value="MD5">MD5 (legacy)</option>
                  </select>
                </Field>
                <Field label="Auth password">
                  <input
                    type="password" value={draft.auth_password} autoComplete="off"
                    onChange={(e) => setDraft({ ...draft, auth_password: e.target.value })}
                  />
                </Field>
                <Field label="Privacy protocol">
                  <select
                    value={draft.priv_protocol}
                    onChange={(e) => setDraft({ ...draft, priv_protocol: e.target.value })}
                  >
                    <option value="AES">AES-128</option>
                    <option value="AES192">AES-192</option>
                    <option value="AES256">AES-256</option>
                    <option value="DES">DES (legacy)</option>
                    <option value="">None</option>
                  </select>
                </Field>
                <Field label="Privacy password">
                  <input
                    type="password" value={draft.priv_password} autoComplete="off"
                    onChange={(e) => setDraft({ ...draft, priv_password: e.target.value })}
                  />
                </Field>
              </>
            )}

            <div className="field-wide row" style={{ gap: 10 }}>
              <button className="btn btn-primary" onClick={saveCred} disabled={saving || !draft.name}>
                {saving ? 'Sealing…' : 'Save credential'}
              </button>
              <button className="btn" onClick={() => setDraft(null)}>Cancel</button>
            </div>
          </div>
        )}

        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Username</th>
                <th className="num">Last used</th>
                <th className="num">Created</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {credentials.map((c) => (
                <tr key={c.id}>
                  <td style={{ fontWeight: 600 }}>{c.name}</td>
                  <td><span className="tag">{c.kind}</span></td>
                  <td style={{ color: 'var(--text-secondary)' }}>{c.username || '—'}</td>
                  <td className="num" style={{ color: 'var(--text-secondary)' }}>
                    {formatRelative(c.last_used_at)}
                  </td>
                  <td className="num" style={{ color: 'var(--text-tertiary)' }}>
                    {formatRelative(c.created_at)}
                  </td>
                  <td className="num">
                    {user.role !== 'viewer' && (
                      <button className="btn btn-sm btn-danger" onClick={() => deleteCred(c)}>Delete</button>
                    )}
                  </td>
                </tr>
              ))}
              {credentials.length === 0 && (
                <tr>
                  <td colSpan={6} style={{ color: 'var(--text-secondary)' }}>
                    No credentials stored. Discovery needs at least one.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>

      <Card
        title={`Device support (${drivers.length} drivers)`}
        note="Device support is data, not code: each platform is a YAML definition giving its identity patterns, vendor OIDs and neighbour protocols. Adding a platform does not mean a release."
        bodyless
      >
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Driver</th>
                <th>Vendor</th>
                <th className="num">Priority</th>
                <th>Neighbour protocols</th>
                <th>Routing table</th>
                <th className="num">Metrics</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {drivers.map((d) => (
                <tr key={d.key}>
                  <td>
                    <div style={{ fontWeight: 600 }}>{d.display_name}</div>
                    <div className="mono" style={{ fontSize: 11, color: 'var(--text-tertiary)' }}>{d.key}</div>
                  </td>
                  <td style={{ color: 'var(--text-secondary)' }}>{d.vendor}</td>
                  <td className="num">{d.priority}</td>
                  <td>
                    {(d.neighbor_protocols ?? []).map((p) => (
                      <span key={p} className="tag" style={{ marginRight: 4 }}>{p}</span>
                    ))}
                    {(d.neighbor_protocols ?? []).length === 0 && <span style={{ color: 'var(--text-tertiary)' }}>—</span>}
                  </td>
                  <td>{d.route_table ? 'yes' : 'no'}</td>
                  <td className="num">{d.metric_count}</td>
                  <td style={{ color: 'var(--text-tertiary)', fontSize: 12 }}>{d.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>

      {user.role === 'admin' && (
        <Card
          title="Recent privileged actions"
          actions={<Link className="btn btn-sm" to="/audit">Open the audit log</Link>}
          bodyless
        >
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th className="num">When</th>
                  <th>Who</th>
                  <th>What</th>
                  <th>Object</th>
                  <th>From</th>
                </tr>
              </thead>
              <tbody>
                {audit.map((a) => (
                  <tr key={a.id}>
                    <td className="num" style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                      {formatDateTime(a.at)}
                    </td>
                    <td>{a.actor || 'system'}</td>
                    <td>
                      {a.label}
                      {a.silences && (
                        <span className="badge badge-warning" style={{ marginLeft: 7 }}>⊘ hid a fault</span>
                      )}
                    </td>
                    <td style={{ color: 'var(--text-secondary)' }}>
                      {a.object_kind ? `${a.object_kind} ${a.object_id ?? ''}` : '—'}
                    </td>
                    <td className="mono" style={{ color: 'var(--text-tertiary)' }}>{a.source_ip || '—'}</td>
                  </tr>
                ))}
                {audit.length === 0 && (
                  <tr><td colSpan={5} style={{ color: 'var(--text-secondary)' }}>No entries.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  )
}
