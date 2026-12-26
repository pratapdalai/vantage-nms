import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, ApiError, type Role, type User } from '../lib/api'
import { Banner, Card, Empty, Field, Spinner, Stat } from '../components/Primitives'
import { formatDateTime, formatRelative } from '../lib/format'

const ROLES: { value: Role; label: string; blurb: string }[] = [
  { value: 'admin', label: 'Administrator', blurb: 'Everything, including accounts, credentials and the audit trail.' },
  { value: 'operator', label: 'Operator', blurb: 'Can change monitoring: rules, discovery, maintenance windows, devices.' },
  { value: 'viewer', label: 'Viewer', blurb: 'Read-only. Cannot acknowledge alerts or open a maintenance window.' },
]

const roleLabel = (r: string) => ROLES.find((x) => x.value === r)?.label ?? r

// An account nobody has used in three months still opens every device credential this
// platform holds. Dormancy is the cheapest thing to notice and the most commonly
// missed, so the page counts it rather than leaving it to be spotted in a date column.
const DORMANT_DAYS = 90

function daysSince(iso?: string): number | null {
  if (!iso) return null
  const t = new Date(iso).getTime()
  if (!isFinite(t)) return null
  return (Date.now() - t) / 86_400_000
}

function isDormant(u: User): boolean {
  if (u.disabled) return false
  const d = daysSince(u.last_login_at)
  return d === null || d > DORMANT_DAYS
}

// Generated rather than invented. There is no mail delivery here, so an administrator
// creating an account chooses the first password, and a person choosing a password for
// somebody else reliably chooses a weak one or reuses one. 160 bits from the platform
// CSPRNG, in an alphabet without the character pairs that get misread when this is
// read out over a phone.
const ALPHABET = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
function generatePassword(length = 24): string {
  const bytes = new Uint32Array(length)
  crypto.getRandomValues(bytes)
  let out = ''
  for (let i = 0; i < length; i++) out += ALPHABET[bytes[i] % ALPHABET.length]
  return out
}

function StatusBadge({ u }: { u: User }) {
  if (u.disabled) return <span className="badge badge-critical">✕ disabled</span>
  if (!u.has_password) return <span className="badge badge-warning">▲ cannot sign in</span>
  if (isDormant(u)) return <span className="badge badge-warning">▲ dormant</span>
  return <span className="badge badge-good">● active</span>
}

// A password the administrator has to pass on by hand. It is shown once, deliberately
// prominently: the product cannot deliver it, so if it is missed here the only remedy
// is another reset.
function SecretHandoff({ email, secret, onDone }: { email: string; secret: string; onDone: () => void }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="secret-handoff">
      <div className="row row-wrap" style={{ gap: 8 }}>
        <strong>Password for {email}</strong>
        <span className="incident-note">Shown once — this product cannot send it.</span>
      </div>
      <div className="row" style={{ gap: 8, marginTop: 8 }}>
        <code className="secret-value">{secret}</code>
        <button
          className="btn btn-sm"
          onClick={() => {
            navigator.clipboard?.writeText(secret).then(
              () => { setCopied(true); setTimeout(() => setCopied(false), 2000) },
              () => {},
            )
          }}
        >
          {copied ? 'Copied' : 'Copy'}
        </button>
        <button className="btn btn-sm" onClick={onDone}>Done</button>
      </div>
      <div className="incident-note" style={{ marginTop: 8 }}>
        Give it to them over a channel you trust, and have them change it. Any session
        they already had has been ended.
      </div>
    </div>
  )
}

// Who can get into this system, at what level, and whether any of it has gone stale.
//
// The destructive controls here are guarded rather than confirmed: the product refuses
// to leave itself without an administrator who can sign in, and refuses to let anyone
// disable or delete their own account. Both are enforced at the API — this page only
// explains them early, because a control that is present, enabled and always fails is
// worse than one that is greyed out with a reason.
export function UsersPage({ me }: { me: User }) {
  const [users, setUsers] = useState<User[]>([])
  const [enabledAdmins, setEnabledAdmins] = useState(0)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState<number | null>(null)

  const [adding, setAdding] = useState(false)
  const [draft, setDraft] = useState({ email: '', display_name: '', role: 'viewer' as Role, password: '' })
  const [confirmDelete, setConfirmDelete] = useState<number | null>(null)
  const [resetting, setResetting] = useState<number | null>(null)
  const [resetSecret, setResetSecret] = useState('')
  const [handoff, setHandoff] = useState<{ email: string; secret: string } | null>(null)

  const isAdmin = me.role === 'admin'

  const load = useCallback(() => {
    api.users()
      .then((r) => { setUsers(r.users ?? []); setEnabledAdmins(r.enabled_admins ?? 0); setError('') })
      .catch((e) => setError(e instanceof ApiError && e.status === 403
        ? 'Account management is restricted to administrators.'
        : e.message))
      .finally(() => setLoading(false))
  }, [])

  useEffect(() => {
    if (!isAdmin) { setLoading(false); return }
    load()
  }, [isAdmin, load])

  const act = async (id: number, fn: () => Promise<unknown>, success: string) => {
    setBusy(id); setError(''); setNotice('')
    try {
      await fn()
      setNotice(success)
      load()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(null)
    }
  }

  const doReset = async (u: User, secret: string) => {
    setBusy(u.id); setError(''); setNotice('')
    try {
      await api.resetPassword(u.id, secret)
      setResetting(null)
      setHandoff({ email: u.email, secret })
      load()
    } catch (e) {
      // Deliberately not chained onto act(): act() reports a failure by catching it,
      // so a .then() after it still runs and would hand over a password that was
      // never set.
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(null)
    }
  }

  const create = async () => {
    setError(''); setNotice('')
    try {
      const r = await api.createUser({
        email: draft.email.trim(),
        display_name: draft.display_name.trim() || draft.email.trim(),
        role: draft.role,
        password: draft.password,
      })
      setHandoff({ email: r.user.email, secret: draft.password })
      setAdding(false)
      setDraft({ email: '', display_name: '', role: 'viewer', password: '' })
      load()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  const stats = useMemo(() => {
    const active = users.filter((u) => !u.disabled)
    return {
      total: users.length,
      admins: active.filter((u) => u.role === 'admin').length,
      dormant: users.filter(isDormant).length,
      disabled: users.filter((u) => u.disabled).length,
    }
  }, [users])

  if (!isAdmin) {
    return (
      <div className="stack">
        <h1>Accounts</h1>
        <Banner tone="warn">
          Account management is restricted to administrators. You can change your own
          password under Settings.
        </Banner>
      </div>
    )
  }

  const soleAdmin = enabledAdmins <= 1

  // Why a destructive control is unavailable, or '' if it is available. Returning the
  // reason rather than a boolean means the same rule writes the tooltip.
  const blockedReason = (u: User, action: 'disable' | 'delete' | 'demote'): string => {
    if (u.id === me.id && action !== 'demote') {
      return `You cannot ${action} your own account — ask another administrator.`
    }
    if (soleAdmin && u.role === 'admin' && !u.disabled) {
      return 'This is the only administrator who can sign in. Promote another account first.'
    }
    return ''
  }

  return (
    <div className="stack">
      <div>
        <h1>Accounts</h1>
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
          Who can sign in, and what each of them may do. An account here opens every
          device credential this platform holds, so every change below is recorded in
          the audit log.
        </div>
      </div>

      <div className="grid grid-4">
        <Stat label="Accounts" value={stats.total} sub="Across this tenant" glyph="▤" />
        <Stat
          label="Administrators" value={stats.admins}
          sub={stats.admins === 1 ? 'Only one — nothing can remove it' : 'Can manage accounts and credentials'}
          tone={stats.admins === 1 ? 'warning' : 'neutral'}
          glyph="◈"
        />
        <Stat
          label="Dormant or unusable" value={stats.dormant}
          sub={stats.dormant === 0
            ? 'Everyone has signed in recently'
            : `No sign-in in ${DORMANT_DAYS} days, or never`}
          tone={stats.dormant > 0 ? 'warning' : 'good'}
          glyph="▲"
        />
        <Stat
          label="Disabled" value={stats.disabled}
          sub={stats.disabled === 0 ? 'None' : 'Kept for the record, cannot sign in'}
          glyph="✕"
        />
      </div>

      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}

      {handoff && (
        <Card bodyless>
          <SecretHandoff
            email={handoff.email} secret={handoff.secret}
            onDone={() => setHandoff(null)}
          />
        </Card>
      )}

      {stats.admins === 1 && (
        <Banner tone="warn">
          There is one administrator. If that account is lost, nothing in this UI can
          restore administrative access — it would take a database change. Consider a
          second administrator before you need one.
        </Banner>
      )}

      <Card
        title="People"
        actions={
          <button className="btn btn-sm btn-primary" onClick={() => {
            setAdding((v) => !v)
            if (!adding) setDraft((d) => ({ ...d, password: generatePassword() }))
          }}>
            {adding ? 'Cancel' : 'Add account'}
          </button>
        }
        bodyless
      >
        {adding && (
          <div className="add-user-form">
            <div className="rule-form">
              <Field label="Email">
                <input
                  type="email" autoComplete="off" placeholder="person@example.net"
                  value={draft.email}
                  onChange={(e) => setDraft({ ...draft, email: e.target.value })}
                />
              </Field>
              <Field label="Display name" hint="Optional — the address is used if blank.">
                <input
                  type="text" autoComplete="off" placeholder="Priya Chandra"
                  value={draft.display_name}
                  onChange={(e) => setDraft({ ...draft, display_name: e.target.value })}
                />
              </Field>
              <Field label="Role" hint={ROLES.find((r) => r.value === draft.role)?.blurb}>
                <select
                  value={draft.role}
                  onChange={(e) => setDraft({ ...draft, role: e.target.value as Role })}
                >
                  {ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
                </select>
              </Field>
              <Field
                label="First password"
                hint="Generated, 24 characters. You will see it once after saving, to pass on yourself."
              >
                <div className="row" style={{ gap: 7 }}>
                  <input
                    type="text" className="mono" autoComplete="new-password"
                    value={draft.password}
                    onChange={(e) => setDraft({ ...draft, password: e.target.value })}
                  />
                  <button
                    className="btn btn-sm"
                    onClick={() => setDraft({ ...draft, password: generatePassword() })}
                  >
                    Regenerate
                  </button>
                </div>
              </Field>
            </div>
            <div className="row" style={{ gap: 8, marginTop: 4 }}>
              <button
                className="btn btn-primary"
                disabled={!draft.email.trim() || draft.password.length < 12}
                onClick={create}
              >
                Create account
              </button>
              <span className="incident-note">
                {draft.password.length < 12 ? 'The password must be at least 12 characters.' : ''}
              </span>
            </div>
          </div>
        )}

        {loading && users.length === 0 ? (
          <div style={{ padding: 16 }}><Spinner /></div>
        ) : users.length === 0 ? (
          <Empty title="No accounts">Nothing to show.</Empty>
        ) : (
          <div className="table-scroll">
            <table className="accounts-table">
              <thead>
                <tr>
                  <th>Person</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th className="num">Last signed in</th>
                  <th className="num">Added</th>
                  <th style={{ textAlign: 'right' }}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const mine = u.id === me.id
                  const demoteBlock = blockedReason(u, 'demote')
                  const disableBlock = blockedReason(u, 'disable')
                  const deleteBlock = blockedReason(u, 'delete')
                  return (
                    <tr key={u.id} className={u.disabled ? 'suppressed-row' : undefined}>
                      <td>
                        <div style={{ fontWeight: 600 }}>
                          {u.display_name || u.email}
                          {mine && <span className="tag" style={{ marginLeft: 7 }}>you</span>}
                          {u.break_glass && (
                            <span className="tag" style={{ marginLeft: 7 }} title="Kept usable when an identity provider is unreachable">
                              break-glass
                            </span>
                          )}
                        </div>
                        {u.display_name && u.display_name !== u.email && (
                          <div style={{ color: 'var(--text-tertiary)', fontSize: 12 }}>{u.email}</div>
                        )}
                      </td>
                      <td>
                        <select
                          value={u.role}
                          disabled={busy === u.id || Boolean(demoteBlock)}
                          title={demoteBlock || undefined}
                          style={{ minWidth: 148 }}
                          onChange={(e) => act(
                            u.id,
                            () => api.updateUser(u.id, { role: e.target.value as Role }),
                            `${u.email} is now ${roleLabel(e.target.value)}.`,
                          )}
                        >
                          {ROLES.map((r) => <option key={r.value} value={r.value}>{r.label}</option>)}
                        </select>
                      </td>
                      <td><StatusBadge u={u} /></td>
                      <td className="num" style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                        {u.last_login_at
                          ? <span title={formatDateTime(u.last_login_at)}>{formatRelative(u.last_login_at)}</span>
                          : <span style={{ color: 'var(--text-tertiary)' }}>never</span>}
                      </td>
                      <td className="num" style={{ color: 'var(--text-tertiary)', whiteSpace: 'nowrap' }}>
                        {formatDateTime(u.created_at)}
                      </td>
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                          <button
                            className="btn btn-sm"
                            disabled={busy === u.id}
                            onClick={() => { setResetting(u.id); setResetSecret(generatePassword()) }}
                          >
                            Reset password
                          </button>
                          <button
                            className="btn btn-sm"
                            disabled={busy === u.id || Boolean(u.disabled ? '' : disableBlock)}
                            title={(u.disabled ? '' : disableBlock) || undefined}
                            onClick={() => act(
                              u.id,
                              () => api.updateUser(u.id, { disabled: !u.disabled }),
                              u.disabled
                                ? `${u.email} can sign in again.`
                                : `${u.email} is disabled and any session they had has ended.`,
                            )}
                          >
                            {u.disabled ? 'Enable' : 'Disable'}
                          </button>
                          <button
                            className="btn btn-sm btn-danger"
                            disabled={busy === u.id || Boolean(deleteBlock)}
                            title={deleteBlock || undefined}
                            onClick={() => setConfirmDelete(u.id)}
                          >
                            Delete
                          </button>
                        </div>

                        {resetting === u.id && (
                          <div className="row-confirm">
                            <div>
                              Set a new password for <strong>{u.email}</strong>. Every
                              session they have will end.
                            </div>
                            <div className="row" style={{ gap: 7, marginTop: 8 }}>
                              <input
                                type="text" className="mono" value={resetSecret}
                                onChange={(e) => setResetSecret(e.target.value)}
                              />
                              <button className="btn btn-sm" onClick={() => setResetSecret(generatePassword())}>
                                Regenerate
                              </button>
                              <button
                                className="btn btn-sm btn-primary"
                                disabled={resetSecret.length < 12 || busy === u.id}
                                onClick={() => doReset(u, resetSecret)}
                              >
                                Set password
                              </button>
                              <button className="btn btn-sm" onClick={() => setResetting(null)}>Cancel</button>
                            </div>
                          </div>
                        )}

                        {confirmDelete === u.id && (
                          <div className="row-confirm row-confirm-danger">
                            <div>
                              Delete <strong>{u.email}</strong>? This cannot be undone.
                              Their entries in the audit log remain.
                            </div>
                            <div className="row" style={{ gap: 7, marginTop: 8 }}>
                              <button
                                className="btn btn-sm btn-danger"
                                onClick={() => {
                                  setConfirmDelete(null)
                                  act(u.id, () => api.deleteUser(u.id), `${u.email} deleted.`)
                                }}
                              >
                                Delete account
                              </button>
                              <button className="btn btn-sm" onClick={() => setConfirmDelete(null)}>Cancel</button>
                            </div>
                          </div>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card title="What the roles mean">
        <dl className="kv">
          {ROLES.map((r) => (
            <div key={r.value} style={{ display: 'contents' }}>
              <dt>{r.label}</dt>
              <dd>{r.blurb}</dd>
            </div>
          ))}
        </dl>
      </Card>
    </div>
  )
}
