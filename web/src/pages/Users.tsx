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

// The server's rule for an administrator who counts: one made for single sign-on has no
// password, and is of no use once its provider is turned off or deleted.
const canSignIn = (u: User) => !u.disabled && (u.has_password || Boolean(u.identities?.some((i) => i.enabled)))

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
  if (!u.has_password && !u.identities?.length && u.last_login_at) {
    return <span className="badge badge-warning" title="It has no password, and its provider has been deleted">▲ cannot sign in</span>
  }
  if (!u.has_password && !u.identities?.length) {
    return <span className="badge badge-warning" title="It has no password, and nobody has signed in to it through a provider yet">▲ waiting for a first sign-in</span>
  }
  if (!u.has_password && !u.identities?.some((i) => i.enabled)) {
    return <span className="badge badge-warning" title="It has no password, and its provider is turned off">▲ cannot sign in</span>
  }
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
        <span className="incident-note">Shown once. This product cannot send it.</span>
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
  const [requireSSO, setRequireSSO] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState<number | null>(null)

  const [adding, setAdding] = useState(false)
  const [draft, setDraft] = useState({ email: '', display_name: '', role: 'viewer' as Role, password: '', sso: false })
  const [confirmDelete, setConfirmDelete] = useState<number | null>(null)
  const [resetting, setResetting] = useState<number | null>(null)
  const [resetSecret, setResetSecret] = useState('')
  const [handoff, setHandoff] = useState<{ email: string; secret: string } | null>(null)

  const isAdmin = me.role === 'admin'

  const load = useCallback(() => {
    api.users()
      .then((r) => { setUsers(r.users ?? []); setEnabledAdmins(r.enabled_admins ?? 0); setRequireSSO(r.require_sso); setError('') })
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
        ...(draft.sso ? { sso: true } : { password: draft.password }),
      })
      if (draft.sso) setNotice(`${r.user.email} can sign in through the identity provider now.`)
      else setHandoff({ email: r.user.email, secret: draft.password })
      setAdding(false)
      setDraft({ email: '', display_name: '', role: 'viewer', password: '', sso: false })
      load()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    }
  }

  const stats = useMemo(() => {
    const active = users.filter((u) => !u.disabled)
    return {
      total: users.length,
      admins: active.filter((u) => u.role === 'admin' && canSignIn(u)).length,
      dormant: active.filter((u) => isDormant(u) || !canSignIn(u)).length,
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
      return `You cannot ${action} your own account. Ask another administrator.`
    }
    if (soleAdmin && u.role === 'admin' && canSignIn(u)) {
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
        <Stat label="Accounts" value={stats.total} sub="Including disabled ones" glyph="▤" />
        <Stat
          label="Administrators" value={stats.admins}
          sub={stats.admins === 1 ? 'Only one can sign in, so it cannot be removed' : 'Can manage accounts and credentials'}
          tone={stats.admins === 1 ? 'warning' : 'neutral'}
          glyph="◈"
        />
        <Stat
          label="Dormant or unusable" value={stats.dormant}
          sub={stats.dormant === 0
            ? 'Everyone has signed in recently'
            : `Not used in ${DORMANT_DAYS} days, or cannot sign in`}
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
          Only one administrator can sign in. If that account is lost, nothing on this page can
          restore administrative access: it would take a database change. Consider a
          second administrator before you need one.
        </Banner>
      )}

      <Card
        title="People"
        actions={
          <button className={`btn btn-sm${adding ? '' : ' btn-primary'}`} onClick={() => {
            setAdding((v) => !v)
            if (!adding) setDraft((d) => ({ ...d, password: generatePassword(), sso: requireSSO }))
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
              <Field label="Display name" hint="Optional. The address is used if this is empty.">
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
              <Field label="They sign in" hint={draft.sso ? 'The first person to sign in at the provider with this address gets the account.' : undefined}>
                <select value={draft.sso ? 'sso' : 'password'} onChange={(e) => setDraft({ ...draft, sso: e.target.value === 'sso' })}>
                  <option value="password">With a password</option>
                  <option value="sso">Through the identity provider</option>
                </select>
              </Field>
              {!draft.sso && <Field
                label="First password"
                hint="Generated, 24 characters. You will see it once after saving, to pass on yourself."
              >
                <div className="row" style={{ gap: 7 }}>
                  <input
                    type="text" className="mono" autoComplete="new-password" aria-label="First password"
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
              </Field>}
            </div>
            <div className="row" style={{ gap: 8, marginTop: 4 }}>
              <button
                className="btn btn-primary"
                disabled={!draft.email.trim() || (!draft.sso && draft.password.length < 12)}
                onClick={create}
              >
                Create account
              </button>
              <span className="incident-note">
                {!draft.sso && draft.password.length < 12 ? 'The password must be at least 12 characters.' : ''}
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
                        <div className="row row-wrap" style={{ fontWeight: 600, gap: '2px 7px' }}>
                          {u.display_name || u.email}
                          {mine && <span className="tag">you</span>}
                          {u.break_glass && (
                            <span className="tag" title="Kept usable when an identity provider is unreachable">
                              break-glass
                            </span>
                          )}
                        </div>
                        {u.display_name && u.display_name !== u.email && (
                          <div style={{ color: 'var(--text-tertiary)', fontSize: 12 }}>{u.email}</div>
                        )}
                        {u.identities?.map((i) => (
                          <div key={i.provider_id} style={{ color: 'var(--text-tertiary)', fontSize: 12 }}>
                            Signs in with {i.provider}{i.enabled ? '' : ' (turned off)'}
                            {u.has_password && !requireSSO ? ', or a password' : ''}
                          </div>
                        ))}
                      </td>
                      <td>
                        <select
                          aria-label={`Role of ${u.email}`}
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
                        {!u.break_glass && u.identities?.filter((i) => i.enabled && i.decides_role).map((i) => (
                          <div key={i.provider_id} style={{ color: 'var(--text-secondary)', fontSize: 12, marginTop: 3, maxWidth: 200 }}>
                            Set by the groups of {i.provider} at the next sign-in
                          </div>
                        ))}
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
                        <div className="row row-wrap" style={{ gap: 6, justifyContent: 'flex-end' }}>
                          {(u.break_glass || (u.role === 'admin' && u.has_password && !u.identities?.length)) && (
                            <button
                              className="btn btn-sm"
                              disabled={busy === u.id}
                              title={u.break_glass
                                ? 'Its password will no longer be accepted while single sign-on is required'
                                : 'Its password keeps working while single sign-on is required, for when the provider does not'}
                              onClick={() => act(
                                u.id,
                                () => api.updateUser(u.id, { break_glass: !u.break_glass }),
                                u.break_glass
                                  ? `${u.email} is no longer a break-glass account.`
                                  : `${u.email} is a break-glass account now: its password works even when single sign-on is required.`,
                              )}
                            >
                              {u.break_glass ? 'Unmark break-glass' : 'Mark break-glass'}
                            </button>
                          )}
                          <button
                            className="btn btn-sm"
                            disabled={busy === u.id}
                            onClick={() => { setResetting(u.id); setResetSecret(generatePassword()) }}
                          >
                            {u.has_password ? 'Reset password' : 'Give a password'}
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
                            <div className="row row-wrap" style={{ gap: 7, marginTop: 8 }}>
                              <input
                                type="text" className="mono" aria-label="New password" value={resetSecret}
                                style={{ flex: '1 1 240px' }}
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
