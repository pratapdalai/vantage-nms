import { useCallback, useEffect, useState } from 'react'
import {
  api, ApiError, type Role, type SSOCheck, type SSOOverview, type SSOProvider, type SSOProviderInput, type User,
} from '../lib/api'
import { Banner, Card, Empty, Field, Spinner } from '../components/Primitives'
import { formatDateTime, formatRelative } from '../lib/format'

const ROLE_LABEL: Record<string, string> = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer' }

interface Draft {
  id: number
  key: string
  name: string
  issuer: string
  client_id: string
  secret: string
  has_secret: boolean
  remove_secret: boolean
  enabled: boolean
  scopes: string
  email_claim: string
  groups_claim: string
  role_map: { group: string; role: Role }[]
  default_role: '' | Role
  domains: string
  trust_email: boolean
  create_accounts: boolean
  session_hours: number
  people: number
}

const emptyDraft = (): Draft => ({
  id: 0, key: '', name: '', issuer: '', client_id: '', secret: '', has_secret: false, remove_secret: false,
  enabled: true, scopes: 'openid email profile', email_claim: 'email', groups_claim: 'groups',
  role_map: [{ group: '', role: 'admin' }], default_role: '', domains: '', trust_email: false,
  create_accounts: true, session_hours: 8, people: 0,
})

const draftOf = (p: SSOProvider): Draft => ({
  id: p.id, key: p.key, name: p.name, issuer: p.issuer, client_id: p.client_id, secret: '',
  has_secret: p.has_secret, remove_secret: false, enabled: p.enabled, scopes: p.scopes.join(' '),
  email_claim: p.email_claim, groups_claim: p.groups_claim, role_map: p.role_map.map((g) => ({ ...g })),
  default_role: p.default_role, domains: p.allowed_domains.join(', '), trust_email: p.trust_email,
  create_accounts: p.create_accounts, session_hours: p.session_hours, people: p.people,
})

const inputOf = (d: Draft): SSOProviderInput => ({
  key: d.key, name: d.name, issuer: d.issuer, client_id: d.client_id,
  // Left out unless it changes, and then the stored one stays.
  client_secret: d.secret ? d.secret : d.remove_secret ? '' : undefined,
  enabled: d.enabled, scopes: d.scopes.split(/[\s,]+/).filter(Boolean),
  email_claim: d.email_claim, groups_claim: d.groups_claim,
  role_map: d.role_map.filter((g) => g.group.trim()), default_role: d.default_role,
  allowed_domains: d.domains.split(/[\s,]+/).filter(Boolean), trust_email: d.trust_email,
  create_accounts: d.create_accounts, session_hours: d.session_hours,
})

const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40)

const TRY_IT = 'Its button is on the sign-in page now. Before relying on it, sign in through it in a private window, and '
  + 'keep this one open: if the groups or domains are wrong you are turned away there, and can correct them here. Do it '
  + 'soon, before another administrator signs in: from then on the settings count as right, and somebody they turn away '
  + 'is signed out everywhere.'

const messageOf = (e: unknown) => (e instanceof Error ? e.message : String(e))

function CopyLine({ text, disabled }: { text: string; disabled?: boolean }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="row" style={{ gap: 8 }}>
      <code className="secret-value" style={{ overflowWrap: 'anywhere' }}>{text}</code>
      <button
        className="btn btn-sm" type="button" disabled={disabled}
        onClick={() => navigator.clipboard?.writeText(text).then(
          () => { setCopied(true); setTimeout(() => setCopied(false), 2000) }, () => {},
        )}
      >
        {copied ? 'Copied' : 'Copy'}
      </button>
    </div>
  )
}

// Who decides who may sign in. The rules about not being locked out are the server's; this
// page says them before they are met.
export function SignOnPage({ me }: { me: User }) {
  const [data, setData] = useState<SSOOverview | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [draft, setDraft] = useState<Draft | null>(null)
  const [keyTouched, setKeyTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [check, setCheck] = useState<SSOCheck | null>(null)
  const [checkError, setCheckError] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(0)
  const [url, setUrl] = useState('')
  // For somebody whom the settings would shut out, and who was let in only to correct them. The
  // server refuses everything else, so it is not offered here.
  const repair = me.repair

  const isAdmin = me.role === 'admin'

  const load = useCallback(() => {
    api.sso()
      .then((r) => { setData(r); setUrl(r.settings.public_url || window.location.origin) })
      .catch((e) => setError(e instanceof ApiError && e.status === 403
        ? 'Single sign-on is restricted to administrators.' : messageOf(e)))
  }, [])
  useEffect(() => { if (isAdmin) load() }, [isAdmin, load])

  const run = async (fn: () => Promise<unknown>, success: string, failed = setError) => {
    setBusy(true); setError(''); setNotice('')
    try {
      await fn()
      setNotice(success)
      load()
      return true
    } catch (e) {
      failed(messageOf(e))
      return false
    } finally {
      setBusy(false)
    }
  }

  if (!isAdmin) {
    return (
      <div className="stack">
        <h1>Single sign-on</h1>
        <Banner tone="warn">Single sign-on is restricted to administrators.</Banner>
      </div>
    )
  }

  const settings = data?.settings
  const saved = settings?.public_url ?? ''
  const providers = data?.providers ?? []
  const open = (d: Draft) => {
    setDraft(d); setKeyTouched(d.id !== 0); setCheck(null); setCheckError(''); setError(''); setNotice('')
  }

  const saveSettings = (require_sso: boolean, public_url: string, success: string) =>
    run(() => api.saveAuthSettings({ require_sso, public_url }), success)

  const save = async () => {
    if (!draft) return
    setCheck(null); setCheckError('')
    // Said beside the button that was pressed: the top of the page is out of sight from there.
    const ok = await run(() => (draft.id
      ? api.updateSSOProvider(draft.id, inputOf(draft))
      : api.createSSOProvider(inputOf(draft))),
    `Saved. ${!saved ? 'Save the address of this product above as well: no provider is offered until then.' : !draft.enabled ? 'It is turned off.' : repair ? 'Now sign in again with the link above.' : TRY_IT}`, setCheckError)
    if (ok) setDraft(null)
  }

  const complete = !!draft && [draft.name, draft.key, draft.issuer, draft.client_id].every((s) => s.trim())

  const runCheck = async () => {
    if (!draft) return
    setBusy(true); setCheck(null); setCheckError('')
    try {
      setCheck(await api.checkSSOProvider({ ...inputOf(draft), client_secret: undefined }))
    } catch (e) {
      setCheckError(messageOf(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="stack">
      <div>
        <h1>Single sign-on</h1>
        <div style={{ color: 'var(--text-secondary)', fontSize: 13, marginTop: 3 }}>
          Let people sign in with the account they already have at work, through any provider that speaks
          OpenID Connect: Microsoft Entra ID, Okta, Google Workspace, Keycloak and others. Two-step sign-in
          and the end of a leaver&rsquo;s access are then the provider&rsquo;s job.
        </div>
      </div>

      {repair && (
        <Banner tone="warn">
          <div>
            By the settings of the identity provider you would not be an administrator here: {repair.why}. There is no
            other administrator who can surely sign in, so you were let in for an hour, to correct those settings and
            for nothing else. Check which groups are mapped to the administrator role, the claim they are read from,
            and the mail domains.
          </div>
          <div style={{ marginTop: 6 }}>
            {repair.groups?.length
              ? <>The provider sent these groups for you: {repair.groups.map((g, i) => <span key={g}>{i > 0 && ', '}<code>{g}</code></span>)}.</>
              : 'No group could be read from what the provider sent for you.'}
          </div>
          {providers[0] && (
            <div style={{ marginTop: 6 }}>
              When it is saved, <a href={`/api/v1/auth/sso/${encodeURIComponent(providers[0].key)}/start?return=/`}>sign in
              again</a>. If the settings are right, you are an administrator as before.
            </div>
          )}
        </Banner>
      )}
      {error && <Banner tone="error">{error}</Banner>}
      {notice && <Banner tone="good">{notice}</Banner>}
      {!data && !error && <Spinner />}

      {data && !data.available && (
        <Banner tone="error">This server cannot talk to identity providers. Its log says why.</Banner>
      )}

      {data && !repair && (
        <Card
          title="Address of this product"
          note="Where people reach it, as they see it in their browser. The provider sends them back here, so it has to be the same whichever server answers."
        >
          <div className="row row-wrap" style={{ gap: 8 }}>
            <input
              aria-label="Address of this product" style={{ flex: '1 1 300px', maxWidth: 460 }}
              value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://vantage.example.com"
            />
            <button
              className="btn" disabled={busy || !url.trim() || url === saved}
              onClick={() => saveSettings(settings?.require_sso ?? false, url, 'Address saved.')}
            >
              Save address
            </button>
          </div>
          {!saved && (
            <div className="field-hint" style={{ marginTop: 8 }}>
              Not saved yet. Until it is, no provider is offered on the sign-in page.
            </div>
          )}
          {saved.startsWith('http://') && (
            <div style={{ marginTop: 12 }}>
              <Banner tone="warn">
                This address does not use https. Whoever is on the network between here and the browser can take
                over a session, and most providers refuse such an address.
              </Banner>
            </div>
          )}
        </Card>
      )}

      {data && (
        <Card
          title="Providers"
          actions={!draft && !repair && <button className="btn btn-sm btn-primary" onClick={() => open(emptyDraft())}>Add provider</button>}
          bodyless={!draft && providers.length > 0}
        >
          {draft ? (
            <div>
              <div className="rule-form">
                <Field label="Name" hint="On the sign-in button: Sign in with …">
                  <input
                    value={draft.name} placeholder="Example Corp" disabled={!!repair}
                    onChange={(e) => setDraft({
                      ...draft, name: e.target.value,
                      key: keyTouched ? draft.key : slug(e.target.value),
                    })}
                  />
                </Field>
                <Field label="Short name" hint={draft.id ? 'Part of the redirect address, so it cannot change.' : 'Part of the redirect address below. It cannot be changed later.'}>
                  <input
                    className="mono" value={draft.key} disabled={draft.id !== 0}
                    onChange={(e) => { setKeyTouched(true); setDraft({ ...draft, key: e.target.value }) }}
                  />
                </Field>
                <div className="field-wide">
                  <Field label="Redirect address" hint="Register this at the provider first, exactly as it is. It then gives you the client ID and secret.">
                    <CopyLine text={`${saved || url}/api/v1/auth/sso/${draft.key || '…'}/callback`} disabled={!draft.key} />
                  </Field>
                </div>
                <div className="field-wide">
                  <Field
                    label="Issuer"
                    hint={draft.people > 0
                      ? 'People have signed in through this provider, so its issuer and client ID can no longer change. Add another provider instead.'
                      : 'For example https://login.microsoftonline.com/<tenant ID>/v2.0, https://accounts.google.com, or https://keycloak.example.com/realms/<name>.'}
                  >
                    <input
                      className="mono" value={draft.issuer} disabled={draft.people > 0} placeholder="https://"
                      onChange={(e) => setDraft({ ...draft, issuer: e.target.value })}
                    />
                  </Field>
                </div>
                <Field label="Client ID">
                  <input
                    className="mono" autoComplete="off" value={draft.client_id} disabled={draft.people > 0}
                    onChange={(e) => setDraft({ ...draft, client_id: e.target.value })}
                  />
                </Field>
                <Field
                  label="Client secret"
                  hint={draft.has_secret
                    ? (
                      <label className="row" style={{ gap: 6 }}>
                        <input
                          type="checkbox" checked={draft.remove_secret} disabled={!!draft.secret || !!repair}
                          onChange={(e) => setDraft({ ...draft, remove_secret: e.target.checked })}
                        />
                        Remove the stored one
                      </label>
                    )
                    : 'Sealed like a device credential, and never shown again. Empty for a client without one.'}
                >
                  <input
                    type="password" autoComplete="off" value={draft.secret} disabled={!!repair}
                    placeholder={draft.has_secret ? 'Stored; leave empty to keep it' : ''}
                    onChange={(e) => setDraft({ ...draft, secret: e.target.value, remove_secret: false })}
                  />
                </Field>
              </div>

              <h3 className="form-section">What people may do</h3>
              <div className="stack-sm">
                {draft.role_map.map((g, i) => (
                  <div className="row row-wrap" key={i} style={{ gap: 8 }}>
                    <input
                      aria-label={`Group ${i + 1}`} style={{ flex: '1 1 220px' }} value={g.group}
                      placeholder="Group, as the provider sends it"
                      onChange={(e) => setDraft({ ...draft, role_map: draft.role_map.map((x, j) => (j === i ? { ...x, group: e.target.value } : x)) })}
                    />
                    <span style={{ color: 'var(--text-tertiary)' }}>is</span>
                    <select
                      aria-label={`Role of group ${i + 1}`} style={{ width: 150 }} value={g.role}
                      onChange={(e) => setDraft({ ...draft, role_map: draft.role_map.map((x, j) => (j === i ? { ...x, role: e.target.value as Role } : x)) })}
                    >
                      {Object.entries(ROLE_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                    </select>
                    <button
                      className="btn btn-sm" type="button" aria-label={`Remove group ${i + 1}`}
                      onClick={() => setDraft({ ...draft, role_map: draft.role_map.filter((_, j) => j !== i) })}
                    >
                      Remove
                    </button>
                  </div>
                ))}
                <div>
                  <button
                    className="btn btn-sm" type="button"
                    onClick={() => setDraft({ ...draft, role_map: [...draft.role_map, { group: '', role: 'viewer' }] })}
                  >
                    Add a group
                  </button>
                </div>
                <div className="field-hint">
                  Upper and lower case matter. Entra ID sends the object ID of a group, not its name. Somebody in
                  several groups gets the highest role, and it is brought up to date at every sign-in. Without any
                  group here, roles are managed on the Accounts page.
                </div>
              </div>
              <div className="rule-form" style={{ marginTop: 14 }}>
                <Field label="Everybody else" hint="Those whom no group above matches.">
                  <select value={draft.default_role} onChange={(e) => setDraft({ ...draft, default_role: e.target.value as Draft['default_role'] })}>
                    <option value="">Not let in</option>
                    {Object.entries(ROLE_LABEL).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                  </select>
                </Field>
                <Field label="Allowed mail domains" hint="Separated by commas. Empty allows all of them.">
                  <input value={draft.domains} placeholder="example.com" onChange={(e) => setDraft({ ...draft, domains: e.target.value })} />
                </Field>
                <Field label="A session lasts" hint="After this they pass by the provider again, which is when somebody who has left is noticed.">
                  <select value={draft.session_hours} disabled={!!repair} onChange={(e) => setDraft({ ...draft, session_hours: Number(e.target.value) })}>
                    {[1, 2, 4, 8, 10, 12].concat([1, 2, 4, 8, 10, 12].includes(draft.session_hours) ? [] : [draft.session_hours])
                      .map((h) => <option key={h} value={h}>{h === 1 ? '1 hour' : `${h} hours`}</option>)}
                  </select>
                </Field>
                <Field label="New people">
                  <label className="row" style={{ gap: 7, fontWeight: 400 }}>
                    <input type="checkbox" checked={draft.create_accounts} disabled={!!repair} onChange={(e) => setDraft({ ...draft, create_accounts: e.target.checked })} />
                    Get an account when they first sign in
                  </label>
                </Field>
              </div>

              <details style={{ marginTop: 14 }}>
                <summary style={{ cursor: 'pointer', fontSize: 13 }}>What the provider sends</summary>
                <div className="rule-form" style={{ marginTop: 12 }}>
                  <Field label="Scopes" hint="Separated by spaces. Some providers need groups here.">
                    <input className="mono" value={draft.scopes} onChange={(e) => setDraft({ ...draft, scopes: e.target.value })} />
                  </Field>
                  <Field label="Claim with the groups" hint="Can lead into another, as realm_access.roles in Keycloak.">
                    <input className="mono" value={draft.groups_claim} onChange={(e) => setDraft({ ...draft, groups_claim: e.target.value })} />
                  </Field>
                  <Field label="Claim with the email address">
                    <input className="mono" value={draft.email_claim} onChange={(e) => setDraft({ ...draft, email_claim: e.target.value })} />
                  </Field>
                  <Field
                    label="Addresses"
                    hint="A person is matched to an existing account by address, once. Only turn this on if people cannot choose their own address at the provider: whoever can would get into any account here. Entra ID needs it, as it does not say whether an address was verified."
                  >
                    <label className="row" style={{ gap: 7, fontWeight: 400 }}>
                      <input type="checkbox" checked={draft.trust_email} onChange={(e) => setDraft({ ...draft, trust_email: e.target.checked })} />
                      Trust addresses the provider does not call verified
                    </label>
                  </Field>
                </div>
              </details>

              <label className="row" style={{ gap: 7, marginTop: 16, fontSize: 13 }}>
                <input type="checkbox" checked={draft.enabled} disabled={!!repair} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} />
                Offer it on the sign-in page
              </label>
              {draft.id !== 0 && !draft.enabled && draft.people > 0 && (
                <div className="field-hint">
                  Saving it like this ends the sessions of {draft.people === 1 ? 'the one person' : `the ${draft.people} people`} who
                  signed in through it.
                </div>
              )}

              {checkError && <div style={{ marginTop: 14 }}><Banner tone="error">{checkError}</Banner></div>}
              {check && (
                <div className="stack-sm" style={{ marginTop: 14 }}>
                  <Banner tone="good">
                    The provider answers and its keys can be used. Whether the client ID, the secret and the
                    redirect address are right only shows when somebody signs in.
                  </Banner>
                  {check.notes.map((n) => <Banner key={n} tone="warn">{n}</Banner>)}
                </div>
              )}

              <div className="row row-wrap" style={{ gap: 8, marginTop: 16 }}>
                <button className="btn btn-primary" disabled={busy || !complete} onClick={save}>{busy ? 'Working…' : 'Save provider'}</button>
                {!repair && <button className="btn" disabled={busy || !draft.issuer} onClick={runCheck}>Check the provider</button>}
                <button className="btn" onClick={() => setDraft(null)}>Cancel</button>
                {!complete && <span className="field-hint" style={{ marginTop: 0 }}>It needs a name, a short name, an issuer and a client ID.</span>}
              </div>
            </div>
          ) : providers.length === 0 ? (
            <Empty title="No provider yet">Everybody signs in with a password that is managed here.</Empty>
          ) : (
            <div className="table-scroll">
              <table>
                <thead>
                  <tr>
                    <th>Provider</th><th>Status</th><th>Roles</th><th className="num">People</th>
                    <th className="num">Last used</th><th style={{ textAlign: 'right' }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {providers.map((p) => (
                    <tr key={p.id}>
                      <td style={{ minWidth: 240 }}>
                        <div style={{ fontWeight: 600 }}>{p.name}</div>
                        <div className="mono" style={{ color: 'var(--text-tertiary)', fontSize: 11.5, overflowWrap: 'anywhere' }}>{p.issuer}</div>
                      </td>
                      <td>
                        {!p.enabled ? <span className="badge badge-neutral">○ off</span>
                          : p.people === 0 ? <span className="badge badge-warning">▲ never used</span>
                            : <span className="badge badge-good">● on</span>}
                      </td>
                      <td style={{ fontSize: 12.5 }}>
                        {p.role_map.length === 0 ? 'Managed here' : `From ${p.role_map.length} group${p.role_map.length === 1 ? '' : 's'}`}
                      </td>
                      <td className="num">{p.people}</td>
                      <td className="num" style={{ whiteSpace: 'nowrap' }}>
                        {p.last_login_at
                          ? <span title={formatDateTime(p.last_login_at)}>{formatRelative(p.last_login_at)}</span>
                          : <span style={{ color: 'var(--text-tertiary)' }}>never</span>}
                      </td>
                      <td style={{ textAlign: 'right' }}>
                        <div className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                          <button className="btn btn-sm" onClick={() => open(draftOf(p))}>Edit</button>
                          {!repair && <button className="btn btn-sm btn-danger" onClick={() => setConfirmDelete(p.id)}>Delete</button>}
                        </div>
                        {confirmDelete === p.id && (
                          <div className="row-confirm row-confirm-danger">
                            <div>
                              Delete <strong>{p.name}</strong>?{' '}
                              {p.people > 0
                                ? `The ${p.people === 1 ? 'person' : `${p.people} people`} who signed in through it will be signed out. Their accounts stay, but without a password they cannot be used.`
                                : 'Nobody has signed in through it.'}
                            </div>
                            <div className="row" style={{ gap: 7, marginTop: 8 }}>
                              <button
                                className="btn btn-sm btn-danger" disabled={busy}
                                onClick={async () => {
                                  if (await run(() => api.deleteSSOProvider(p.id), `Deleted ${p.name}.`)) setConfirmDelete(0)
                                }}
                              >
                                Delete provider
                              </button>
                              <button className="btn btn-sm" onClick={() => setConfirmDelete(0)}>Cancel</button>
                            </div>
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {data && settings && !repair && (
        <Card
          title="Passwords"
          note="Once passwords are off, only break-glass accounts can still use one: administrators marked on the Accounts page, for when the provider cannot be reached. Every use of one is recorded on its own in the audit log."
        >
          {settings.require_sso ? (
            <div className="row row-wrap" style={{ gap: 12, justifyContent: 'space-between' }}>
              <span><span className="badge badge-good">● Single sign-on is required</span></span>
              <button className="btn" disabled={busy} onClick={() => saveSettings(false, saved, 'Passwords are accepted again.')}>
                Accept passwords again
              </button>
            </div>
          ) : (
            <div className="stack-sm">
              <div className="row row-wrap" style={{ gap: 12, justifyContent: 'space-between' }}>
                <span><span className="badge badge-neutral">○ Passwords are accepted</span></span>
                <button
                  className="btn" disabled={busy || !data.signed_in_by_sso}
                  onClick={() => saveSettings(true, saved, 'Single sign-on is required from now on. Sessions that began with a password have ended, except those of break-glass accounts.')}
                >
                  Require single sign-on
                </button>
              </div>
              {!data.signed_in_by_sso && (
                <div className="field-hint">
                  To require it, sign in through a provider as an administrator and come back here. That shows it
                  works before passwords stop working. After a change to a provider that could keep an administrator
                  out it takes a new sign-in.
                </div>
              )}
            </div>
          )}
        </Card>
      )}
    </div>
  )
}
