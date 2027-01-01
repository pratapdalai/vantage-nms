import { useEffect, useState, type FormEvent } from 'react'
import { api, type AuthMethods, type User } from '../lib/api'
import { Banner, Field } from '../components/Primitives'

// Why somebody came back from the identity provider without a session. The server sends a
// code and never the provider's own words: a link with any text in it would otherwise put
// that text on this page.
const SSO_ERRORS: Record<string, string> = {
  unavailable: 'Single sign-on is not available at the moment. The identity provider may not be answering, or this one is turned off.',
  expired: 'That sign-in was not finished in time, or it began in another browser. Try again.',
  refused: 'The identity provider did not let you through to this product. Ask whoever manages it for access.',
  no_role: 'You signed in, but none of your groups has a role here. Ask an administrator of this product for access.',
  groups: 'You signed in, but your groups could not be read from what the identity provider sent, for example because there are too many. So your role is not known. An administrator can see the reason in the audit log.',
  undecided: 'You signed in, but by the settings of the identity provider you would not be an administrator any more. It is not known yet whether that is meant, so your account was left as it is. An administrator who is signed in can correct the settings. If nobody is, sign in with a password if you have one, or try again after 12 hours.',
  only_admin: 'You signed in, but the account with your email address is that of the only administrator, and your groups at this provider give a lower role. Sign in the way you did before.',
  address: 'You signed in, but the identity provider does not vouch for your email address. An administrator can see the details in the audit log.',
  domain: 'You signed in, but your email address is not in a domain that is allowed here.',
  taken: 'You signed in, but the account with your email address is not one you can use this way. Ask an administrator.',
  no_account: 'You signed in, but there is no account for you here. Ask an administrator to add one.',
  disabled: 'Your account here is disabled.',
  failed: 'Signing in failed. An administrator can see the reason in the audit log.',
}

export function LoginPage({ onAuthenticated }: { onAuthenticated: (u: User) => void }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [methods, setMethods] = useState<AuthMethods | null>(null)
  const [showPassword, setShowPassword] = useState(false)

  // Read once, and taken out of the address so that a reload or a bookmark does not say it
  // again.
  const [ssoError] = useState(() => {
    const code = new URLSearchParams(window.location.search).get('sso_error')
    return code ? SSO_ERRORS[code] ?? SSO_ERRORS.failed : ''
  })
  useEffect(() => {
    const u = new URL(window.location.href)
    if (u.searchParams.has('sso_error')) {
      u.searchParams.delete('sso_error')
      window.history.replaceState(null, '', u.pathname + u.search)
    }
    // Without an answer there is still the password form, which is what works then.
    api.authMethods().then(setMethods).catch(() => setMethods({ providers: [], require_sso: false }))
  }, [])

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      const res = await api.login(email, password)
      onAuthenticated(res.user)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed')
    } finally {
      setBusy(false)
    }
  }

  const providers = methods?.providers ?? []
  const passwordForm = !methods?.require_sso || showPassword || providers.length === 0
  const back = encodeURIComponent(window.location.pathname + window.location.search.replace(/[?&]sso_error=[^&]*/, ''))

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="row" style={{ gap: 11, marginBottom: 20, justifyContent: 'center' }}>
          <div className="brand-mark" style={{ width: 34, height: 34, fontSize: 16 }} aria-hidden="true">V</div>
          <div>
            <div style={{ fontWeight: 650, fontSize: 19, letterSpacing: '-0.02em' }}>Vantage</div>
            <div style={{ fontSize: 12, color: 'var(--text-tertiary)' }}>Network operations platform</div>
          </div>
        </div>

        <section className="card">
          <div className="card-body">
            {ssoError && <div style={{ marginBottom: 14 }}><Banner tone="error">{ssoError}</Banner></div>}

            {providers.length > 0 && (
              <div className="stack-sm">
                {providers.map((p) => (
                  <a
                    key={p.key}
                    className={`btn${passwordForm ? '' : ' btn-primary'}`}
                    style={{ width: '100%', justifyContent: 'center', textDecoration: 'none' }}
                    href={`/api/v1/auth/sso/${p.key}/start?return=${back}`}
                  >
                    Sign in with {p.name}
                  </a>
                ))}
              </div>
            )}

            {providers.length > 0 && passwordForm && (
              <div className="login-or"><span>{methods?.require_sso ? 'or with a break-glass account' : 'or with a password'}</span></div>
            )}

            {passwordForm ? (
              <form onSubmit={submit}>
                <Field label="Email">
                  <input
                    type="email" value={email} autoComplete="username" autoFocus required
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </Field>
                <Field label="Password">
                  <input
                    type="password" value={password} autoComplete="current-password" required
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </Field>

                {error && <div style={{ marginBottom: 13 }}><Banner tone="error">{error}</Banner></div>}

                <button className="btn btn-primary" type="submit" disabled={busy} style={{ width: '100%', justifyContent: 'center' }}>
                  {busy ? <span className="spinner" /> : 'Sign in'}
                </button>
              </form>
            ) : (
              <div style={{ textAlign: 'center', marginTop: 14 }}>
                <button className="link-btn" style={{ fontSize: 12.5 }} onClick={() => setShowPassword(true)}>
                  The identity provider is not working
                </button>
              </div>
            )}
          </div>
        </section>

        {methods && providers.length === 0 && (
          <p style={{ fontSize: 11.5, color: 'var(--text-tertiary)', textAlign: 'center', marginTop: 16, lineHeight: 1.55 }}>
            First run? The server creates an administrator from
            {' '}<code>VANTAGE_BOOTSTRAP_EMAIL</code> and <code>VANTAGE_BOOTSTRAP_PASSWORD</code>.
          </p>
        )}
      </div>
    </div>
  )
}
