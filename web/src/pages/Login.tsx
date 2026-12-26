import { useState, type FormEvent } from 'react'
import { api, type User } from '../lib/api'
import { Banner, Field } from '../components/Primitives'

export function LoginPage({ onAuthenticated }: { onAuthenticated: (u: User) => void }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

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
          </div>
        </section>

        <p style={{ fontSize: 11.5, color: 'var(--text-tertiary)', textAlign: 'center', marginTop: 16, lineHeight: 1.55 }}>
          First run? The server creates an administrator from
          {' '}<code>VANTAGE_BOOTSTRAP_EMAIL</code> and <code>VANTAGE_BOOTSTRAP_PASSWORD</code>.
        </p>
      </div>
    </div>
  )
}
