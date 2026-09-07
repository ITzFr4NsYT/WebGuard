import { useState, type FormEvent } from 'react'
import { APIError, login, type AuthSession } from '../../api/client'

interface LoginFormProps {
  onAuthenticated: (session: AuthSession) => void
  notice?: string
}

export function LoginForm({ onAuthenticated, notice = '' }: LoginFormProps) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [submitting, setSubmitting] = useState(false)

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSubmitting(true)
    setError('')
    try {
      onAuthenticated(await login(email, password))
    } catch (requestError) {
      setError(
        requestError instanceof APIError
          ? requestError.message
          : 'Sign in could not be completed',
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <main className="auth-shell">
      <section className="auth-card" aria-labelledby="login-title">
        <span className="product-mark" aria-hidden="true">
          WG
        </span>
        <p className="eyebrow">WebGuard Auditor</p>
        <h1 id="login-title">Sign in</h1>
        <p className="auth-summary">
          Use your organisation account to access authorised scanning.
        </p>

        {notice ? (
          <div className="auth-notice" role="status">
            {notice}
          </div>
        ) : null}
        {error ? (
          <div className="form-error" role="alert">
            {error}
          </div>
        ) : null}

        <form onSubmit={handleSubmit}>
          <label>
            Email address
            <input
              type="email"
              name="email"
              value={email}
              autoComplete="username"
              onChange={(event) => setEmail(event.target.value)}
              required
            />
          </label>
          <label>
            Password
            <input
              type="password"
              name="password"
              value={password}
              autoComplete="current-password"
              onChange={(event) => setPassword(event.target.value)}
              required
            />
          </label>
          <button type="submit" disabled={submitting}>
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </section>
    </main>
  )
}
