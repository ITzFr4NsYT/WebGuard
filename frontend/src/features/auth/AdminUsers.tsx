import { useEffect, useState, type FormEvent } from 'react'
import {
  APIError,
  createUser,
  listUsers,
  type AuthUser,
} from '../../api/client'

export function AdminUsers() {
  const [users, setUsers] = useState<AuthUser[]>([])
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState('member')
  const [loading, setLoading] = useState(true)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    void loadUserList(controller.signal)
    return () => controller.abort()
  }, [])

  async function loadUserList(signal?: AbortSignal) {
    try {
      setUsers(await listUsers(signal))
      setError('')
    } catch (requestError) {
      if (
        requestError instanceof DOMException &&
        requestError.name === 'AbortError'
      ) {
        return
      }
      setError(
        requestError instanceof APIError
          ? requestError.message
          : 'Users could not be loaded',
      )
    } finally {
      if (!signal?.aborted) {
        setLoading(false)
      }
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setSubmitting(true)
    setError('')
    try {
      await createUser({ email, password, role })
      await loadUserList()
      setEmail('')
      setPassword('')
      setRole('member')
    } catch (requestError) {
      setError(
        requestError instanceof APIError
          ? requestError.message
          : 'The user could not be created',
      )
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <section className="admin-users" aria-labelledby="admin-users-title">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Organisation administration</p>
          <h2 id="admin-users-title">Users</h2>
        </div>
      </div>

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}

      <form className="admin-user-form" onSubmit={handleSubmit}>
        <label>
          New user email
          <input
            type="email"
            value={email}
            autoComplete="off"
            onChange={(event) => setEmail(event.target.value)}
            required
          />
        </label>
        <label>
          Temporary password
          <input
            type="password"
            value={password}
            autoComplete="new-password"
            onChange={(event) => setPassword(event.target.value)}
            required
          />
        </label>
        <label>
          Role
          <select
            value={role}
            onChange={(event) => setRole(event.target.value)}
          >
            <option value="member">Member</option>
            <option value="admin">Admin</option>
          </select>
        </label>
        <button type="submit" disabled={submitting}>
          {submitting ? 'Creating…' : 'Create user'}
        </button>
      </form>

      {loading ? (
        <p className="empty-state" role="status">
          Loading users…
        </p>
      ) : (
        <ul className="admin-user-list">
          {users.map((user) => (
            <li key={user.publicId}>
              <span>{user.email}</span>
              <strong>{user.role}</strong>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
