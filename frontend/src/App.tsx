import { useEffect, useState } from 'react'
import {
  APIError,
  deleteTarget,
  getSession,
  listTargets,
  logout,
  onSessionExpired,
  type AuthSession,
} from './api/client'
import { AdminUsers } from './features/auth/AdminUsers'
import { LoginForm } from './features/auth/LoginForm'
import { ScanPanel } from './features/scans/ScanPanel'
import { TargetForm } from './features/targets/TargetForm'
import { TargetList } from './features/targets/TargetList'
import type { Target } from './types/target'
import './App.css'

type ServiceStatus = 'checking' | 'available' | 'unavailable'

function App() {
  const [session, setSession] = useState<AuthSession | null>(null)
  const [sessionStatus, setSessionStatus] = useState<
    'loading' | 'anonymous' | 'authenticated' | 'error'
  >('loading')
  const [sessionNotice, setSessionNotice] = useState('')

  useEffect(() => {
    const controller = new AbortController()
    const unsubscribe = onSessionExpired(() => {
      setSession(null)
      setSessionStatus('anonymous')
      setSessionNotice('Your session expired. Sign in again.')
    })

    void getSession(controller.signal)
      .then((currentSession) => {
        setSession(currentSession)
        setSessionStatus('authenticated')
      })
      .catch((error: unknown) => {
        if (error instanceof DOMException && error.name === 'AbortError') {
          return
        }
        setSessionStatus(
          error instanceof APIError && error.status === 401
            ? 'anonymous'
            : 'error',
        )
      })

    return () => {
      controller.abort()
      unsubscribe()
    }
  }, [])

  if (sessionStatus === 'loading') {
    return (
      <main className="session-gate" aria-busy="true">
        <p role="status">Checking your session…</p>
      </main>
    )
  }

  if (sessionStatus === 'error') {
    return (
      <main className="session-gate">
        <div className="form-error" role="alert">
          Your session could not be checked. Reload to try again.
        </div>
      </main>
    )
  }

  if (sessionStatus === 'anonymous' || !session) {
    return (
      <LoginForm
        notice={sessionNotice}
        onAuthenticated={(authenticatedSession) => {
          setSession(authenticatedSession)
          setSessionNotice('')
          setSessionStatus('authenticated')
        }}
      />
    )
  }

  return (
    <Workspace
      session={session}
      onLoggedOut={() => {
        setSession(null)
        setSessionStatus('anonymous')
      }}
    />
  )
}

interface WorkspaceProps {
  session: AuthSession
  onLoggedOut: () => void
}

function Workspace({ session, onLoggedOut }: WorkspaceProps) {
  const [serviceStatus, setServiceStatus] = useState<ServiceStatus>('checking')
  const [targets, setTargets] = useState<Target[]>([])
  const [targetsLoading, setTargetsLoading] = useState(true)
  const [targetError, setTargetError] = useState('')
  const [deletingId, setDeletingId] = useState<string | null>(null)
  const [logoutError, setLogoutError] = useState('')
  const [loggingOut, setLoggingOut] = useState(false)

  useEffect(() => {
    const controller = new AbortController()

    async function checkService() {
      try {
        const response = await fetch('/health/ready', {
          credentials: 'same-origin',
          headers: { Accept: 'application/json' },
          signal: controller.signal,
        })
        setServiceStatus(response.ok ? 'available' : 'unavailable')
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') {
          return
        }
        setServiceStatus('unavailable')
      }
    }

    async function loadTargets() {
      try {
        setTargets(await listTargets(controller.signal))
      } catch (error) {
        if (error instanceof DOMException && error.name === 'AbortError') {
          return
        }
        setTargetError('Registered targets could not be loaded')
      } finally {
        if (!controller.signal.aborted) {
          setTargetsLoading(false)
        }
      }
    }

    void checkService()
    void loadTargets()
    return () => controller.abort()
  }, [])

  function handleCreated(target: Target) {
    setTargets((current) => [target, ...current])
    setTargetError('')
  }

  async function handleDelete(target: Target) {
    setDeletingId(target.publicId)
    setTargetError('')
    try {
      await deleteTarget(target.publicId)
      setTargets((current) =>
        current.filter((item) => item.publicId !== target.publicId),
      )
    } catch (error) {
      setTargetError(
        error instanceof APIError
          ? error.message
          : 'The target could not be deleted',
      )
    } finally {
      setDeletingId(null)
    }
  }

  async function handleLogout() {
    setLoggingOut(true)
    setLogoutError('')
    try {
      await logout()
      onLoggedOut()
    } catch (error) {
      setLogoutError(
        error instanceof APIError
          ? error.message
          : 'Sign out could not be completed',
      )
    } finally {
      setLoggingOut(false)
    }
  }

  const statusText = {
    checking: 'Checking API readiness…',
    available: 'API and database are ready',
    unavailable: 'API or database is unavailable',
  }[serviceStatus]

  return (
    <main className="app-shell">
      <header className="masthead">
        <div className="masthead-brand">
          <span className="product-mark" aria-hidden="true">
            WG
          </span>
          <span>WebGuard Auditor</span>
        </div>
        <div className="session-controls">
          <span>
            {session.user.email} · {session.user.organisationName}
          </span>
          <button
            className="button-secondary"
            type="button"
            disabled={loggingOut}
            onClick={() => void handleLogout()}
          >
            {loggingOut ? 'Signing out…' : 'Sign out'}
          </button>
        </div>
      </header>

      {logoutError ? (
        <div className="form-error session-error" role="alert">
          {logoutError}
        </div>
      ) : null}

      <section className="hero" aria-labelledby="page-title">
        <p className="eyebrow">Defensive configuration assurance</p>
        <h1 id="page-title">WebGuard Auditor</h1>
        <p className="summary">
          A local foundation for evidence-based reviews of authorised web
          security configurations.
        </p>

        <div
          className={`service-status service-status--${serviceStatus}`}
          role="status"
          aria-live="polite"
        >
          <span className="status-dot" aria-hidden="true" />
          {statusText}
        </div>
      </section>

      <aside className="scope-note" aria-labelledby="scope-title">
        <h2 id="scope-title">Authorised scanning</h2>
        <p>
          Scans make outbound requests. Run them only against targets you own or
          have explicit permission to assess.
        </p>
      </aside>

      <div className="workspace-grid">
        <TargetForm onCreated={handleCreated} />
        <div>
          {targetError ? (
            <div className="form-error target-load-error" role="alert">
              {targetError}
            </div>
          ) : null}
          <TargetList
            targets={targets}
            loading={targetsLoading}
            deletingId={deletingId}
            onDelete={(target) => void handleDelete(target)}
          />
        </div>
      </div>

      <ScanPanel targets={targets} />
      {session.user.role === 'admin' ? <AdminUsers /> : null}
    </main>
  )
}

export default App
