import { useEffect, useState } from 'react'
import { APIError, deleteTarget, listTargets } from './api/client'
import { ScanPanel } from './features/scans/ScanPanel'
import { TargetForm } from './features/targets/TargetForm'
import { TargetList } from './features/targets/TargetList'
import type { Target } from './types/target'
import './App.css'

type ServiceStatus = 'checking' | 'available' | 'unavailable'

function App() {
  const [serviceStatus, setServiceStatus] = useState<ServiceStatus>('checking')
  const [targets, setTargets] = useState<Target[]>([])
  const [targetsLoading, setTargetsLoading] = useState(true)
  const [targetError, setTargetError] = useState('')
  const [deletingId, setDeletingId] = useState<string | null>(null)

  useEffect(() => {
    const controller = new AbortController()

    async function checkService() {
      try {
        const response = await fetch('/health/ready', {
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

  const statusText = {
    checking: 'Checking API readiness…',
    available: 'API and database are ready',
    unavailable: 'API or database is unavailable',
  }[serviceStatus]

  return (
    <main className="app-shell">
      <header className="masthead">
        <span className="product-mark" aria-hidden="true">
          WG
        </span>
        <span>WebGuard Auditor</span>
      </header>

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
    </main>
  )
}

export default App
