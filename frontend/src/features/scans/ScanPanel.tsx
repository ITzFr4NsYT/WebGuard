import { useEffect, useState } from 'react'
import {
  APIError,
  getScan,
  listScanFindings,
  listScans,
  listScanTransactions,
  startScan,
} from '../../api/client'
import type { Finding, HTTPTransaction, Scan } from '../../types/scan'
import type { Target } from '../../types/target'
import { ScanResults } from './ScanResults'

interface ScanPanelProps {
  targets: Target[]
}

export function ScanPanel({ targets }: ScanPanelProps) {
  const [selectedTargetId, setSelectedTargetId] = useState('')
  const [scans, setScans] = useState<Scan[]>([])
  const [selectedScan, setSelectedScan] = useState<Scan | null>(null)
  const [transactions, setTransactions] = useState<HTTPTransaction[]>([])
  const [findings, setFindings] = useState<Finding[]>([])
  const [loadingScans, setLoadingScans] = useState(false)
  const [loadingResults, setLoadingResults] = useState(false)
  const [loadingFindings, setLoadingFindings] = useState(false)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState('')
  const [findingsError, setFindingsError] = useState('')
  const targetId = targets.some(
    (target) => target.publicId === selectedTargetId,
  )
    ? selectedTargetId
    : (targets[0]?.publicId ?? '')

  useEffect(() => {
    if (!targetId) {
      return
    }

    const controller = new AbortController()
    void listScans(targetId, controller.signal)
      .then(setScans)
      .catch((requestError: unknown) => {
        if (!controller.signal.aborted) {
          setError(errorMessage(requestError, 'Scans could not be loaded'))
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingScans(false)
        }
      })
    return () => controller.abort()
  }, [targetId])

  function handleTargetChange(nextTargetId: string) {
    setSelectedTargetId(nextTargetId)
    setSelectedScan(null)
    setTransactions([])
    setFindings([])
    setScans([])
    setError('')
    setFindingsError('')
    setLoadingScans(true)
  }

  async function loadResults(scanId: string) {
    setLoadingResults(true)
    setLoadingFindings(true)
    setError('')
    setFindingsError('')
    setTransactions([])
    setFindings([])
    try {
      const scan = await getScan(scanId)
      setSelectedScan(scan)
      const [transactionsResult, findingsResult] = await Promise.allSettled([
        listScanTransactions(scanId),
        listScanFindings(scanId),
      ])
      if (transactionsResult.status === 'fulfilled') {
        setTransactions(transactionsResult.value)
      } else {
        setError(
          errorMessage(
            transactionsResult.reason,
            'HTTP transactions could not be loaded',
          ),
        )
      }
      if (findingsResult.status === 'fulfilled') {
        setFindings(findingsResult.value)
      } else {
        setFindingsError(
          errorMessage(findingsResult.reason, 'Findings could not be loaded'),
        )
      }
    } catch (requestError) {
      setError(errorMessage(requestError, 'Scan results could not be loaded'))
    } finally {
      setLoadingResults(false)
      setLoadingFindings(false)
    }
  }

  async function handleStart() {
    if (!targetId) {
      return
    }
    setStarting(true)
    setError('')
    try {
      const scan = await startScan(targetId)
      setScans((current) => [
        scan,
        ...current.filter((item) => item.publicId !== scan.publicId),
      ])
      await loadResults(scan.publicId)
    } catch (requestError) {
      setError(errorMessage(requestError, 'The scan could not be started'))
    } finally {
      setStarting(false)
    }
  }

  return (
    <section className="scan-panel" aria-labelledby="scans-title">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Manual assessment</p>
          <h2 id="scans-title">Scans</h2>
        </div>
        <p>Run an authorised target scan and inspect its recorded requests.</p>
      </div>

      <div className="scan-controls">
        <label>
          Target
          <select
            value={targetId}
            onChange={(event) => handleTargetChange(event.target.value)}
            disabled={targets.length === 0 || starting}
          >
            {targets.length === 0 ? (
              <option value="">Register a target first</option>
            ) : null}
            {targets.map((target) => (
              <option key={target.publicId} value={target.publicId}>
                {target.displayName}
              </option>
            ))}
          </select>
        </label>
        <button
          type="button"
          disabled={!targetId || starting}
          onClick={() => void handleStart()}
        >
          {starting ? 'Scanning…' : 'Start scan'}
        </button>
      </div>

      {error ? (
        <div className="form-error" role="alert">
          {error}
        </div>
      ) : null}

      <div className="scan-workspace">
        <div className="scan-history">
          <h3>Scan history</h3>
          {loadingScans ? (
            <p className="empty-state">Loading scans…</p>
          ) : scans.length === 0 ? (
            <p className="empty-state">No scans have been recorded.</p>
          ) : (
            <ul>
              {scans.map((scan) => (
                <li key={scan.publicId}>
                  <button
                    className="scan-history-button"
                    type="button"
                    onClick={() => void loadResults(scan.publicId)}
                  >
                    <span>{scan.status}</span>
                    <span>{scan.initialUrl}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        {selectedScan ? (
          <ScanResults
            scan={selectedScan}
            transactions={transactions}
            findings={findings}
            loading={loadingResults}
            findingsLoading={loadingFindings}
            findingsError={findingsError}
          />
        ) : (
          <p className="empty-state scan-results-empty">
            Select a scan to view its result.
          </p>
        )}
      </div>
    </section>
  )
}

function errorMessage(error: unknown, fallback: string): string {
  return error instanceof APIError ? error.message : fallback
}
