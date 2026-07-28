import { useEffect, useRef, useState } from 'react'
import {
  APIError,
  compareScans,
  getScan,
  getScanScore,
  listScanCertificates,
  listScanCookies,
  listScanFindings,
  listScans,
  listScanTransactions,
  startScan,
} from '../../api/client'
import type { ScanComparisonResponse } from '../../types/compare'
import type {
  CertificateObservation,
  CookieObservation,
  Finding,
  HTTPTransaction,
  Scan,
  ScanScore,
} from '../../types/scan'
import type { Target } from '../../types/target'
import { ScanComparison } from './ScanComparison'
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
  const [score, setScore] = useState<ScanScore | null>(null)
  const [cookies, setCookies] = useState<CookieObservation[]>([])
  const [certificates, setCertificates] = useState<CertificateObservation[]>([])
  const [historyScores, setHistoryScores] = useState<
    Record<string, number | null>
  >({})
  const [baseScanId, setBaseScanId] = useState('')
  const [currentScanId, setCurrentScanId] = useState('')
  const [comparison, setComparison] = useState<ScanComparisonResponse | null>(
    null,
  )
  const [loadingScans, setLoadingScans] = useState(false)
  const [loadedTargetId, setLoadedTargetId] = useState('')
  const [loadingResults, setLoadingResults] = useState(false)
  const [loadingComparison, setLoadingComparison] = useState(false)
  const [starting, setStarting] = useState(false)
  const [error, setError] = useState('')
  const [transactionsError, setTransactionsError] = useState('')
  const [findingsError, setFindingsError] = useState('')
  const [scoreError, setScoreError] = useState('')
  const [cookiesError, setCookiesError] = useState('')
  const [certificatesError, setCertificatesError] = useState('')
  const [comparisonError, setComparisonError] = useState('')
  const comparisonController = useRef<AbortController | null>(null)
  const targetId = targets.some(
    (target) => target.publicId === selectedTargetId,
  )
    ? selectedTargetId
    : (targets[0]?.publicId ?? '')
  const scansLoading =
    loadingScans || (Boolean(targetId) && loadedTargetId !== targetId)

  useEffect(() => {
    if (!targetId) {
      return
    }

    const controller = new AbortController()
    void listScans(targetId, controller.signal)
      .then(async (loadedScans) => {
        setScans(loadedScans)
        const scores = await Promise.all(
          loadedScans.map(async (scan) => {
            try {
              const scanScore = await getScanScore(
                scan.publicId,
                controller.signal,
              )
              return [scan.publicId, scanScore?.overallScore ?? null] as const
            } catch {
              return [scan.publicId, null] as const
            }
          }),
        )
        if (!controller.signal.aborted) {
          setHistoryScores(Object.fromEntries(scores))
        }
      })
      .catch((requestError: unknown) => {
        if (!controller.signal.aborted) {
          setError(errorMessage(requestError, 'Scans could not be loaded'))
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setLoadingScans(false)
          setLoadedTargetId(targetId)
        }
      })
    return () => controller.abort()
  }, [targetId])

  function handleTargetChange(nextTargetId: string) {
    comparisonController.current?.abort()
    setSelectedTargetId(nextTargetId)
    setSelectedScan(null)
    setTransactions([])
    setFindings([])
    setScore(null)
    setCookies([])
    setCertificates([])
    setHistoryScores({})
    setLoadedTargetId('')
    setBaseScanId('')
    setCurrentScanId('')
    setComparison(null)
    setScans([])
    setError('')
    setTransactionsError('')
    setFindingsError('')
    setScoreError('')
    setCookiesError('')
    setCertificatesError('')
    setComparisonError('')
    setLoadingScans(true)
  }

  async function loadResults(scanId: string) {
    setComparison(null)
    setComparisonError('')
    setLoadingResults(true)
    setError('')
    setTransactionsError('')
    setFindingsError('')
    setScoreError('')
    setCookiesError('')
    setCertificatesError('')
    setTransactions([])
    setFindings([])
    setScore(null)
    setCookies([])
    setCertificates([])
    try {
      const scan = await getScan(scanId)
      setSelectedScan(scan)
      const [
        transactionsResult,
        findingsResult,
        scoreResult,
        cookiesResult,
        certificatesResult,
      ] = await Promise.allSettled([
        listScanTransactions(scanId),
        listScanFindings(scanId),
        getScanScore(scanId),
        listScanCookies(scanId),
        listScanCertificates(scanId),
      ])
      if (transactionsResult.status === 'fulfilled') {
        setTransactions(transactionsResult.value)
      } else {
        setTransactionsError(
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
      if (scoreResult.status === 'fulfilled') {
        setScore(scoreResult.value)
      } else {
        setScoreError(
          errorMessage(scoreResult.reason, 'Score could not be loaded'),
        )
      }
      if (cookiesResult.status === 'fulfilled') {
        setCookies(cookiesResult.value)
      } else {
        setCookiesError(
          errorMessage(
            cookiesResult.reason,
            'Cookie summary could not be loaded',
          ),
        )
      }
      if (certificatesResult.status === 'fulfilled') {
        setCertificates(certificatesResult.value)
      } else {
        setCertificatesError(
          errorMessage(
            certificatesResult.reason,
            'TLS summary could not be loaded',
          ),
        )
      }
    } catch (requestError) {
      setError(errorMessage(requestError, 'Scan results could not be loaded'))
    } finally {
      setLoadingResults(false)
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

  async function handleCompare() {
    if (!baseScanId || !currentScanId || baseScanId === currentScanId) {
      return
    }
    comparisonController.current?.abort()
    const controller = new AbortController()
    comparisonController.current = controller
    setLoadingComparison(true)
    setComparisonError('')
    setComparison(null)
    try {
      setComparison(
        await compareScans(baseScanId, currentScanId, controller.signal),
      )
    } catch (requestError) {
      if (!controller.signal.aborted) {
        setComparisonError(
          errorMessage(requestError, 'The scans could not be compared'),
        )
      }
    } finally {
      if (!controller.signal.aborted) {
        setLoadingComparison(false)
      }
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

      <div
        className="comparison-controls"
        aria-labelledby="compare-scans-title"
      >
        <h3 id="compare-scans-title">Compare scan history</h3>
        <p className="result-note">
          Choose two distinct scans recorded for the selected target.
        </p>
        <div>
          <label>
            Base scan
            <select
              value={baseScanId}
              onChange={(event) => setBaseScanId(event.target.value)}
              disabled={scansLoading || scans.length === 0}
            >
              <option value="">Select a base scan</option>
              {scans.map((scan) => (
                <option key={scan.publicId} value={scan.publicId}>
                  {scanOptionLabel(scan, historyScores[scan.publicId])}
                </option>
              ))}
            </select>
          </label>
          <label>
            Current scan
            <select
              value={currentScanId}
              onChange={(event) => setCurrentScanId(event.target.value)}
              disabled={scansLoading || scans.length === 0}
            >
              <option value="">Select a current scan</option>
              {scans.map((scan) => (
                <option key={scan.publicId} value={scan.publicId}>
                  {scanOptionLabel(scan, historyScores[scan.publicId])}
                </option>
              ))}
            </select>
          </label>
          <button
            type="button"
            onClick={() => void handleCompare()}
            disabled={
              loadingComparison ||
              !baseScanId ||
              !currentScanId ||
              baseScanId === currentScanId
            }
          >
            {loadingComparison ? 'Comparing…' : 'Compare scans'}
          </button>
        </div>
        {comparisonError ? (
          <div className="form-error" role="alert">
            {comparisonError}
          </div>
        ) : null}
      </div>

      <div className="scan-workspace">
        <div className="scan-history">
          <h3>Scan history</h3>
          {scansLoading ? (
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
                    <span>
                      {formatTimestamp(scan.completedAt ?? scan.createdAt)}
                    </span>
                    <span>
                      {historyScores[scan.publicId] === undefined
                        ? 'Score loading…'
                        : historyScores[scan.publicId] === null
                          ? 'Score unavailable'
                          : `Score ${historyScores[scan.publicId]}`}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>

        {comparison ? (
          <ScanComparison comparison={comparison} />
        ) : selectedScan ? (
          <ScanResults
            scan={selectedScan}
            transactions={transactions}
            findings={findings}
            score={score}
            cookies={cookies}
            certificates={certificates}
            transactionsLoading={loadingResults}
            findingsLoading={loadingResults}
            scoreLoading={loadingResults}
            cookiesLoading={loadingResults}
            certificatesLoading={loadingResults}
            transactionsError={transactionsError}
            findingsError={findingsError}
            scoreError={scoreError}
            cookiesError={cookiesError}
            certificatesError={certificatesError}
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

function scanOptionLabel(scan: Scan, score: number | null | undefined): string {
  const scoreLabel =
    score === undefined
      ? 'score loading'
      : score === null
        ? 'score unavailable'
        : `score ${score}`
  return `${formatTimestamp(scan.completedAt ?? scan.createdAt)} · ${scan.status} · ${scoreLabel}`
}

function formatTimestamp(timestamp: string): string {
  const parsed = new Date(timestamp)
  return Number.isNaN(parsed.getTime())
    ? timestamp
    : parsed.toLocaleString(undefined, {
        dateStyle: 'medium',
        timeStyle: 'short',
      })
}
