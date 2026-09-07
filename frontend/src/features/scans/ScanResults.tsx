import type {
  CertificateObservation,
  CookieObservation,
  Finding,
  HTTPTransaction,
  Scan,
  ScanScore,
} from '../../types/scan'
import { CookieSummary } from './CookieSummary'
import { ExportControls } from './ExportControls'
import { FindingsTable } from './FindingsTable'
import { RedirectChain } from './RedirectChain'
import { ScoreSummary } from './ScoreSummary'
import { TLSSummary } from './TLSSummary'
import { ToolLimitations } from './ToolLimitations'

interface ScanResultsProps {
  scan: Scan
  transactions: HTTPTransaction[]
  findings: Finding[]
  score: ScanScore | null
  cookies: CookieObservation[]
  certificates: CertificateObservation[]
  transactionsLoading: boolean
  findingsLoading: boolean
  scoreLoading: boolean
  cookiesLoading: boolean
  certificatesLoading: boolean
  transactionsError: string
  findingsError: string
  scoreError: string
  cookiesError: string
  certificatesError: string
}

export function ScanResults({
  scan,
  transactions,
  findings,
  score,
  cookies,
  certificates,
  transactionsLoading,
  findingsLoading,
  scoreLoading,
  cookiesLoading,
  certificatesLoading,
  transactionsError,
  findingsError,
  scoreError,
  cookiesError,
  certificatesError,
}: ScanResultsProps) {
  return (
    <section className="scan-results" aria-labelledby="scan-results-title">
      <div className="scan-result-heading">
        <div>
          <p className="eyebrow">Scan result</p>
          <h3 id="scan-results-title">{scan.status}</h3>
        </div>
        <span className={`scan-status scan-status--${scan.status}`}>
          {scan.status}
        </span>
      </div>

      <dl className="scan-summary">
        <div>
          <dt>Initial URL</dt>
          <dd>{scan.initialUrl}</dd>
        </div>
        {scan.finalUrl ? (
          <div>
            <dt>Final URL</dt>
            <dd>{scan.finalUrl}</dd>
          </div>
        ) : null}
        <div>
          <dt>HTTP status</dt>
          <dd>{scan.finalHttpStatus ?? 'Not available'}</dd>
        </div>
        <div>
          <dt>Resolved IP</dt>
          <dd>{scan.resolvedIp ?? 'Not available'}</dd>
        </div>
      </dl>

      {scan.errorMessage ? (
        <div className="form-error scan-error" role="alert">
          {scan.errorCode ? `${scan.errorCode}: ` : ''}
          {scan.errorMessage}
        </div>
      ) : null}

      <ScoreSummary score={score} loading={scoreLoading} error={scoreError} />
      <FindingsTable
        findings={findings}
        loading={findingsLoading}
        error={findingsError}
      />
      <RedirectChain
        transactions={transactions}
        loading={transactionsLoading}
        error={transactionsError}
      />
      <CookieSummary
        cookies={cookies}
        loading={cookiesLoading}
        error={cookiesError}
      />
      <TLSSummary
        certificates={certificates}
        loading={certificatesLoading}
        error={certificatesError}
      />
      <ToolLimitations />
      <ExportControls scan={scan} />
    </section>
  )
}
