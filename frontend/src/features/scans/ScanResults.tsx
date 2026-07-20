import type { HTTPTransaction, Scan } from '../../types/scan'

interface ScanResultsProps {
  scan: Scan
  transactions: HTTPTransaction[]
  loading: boolean
}

export function ScanResults({ scan, transactions, loading }: ScanResultsProps) {
  const orderedTransactions = [...transactions].sort(
    (left, right) => left.sequence - right.sequence,
  )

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

      <h4>HTTP transactions</h4>
      {loading ? (
        <p className="empty-state">Loading transactions…</p>
      ) : orderedTransactions.length === 0 ? (
        <p className="empty-state">No HTTP transactions were recorded.</p>
      ) : (
        <ol className="transaction-list">
          {orderedTransactions.map((transaction) => (
            <li key={transaction.sequence}>
              <div className="transaction-heading">
                <strong>
                  {transaction.method} {transaction.responseStatus}
                </strong>
                <span>{transaction.durationMs} ms</span>
              </div>
              <p className="transaction-url">{transaction.requestUrl}</p>
              <p>
                {transaction.resolvedIp ?? 'IP unavailable'}
                {transaction.tlsUsed ? ' · TLS' : ' · No TLS'}
                {transaction.crossHost ? ' · Cross-host redirect' : ''}
                {transaction.httpsDowngrade ? ' · HTTPS downgrade' : ''}
              </p>
              {transaction.redirectLocation ? (
                <p>
                  <strong>Redirect:</strong> {transaction.redirectLocation}
                </p>
              ) : null}
              <dl className="header-list">
                {Object.entries(transaction.responseHeaders).map(
                  ([name, values]) => (
                    <div key={name}>
                      <dt>{name}</dt>
                      <dd>{Array.isArray(values) ? values.join(', ') : ''}</dd>
                    </div>
                  ),
                )}
              </dl>
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}
