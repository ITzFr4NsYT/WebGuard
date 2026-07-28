import type { HTTPTransaction } from '../../types/scan'

interface RedirectChainProps {
  transactions: HTTPTransaction[]
  loading: boolean
  error: string
}

export function RedirectChain({
  transactions,
  loading,
  error,
}: RedirectChainProps) {
  const ordered = [...transactions].sort(
    (left, right) => left.sequence - right.sequence,
  )

  return (
    <section className="result-section" aria-labelledby="transactions-title">
      <h4 id="transactions-title">HTTP transactions</h4>
      <p className="result-note">
        Ordered request and redirect chain recorded by the scanner.
      </p>
      {loading ? (
        <p className="empty-state" role="status">
          Loading transactions…
        </p>
      ) : error ? (
        <div className="form-error scan-error" role="alert">
          {error}
        </div>
      ) : ordered.length === 0 ? (
        <p className="empty-state">No HTTP transactions were recorded.</p>
      ) : (
        <ol className="transaction-list">
          {ordered.map((transaction) => {
            const location =
              transaction.redirectLocation ??
              headerValue(transaction, 'location')
            return (
              <li key={transaction.sequence}>
                <div className="transaction-heading">
                  <strong>Hop {transaction.sequence}</strong>
                  <span>{transaction.durationMs} ms</span>
                </div>
                <dl className="compact-details">
                  <div>
                    <dt>URL</dt>
                    <dd>{transaction.requestUrl}</dd>
                  </div>
                  <div>
                    <dt>Resolved IP</dt>
                    <dd>
                      {transaction.resolvedIp ?? 'Unavailable or redacted'}
                    </dd>
                  </div>
                  <div>
                    <dt>Status</dt>
                    <dd>
                      {transaction.method} {transaction.responseStatus}
                    </dd>
                  </div>
                  <div>
                    <dt>Location</dt>
                    <dd>{location || 'Not a redirect'}</dd>
                  </div>
                  <div>
                    <dt>HTTPS</dt>
                    <dd>{transaction.tlsUsed ? 'Yes' : 'No'}</dd>
                  </div>
                  <div>
                    <dt>Duration</dt>
                    <dd>{transaction.durationMs} ms</dd>
                  </div>
                </dl>
                {transaction.crossHost || transaction.httpsDowngrade ? (
                  <ul className="warning-list" aria-label="Redirect warnings">
                    {transaction.crossHost ? (
                      <li>Redirect crosses to a different host.</li>
                    ) : null}
                    {transaction.httpsDowngrade ? (
                      <li>Redirect downgrades from HTTPS to HTTP.</li>
                    ) : null}
                  </ul>
                ) : null}
                <details>
                  <summary>Observed response headers</summary>
                  <dl className="header-list">
                    {Object.entries(transaction.responseHeaders)
                      .sort(([left], [right]) => left.localeCompare(right))
                      .map(([name, values]) => (
                        <div key={name}>
                          <dt>{name}</dt>
                          <dd>
                            {Array.isArray(values) ? values.join(', ') : ''}
                          </dd>
                        </div>
                      ))}
                  </dl>
                </details>
              </li>
            )
          })}
        </ol>
      )}
    </section>
  )
}

function headerValue(transaction: HTTPTransaction, targetName: string): string {
  const entry = Object.entries(transaction.responseHeaders).find(
    ([name]) => name.toLowerCase() === targetName,
  )
  return Array.isArray(entry?.[1]) ? entry[1].join(', ') : ''
}
