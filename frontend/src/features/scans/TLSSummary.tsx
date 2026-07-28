import type { CertificateObservation } from '../../types/scan'

interface TLSSummaryProps {
  certificates: CertificateObservation[]
  loading: boolean
  error: string
}

export function TLSSummary({ certificates, loading, error }: TLSSummaryProps) {
  const ordered = [...certificates].sort(
    (left, right) =>
      left.sequence - right.sequence ||
      left.sourceUrl.localeCompare(right.sourceUrl),
  )

  return (
    <section className="result-section" aria-labelledby="tls-title">
      <h4 id="tls-title">TLS certificate observations</h4>
      {loading ? (
        <p className="empty-state" role="status">
          Loading TLS summary…
        </p>
      ) : error ? (
        <div className="form-error scan-error" role="alert">
          {error}
        </div>
      ) : ordered.length === 0 ? (
        <p className="empty-state">
          No TLS certificate observations were recorded.
        </p>
      ) : (
        <ol className="certificate-list">
          {ordered.map((certificate, index) => (
            <li
              key={`${certificate.sequence}-${certificate.serialNumber}-${index}`}
            >
              <div className="transaction-heading">
                <strong>Hop {certificate.sequence}</strong>
                <span>{certificate.verificationStatus || 'unknown'}</span>
              </div>
              <dl className="compact-details">
                <div>
                  <dt>Source URL</dt>
                  <dd>{certificate.sourceUrl || 'Unavailable'}</dd>
                </div>
                <div>
                  <dt>Subject</dt>
                  <dd>{certificate.subject || 'Unavailable'}</dd>
                </div>
                <div>
                  <dt>Issuer</dt>
                  <dd>{certificate.issuer || 'Unavailable'}</dd>
                </div>
                <div>
                  <dt>Serial number</dt>
                  <dd>{certificate.serialNumber || 'Unavailable'}</dd>
                </div>
                <div>
                  <dt>Validity</dt>
                  <dd>
                    {certificate.notBefore || 'Unavailable'} to{' '}
                    {certificate.notAfter || 'Unavailable'}
                  </dd>
                </div>
                <div>
                  <dt>DNS names</dt>
                  <dd>
                    {certificate.dnsNames.length > 0
                      ? certificate.dnsNames.join(', ')
                      : 'None recorded'}
                  </dd>
                </div>
                <div>
                  <dt>Signature</dt>
                  <dd>{certificate.signatureAlgorithm || 'Unavailable'}</dd>
                </div>
                <div>
                  <dt>Public key</dt>
                  <dd>
                    {certificate.publicKeyAlgorithm || 'Unavailable'}
                    {certificate.publicKeyBits > 0
                      ? ` (${certificate.publicKeyBits} bits)`
                      : ''}
                  </dd>
                </div>
                <div>
                  <dt>Verification</dt>
                  <dd>
                    Hostname {yesNo(certificate.hostnameVerified)} · Chain{' '}
                    {yesNo(certificate.chainVerified)} · Self-signed{' '}
                    {yesNo(certificate.selfSigned)}
                    {certificate.verificationErrorCategory
                      ? ` · ${certificate.verificationErrorCategory}`
                      : ''}
                  </dd>
                </div>
                <div>
                  <dt>Observed at</dt>
                  <dd>{certificate.observedAt || 'Unavailable'}</dd>
                </div>
              </dl>
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}

function yesNo(value: boolean): string {
  return value ? 'verified' : 'not verified'
}
