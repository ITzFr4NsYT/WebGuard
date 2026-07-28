import type { CookieObservation } from '../../types/scan'

interface CookieSummaryProps {
  cookies: CookieObservation[]
  loading: boolean
  error: string
}

export function CookieSummary({ cookies, loading, error }: CookieSummaryProps) {
  const ordered = [...cookies].sort(
    (left, right) =>
      left.hopSequence - right.hopSequence ||
      left.sequence - right.sequence ||
      left.name.localeCompare(right.name),
  )

  return (
    <section className="result-section" aria-labelledby="cookies-title">
      <h4 id="cookies-title">Cookie attributes</h4>
      <p className="result-note">
        Cookie values are never collected or displayed in this summary.
      </p>
      {loading ? (
        <p className="empty-state" role="status">
          Loading cookie summary…
        </p>
      ) : error ? (
        <div className="form-error scan-error" role="alert">
          {error}
        </div>
      ) : ordered.length === 0 ? (
        <p className="empty-state">No cookie observations were recorded.</p>
      ) : (
        <div className="table-scroll">
          <table className="cookie-table">
            <caption className="visually-hidden">
              Value-free observed cookie attributes
            </caption>
            <thead>
              <tr>
                <th scope="col">Hop</th>
                <th scope="col">Name</th>
                <th scope="col">Scope</th>
                <th scope="col">Attributes</th>
              </tr>
            </thead>
            <tbody>
              {ordered.map((cookie) => (
                <tr
                  key={`${cookie.hopSequence}-${cookie.sequence}-${cookie.name}`}
                >
                  <td>{cookie.hopSequence}</td>
                  <th scope="row">{cookie.name || 'Unnamed'}</th>
                  <td>
                    {cookie.hostOnly
                      ? 'Host only'
                      : cookie.domain || 'Domain unavailable'}
                    {' · '}
                    {cookie.path || 'Path unavailable'}
                  </td>
                  <td>
                    {[
                      cookie.secure ? 'Secure' : 'No Secure',
                      cookie.httpOnly ? 'HttpOnly' : 'No HttpOnly',
                      cookie.sameSite
                        ? `SameSite=${cookie.sameSite}`
                        : 'No SameSite',
                      cookie.partitioned ? 'Partitioned' : '',
                      cookie.prefix ? `Prefix ${cookie.prefix}` : '',
                    ]
                      .filter(Boolean)
                      .join(' · ')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
