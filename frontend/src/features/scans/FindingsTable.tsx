import { useState } from 'react'
import type { Finding, FindingSeverity } from '../../types/scan'
import { FindingDetail } from './FindingDetail'

interface FindingsTableProps {
  findings: Finding[]
  loading: boolean
  error: string
}

type SeverityFilter = 'all' | FindingSeverity

export function FindingsTable({
  findings,
  loading,
  error,
}: FindingsTableProps) {
  const [severity, setSeverity] = useState<SeverityFilter>('all')
  const [category, setCategory] = useState('all')
  const [selectedId, setSelectedId] = useState('')
  const categories = [...new Set(findings.map((finding) => finding.category))]
    .filter(Boolean)
    .sort((left, right) => left.localeCompare(right))
  const filtered = [...findings]
    .filter(
      (finding) =>
        (severity === 'all' || finding.severity === severity) &&
        (category === 'all' || finding.category === category),
    )
    .sort(
      (left, right) =>
        left.sequence - right.sequence ||
        left.publicId.localeCompare(right.publicId),
    )
  const selected =
    filtered.find((finding) => finding.publicId === selectedId) ?? filtered[0]

  return (
    <section className="result-section" aria-labelledby="findings-title">
      <h4 id="findings-title">Security findings</h4>
      {loading ? (
        <p className="empty-state" role="status">
          Loading findings…
        </p>
      ) : error ? (
        <div className="form-error scan-error" role="alert">
          {error}
        </div>
      ) : findings.length === 0 ? (
        <p className="empty-state">No security findings were recorded.</p>
      ) : (
        <>
          <div className="finding-filters">
            <label>
              Severity
              <select
                value={severity}
                onChange={(event) =>
                  setSeverity(event.target.value as SeverityFilter)
                }
              >
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Informational</option>
              </select>
            </label>
            <label>
              Category
              <select
                value={category}
                onChange={(event) => setCategory(event.target.value)}
              >
                <option value="all">All categories</option>
                {categories.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {filtered.length === 0 ? (
            <p className="empty-state">
              No findings match the selected filters.
            </p>
          ) : (
            <div className="finding-browser">
              <div className="table-scroll">
                <table className="findings-table">
                  <caption className="visually-hidden">
                    Filtered security findings
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Finding</th>
                      <th scope="col">Severity</th>
                      <th scope="col">Category</th>
                    </tr>
                  </thead>
                  <tbody>
                    {filtered.map((finding) => (
                      <tr key={finding.publicId}>
                        <th scope="row">
                          <button
                            type="button"
                            aria-pressed={
                              selected?.publicId === finding.publicId
                            }
                            onClick={() => setSelectedId(finding.publicId)}
                          >
                            {finding.title}
                          </button>
                        </th>
                        <td>{finding.severity}</td>
                        <td>{finding.category}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {selected ? <FindingDetail finding={selected} /> : null}
            </div>
          )}
        </>
      )}
    </section>
  )
}
