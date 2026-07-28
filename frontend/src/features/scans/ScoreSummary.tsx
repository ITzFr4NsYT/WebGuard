import { SCORE_CATEGORIES, type ScanScore } from '../../types/scan'

interface ScoreSummaryProps {
  score: ScanScore | null
  loading: boolean
  error: string
}

export function ScoreSummary({ score, loading, error }: ScoreSummaryProps) {
  return (
    <section className="result-section" aria-labelledby="score-title">
      <div className="result-section-heading">
        <h4 id="score-title">Observed posture score</h4>
        {score ? <span>Model {score.modelVersion}</span> : null}
      </div>
      <p className="result-note">
        This score reflects observed configuration posture only. It is not a
        measure of total website security.
      </p>
      {loading ? (
        <p className="empty-state" role="status">
          Loading score…
        </p>
      ) : error ? (
        <div className="form-error scan-error" role="alert">
          {error}
        </div>
      ) : !score ? (
        <p className="unavailable-state">
          Score unavailable. This historical scan does not have a persisted
          score snapshot.
        </p>
      ) : (
        <>
          <div className="overall-score" aria-label="Overall posture score">
            <strong>{score.overallScore}</strong>
            <span>out of 100</span>
          </div>
          <div className="category-score-grid">
            {SCORE_CATEGORIES.map(({ id, label }) => {
              const category = score.categoryScores.find(
                (item) => item.category === id,
              )
              return (
                <div key={id}>
                  <span>{label}</span>
                  <strong>
                    {category ? `${category.score}/100` : 'Unavailable'}
                  </strong>
                </div>
              )
            })}
          </div>
          <h5>Why points were removed</h5>
          {score.deductions.length === 0 ? (
            <p className="empty-inline">No score deductions were recorded.</p>
          ) : (
            <ol className="deduction-list">
              {score.deductions.map((deduction, index) => (
                <li
                  key={`${deduction.rootIssue}-${deduction.category}-${index}`}
                >
                  <div className="finding-heading">
                    <strong>{humanizeIssue(deduction.rootIssue)}</strong>
                    <span className="deduction-points">
                      −{deduction.points} points
                    </span>
                  </div>
                  <p>
                    {categoryLabel(deduction.category)} · {deduction.severity}
                  </p>
                  {deduction.ruleIds.length > 0 ? (
                    <p>Rules: {deduction.ruleIds.join(', ')}</p>
                  ) : null}
                  {deduction.affectedUrls.length > 0 ? (
                    <ul className="plain-value-list">
                      {deduction.affectedUrls.map((url, urlIndex) => (
                        <li key={`${url}-${urlIndex}`}>{url}</li>
                      ))}
                    </ul>
                  ) : null}
                </li>
              ))}
            </ol>
          )}
        </>
      )}
    </section>
  )
}

function categoryLabel(category: string): string {
  return (
    SCORE_CATEGORIES.find((candidate) => candidate.id === category)?.label ??
    category
  )
}

function humanizeIssue(issue: string): string {
  const words = issue.replaceAll('.', ' ').replaceAll('_', ' ').trim()
  return words
    ? words.charAt(0).toUpperCase() + words.slice(1)
    : 'Recorded issue'
}
