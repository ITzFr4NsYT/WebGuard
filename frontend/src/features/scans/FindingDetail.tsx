import type { Finding } from '../../types/scan'

interface FindingDetailProps {
  finding: Finding
}

export function FindingDetail({ finding }: FindingDetailProps) {
  const evidence = Object.entries(finding.evidence).sort(([left], [right]) =>
    left.localeCompare(right),
  )

  return (
    <article className="finding-detail" aria-labelledby="finding-detail-title">
      <div className="finding-heading">
        <h5 id="finding-detail-title">{finding.title}</h5>
        <span
          className={`finding-severity finding-severity--${finding.severity}`}
        >
          {finding.severity}
        </span>
      </div>
      <dl className="finding-details">
        <div>
          <dt>Confidence</dt>
          <dd>{finding.confidence}</dd>
        </div>
        <div>
          <dt>Category</dt>
          <dd>{finding.category}</dd>
        </div>
        <div>
          <dt>Affected URL</dt>
          <dd>{finding.affectedUrl}</dd>
        </div>
        <div>
          <dt>Rule</dt>
          <dd>
            {finding.ruleId}@{finding.ruleVersion}
          </dd>
        </div>
        <div>
          <dt>Explanation</dt>
          <dd>{finding.explanation}</dd>
        </div>
        <div>
          <dt>Impact</dt>
          <dd>{finding.impact}</dd>
        </div>
        <div>
          <dt>Remediation</dt>
          <dd>{finding.remediation}</dd>
        </div>
      </dl>
      <h6>Evidence</h6>
      {evidence.length === 0 ? (
        <p className="empty-inline">No evidence fields were recorded.</p>
      ) : (
        <dl className="finding-evidence">
          {evidence.map(([name, value]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{value}</dd>
            </div>
          ))}
        </dl>
      )}
      <h6>References</h6>
      {finding.references.length === 0 ? (
        <p className="empty-inline">No references were recorded.</p>
      ) : (
        <ul className="finding-references">
          {finding.references.map((reference, index) => (
            <li key={`${reference}-${index}`}>{reference}</li>
          ))}
        </ul>
      )}
    </article>
  )
}
