import type {
  CertificateComparison,
  CookieComparison,
  FieldChange,
  FindingComparison,
  HeaderComparison,
  RedirectComparison,
  ScanComparisonResponse,
} from '../../types/compare'
import { SCORE_CATEGORIES } from '../../types/scan'

interface ScanComparisonProps {
  comparison: ScanComparisonResponse
}

export function ScanComparison({ comparison }: ScanComparisonProps) {
  return (
    <article
      className="scan-results scan-comparison"
      aria-labelledby="comparison-title"
    >
      <div className="scan-result-heading">
        <div>
          <p className="eyebrow">Historical movement</p>
          <h3 id="comparison-title">Scan comparison</h3>
        </div>
        <span className="scan-status">Recorded snapshots</span>
      </div>

      <dl className="compact-details">
        <div>
          <dt>Base scan</dt>
          <dd>{comparison.baseScanId}</dd>
        </div>
        <div>
          <dt>Current scan</dt>
          <dd>{comparison.currentScanId}</dd>
        </div>
      </dl>

      <ScoreMovement comparison={comparison} />
      <FindingMovement findings={comparison.findings} />
      <HeaderMovement
        available={comparison.availability.headers}
        changes={comparison.headers}
      />
      <CookieMovement
        available={comparison.availability.cookies}
        changes={comparison.cookies}
      />
      <RedirectMovement
        available={comparison.availability.redirects}
        changes={comparison.redirects}
      />
      <CertificateMovement
        available={comparison.availability.certificates}
        changes={comparison.certificates}
      />
    </article>
  )
}

function ScoreMovement({ comparison }: { comparison: ScanComparisonResponse }) {
  const score = comparison.score
  return (
    <section
      className="result-section"
      aria-labelledby="comparison-score-title"
    >
      <h4 id="comparison-score-title">Score movement</h4>
      {!comparison.availability.score || !score ? (
        <p className="unavailable-state">
          Score comparison is unavailable because one or both scans predate
          persisted score snapshots.
        </p>
      ) : (
        <>
          <div className="score-movement">
            <span>
              Base <strong>{score.baseOverall}</strong>
            </span>
            <span
              aria-label={`Overall score delta ${signed(score.overallDelta)}`}
            >
              {signed(score.overallDelta)}
            </span>
            <span>
              Current <strong>{score.currentOverall}</strong>
            </span>
          </div>
          <p className="result-note">
            Score model {score.baseModelVersion} → {score.currentModelVersion}
          </p>
          {score.categoryDeltas.length === 0 ? (
            <p className="empty-inline">
              No category score changes were recorded.
            </p>
          ) : (
            <ul className="comparison-list">
              {score.categoryDeltas.map((category) => (
                <li key={category.category}>
                  <strong>{categoryLabel(category.category)}</strong>
                  <span>
                    {category.base} → {category.current} (
                    {signed(category.delta)})
                  </span>
                </li>
              ))}
            </ul>
          )}
          <h5>Deduction changes</h5>
          {score.deductionChanges.length === 0 ? (
            <p className="empty-inline">No deduction changes were recorded.</p>
          ) : (
            <ul className="comparison-list">
              {score.deductionChanges.map((change, index) => (
                <li
                  key={`${change.current?.rootIssue ?? change.base?.rootIssue}-${index}`}
                >
                  <strong>
                    {change.current?.rootIssue ??
                      change.base?.rootIssue ??
                      'Deduction'}
                  </strong>
                  <span>
                    {change.base
                      ? `${change.base.points} points`
                      : 'Not present'}{' '}
                    →{' '}
                    {change.current
                      ? `${change.current.points} points`
                      : 'Not present'}
                  </span>
                  <FieldChanges changes={change.changes} />
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </section>
  )
}

function FindingMovement({
  findings,
}: {
  findings: ScanComparisonResponse['findings']
}) {
  const groups = [
    ['New', findings.new],
    ['Resolved', findings.resolved],
    ['Changed', findings.changed],
    ['Unchanged', findings.unchanged],
  ] as const

  return (
    <section
      className="result-section"
      aria-labelledby="comparison-findings-title"
    >
      <h4 id="comparison-findings-title">Finding movement</h4>
      <div className="finding-comparison-grid">
        {groups.map(([label, items]) => (
          <section
            key={label}
            aria-labelledby={`findings-${label.toLowerCase()}`}
          >
            <div className="result-section-heading">
              <h5 id={`findings-${label.toLowerCase()}`}>{label}</h5>
              <span>{items.length}</span>
            </div>
            {items.length === 0 ? (
              <p className="empty-inline">No {label.toLowerCase()} findings.</p>
            ) : (
              <ul className="comparison-list">
                {items.map((item, index) => (
                  <FindingChange
                    key={`${item.current?.publicId ?? item.base?.publicId}-${index}`}
                    change={item}
                  />
                ))}
              </ul>
            )}
          </section>
        ))}
      </div>
    </section>
  )
}

function FindingChange({ change }: { change: FindingComparison }) {
  const finding = change.current ?? change.base
  return (
    <li>
      <strong>{finding?.title ?? 'Finding'}</strong>
      <span>{finding?.affectedUrl ?? 'Affected URL unavailable'}</span>
      <dl className="comparison-snapshots">
        <Snapshot
          label="Base"
          values={
            change.base
              ? [
                  ['Rule', change.base.ruleId],
                  ['Rule version', change.base.ruleVersion],
                  ['Severity', change.base.severity],
                  ['Evidence', change.base.evidence],
                ]
              : null
          }
        />
        <Snapshot
          label="Current"
          values={
            change.current
              ? [
                  ['Rule', change.current.ruleId],
                  ['Rule version', change.current.ruleVersion],
                  ['Severity', change.current.severity],
                  ['Evidence', change.current.evidence],
                ]
              : null
          }
        />
      </dl>
      <FieldChanges changes={change.changes} />
    </li>
  )
}

function HeaderMovement({
  available,
  changes,
}: {
  available: boolean
  changes: HeaderComparison[]
}) {
  return (
    <ChangeSection
      id="headers"
      title="Header changes"
      available={available}
      unavailable="Header comparison is unavailable for these scans."
      empty="No response header changes were recorded."
      changes={changes}
      describe={(change) => [
        ['Header', change.current?.name ?? change.base?.name ?? 'Unknown'],
        ['Base values', change.base?.values ?? null],
        ['Current values', change.current?.values ?? null],
      ]}
    />
  )
}

function CookieMovement({
  available,
  changes,
}: {
  available: boolean
  changes: CookieComparison[] | null
}) {
  return (
    <ChangeSection
      id="cookies"
      title="Cookie attribute changes"
      available={available && changes !== null}
      unavailable="Cookie comparison is unavailable because one or both scans predate value-free cookie snapshots."
      empty="No cookie attribute changes were recorded."
      changes={changes ?? []}
      describe={(change) => [
        ['Cookie', change.current?.name ?? change.base?.name ?? 'Unknown'],
        ['Base attributes', cookieAttributes(change.base)],
        ['Current attributes', cookieAttributes(change.current)],
      ]}
    />
  )
}

function RedirectMovement({
  available,
  changes,
}: {
  available: boolean
  changes: RedirectComparison[]
}) {
  return (
    <ChangeSection
      id="redirects"
      title="Redirect changes"
      available={available}
      unavailable="Redirect comparison is unavailable for these scans."
      empty="No redirect changes were recorded."
      changes={changes}
      describe={(change) => [
        ['Base location', change.base?.location ?? null],
        ['Current location', change.current?.location ?? null],
      ]}
    />
  )
}

function CertificateMovement({
  available,
  changes,
}: {
  available: boolean
  changes: CertificateComparison[]
}) {
  return (
    <ChangeSection
      id="certificates"
      title="Certificate changes"
      available={available}
      unavailable="Certificate comparison is unavailable for these scans."
      empty="No certificate changes were recorded."
      changes={changes}
      describe={(change) => [
        ['Base subject', change.base?.subject ?? null],
        ['Current subject', change.current?.subject ?? null],
        ['Base issuer', change.base?.issuer ?? null],
        ['Current issuer', change.current?.issuer ?? null],
      ]}
    />
  )
}

function ChangeSection<T extends { changes: FieldChange[] }>({
  id,
  title,
  available,
  unavailable,
  empty,
  changes,
  describe,
}: {
  id: string
  title: string
  available: boolean
  unavailable: string
  empty: string
  changes: T[]
  describe: (change: T) => Array<[string, unknown]>
}) {
  return (
    <section
      className="result-section"
      aria-labelledby={`comparison-${id}-title`}
    >
      <h4 id={`comparison-${id}-title`}>{title}</h4>
      {!available ? (
        <p className="unavailable-state">{unavailable}</p>
      ) : changes.length === 0 ? (
        <p className="empty-inline">{empty}</p>
      ) : (
        <ul className="comparison-list">
          {changes.map((change, index) => (
            <li key={index}>
              <dl className="compact-details">
                {describe(change).map(([label, value]) => (
                  <div key={label}>
                    <dt>{label}</dt>
                    <dd>{valueText(value)}</dd>
                  </div>
                ))}
              </dl>
              <FieldChanges changes={change.changes} />
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

function FieldChanges({ changes }: { changes: FieldChange[] }) {
  if (changes.length === 0) {
    return null
  }
  return (
    <dl className="field-change-list">
      {changes.map((change, index) => (
        <div key={`${change.field}-${index}`}>
          <dt>{change.field}</dt>
          <dd>
            {valueText(change.base)} → {valueText(change.current)}
          </dd>
        </div>
      ))}
    </dl>
  )
}

function Snapshot({
  label,
  values,
}: {
  label: string
  values: Array<[string, unknown]> | null
}) {
  return (
    <div>
      <dt>{label}</dt>
      <dd>
        {values ? (
          values.map(([name, value]) => (
            <span key={name}>
              {name}: {valueText(value)}
            </span>
          ))
        ) : (
          <span>Not present</span>
        )}
      </dd>
    </div>
  )
}

function cookieAttributes(cookie: CookieComparison['base']): string | null {
  if (!cookie) return null
  return [
    cookie.secure ? 'Secure' : 'Not Secure',
    cookie.httpOnly ? 'HttpOnly' : 'Not HttpOnly',
    `SameSite=${cookie.sameSite || 'unspecified'}`,
    cookie.partitioned ? 'Partitioned' : 'Not Partitioned',
  ].join(' · ')
}

function valueText(value: unknown): string {
  if (value === null || value === undefined || value === '')
    return 'Not present'
  if (Array.isArray(value)) return value.map(valueText).join(', ')
  if (typeof value === 'object') {
    return Object.entries(value)
      .map(([key, item]) => `${key}: ${valueText(item)}`)
      .join('; ')
  }
  return String(value)
}

function signed(value: number): string {
  if (value > 0) return `+${value}`
  return String(value)
}

function categoryLabel(category: string): string {
  return (
    SCORE_CATEGORIES.find((candidate) => candidate.id === category)?.label ??
    category
  )
}
