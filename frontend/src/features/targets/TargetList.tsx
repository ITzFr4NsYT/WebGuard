import type { Target } from '../../types/target'

interface TargetListProps {
  targets: Target[]
  loading: boolean
  deletingId: string | null
  onDelete: (target: Target) => void
}

export function TargetList({
  targets,
  loading,
  deletingId,
  onDelete,
}: TargetListProps) {
  return (
    <section className="target-list" aria-labelledby="targets-title">
      <div className="section-heading">
        <div>
          <p className="eyebrow">Registered scope</p>
          <h2 id="targets-title">Targets</h2>
        </div>
        <p>{loading ? 'Loading targets…' : `${targets.length} registered`}</p>
      </div>

      {!loading && targets.length === 0 ? (
        <p className="empty-state">No targets have been registered.</p>
      ) : (
        <ul>
          {targets.map((target) => (
            <li key={target.publicId}>
              <div>
                <strong>{target.displayName}</strong>
                <span className="target-url">{target.normalisedUrl}</span>
                <span>
                  {target.environment}
                  {target.owner ? ` · ${target.owner}` : ''}
                </span>
              </div>
              <button
                className="button-secondary"
                type="button"
                disabled={deletingId === target.publicId}
                onClick={() => onDelete(target)}
                aria-label={`Delete ${target.displayName}`}
              >
                {deletingId === target.publicId ? 'Deleting…' : 'Delete'}
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
