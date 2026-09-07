import { scanExportURL } from '../../api/client'
import type { Scan } from '../../types/scan'

interface ExportControlsProps {
  scan: Scan
}

export function ExportControls({ scan }: ExportControlsProps) {
  const available = scan.status === 'completed'

  return (
    <section className="export-controls" aria-labelledby="export-title">
      <div>
        <p className="eyebrow">Export and reporting</p>
        <h4 id="export-title">Download this scan</h4>
      </div>
      {available ? (
        <div className="export-actions">
          <a download href={scanExportURL(scan.publicId, 'json')}>
            JSON
          </a>
          <a download href={scanExportURL(scan.publicId, 'csv')}>
            CSV
          </a>
          <a download href={scanExportURL(scan.publicId, 'html')}>
            HTML
          </a>
          <a
            href={scanExportURL(scan.publicId, 'html', true)}
            target="_blank"
            rel="noreferrer"
          >
            Print report
          </a>
        </div>
      ) : (
        <p className="section-note">
          Exports become available when the scan completes.
        </p>
      )}
    </section>
  )
}
