import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { Scan } from '../../types/scan'
import { ExportControls } from './ExportControls'

const completedScan: Scan = {
  publicId: 'scan/id with spaces',
  targetPublicId: 'target-id',
  status: 'completed',
  initialUrl: 'https://example.test',
  finalUrl: 'https://example.test',
  finalHttpStatus: 200,
  resolvedIp: null,
  errorCode: null,
  errorMessage: null,
  scannerVersion: '0.1',
  startedAt: '2026-07-20T00:00:00Z',
  completedAt: '2026-07-20T00:00:01Z',
  createdAt: '2026-07-20T00:00:00Z',
}

describe('ExportControls', () => {
  it('provides encoded download and print URLs for completed scans', () => {
    render(<ExportControls scan={completedScan} />)

    expect(screen.getByRole('link', { name: 'JSON' })).toHaveAttribute(
      'href',
      '/api/v1/scans/scan%2Fid%20with%20spaces/export.json',
    )
    expect(screen.getByRole('link', { name: 'CSV' })).toHaveAttribute(
      'download',
    )
    expect(screen.getByRole('link', { name: 'HTML' })).toHaveAttribute(
      'download',
    )
    expect(screen.getByRole('link', { name: 'Print report' })).toHaveAttribute(
      'href',
      '/api/v1/scans/scan%2Fid%20with%20spaces/export.html?view=print',
    )
  })

  it('does not expose export links for incomplete scans', () => {
    render(<ExportControls scan={{ ...completedScan, status: 'running' }} />)

    expect(screen.queryByRole('link')).not.toBeInTheDocument()
    expect(
      screen.getByText(/exports become available when the scan completes/i),
    ).toBeInTheDocument()
  })
})
