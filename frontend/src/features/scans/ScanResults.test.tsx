import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { Scan } from '../../types/scan'
import { ScanResults } from './ScanResults'

const scan: Scan = {
  publicId: '71dfd0d0-aec9-4aa5-82a7-a5cc522cad72',
  targetPublicId: '856408a9-ea8a-4f41-a972-81a2528f2fdd',
  status: 'completed',
  initialUrl: 'https://example.com',
  finalUrl: 'https://example.com',
  finalHttpStatus: 200,
  resolvedIp: '203.0.113.10',
  errorCode: null,
  errorMessage: null,
  scannerVersion: '0.1',
  startedAt: '2026-07-20T00:00:00Z',
  completedAt: '2026-07-20T00:00:01Z',
  createdAt: '2026-07-20T00:00:00Z',
}

describe('ScanResults findings states', () => {
  it('shows loading, empty, and error states', () => {
    const view = render(
      <ScanResults
        scan={scan}
        transactions={[]}
        findings={[]}
        loading={false}
        findingsLoading
        findingsError=""
      />,
    )
    expect(screen.getByText('Loading findings…')).toBeInTheDocument()

    view.rerender(
      <ScanResults
        scan={scan}
        transactions={[]}
        findings={[]}
        loading={false}
        findingsLoading={false}
        findingsError=""
      />,
    )
    expect(
      screen.getByText('No security findings were recorded.'),
    ).toBeInTheDocument()

    view.rerender(
      <ScanResults
        scan={scan}
        transactions={[]}
        findings={[]}
        loading={false}
        findingsLoading={false}
        findingsError="Findings could not be loaded"
      />,
    )
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Findings could not be loaded',
    )
  })
})
