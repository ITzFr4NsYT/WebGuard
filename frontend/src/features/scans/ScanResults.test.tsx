import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { Finding, Scan } from '../../types/scan'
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

const cookieFinding: Finding = {
  publicId: 'f2941d90-2203-4bb8-8a62-1ad42e392ea8',
  sequence: 0,
  ruleId: 'cookie.missing_secure',
  ruleVersion: '1.0.0',
  title: 'Cookie is missing the Secure attribute',
  category: 'cookie',
  severity: 'medium',
  confidence: 'high',
  affectedUrl: 'https://example.com/account',
  evidence: {
    set_cookie: '[REDACTED]',
    name: 'session',
    source_url: 'https://example.com/account',
    secure: 'false',
    http_only: 'true',
    same_site: 'lax',
  },
  explanation: 'The observed cookie metadata did not include Secure.',
  impact: 'The cookie could be sent over an unencrypted connection.',
  remediation: 'Add Secure and use HTTPS.',
  references: [
    'https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie',
  ],
  createdAt: '2026-07-20T00:00:01Z',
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

  it('renders cookie category and safe evidence without cookie values', () => {
    const sentinel = 'COOKIE_UI_SENTINEL_91ce'
    const view = render(
      <ScanResults
        scan={scan}
        transactions={[]}
        findings={[cookieFinding]}
        loading={false}
        findingsLoading={false}
        findingsError=""
      />,
    )

    expect(screen.getByText(/cookie · high confidence/)).toBeInTheDocument()
    expect(screen.getByText('session')).toBeInTheDocument()
    expect(screen.getAllByText('https://example.com/account')).toHaveLength(2)
    expect(screen.getByText('[REDACTED]')).toBeInTheDocument()
    expect(view.container).not.toHaveTextContent(sentinel)
  })
})
