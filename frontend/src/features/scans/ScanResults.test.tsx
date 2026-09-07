import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import type {
  CertificateObservation,
  CookieObservation,
  Finding,
  HTTPTransaction,
  Scan,
  ScanScore,
} from '../../types/scan'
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
  sequence: 2,
  ruleId: 'cookie.missing_secure',
  ruleVersion: '1.0.0',
  title: 'Cookie is missing Secure',
  category: 'cookie',
  severity: 'medium',
  confidence: 'high',
  affectedUrl: 'https://example.com/account',
  evidence: { name: 'session', observed: '<script>alert(1)</script>' },
  explanation: 'Secure was not observed.',
  impact: 'The cookie may cross an unencrypted connection.',
  remediation: 'Add Secure.',
  references: ['https://example.com/<script>reference</script>'],
  createdAt: '2026-07-20T00:00:01Z',
}

const headerFinding: Finding = {
  ...cookieFinding,
  publicId: '4e2655b7-56fa-4722-bf2e-5ccb5819093a',
  sequence: 1,
  ruleId: 'headers.hsts_presence',
  title: 'HSTS is missing',
  category: 'headers',
  severity: 'high',
  evidence: { header: 'Strict-Transport-Security' },
}

const score: ScanScore = {
  modelVersion: 1,
  overallScore: 77,
  categoryScores: [
    { category: 'transport_security', score: 100 },
    { category: 'browser_protections', score: 85 },
    { category: 'cookie_security', score: 80 },
    { category: 'cross_origin_security', score: 100 },
    { category: 'information_exposure', score: 70 },
    { category: 'tls_configuration', score: 100 },
  ],
  deductions: [
    {
      rootIssue: 'Missing HSTS',
      category: 'browser_protections',
      points: 15,
      severity: 'high',
      ruleIds: ['headers.hsts_presence'],
      affectedUrls: ['https://example.com'],
    },
  ],
}

const transaction: HTTPTransaction = {
  sequence: 0,
  requestUrl: 'https://example.com/<script>hop</script>',
  method: 'GET',
  resolvedIp: null,
  responseStatus: 302,
  responseHeaders: { Location: ['https://example.com/final'] },
  responseTimestamp: '2026-07-20T00:00:00Z',
  redirectLocation: 'https://example.com/final',
  durationMs: 8,
  tlsUsed: true,
  crossHost: true,
  httpsDowngrade: false,
}

const cookie: CookieObservation = {
  sequence: 0,
  hopSequence: 0,
  name: 'session',
  domain: '',
  path: '/',
  secure: true,
  httpOnly: true,
  sameSite: 'lax',
  partitioned: false,
  hostOnly: true,
  prefix: '',
}

const certificate: CertificateObservation = {
  sequence: 0,
  sourceUrl: 'https://example.com',
  subject: 'CN=<script>subject</script>',
  issuer: 'CN=Example CA',
  serialNumber: '1234',
  notBefore: '2026-01-01T00:00:00Z',
  notAfter: '2027-01-01T00:00:00Z',
  dnsNames: ['example.com'],
  signatureAlgorithm: 'SHA256-RSA',
  publicKeyAlgorithm: 'RSA',
  publicKeyBits: 2048,
  hostnameVerified: true,
  chainVerified: true,
  selfSigned: false,
  verificationStatus: 'verified',
  verificationErrorCategory: '',
  observedAt: '2026-07-20T00:00:00Z',
}

function resultProps() {
  return {
    scan,
    transactions: [transaction],
    findings: [cookieFinding, headerFinding],
    score,
    cookies: [cookie],
    certificates: [certificate],
    transactionsLoading: false,
    findingsLoading: false,
    scoreLoading: false,
    cookiesLoading: false,
    certificatesLoading: false,
    transactionsError: '',
    findingsError: '',
    scoreError: '',
    cookiesError: '',
    certificatesError: '',
  }
}

describe('ScanResults', () => {
  it('shows scoring categories, deductions, and scope wording', () => {
    render(<ScanResults {...resultProps()} />)

    expect(screen.getByText('77')).toBeInTheDocument()
    expect(screen.getByText('Model 1')).toBeInTheDocument()
    expect(screen.getByText('Browser protections')).toBeInTheDocument()
    expect(screen.getByText('Cross-origin security')).toBeInTheDocument()
    expect(screen.getByText('Missing HSTS')).toBeInTheDocument()
    expect(screen.getByText('−15 points')).toBeInTheDocument()
    expect(
      screen.getByText(/not a measure of total website security/i),
    ).toBeInTheDocument()
  })

  it('filters deterministically and exposes selectable finding details', async () => {
    const user = userEvent.setup()
    render(<ScanResults {...resultProps()} />)

    const table = screen.getByRole('table', {
      name: 'Filtered security findings',
    })
    const rows = within(table).getAllByRole('row')
    expect(rows[1]).toHaveTextContent('HSTS is missing')
    expect(rows[2]).toHaveTextContent('Cookie is missing Secure')

    await user.selectOptions(screen.getByLabelText('Severity'), 'medium')
    expect(screen.queryByText('HSTS is missing')).not.toBeInTheDocument()
    expect(screen.getAllByText('Cookie is missing Secure')).toHaveLength(2)
    expect(screen.getByText('Secure was not observed.')).toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText('Category'), 'headers')
    expect(
      screen.getByText('No findings match the selected filters.'),
    ).toBeInTheDocument()
  })

  it('renders redirect, cookie, and TLS summaries without cookie values', () => {
    const secret = 'COOKIE_SECRET_SENTINEL_91ce'
    const view = render(<ScanResults {...resultProps()} />)

    expect(screen.getByText('Unavailable or redacted')).toBeInTheDocument()
    expect(
      screen.getByText('Redirect crosses to a different host.'),
    ).toBeInTheDocument()
    expect(
      screen.getByText('Secure · HttpOnly · SameSite=lax'),
    ).toBeInTheDocument()
    expect(screen.getByText('CN=<script>subject</script>')).toBeInTheDocument()
    expect(view.container).not.toHaveTextContent(secret)
    expect(document.querySelector('script')).toBeNull()
  })

  it('shows unavailable score, empty summaries, and resource errors', () => {
    const props = resultProps()
    const view = render(
      <ScanResults
        {...props}
        score={null}
        transactions={[]}
        findings={[]}
        cookies={[]}
        certificates={[]}
      />,
    )
    expect(
      screen.getByText(/historical scan.*persisted score/i),
    ).toBeInTheDocument()
    expect(
      screen.getByText('No security findings were recorded.'),
    ).toBeInTheDocument()
    expect(
      screen.getByText('No cookie observations were recorded.'),
    ).toBeInTheDocument()

    view.rerender(
      <ScanResults
        {...props}
        transactionsError="Transactions unavailable"
        findingsError="Findings unavailable"
        scoreError="Score unavailable"
        cookiesError="Cookies unavailable"
        certificatesError="Certificates unavailable"
      />,
    )
    expect(screen.getAllByRole('alert')).toHaveLength(5)
  })

  it('shows a sanitised blocked-destination failure as inert text', () => {
    const props = resultProps()
    const view = render(
      <ScanResults
        {...props}
        scan={{
          ...scan,
          status: 'failed',
          initialUrl: 'http://127.0.0.1:18081/health/live',
          finalUrl: null,
          finalHttpStatus: null,
          resolvedIp: null,
          errorCode: 'DESTINATION_BLOCKED',
          errorMessage: 'The target destination is not permitted',
        }}
        transactions={[]}
        findings={[]}
        score={null}
        cookies={[]}
        certificates={[]}
      />,
    )

    expect(screen.getByRole('alert')).toHaveTextContent(
      'DESTINATION_BLOCKED: The target destination is not permitted',
    )
    expect(view.container.querySelector('script')).toBeNull()
  })

  it('provides keyboard-operable filters and finding selection', async () => {
    const user = userEvent.setup()
    render(<ScanResults {...resultProps()} />)
    const severity = screen.getByLabelText('Severity')
    await user.tab()
    expect(severity).toHaveFocus()
    await user.selectOptions(severity, 'medium')
    expect(severity).toHaveValue('medium')

    const findingButton = screen.getByRole('button', {
      name: 'Cookie is missing Secure',
    })
    findingButton.focus()
    await user.keyboard('{Enter}')
    expect(findingButton).toHaveAttribute('aria-pressed', 'true')
  })
})
