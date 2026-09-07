import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  APIError,
  compareScans,
  createUser,
  getScanScore,
  getSession,
  listScanCertificates,
  listScanCookies,
  listUsers,
  login,
  logout,
} from './client'

afterEach(() => {
  vi.unstubAllGlobals()
})

const session = {
  user: {
    publicId: 'user-1',
    email: 'admin@example.com',
    role: 'admin',
    organisationName: 'Example Org',
  },
  csrfToken: 'csrf-token-123',
}

describe('authentication API client', () => {
  it('checks and establishes sessions with same-origin credentials', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(session), { status: 200 }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(session), { status: 200 }),
      )
    vi.stubGlobal('fetch', fetchMock)

    await expect(getSession()).resolves.toEqual(session)
    await expect(login('admin@example.com', 'password')).resolves.toEqual(
      session,
    )

    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      '/api/v1/auth/session',
      expect.objectContaining({ credentials: 'same-origin' }),
    )
    const loginOptions = fetchMock.mock.calls[1][1] as RequestInit
    expect(loginOptions).toMatchObject({
      method: 'POST',
      credentials: 'same-origin',
      body: JSON.stringify({
        email: 'admin@example.com',
        password: 'password',
      }),
    })
    expect(new Headers(loginOptions.headers).has('X-CSRF-Token')).toBe(false)
  })

  it('sends the in-memory CSRF token for logout and admin mutations', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(session), { status: 200 }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 201 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ users: [session.user] }), {
          status: 200,
        }),
      )
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
    vi.stubGlobal('fetch', fetchMock)

    await login('admin@example.com', 'password')
    await createUser({
      email: 'member@example.com',
      password: 'temporary password',
      role: 'member',
    })
    await expect(listUsers()).resolves.toEqual([session.user])
    await logout()

    const createOptions = fetchMock.mock.calls[1][1] as RequestInit
    const listOptions = fetchMock.mock.calls[2][1] as RequestInit
    const logoutOptions = fetchMock.mock.calls[3][1] as RequestInit
    expect(new Headers(createOptions.headers).get('X-CSRF-Token')).toBe(
      session.csrfToken,
    )
    expect(new Headers(logoutOptions.headers).get('X-CSRF-Token')).toBe(
      session.csrfToken,
    )
    expect(listOptions.credentials).toBe('same-origin')
  })

  it('surfaces rate-limit guidance and retry timing', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            error: {
              code: 'LOGIN_RATE_LIMITED',
              message: 'Too many sign-in attempts; try again later',
            },
          }),
          { status: 429, headers: { 'Retry-After': '42' } },
        ),
      ),
    )

    const error = await login('admin@example.com', 'password').catch(
      (reason: unknown) => reason,
    )
    expect(error).toBeInstanceOf(APIError)
    expect(error).toMatchObject({
      code: 'LOGIN_RATE_LIMITED',
      status: 429,
      retryAfterSeconds: 42,
      message: 'Too many sign-in attempts; try again later',
    })
  })
})

describe('scan summary API client', () => {
  it('maps snake-case score, cookie, and certificate resources', async () => {
    const responses = [
      {
        model_version: 1,
        overall_score: 77,
        category_scores: [{ category: 'browser_protections', score: 85 }],
        deductions: [
          {
            root_issue: 'browser.framing_protection',
            category: 'browser_protections',
            points: 15,
            severity: 'high',
            rule_ids: ['headers.x_frame_options'],
            affected_urls: ['https://example.com'],
          },
        ],
      },
      {
        cookies: [
          {
            sequence: 1,
            hop_sequence: 0,
            name: 'session',
            domain: '',
            path: '/',
            secure: true,
            http_only: true,
            same_site: 'lax',
            partitioned: false,
            host_only: true,
            prefix: '',
            value: 'COOKIE_SECRET_SENTINEL_91ce',
          },
        ],
      },
      {
        certificates: [
          {
            sequence: 0,
            source_url: 'https://example.com',
            subject: 'CN=example.com',
            issuer: 'CN=CA',
            serial_number: '1234',
            not_before: null,
            not_after: null,
            dns_names: ['example.com'],
            signature_algorithm: 'SHA256-RSA',
            public_key_algorithm: 'RSA',
            public_key_bits: 2048,
            hostname_verified: true,
            chain_verified: true,
            self_signed: false,
            verification_status: 'verified',
            verification_error_category: '',
            observed_at: '2026-07-20T00:00:00Z',
          },
        ],
      },
    ]
    const fetchMock = vi
      .fn()
      .mockImplementation(() =>
        Promise.resolve(
          new Response(JSON.stringify(responses.shift()), { status: 200 }),
        ),
      )
    vi.stubGlobal('fetch', fetchMock)

    const score = await getScanScore('scan id')
    const cookies = await listScanCookies('scan id')
    const certificates = await listScanCertificates('scan id')

    expect(score?.modelVersion).toBe(1)
    expect(score?.deductions[0].rootIssue).toBe('browser.framing_protection')
    expect(cookies[0]).toMatchObject({ hopSequence: 0, httpOnly: true })
    expect(cookies[0]).not.toHaveProperty('value')
    expect(certificates[0]).toMatchObject({
      sourceUrl: 'https://example.com',
      notBefore: null,
      hostnameVerified: true,
    })
    expect(fetchMock.mock.calls.map(([url]) => String(url))).toEqual([
      '/api/v1/scans/scan%20id/score',
      '/api/v1/scans/scan%20id/cookies',
      '/api/v1/scans/scan%20id/certificates',
    ])
  })

  it('maps score 404 to an explicit unavailable result', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response('{}', { status: 404 })),
    )

    await expect(getScanScore('historical')).resolves.toBeNull()
  })

  it('requests a comparison with encoded identifiers and an abort signal', async () => {
    const payload = {
      targetPublicId: 'target',
      baseScanId: 'base scan',
      currentScanId: 'current&scan',
      availability: {
        score: false,
        cookies: false,
        headers: true,
        redirects: true,
        certificates: true,
      },
      score: null,
      findings: { new: [], resolved: [], changed: [], unchanged: [] },
      headers: [],
      cookies: null,
      redirects: [],
      certificates: [],
    }
    const fetchMock = vi
      .fn()
      .mockResolvedValue(new Response(JSON.stringify(payload), { status: 200 }))
    vi.stubGlobal('fetch', fetchMock)
    const controller = new AbortController()

    await expect(
      compareScans('base scan', 'current&scan', controller.signal),
    ).resolves.toEqual(payload)
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/scans/compare?base=base+scan&current=current%26scan',
      expect.objectContaining({ signal: controller.signal }),
    )
  })
})
