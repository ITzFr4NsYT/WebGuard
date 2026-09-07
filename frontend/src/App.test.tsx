import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App'

const authenticatedSession = {
  user: {
    publicId: 'user-1',
    email: 'member@example.com',
    role: 'member',
    organisationName: 'Example Org',
  },
  csrfToken: 'csrf-token',
}

function sessionResponse() {
  return new Response(JSON.stringify(authenticatedSession), { status: 200 })
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('App', () => {
  it('shows a loading gate while the session is checked', () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => new Promise(() => undefined)),
    )

    render(<App />)

    expect(screen.getByRole('status')).toHaveTextContent(
      'Checking your session',
    )
    expect(
      screen.queryByRole('heading', { name: 'WebGuard Auditor', level: 1 }),
    ).not.toBeInTheDocument()
  })

  it('shows login on 401 and mounts the workspace after sign in', async () => {
    const fetchMock = vi
      .fn()
      .mockImplementation((input: RequestInfo | URL, options?: RequestInit) => {
        const path = String(input)
        if (path === '/api/v1/auth/session') {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                error: { code: 'UNAUTHENTICATED', message: 'Sign in required' },
              }),
              { status: 401 },
            ),
          )
        }
        if (path === '/api/v1/auth/login' && options?.method === 'POST') {
          return Promise.resolve(sessionResponse())
        }
        if (path === '/api/v1/targets') {
          return Promise.resolve(
            new Response(JSON.stringify({ targets: [] }), { status: 200 }),
          )
        }
        return Promise.resolve(new Response('{}', { status: 200 }))
      })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<App />)

    await user.type(
      await screen.findByLabelText('Email address'),
      'member@example.com',
    )
    await user.type(screen.getByLabelText('Password'), 'password')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))

    expect(
      await screen.findByRole('heading', {
        name: 'WebGuard Auditor',
        level: 1,
      }),
    ).toBeInTheDocument()
    expect(
      screen.queryByRole('heading', { name: 'Users' }),
    ).not.toBeInTheDocument()
    const loginOptions = fetchMock.mock.calls.find(
      ([input]) => String(input) === '/api/v1/auth/login',
    )?.[1] as RequestInit
    expect(loginOptions.credentials).toBe('same-origin')
  })

  it('logs out with CSRF and returns to login', async () => {
    const fetchMock = vi
      .fn()
      .mockImplementation((input: RequestInfo | URL, options?: RequestInit) => {
        const path = String(input)
        if (path === '/api/v1/auth/session') {
          return Promise.resolve(sessionResponse())
        }
        if (path === '/api/v1/auth/logout' && options?.method === 'POST') {
          return Promise.resolve(new Response(null, { status: 204 }))
        }
        if (path === '/api/v1/targets') {
          return Promise.resolve(
            new Response(JSON.stringify({ targets: [] }), { status: 200 }),
          )
        }
        return Promise.resolve(new Response('{}', { status: 200 }))
      })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'Sign out' }))

    expect(
      await screen.findByRole('heading', { name: 'Sign in' }),
    ).toBeInTheDocument()
    const logoutOptions = fetchMock.mock.calls.find(
      ([input]) => String(input) === '/api/v1/auth/logout',
    )?.[1] as RequestInit
    expect(new Headers(logoutOptions.headers).get('X-CSRF-Token')).toBe(
      authenticatedSession.csrfToken,
    )
  })

  it('shows user management only to admins and creates a user', async () => {
    const adminSession = {
      ...authenticatedSession,
      user: { ...authenticatedSession.user, role: 'admin' },
    }
    const createdUser = {
      publicId: 'user-2',
      email: 'new@example.com',
      role: 'member',
      organisationName: 'Example Org',
    }
    let listCount = 0
    const fetchMock = vi
      .fn()
      .mockImplementation((input: RequestInfo | URL, options?: RequestInit) => {
        const path = String(input)
        if (path === '/api/v1/auth/session') {
          return Promise.resolve(
            new Response(JSON.stringify(adminSession), { status: 200 }),
          )
        }
        if (path === '/api/v1/admin/users' && options?.method === 'POST') {
          return Promise.resolve(new Response(null, { status: 201 }))
        }
        if (path === '/api/v1/admin/users') {
          listCount += 1
          return Promise.resolve(
            new Response(
              JSON.stringify({
                users:
                  listCount > 1
                    ? [adminSession.user, createdUser]
                    : [adminSession.user],
              }),
              { status: 200 },
            ),
          )
        }
        if (path === '/api/v1/targets') {
          return Promise.resolve(
            new Response(JSON.stringify({ targets: [] }), { status: 200 }),
          )
        }
        return Promise.resolve(new Response('{}', { status: 200 }))
      })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<App />)

    await user.type(
      await screen.findByLabelText('New user email'),
      createdUser.email,
    )
    await user.type(
      screen.getByLabelText('Temporary password'),
      'temporary password',
    )
    await user.click(screen.getByRole('button', { name: 'Create user' }))

    expect(await screen.findByText(createdUser.email)).toBeInTheDocument()
    const createOptions = fetchMock.mock.calls.find(
      ([input, options]) =>
        String(input) === '/api/v1/admin/users' &&
        (options as RequestInit | undefined)?.method === 'POST',
    )?.[1] as RequestInit
    expect(JSON.parse(String(createOptions.body))).toEqual({
      email: createdUser.email,
      password: 'temporary password',
      role: 'member',
    })
  })

  it('reports when the API and database are ready', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((input: RequestInfo | URL) => {
        if (String(input) === '/api/v1/auth/session') {
          return Promise.resolve(sessionResponse())
        }
        if (String(input) === '/api/v1/targets') {
          return Promise.resolve(
            new Response(JSON.stringify({ targets: [] }), { status: 200 }),
          )
        }
        return Promise.resolve(new Response('{}', { status: 200 }))
      }),
    )

    render(<App />)

    expect(
      await screen.findByText('API and database are ready'),
    ).toBeInTheDocument()
  })

  it('uses a safe generic message when readiness fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockImplementation((input: RequestInfo | URL) => {
        if (String(input) === '/api/v1/auth/session') {
          return Promise.resolve(sessionResponse())
        }
        if (String(input) === '/api/v1/targets') {
          return Promise.resolve(
            new Response(JSON.stringify({ targets: [] }), { status: 200 }),
          )
        }
        return Promise.reject(new Error('internal detail'))
      }),
    )

    render(<App />)

    expect(
      await screen.findByText('API or database is unavailable'),
    ).toBeInTheDocument()
    expect(screen.queryByText('internal detail')).not.toBeInTheDocument()
  })

  it('requires authorisation before submitting a target', async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      if (String(input) === '/api/v1/auth/session') {
        return Promise.resolve(sessionResponse())
      }
      if (String(input).includes('/api/v1/targets')) {
        return Promise.resolve(
          new Response(JSON.stringify({ targets: [] }), { status: 200 }),
        )
      }
      return Promise.resolve(new Response('{}', { status: 200 }))
    })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<App />)

    await user.type(await screen.findByLabelText('Display name'), 'Example')
    await user.type(screen.getByLabelText('Target URL'), 'https://example.com')
    await user.click(screen.getByRole('button', { name: 'Register target' }))

    expect(
      screen.getByText(/must confirm that you are authorised/),
    ).toBeInTheDocument()
    expect(
      fetchMock.mock.calls.filter((call) => {
        const options = call[1] as RequestInit | undefined
        return options?.method === 'POST'
      }),
    ).toHaveLength(0)
  })

  it('registers and deletes an authorised target', async () => {
    const target = {
      publicId: '856408a9-ea8a-4f41-a972-81a2528f2fdd',
      displayName: 'Example',
      originalUrl: 'https://example.com',
      normalisedUrl: 'https://example.com',
      hostname: 'example.com',
      environment: 'production',
      owner: null,
      authorisationConfirmed: true,
      createdAt: '2026-07-20T00:00:00Z',
      updatedAt: '2026-07-20T00:00:00Z',
    }
    const fetchMock = vi
      .fn()
      .mockImplementation((input: RequestInfo | URL, options?: RequestInit) => {
        const path = String(input)
        if (path === '/api/v1/auth/session') {
          return Promise.resolve(sessionResponse())
        }
        if (path === '/health/ready') {
          return Promise.resolve(new Response('{}', { status: 200 }))
        }
        if (options?.method === 'POST') {
          return Promise.resolve(
            new Response(JSON.stringify(target), { status: 201 }),
          )
        }
        if (options?.method === 'DELETE') {
          return Promise.resolve(new Response(null, { status: 204 }))
        }
        return Promise.resolve(
          new Response(JSON.stringify({ targets: [] }), { status: 200 }),
        )
      })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<App />)

    await user.type(await screen.findByLabelText('Display name'), 'Example')
    await user.type(screen.getByLabelText('Target URL'), 'https://example.com')
    await user.click(screen.getByLabelText(/I confirm that I own this target/))
    await user.click(screen.getByRole('button', { name: 'Register target' }))

    expect(await screen.findByText('https://example.com')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Delete Example' }))
    expect(screen.queryByText('https://example.com')).not.toBeInTheDocument()
  })

  it('does not display a raw non-JSON API failure', async () => {
    const fetchMock = vi
      .fn()
      .mockImplementation((input: RequestInfo | URL, options?: RequestInit) => {
        if (String(input) === '/api/v1/auth/session') {
          return Promise.resolve(sessionResponse())
        }
        if (options?.method === 'POST') {
          return Promise.resolve(
            new Response('postgres password=secret', { status: 500 }),
          )
        }
        if (String(input) === '/health/ready') {
          return Promise.resolve(new Response('{}', { status: 200 }))
        }
        return Promise.resolve(
          new Response(JSON.stringify({ targets: [] }), { status: 200 }),
        )
      })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<App />)

    await user.type(await screen.findByLabelText('Display name'), 'Example')
    await user.type(screen.getByLabelText('Target URL'), 'https://example.com')
    await user.click(screen.getByLabelText(/I confirm that I own this target/))
    await user.click(screen.getByRole('button', { name: 'Register target' }))

    expect(
      await screen.findByText('The request could not be completed'),
    ).toBeInTheDocument()
    expect(
      screen.queryByText(/postgres|password|secret/),
    ).not.toBeInTheDocument()
  })

  it('starts and retrieves a scan with ordered hostile data rendered inertly', async () => {
    const target = {
      publicId: '856408a9-ea8a-4f41-a972-81a2528f2fdd',
      displayName: 'Hostile <script>target</script>',
      originalUrl: 'https://example.com',
      normalisedUrl: 'https://example.com',
      hostname: 'example.com',
      environment: 'production',
      owner: null,
      authorisationConfirmed: true,
      createdAt: '2026-07-20T00:00:00Z',
      updatedAt: '2026-07-20T00:00:00Z',
    }
    const scan = {
      publicId: '71dfd0d0-aec9-4aa5-82a7-a5cc522cad72',
      targetPublicId: target.publicId,
      status: 'completed',
      initialUrl: 'https://example.com/<script>window.pwned=true</script>',
      finalUrl: 'https://example.com/final',
      finalHttpStatus: 200,
      resolvedIp: '203.0.113.10',
      errorCode: null,
      errorMessage: null,
      scannerVersion: '0.1',
      startedAt: '2026-07-20T00:00:00Z',
      completedAt: '2026-07-20T00:00:01Z',
      createdAt: '2026-07-20T00:00:00Z',
    }
    const transactions = [
      {
        sequence: 2,
        requestUrl: 'https://example.com/final',
        method: 'GET',
        resolvedIp: '203.0.113.10',
        responseStatus: 200,
        responseHeaders: {
          'X-Hostile': ['<img src=x onerror="window.pwned=true">'],
        },
        responseTimestamp: '2026-07-20T00:00:01Z',
        durationMs: 12,
        tlsUsed: true,
        crossHost: false,
        httpsDowngrade: false,
      },
      {
        sequence: 1,
        requestUrl: scan.initialUrl,
        method: 'GET',
        resolvedIp: '203.0.113.10',
        responseStatus: 302,
        responseHeaders: { Location: ['</script><script>alert(1)</script>'] },
        responseTimestamp: '2026-07-20T00:00:00Z',
        redirectLocation: '</script><script>alert(1)</script>',
        durationMs: 8,
        tlsUsed: true,
        crossHost: false,
        httpsDowngrade: false,
      },
    ]
    const findings = [
      {
        publicId: '64ae5f95-a3a3-4745-8af4-39433b941664',
        sequence: 1,
        ruleId: 'headers.hostile',
        ruleVersion: '1.0.0',
        title: 'Hostile evidence is text',
        category: 'headers',
        severity: 'high',
        confidence: 'high',
        affectedUrl: 'https://example.com/final',
        evidence: {
          observed: '<script>window.findingPwned=true</script>',
          image: '<img src=x onerror="window.findingPwned=true">',
        },
        explanation: 'A hostile-looking value was observed.',
        impact: 'Rendered markup would be unsafe.',
        remediation: 'Continue rendering untrusted values as React text.',
        references: ['https://example.com/reference'],
        createdAt: '2026-07-20T00:00:01Z',
      },
    ]
    const fetchMock = vi
      .fn()
      .mockImplementation((input: RequestInfo | URL, options?: RequestInit) => {
        const path = String(input)
        if (path === '/api/v1/auth/session') {
          return Promise.resolve(sessionResponse())
        }
        if (path === '/health/ready') {
          return Promise.resolve(new Response('{}', { status: 200 }))
        }
        if (path === '/api/v1/targets') {
          return Promise.resolve(
            new Response(JSON.stringify({ targets: [target] }), {
              status: 200,
            }),
          )
        }
        if (path.endsWith('/transactions')) {
          return Promise.resolve(
            new Response(JSON.stringify({ transactions }), { status: 200 }),
          )
        }
        if (path.endsWith('/findings')) {
          return Promise.resolve(
            new Response(JSON.stringify({ findings }), { status: 200 }),
          )
        }
        if (path.endsWith('/score')) {
          return Promise.resolve(new Response('{}', { status: 404 }))
        }
        if (path.endsWith('/cookies')) {
          return Promise.resolve(
            new Response(JSON.stringify({ cookies: [] }), { status: 200 }),
          )
        }
        if (path.endsWith('/certificates')) {
          return Promise.resolve(
            new Response(JSON.stringify({ certificates: [] }), { status: 200 }),
          )
        }
        if (path === `/api/v1/scans/${scan.publicId}`) {
          return Promise.resolve(
            new Response(JSON.stringify(scan), { status: 200 }),
          )
        }
        if (options?.method === 'POST') {
          return Promise.resolve(
            new Response(JSON.stringify(scan), { status: 201 }),
          )
        }
        return Promise.resolve(
          new Response(JSON.stringify({ scans: [] }), { status: 200 }),
        )
      })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'Start scan' }))

    expect(
      await screen.findByText('<img src=x onerror="window.pwned=true">'),
    ).toBeInTheDocument()
    expect(
      screen.getAllByText('</script><script>alert(1)</script>'),
    ).toHaveLength(2)
    expect(
      screen.getByText('<script>window.findingPwned=true</script>'),
    ).toBeInTheDocument()
    expect(
      screen.getByText('<img src=x onerror="window.findingPwned=true">'),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/historical scan.*persisted score/i),
    ).toBeInTheDocument()
    const transactionItems = screen
      .getByRole('heading', { name: 'HTTP transactions' })
      .closest('section')
      ?.querySelectorAll('ol.transaction-list > li')
    expect(transactionItems?.[0]).toHaveTextContent('302')
    expect(transactionItems?.[1]).toHaveTextContent('200')
    expect(document.querySelector('script')).toBeNull()
    expect(document.querySelector('img')).toBeNull()
    expect(
      fetchMock.mock.calls.some(
        ([input]) => String(input) === `/api/v1/scans/${scan.publicId}`,
      ),
    ).toBe(true)
    expect(
      fetchMock.mock.calls.some(
        ([input]) =>
          String(input) === `/api/v1/scans/${scan.publicId}/transactions`,
      ),
    ).toBe(true)
    expect(
      fetchMock.mock.calls.some(
        ([input]) =>
          String(input) === `/api/v1/scans/${scan.publicId}/findings`,
      ),
    ).toBe(true)
  })

  it('shows a safe scan API error', async () => {
    const target = {
      publicId: '856408a9-ea8a-4f41-a972-81a2528f2fdd',
      displayName: 'Example',
      originalUrl: 'https://example.com',
      normalisedUrl: 'https://example.com',
      hostname: 'example.com',
      environment: 'production',
      owner: null,
      authorisationConfirmed: true,
      createdAt: '2026-07-20T00:00:00Z',
      updatedAt: '2026-07-20T00:00:00Z',
    }
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockImplementation(
          (input: RequestInfo | URL, options?: RequestInit) => {
            const path = String(input)
            if (path === '/api/v1/auth/session') {
              return Promise.resolve(sessionResponse())
            }
            if (path === '/health/ready') {
              return Promise.resolve(new Response('{}', { status: 200 }))
            }
            if (path === '/api/v1/targets') {
              return Promise.resolve(
                new Response(JSON.stringify({ targets: [target] }), {
                  status: 200,
                }),
              )
            }
            if (options?.method === 'POST') {
              return Promise.resolve(
                new Response(
                  JSON.stringify({
                    error: {
                      code: 'SCAN_UNAVAILABLE',
                      message: 'Scan capacity is currently unavailable',
                    },
                  }),
                  { status: 503 },
                ),
              )
            }
            return Promise.resolve(
              new Response(JSON.stringify({ scans: [] }), { status: 200 }),
            )
          },
        ),
    )
    const user = userEvent.setup()
    render(<App />)

    await user.click(await screen.findByRole('button', { name: 'Start scan' }))

    expect(
      await screen.findByText('Scan capacity is currently unavailable'),
    ).toBeInTheDocument()
  })
})
