import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App'

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('App', () => {
  it('shows the intentionally limited Phase 1 shell while readiness is checked', () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(() => new Promise(() => undefined)),
    )

    render(<App />)

    expect(
      screen.getByRole('heading', { name: 'WebGuard Auditor', level: 1 }),
    ).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent(
      'Checking API readiness',
    )
    expect(
      screen.getByText(/Scanner functionality is intentionally/),
    ).toBeInTheDocument()
  })

  it('reports when the API and database are ready', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response('{}', { status: 200 })),
    )

    render(<App />)

    expect(
      await screen.findByText('API and database are ready'),
    ).toBeInTheDocument()
  })

  it('uses a safe generic message when readiness fails', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockRejectedValue(new Error('internal detail')),
    )

    render(<App />)

    expect(
      await screen.findByText('API or database is unavailable'),
    ).toBeInTheDocument()
    expect(screen.queryByText('internal detail')).not.toBeInTheDocument()
  })

  it('requires authorisation before submitting a target', async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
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

    await user.type(screen.getByLabelText('Display name'), 'Example')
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

    await user.type(screen.getByLabelText('Display name'), 'Example')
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

    await user.type(screen.getByLabelText('Display name'), 'Example')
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
})
