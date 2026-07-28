import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { Scan } from '../../types/scan'
import type { Target } from '../../types/target'
import { ScanPanel } from './ScanPanel'

afterEach(() => {
  vi.unstubAllGlobals()
})

const target: Target = {
  publicId: 'target-one',
  displayName: 'Example',
  originalUrl: 'https://example.com',
  normalisedUrl: 'https://example.com',
  hostname: 'example.com',
  environment: 'production',
  owner: null,
  authorisationConfirmed: true,
  createdAt: '2026-07-28T00:00:00Z',
  updatedAt: '2026-07-28T00:00:00Z',
}

const scans: Scan[] = [
  {
    publicId: 'scan-current',
    targetPublicId: target.publicId,
    status: 'completed',
    initialUrl: 'https://example.com',
    finalUrl: 'https://example.com',
    finalHttpStatus: 200,
    resolvedIp: '203.0.113.1',
    errorCode: null,
    errorMessage: null,
    scannerVersion: '1',
    startedAt: '2026-07-28T00:01:00Z',
    completedAt: '2026-07-28T00:01:01Z',
    createdAt: '2026-07-28T00:01:00Z',
  },
  {
    publicId: 'scan-base',
    targetPublicId: target.publicId,
    status: 'completed',
    initialUrl: 'https://example.com',
    finalUrl: 'https://example.com',
    finalHttpStatus: 200,
    resolvedIp: '203.0.113.1',
    errorCode: null,
    errorMessage: null,
    scannerVersion: '1',
    startedAt: '2026-07-27T00:01:00Z',
    completedAt: '2026-07-27T00:01:01Z',
    createdAt: '2026-07-27T00:01:00Z',
  },
]

describe('ScanPanel comparison controls', () => {
  it('requires distinct scans from the selected target and invokes comparison', async () => {
    const fetchMock = vi.fn().mockImplementation((input: RequestInfo | URL) => {
      const path = String(input)
      if (path === `/api/v1/targets/${target.publicId}/scans`) {
        return Promise.resolve(
          new Response(JSON.stringify({ scans }), { status: 200 }),
        )
      }
      if (path.endsWith('/score')) {
        return Promise.resolve(new Response('{}', { status: 404 }))
      }
      if (path.startsWith('/api/v1/scans/compare?')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              targetPublicId: target.publicId,
              baseScanId: 'scan-base',
              currentScanId: 'scan-current',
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
            }),
            { status: 200 },
          ),
        )
      }
      return Promise.resolve(new Response('{}', { status: 404 }))
    })
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<ScanPanel targets={[target]} />)

    const base = await screen.findByLabelText('Base scan')
    const current = screen.getByLabelText('Current scan')
    const compare = screen.getByRole('button', { name: 'Compare scans' })

    await user.selectOptions(base, 'scan-base')
    await user.selectOptions(current, 'scan-base')
    expect(compare).toBeDisabled()

    await user.selectOptions(current, 'scan-current')
    expect(compare).toBeEnabled()
    await user.click(compare)

    expect(
      await screen.findByRole('heading', { name: 'Scan comparison' }),
    ).toBeInTheDocument()
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        '/api/v1/scans/compare?base=scan-base&current=scan-current',
        expect.objectContaining({ signal: expect.any(AbortSignal) }),
      ),
    )
    expect(screen.getAllByText('Score unavailable').length).toBeGreaterThan(0)
  })
})
