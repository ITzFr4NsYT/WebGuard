import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type {
  FindingComparison,
  ScanComparisonResponse,
} from '../../types/compare'
import type { Finding } from '../../types/scan'
import { ScanComparison } from './ScanComparison'

const hostile = '</script><script>window.pwned=true</script>'

const finding: Finding = {
  publicId: 'finding-current',
  sequence: 1,
  ruleId: 'headers.hsts',
  ruleVersion: '2.0.0',
  title: hostile,
  category: 'headers',
  severity: 'high',
  confidence: 'high',
  affectedUrl: `https://example.com/${hostile}`,
  evidence: { observed: hostile },
  explanation: hostile,
  impact: 'Impact',
  remediation: 'Remediation',
  references: [],
  createdAt: '2026-07-28T00:01:00Z',
}

function findingChange(
  base: Finding | null,
  current: Finding | null,
): FindingComparison {
  return {
    base,
    current,
    changes:
      base && current
        ? [
            {
              field: 'ruleVersion',
              base: base.ruleVersion,
              current: current.ruleVersion,
            },
          ]
        : [],
  }
}

function comparison(): ScanComparisonResponse {
  const baseFinding = {
    ...finding,
    publicId: 'finding-base',
    ruleVersion: '1.0.0',
    severity: 'medium' as const,
  }
  return {
    targetPublicId: 'target-one',
    baseScanId: 'base-scan',
    currentScanId: 'current-scan',
    availability: {
      score: true,
      cookies: true,
      headers: true,
      redirects: true,
      certificates: true,
    },
    score: {
      baseModelVersion: 1,
      currentModelVersion: 2,
      baseOverall: 72,
      currentOverall: 84,
      overallDelta: 12,
      categoryDeltas: [
        {
          category: 'browser_protections',
          base: 60,
          current: 85,
          delta: 25,
        },
      ],
      deductionChanges: [],
    },
    findings: {
      new: [findingChange(null, finding)],
      resolved: [findingChange(baseFinding, null)],
      changed: [findingChange(baseFinding, finding)],
      unchanged: [findingChange(finding, finding)],
    },
    headers: [
      {
        base: {
          hopSequence: 0,
          requestUrl: 'https://example.com',
          name: 'Content-Security-Policy',
          values: [hostile],
        },
        current: null,
        changes: [{ field: 'values', base: [hostile], current: null }],
      },
    ],
    cookies: [],
    redirects: [],
    certificates: [],
  }
}

describe('ScanComparison', () => {
  it('shows score deltas and every finding classification with both versions', () => {
    render(<ScanComparison comparison={comparison()} />)

    expect(screen.getByLabelText('Overall score delta +12')).toBeInTheDocument()
    expect(screen.getByText('72')).toBeInTheDocument()
    expect(screen.getByText('84')).toBeInTheDocument()
    expect(screen.getByText('60 → 85 (+25)')).toBeInTheDocument()

    for (const classification of ['New', 'Resolved', 'Changed', 'Unchanged']) {
      const section = screen
        .getByRole('heading', { name: classification })
        .closest('section')
      expect(section).not.toBeNull()
      expect(within(section!).getByText('1')).toBeInTheDocument()
    }
    expect(screen.getAllByText(/Rule version: 1\.0\.0/)).not.toHaveLength(0)
    expect(screen.getAllByText(/Rule version: 2\.0\.0/)).not.toHaveLength(0)
  })

  it('renders hostile historical strings as inert text', () => {
    const view = render(<ScanComparison comparison={comparison()} />)

    expect(screen.getAllByText(hostile).length).toBeGreaterThan(0)
    expect(view.container.querySelector('script')).toBeNull()
    expect(view.container.querySelector('img')).toBeNull()
  })

  it('explains unavailable score and cookie snapshots', () => {
    const unavailable = comparison()
    unavailable.availability.score = false
    unavailable.availability.cookies = false
    unavailable.score = null
    unavailable.cookies = null

    render(<ScanComparison comparison={unavailable} />)

    expect(
      screen.getByText(/predate persisted score snapshots/i),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/predate value-free cookie snapshots/i),
    ).toBeInTheDocument()
    expect(
      screen.getByText('No redirect changes were recorded.'),
    ).toBeInTheDocument()
  })
})
