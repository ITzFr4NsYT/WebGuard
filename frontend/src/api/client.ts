import type { CreateTargetInput, Target } from '../types/target'
import type { ScanComparisonResponse } from '../types/compare'
import type {
  CertificateObservation,
  CookieObservation,
  Finding,
  FindingSeverity,
  HTTPTransaction,
  Scan,
  ScanScore,
} from '../types/scan'

interface ErrorEnvelope {
  error?: {
    code?: string
    message?: string
    requestId?: string
  }
}

export class APIError extends Error {
  readonly code: string
  readonly requestId?: string
  readonly status: number

  constructor(
    message: string,
    code = 'REQUEST_FAILED',
    requestId?: string,
    status = 0,
  ) {
    super(message)
    this.name = 'APIError'
    this.code = code
    this.requestId = requestId
    this.status = status
  }
}

export async function listTargets(signal?: AbortSignal): Promise<Target[]> {
  const response = await fetch('/api/v1/targets', {
    headers: { Accept: 'application/json' },
    signal,
  })
  const payload = await parseResponse<{ targets: Target[] }>(response)
  return Array.isArray(payload.targets) ? payload.targets : []
}

export async function createTarget(input: CreateTargetInput): Promise<Target> {
  const response = await fetch('/api/v1/targets', {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(input),
  })
  return parseResponse<Target>(response)
}

export async function deleteTarget(publicId: string): Promise<void> {
  const response = await fetch(
    `/api/v1/targets/${encodeURIComponent(publicId)}`,
    {
      method: 'DELETE',
      headers: { Accept: 'application/json' },
    },
  )
  if (!response.ok) {
    await throwAPIError(response)
  }
}

export async function startScan(targetId: string): Promise<Scan> {
  const response = await fetch(
    `/api/v1/targets/${encodeURIComponent(targetId)}/scans`,
    {
      method: 'POST',
      headers: { Accept: 'application/json' },
    },
  )
  return parseResponse<Scan>(response)
}

export async function listScans(
  targetId: string,
  signal?: AbortSignal,
): Promise<Scan[]> {
  const response = await fetch(
    `/api/v1/targets/${encodeURIComponent(targetId)}/scans`,
    {
      headers: { Accept: 'application/json' },
      signal,
    },
  )
  const payload = await parseResponse<{ scans: Scan[] }>(response)
  return Array.isArray(payload.scans) ? payload.scans : []
}

export async function compareScans(
  baseScanId: string,
  currentScanId: string,
  signal?: AbortSignal,
): Promise<ScanComparisonResponse> {
  const parameters = new URLSearchParams({
    base: baseScanId,
    current: currentScanId,
  })
  const response = await fetch(`/api/v1/scans/compare?${parameters}`, {
    headers: { Accept: 'application/json' },
    signal,
  })
  return parseResponse<ScanComparisonResponse>(response)
}

export async function getScan(
  scanId: string,
  signal?: AbortSignal,
): Promise<Scan> {
  const response = await fetch(`/api/v1/scans/${encodeURIComponent(scanId)}`, {
    headers: { Accept: 'application/json' },
    signal,
  })
  return parseResponse<Scan>(response)
}

export async function listScanTransactions(
  scanId: string,
  signal?: AbortSignal,
): Promise<HTTPTransaction[]> {
  const response = await fetch(
    `/api/v1/scans/${encodeURIComponent(scanId)}/transactions`,
    {
      headers: { Accept: 'application/json' },
      signal,
    },
  )
  const payload = await parseResponse<{ transactions: HTTPTransaction[] }>(
    response,
  )
  return Array.isArray(payload.transactions) ? payload.transactions : []
}

export async function listScanFindings(
  scanId: string,
  signal?: AbortSignal,
): Promise<Finding[]> {
  const response = await fetch(
    `/api/v1/scans/${encodeURIComponent(scanId)}/findings`,
    {
      headers: { Accept: 'application/json' },
      signal,
    },
  )
  const payload = await parseResponse<{ findings: Finding[] }>(response)
  return Array.isArray(payload.findings) ? payload.findings : []
}

interface ScanScoreWire {
  model_version: number
  overall_score: number
  category_scores?: Array<{ category: string; score: number }>
  deductions?: Array<{
    root_issue: string
    category: string
    points: number
    severity: FindingSeverity
    rule_ids?: string[]
    affected_urls?: string[]
  }>
}

export async function getScanScore(
  scanId: string,
  signal?: AbortSignal,
): Promise<ScanScore | null> {
  const response = await fetch(
    `/api/v1/scans/${encodeURIComponent(scanId)}/score`,
    { headers: { Accept: 'application/json' }, signal },
  )
  if (response.status === 404) {
    return null
  }
  const payload = await parseResponse<ScanScoreWire>(response)
  return {
    modelVersion: payload.model_version,
    overallScore: payload.overall_score,
    categoryScores: Array.isArray(payload.category_scores)
      ? payload.category_scores
      : [],
    deductions: Array.isArray(payload.deductions)
      ? payload.deductions.map((deduction) => ({
          rootIssue: deduction.root_issue,
          category: deduction.category,
          points: deduction.points,
          severity: deduction.severity,
          ruleIds: Array.isArray(deduction.rule_ids) ? deduction.rule_ids : [],
          affectedUrls: Array.isArray(deduction.affected_urls)
            ? deduction.affected_urls
            : [],
        }))
      : [],
  }
}

interface CookieObservationWire {
  sequence: number
  hop_sequence: number
  name: string
  domain: string
  path: string
  secure: boolean
  http_only: boolean
  same_site: string
  partitioned: boolean
  host_only: boolean
  prefix: string
}

export async function listScanCookies(
  scanId: string,
  signal?: AbortSignal,
): Promise<CookieObservation[]> {
  const response = await fetch(
    `/api/v1/scans/${encodeURIComponent(scanId)}/cookies`,
    { headers: { Accept: 'application/json' }, signal },
  )
  const payload = await parseResponse<{ cookies?: CookieObservationWire[] }>(
    response,
  )
  return Array.isArray(payload.cookies)
    ? payload.cookies.map((cookie) => ({
        sequence: cookie.sequence,
        hopSequence: cookie.hop_sequence,
        name: cookie.name,
        domain: cookie.domain,
        path: cookie.path,
        secure: cookie.secure,
        httpOnly: cookie.http_only,
        sameSite: cookie.same_site,
        partitioned: cookie.partitioned,
        hostOnly: cookie.host_only,
        prefix: cookie.prefix,
      }))
    : []
}

interface CertificateObservationWire {
  sequence: number
  source_url: string
  subject: string
  issuer: string
  serial_number: string
  not_before: string | null
  not_after: string | null
  dns_names?: string[]
  signature_algorithm: string
  public_key_algorithm: string
  public_key_bits: number
  hostname_verified: boolean
  chain_verified: boolean
  self_signed: boolean
  verification_status: string
  verification_error_category: string
  observed_at: string
}

export async function listScanCertificates(
  scanId: string,
  signal?: AbortSignal,
): Promise<CertificateObservation[]> {
  const response = await fetch(
    `/api/v1/scans/${encodeURIComponent(scanId)}/certificates`,
    { headers: { Accept: 'application/json' }, signal },
  )
  const payload = await parseResponse<{
    certificates?: CertificateObservationWire[]
  }>(response)
  return Array.isArray(payload.certificates)
    ? payload.certificates.map((certificate) => ({
        sequence: certificate.sequence,
        sourceUrl: certificate.source_url,
        subject: certificate.subject,
        issuer: certificate.issuer,
        serialNumber: certificate.serial_number,
        notBefore: certificate.not_before,
        notAfter: certificate.not_after,
        dnsNames: Array.isArray(certificate.dns_names)
          ? certificate.dns_names
          : [],
        signatureAlgorithm: certificate.signature_algorithm,
        publicKeyAlgorithm: certificate.public_key_algorithm,
        publicKeyBits: certificate.public_key_bits,
        hostnameVerified: certificate.hostname_verified,
        chainVerified: certificate.chain_verified,
        selfSigned: certificate.self_signed,
        verificationStatus: certificate.verification_status,
        verificationErrorCategory: certificate.verification_error_category,
        observedAt: certificate.observed_at,
      }))
    : []
}

async function parseResponse<T>(response: Response): Promise<T> {
  if (!response.ok) {
    await throwAPIError(response)
  }
  try {
    return (await response.json()) as T
  } catch {
    throw new APIError('The service returned an invalid response')
  }
}

async function throwAPIError(response: Response): Promise<never> {
  let payload: ErrorEnvelope = {}
  try {
    payload = (await response.json()) as ErrorEnvelope
  } catch {
    // The generic message below avoids displaying raw or non-JSON responses.
  }
  throw new APIError(
    payload.error?.message || 'The request could not be completed',
    payload.error?.code,
    payload.error?.requestId,
    response.status,
  )
}
