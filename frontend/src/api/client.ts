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

export type ScanExportFormat = 'json' | 'csv' | 'html'

export interface AuthUser {
  publicId: string
  email: string
  role: string
  organisationName: string
}

export interface AuthSession {
  user: AuthUser
  csrfToken: string
}

let csrfToken = ''
const sessionExpiredListeners = new Set<() => void>()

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
  readonly retryAfterSeconds?: number

  constructor(
    message: string,
    code = 'REQUEST_FAILED',
    requestId?: string,
    status = 0,
    retryAfterSeconds?: number,
  ) {
    super(message)
    this.name = 'APIError'
    this.code = code
    this.requestId = requestId
    this.status = status
    this.retryAfterSeconds = retryAfterSeconds
  }
}

export function onSessionExpired(listener: () => void): () => void {
  sessionExpiredListeners.add(listener)
  return () => sessionExpiredListeners.delete(listener)
}

export async function getSession(signal?: AbortSignal): Promise<AuthSession> {
  const response = await apiFetch(
    '/api/v1/auth/session',
    { signal },
    { notifyUnauthorized: false },
  )
  const session = await parseResponse<AuthSession>(response)
  csrfToken = session.csrfToken
  return session
}

export async function login(
  email: string,
  password: string,
): Promise<AuthSession> {
  const response = await apiFetch(
    '/api/v1/auth/login',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    },
    { notifyUnauthorized: false },
  )
  const session = await parseResponse<AuthSession>(response)
  csrfToken = session.csrfToken
  return session
}

export async function logout(): Promise<void> {
  const response = await apiFetch(
    '/api/v1/auth/logout',
    { method: 'POST' },
    {
      csrf: true,
    },
  )
  if (!response.ok) {
    await throwAPIError(response)
  }
  csrfToken = ''
}

export async function listUsers(signal?: AbortSignal): Promise<AuthUser[]> {
  const response = await apiFetch('/api/v1/admin/users', { signal })
  const payload = await parseResponse<{ users: AuthUser[] }>(response)
  return Array.isArray(payload.users) ? payload.users : []
}

export async function createUser(input: {
  email: string
  password: string
  role: string
}): Promise<void> {
  const response = await apiFetch(
    '/api/v1/admin/users',
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(input),
    },
    { csrf: true },
  )
  if (!response.ok) {
    await throwAPIError(response)
  }
}

export async function listTargets(signal?: AbortSignal): Promise<Target[]> {
  const response = await apiFetch('/api/v1/targets', {
    headers: { Accept: 'application/json' },
    signal,
  })
  const payload = await parseResponse<{ targets: Target[] }>(response)
  return Array.isArray(payload.targets) ? payload.targets : []
}

export async function createTarget(input: CreateTargetInput): Promise<Target> {
  const response = await apiFetch(
    '/api/v1/targets',
    {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(input),
    },
    { csrf: true },
  )
  return parseResponse<Target>(response)
}

export async function deleteTarget(publicId: string): Promise<void> {
  const response = await apiFetch(
    `/api/v1/targets/${encodeURIComponent(publicId)}`,
    {
      method: 'DELETE',
      headers: { Accept: 'application/json' },
    },
    { csrf: true },
  )
  if (!response.ok) {
    await throwAPIError(response)
  }
}

export async function startScan(targetId: string): Promise<Scan> {
  const response = await apiFetch(
    `/api/v1/targets/${encodeURIComponent(targetId)}/scans`,
    {
      method: 'POST',
      headers: { Accept: 'application/json' },
    },
    { csrf: true },
  )
  return parseResponse<Scan>(response)
}

export async function listScans(
  targetId: string,
  signal?: AbortSignal,
): Promise<Scan[]> {
  const response = await apiFetch(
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
  const response = await apiFetch(`/api/v1/scans/compare?${parameters}`, {
    headers: { Accept: 'application/json' },
    signal,
  })
  return parseResponse<ScanComparisonResponse>(response)
}

export async function getScan(
  scanId: string,
  signal?: AbortSignal,
): Promise<Scan> {
  const response = await apiFetch(
    `/api/v1/scans/${encodeURIComponent(scanId)}`,
    {
      headers: { Accept: 'application/json' },
      signal,
    },
  )
  return parseResponse<Scan>(response)
}

export async function listScanTransactions(
  scanId: string,
  signal?: AbortSignal,
): Promise<HTTPTransaction[]> {
  const response = await apiFetch(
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
  const response = await apiFetch(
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
  const response = await apiFetch(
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
  const response = await apiFetch(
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
  const response = await apiFetch(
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

export function scanExportURL(
  scanId: string,
  format: ScanExportFormat,
  printable = false,
): string {
  const path = `/api/v1/scans/${encodeURIComponent(scanId)}/export.${format}`
  return printable && format === 'html' ? `${path}?view=print` : path
}

interface APIFetchOptions {
  csrf?: boolean
  notifyUnauthorized?: boolean
}

async function apiFetch(
  input: RequestInfo | URL,
  init: RequestInit = {},
  options: APIFetchOptions = {},
): Promise<Response> {
  const headers = new Headers(init.headers)
  headers.set('Accept', 'application/json')
  if (options.csrf) {
    if (!csrfToken) {
      throw new APIError(
        'Your session is no longer available',
        'UNAUTHENTICATED',
        undefined,
        401,
      )
    }
    headers.set('X-CSRF-Token', csrfToken)
  }

  const response = await fetch(input, {
    ...init,
    credentials: 'same-origin',
    headers,
  })
  if (response.status === 401) {
    csrfToken = ''
    if (options.notifyUnauthorized !== false) {
      sessionExpiredListeners.forEach((listener) => listener())
    }
  }
  return response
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
  const retryAfter = Number.parseInt(
    response.headers.get('Retry-After') ?? '',
    10,
  )
  throw new APIError(
    payload.error?.message ||
      (response.status === 429
        ? 'Too many requests; try again later'
        : 'The request could not be completed'),
    payload.error?.code,
    payload.error?.requestId,
    response.status,
    Number.isFinite(retryAfter) && retryAfter > 0 ? retryAfter : undefined,
  )
}
