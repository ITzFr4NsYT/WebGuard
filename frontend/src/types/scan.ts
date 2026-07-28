export type ScanStatus =
  'queued' | 'running' | 'completed' | 'failed' | 'cancelled'

export interface Scan {
  publicId: string
  targetPublicId: string
  status: ScanStatus
  initialUrl: string
  finalUrl: string | null
  finalHttpStatus: number | null
  resolvedIp: string | null
  errorCode: string | null
  errorMessage: string | null
  scannerVersion: string
  startedAt: string
  completedAt: string | null
  createdAt: string
}

export interface HTTPTransaction {
  sequence: number
  requestUrl: string
  method: string
  resolvedIp: string | null
  responseStatus: number
  responseHeaders: Record<string, string[]>
  responseTimestamp: string
  redirectLocation?: string
  durationMs: number
  tlsUsed: boolean
  crossHost: boolean
  httpsDowngrade: boolean
}

export type FindingSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical'
export type FindingConfidence = 'low' | 'medium' | 'high'

export interface Finding {
  publicId: string
  sequence: number
  ruleId: string
  ruleVersion: string
  title: string
  category: string
  severity: FindingSeverity
  confidence: FindingConfidence
  affectedUrl: string
  evidence: Record<string, string>
  explanation: string
  impact: string
  remediation: string
  references: string[]
  createdAt: string
}

export const SCORE_CATEGORIES = [
  { id: 'transport_security', label: 'Transport security' },
  { id: 'browser_protections', label: 'Browser protections' },
  { id: 'cookie_security', label: 'Cookie security' },
  { id: 'cross_origin_security', label: 'Cross-origin security' },
  { id: 'information_exposure', label: 'Information exposure' },
  { id: 'tls_configuration', label: 'TLS configuration' },
] as const

export interface CategoryScore {
  category: string
  score: number
}

export interface ScoreDeduction {
  rootIssue: string
  category: string
  points: number
  severity: FindingSeverity
  ruleIds: string[]
  affectedUrls: string[]
}

export interface ScanScore {
  modelVersion: number
  overallScore: number
  categoryScores: CategoryScore[]
  deductions: ScoreDeduction[]
}

export interface CookieObservation {
  sequence: number
  hopSequence: number
  name: string
  domain: string
  path: string
  secure: boolean
  httpOnly: boolean
  sameSite: string
  partitioned: boolean
  hostOnly: boolean
  prefix: string
}

export interface CertificateObservation {
  sequence: number
  sourceUrl: string
  subject: string
  issuer: string
  serialNumber: string
  notBefore: string | null
  notAfter: string | null
  dnsNames: string[]
  signatureAlgorithm: string
  publicKeyAlgorithm: string
  publicKeyBits: number
  hostnameVerified: boolean
  chainVerified: boolean
  selfSigned: boolean
  verificationStatus: string
  verificationErrorCategory: string
  observedAt: string
}
