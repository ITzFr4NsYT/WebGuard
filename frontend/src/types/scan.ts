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
