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
