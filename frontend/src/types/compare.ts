import type {
  CertificateObservation,
  CookieObservation,
  Finding,
  ScoreDeduction,
} from './scan'

export interface ComparisonAvailability {
  score: boolean
  cookies: boolean
  headers: boolean
  redirects: boolean
  certificates: boolean
}

export interface FieldChange {
  field: string
  base: unknown
  current: unknown
}

export interface CategoryScoreDelta {
  category: string
  base: number
  current: number
  delta: number
}

export interface DeductionChange {
  base: ScoreDeduction | null
  current: ScoreDeduction | null
  changes: FieldChange[]
}

export interface ScoreComparison {
  baseModelVersion: number
  currentModelVersion: number
  baseOverall: number
  currentOverall: number
  overallDelta: number
  categoryDeltas: CategoryScoreDelta[]
  deductionChanges: DeductionChange[]
}

export type FindingSnapshot = Finding

export interface FindingComparison {
  base: FindingSnapshot | null
  current: FindingSnapshot | null
  changes: FieldChange[]
}

export interface FindingClassifications {
  new: FindingComparison[]
  resolved: FindingComparison[]
  changed: FindingComparison[]
  unchanged: FindingComparison[]
}

export interface HeaderSnapshot {
  hopSequence: number
  requestUrl: string
  name: string
  values: string[]
}

export interface HeaderComparison {
  base: HeaderSnapshot | null
  current: HeaderSnapshot | null
  changes: FieldChange[]
}

export interface CookieComparison {
  base: CookieObservation | null
  current: CookieObservation | null
  changes: FieldChange[]
}

export interface RedirectSnapshot {
  sequence: number
  requestUrl: string
  responseStatus: number
  location: string | null
  crossHost: boolean
  httpsDowngrade: boolean
}

export interface RedirectComparison {
  base: RedirectSnapshot | null
  current: RedirectSnapshot | null
  changes: FieldChange[]
}

export interface CertificateComparison {
  base: CertificateObservation | null
  current: CertificateObservation | null
  changes: FieldChange[]
}

export interface ScanComparisonResponse {
  targetPublicId: string
  baseScanId: string
  currentScanId: string
  availability: ComparisonAvailability
  score: ScoreComparison | null
  findings: FindingClassifications
  headers: HeaderComparison[]
  cookies: CookieComparison[] | null
  redirects: RedirectComparison[]
  certificates: CertificateComparison[]
}
