import type { CreateTargetInput, Target } from '../types/target'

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

  constructor(message: string, code = 'REQUEST_FAILED', requestId?: string) {
    super(message)
    this.name = 'APIError'
    this.code = code
    this.requestId = requestId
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
  )
}
