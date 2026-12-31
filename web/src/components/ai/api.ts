import { apiFetch } from '../../lib/session'
/**
 * The one place this surface talks to the API.
 *
 * Two refusals, both honesty rules rather than style: it never invents an error
 * message when the API supplied one (RFC 9457 `detail` wins over any string in
 * this file), and it never swallows a failure — every caller gets a thrown
 * `ApiFailure` carrying the status and the problem type.
 */

import type { Problem } from './types'

export class ApiFailure extends Error {
  readonly status: number
  readonly code: string | undefined

  constructor(message: string, status: number, code?: string) {
    super(message)
    this.name = 'ApiFailure'
    this.status = status
    this.code = code
  }
}

/**
 * True when a failure is "this instance has no model provider".
 *
 * That is not an error in the ordinary sense — it is a correctly working
 * self-hosted install that has not been pointed at an endpoint — so the screen
 * renders it as configuration guidance rather than as a red failure.
 */
export function isUnconfigured(cause: unknown): boolean {
  return cause instanceof ApiFailure && (cause.code ?? '').includes('llm_unconfigured')
}

/** An abort is a navigation, not a failure — never show it as one. */
export function isAbort(cause: unknown): boolean {
  return cause instanceof DOMException && cause.name === 'AbortError'
}

/** The message to show for a caught unknown, without inventing detail. */
export function messageOf(cause: unknown, fallback: string): string {
  if (cause instanceof ApiFailure) return cause.message
  if (cause instanceof Error && cause.message !== '') return cause.message
  return fallback
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response
  try {
    response = await apiFetch(`/api/v1${path}`, {
      credentials: 'same-origin',
      ...init,
      headers: { accept: 'application/json', ...(init?.headers ?? {}) },
    })
  } catch (cause) {
    if (isAbort(cause)) throw cause
    // A network failure is not a server answer, and saying otherwise sends the
    // operator looking in the wrong place.
    throw new ApiFailure('The request never reached the server.', 0)
  }

  if (!response.ok) {
    const problem = (await response.json().catch(() => null)) as Problem | null
    throw new ApiFailure(
      problem?.detail ?? problem?.title ?? `Request failed with ${response.status}.`,
      response.status,
      problem?.type,
    )
  }

  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

export function get<T>(path: string, signal?: AbortSignal): Promise<T> {
  return request<T>(path, signal ? { signal } : undefined)
}

export function post<T>(path: string, body?: unknown, idempotencyKey?: string): Promise<T> {
  const headers: Record<string, string> = {}
  if (body !== undefined) headers['content-type'] = 'application/json'
  // `/preview` and `/generate` both accept the header and deduplicate on it, so
  // a retry from a flaky connection does not pay for the sample twice.
  if (idempotencyKey !== undefined) headers['idempotency-key'] = idempotencyKey
  return request<T>(path, {
    method: 'POST',
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
}

export function patch<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export function del<T>(path: string): Promise<T> {
  return request<T>(path, { method: 'DELETE' })
}

/** A fresh idempotency key for one operator-initiated run. */
export function runKey(): string {
  if (typeof crypto !== 'undefined' && 'randomUUID' in crypto) return crypto.randomUUID()
  return `run-${Date.now()}-${Math.random().toString(36).slice(2)}`
}
