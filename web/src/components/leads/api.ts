import { apiFetch } from '../../lib/session'
import type { Problem } from './types'

/**
 * One fetch wrapper for the leads surface.
 *
 * Two things it refuses to do, both of which are honesty rules rather than
 * style: it never invents an error message when the API supplied one (RFC 9457
 * `detail` wins over any string in this file), and it never silently drops a
 * failed request — every caller gets a thrown `ApiFailure` carrying the status.
 */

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

/** Message for a caught unknown, without inventing detail we do not have. */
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
  } catch {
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
  // `POST /leads/import` and `.../confirm` both refuse a request without one.
  if (idempotencyKey !== undefined) headers['idempotency-key'] = idempotencyKey
  return request<T>(path, {
    method: 'POST',
    headers,
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
}

/** `PUT` — used for provider configuration, which is create-or-replace. */
export function put<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
}

/** `PATCH` — a partial edit. Absent fields are left as they are. */
export function patch<T>(path: string, body: unknown): Promise<T> {
  return request<T>(path, {
    method: 'PATCH',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
}

export function del<T>(path: string, body?: unknown): Promise<T> {
  return request<T>(path, {
    method: 'DELETE',
    ...(body === undefined
      ? {}
      : { headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }),
  })
}

/** A key for one attempt. Regenerated whenever the request body changes. */
export function idempotencyKey(): string {
  if (typeof crypto !== 'undefined' && 'randomUUID' in crypto) return crypto.randomUUID()
  return `tp-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`
}

const NUMBER = new Intl.NumberFormat('en-US')

export function count(value: number): string {
  return NUMBER.format(value)
}

/**
 * A count with its provenance attached.
 *
 * `planner_estimate` renders with `≈` and says so in words. An estimate wearing
 * an exact number's clothes is how an operator confirms a paid action against a
 * set they never saw.
 */
export function countWithSource(value: number, source: string | null): string {
  return source === 'planner_estimate' ? `≈ ${count(value)}` : count(value)
}
