import { apiFetch } from '../../lib/session'
/**
 * The one place this surface talks to the API.
 *
 * The API speaks RFC 9457, so a failure's useful text is in `detail` and that
 * is what the operator is shown — never a bare status code, never a friendly
 * substitute the backend did not say.
 *
 * `410 Gone` on a transcript is deliberately not folded into the generic error
 * path: "the transcript was retained and the retention pass dropped it" is a
 * different fact from "there was never one", and the two must not render the
 * same way.
 */

import type { Range } from './types'

/** An API failure carrying the problem document's `detail` and status. */
export class ApiFailure extends Error {
  readonly status: number

  constructor(status: number, detail: string) {
    super(detail)
    this.name = 'ApiFailure'
    this.status = status
  }
}

async function problemDetail(res: Response): Promise<string> {
  const problem = (await res.json().catch(() => null)) as
    | { detail?: string; title?: string }
    | null
  return problem?.detail ?? problem?.title ?? `Request failed with ${res.status}.`
}

/**
 * Fetch one JSON envelope and unwrap its `data`.
 *
 * Every analytics response is `{ object, data }`, so unwrapping here keeps the
 * shape assertion in one place rather than at each of eleven call sites.
 */
export async function getData<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await apiFetch(`/api/v1${path}`, {
    headers: { accept: 'application/json' },
    credentials: 'same-origin',
    ...(signal ? { signal } : {}),
  })
  if (!res.ok) throw new ApiFailure(res.status, await problemDetail(res))
  const body = (await res.json()) as { data?: unknown }
  return body.data as T
}

/** Fetch a whole envelope, for the one response that carries a `preamble`. */
export async function getEnvelope<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await apiFetch(`/api/v1${path}`, {
    headers: { accept: 'application/json' },
    credentials: 'same-origin',
    ...(signal ? { signal } : {}),
  })
  if (!res.ok) throw new ApiFailure(res.status, await problemDetail(res))
  return (await res.json()) as T
}

/** Serialise the window the way every endpoint here expects it. */
export function rangeQuery(range: Range): string {
  return new URLSearchParams({
    from: range.from,
    to: range.to,
    timezone: range.timezone,
  }).toString()
}

/** An abort is a navigation, not a failure — never show it as one. */
export function isAbort(cause: unknown): boolean {
  return cause instanceof DOMException && cause.name === 'AbortError'
}

/** The message to show for a thrown cause. */
export function messageFor(cause: unknown): string {
  if (cause instanceof ApiFailure) return cause.message
  if (cause instanceof Error) return cause.message
  return 'The request failed.'
}

/**
 * The default window: 28 days ending today, in the browser's zone.
 *
 * 28 and not 30 because 28 contains exactly four of every weekday and
 * cold-email volume is weekday-shaped — the same reasoning, and the same
 * number, as the backend's default. A client that defaulted to 30 would put a
 * different window behind the same screen on first paint.
 */
export function defaultRange(days = 28): Range {
  const today = new Date()
  const iso = (d: Date): string => {
    const y = d.getFullYear()
    const m = `${d.getMonth() + 1}`.padStart(2, '0')
    const day = `${d.getDate()}`.padStart(2, '0')
    return `${y}-${m}-${day}`
  }
  const from = new Date(today)
  from.setDate(from.getDate() - days + 1)
  let timezone = 'UTC'
  try {
    timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
  } catch {
    timezone = 'UTC'
  }
  return { from: iso(from), to: iso(today), timezone }
}
