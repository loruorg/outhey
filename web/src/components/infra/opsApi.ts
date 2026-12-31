import { apiFetch } from '../../lib/session'
/**
 * The API surface the instance-operations screens read.
 *
 * Every shape here was copied from the handlers in
 * `backend/crates/tp-api/src/v1/{jobs,queue,events,notifications,system}.rs`
 * rather than guessed, so a field that is nullable on the wire is nullable here
 * too. Nothing in this file invents a field the API does not send: a screen that
 * renders a number the backend never measured is the exact failure this product
 * exists to replace.
 *
 * `apiGet` and the RFC 9457 unwrapping live in `./api`; this module adds the one
 * thing the operations surface needs and the sending screens did not — a POST
 * that carries an `Idempotency-Key`, because retrying a job and testing a
 * notification channel are both `Idem: req` and answer `422` without one.
 */

import { ApiError } from './api'

const BASE = '/api/v1'

/** The keyset page envelope every list endpoint returns (`ListResponse<T>`). */
export interface Page<T> {
  object: string
  data: T[]
  /** Authoritative "keep paging". `next_cursor` is null exactly when false. */
  has_more: boolean
  next_cursor: string | null
  prev_cursor: string | null
  /** Named `_estimate` by the API so no client renders it as a fact. */
  total_estimate: number | null
}

/**
 * A fresh idempotency key.
 *
 * `crypto.randomUUID` is unavailable on a plain-HTTP self-hosted install, which
 * is a supported deployment, so there is a fallback. The key only has to be
 * unique per intent — it is not a secret and nothing authenticates with it.
 */
function idempotencyKey(): string {
  const uuid = globalThis.crypto?.randomUUID
  if (typeof uuid === 'function') return globalThis.crypto.randomUUID()
  const random = globalThis.crypto?.getRandomValues
  if (typeof random === 'function') {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16))
    return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
  }
  return `k${Date.now().toString(16)}${Math.random().toString(16).slice(2, 14)}`
}

/**
 * A POST that may not be applied twice.
 *
 * A retry re-runs work that can send mail; a client that repeats a timed-out
 * POST without a key would run it again. The key is minted per call, so a
 * double-click sends two intents — that is correct, and the server's structural
 * guards are what stop a duplicate effect.
 */
export async function apiAction<T>(path: string, body?: unknown): Promise<T> {
  const res = await apiFetch(`${BASE}${path}`, {
    method: 'POST',
    headers: {
      accept: 'application/json',
      'idempotency-key': idempotencyKey(),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    },
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!res.ok) {
    const problem = (await res.json().catch(() => null)) as {
      title?: string
      detail?: string
    } | null
    throw new ApiError(
      problem?.detail ?? problem?.title ?? `Request failed with ${res.status}`,
      res.status,
    )
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

// ── system ──────────────────────────────────────────────────────────────────

/**
 * `GET /system/info`. `job_kinds` is the list of handler kinds **this build can
 * execute** — empty on a build that registered none, which the API documents as
 * "honest rather than reassuring". It is the only published way to tell a queued
 * job that is merely waiting from one nothing can ever run.
 */
export interface SystemInfo {
  object: string
  version: string
  git_sha: string | null
  built_at: string | null
  schema_version: number
  mode: string
  billing_enabled: boolean
  providers_configured: {
    google_oauth: boolean
    microsoft_oauth: boolean
    oidc: boolean
    transactional_smtp: boolean
    llm: boolean
    object_storage: boolean
  }
  job_kinds: string[]
  uptime_seconds: number
}

// ── jobs and the queue ──────────────────────────────────────────────────────

/** One cell of `GET /jobs/stats`. */
export interface JobDepth {
  kind: string
  status: string
  count: number
  /**
   * Age of the oldest job in this cell that is **already due**. Null when
   * nothing in the cell is due — a thousand sends scheduled for tomorrow are
   * not a backlog, and the API refuses to count them as one.
   */
  oldest_due_age_seconds: number | null
}

export interface JobStats {
  object: string
  measured_at: string
  by_kind_and_status: JobDepth[]
  scope_note: string
}

/** One row of `GET /queue/stats`'s `by_kind`. */
export interface KindDepth {
  kind: string
  /** Queued and due now. */
  queued: number
  running: number
  /** Queued for later. Deliberately separate: a scheduled send is not a backlog. */
  deferred: number
  failed: number
  dead: number
  oldest_queued_age_seconds: number
  p95_latency_seconds: number
}

export interface QueueWorker {
  /** The instance id a stuck item's `locked_by` points at. */
  id: string
  hostname: string
  version: string
  mode: string
  last_heartbeat_at: string
  claimed: number
  concurrency: number
  /** Draining on purpose, as opposed to wedged. */
  shutting_down: boolean
}

export interface QueueStats {
  object: string
  measured_at: string
  by_kind: KindDepth[]
  /** Workers that reported in the last quarter of an hour. */
  workers: QueueWorker[]
  advisory_locks_held: number
  db: { connections_used: number; connections_max: number }
}

/**
 * `GET /queue/items` — the operator view of one queue row.
 *
 * Wider than the `job` object on purpose: `lock_key`, `locked_by` and
 * `lease_expires_at` are the three fields that answer "why is this stuck".
 */
export interface QueueItem {
  object: string
  id: string
  kind: string
  state: string
  priority: number
  lock_key: string | null
  locked_by: string | null
  attempts: number
  max_attempts: number
  snoozes: number
  run_after: string
  lease_expires_at: string | null
  last_error: unknown
  created_at: string
  started_at: string | null
  finished_at: string | null
}

/** `GET /jobs/{id}` — the narrower object retry answers with. */
export interface JobView {
  object: string
  id: string
  type: string
  status: string
  /** `live` or `archived`. An archived job cannot be retried or cancelled. */
  residence: string
  progress: { done: number; total: number; percent: number } | null
  result: unknown
  error: unknown
  attempts: number
  max_attempts: number
  snoozes: number
  run_after: string
  cancel_requested: boolean
  queued_at: string
  started_at: string | null
  finished_at: string | null
}

/**
 * `POST /jobs/{id}/cancel`. Two genuinely different outcomes: a queued job is
 * `cancelled` and will never run; a running one is `cancel_requested` and stops
 * at its next checkpoint. It is never killed mid-step.
 */
export interface CancelResponse {
  object: string
  outcome: string
  note: string
  job: JobView
}

// ── events ──────────────────────────────────────────────────────────────────

export interface EventView {
  object: string
  id: string
  occurred_at: string
  workspace_id: string | null
  type: string
  resource_type: string
  resource_id: string
  campaign_id: string | null
  lead_id: string | null
  actor_kind: string
  data: unknown
  /**
   * Set when a GDPR erasure rewrote `data`. The event survives as proof it
   * happened; the personal data does not.
   */
  redacted_at: string | null
}

export interface EventTypeView {
  object: string
  name: string
  category: string
  description: string
  is_custom_label: boolean
  deprecated_at: string | null
}

export interface EventTypeList {
  object: string
  data: EventTypeView[]
}

/** The `actor_kind` values the schema's CHECK constraint allows. */
export const ACTOR_KINDS = [
  'user',
  'api_key',
  'system',
  'automation',
  'agent',
  'provider',
] as const

// ── notifications ───────────────────────────────────────────────────────────

/** Severity, weakest first. The order is the comparison. */
export const SEVERITIES = ['info', 'warning', 'critical'] as const
export type Severity = (typeof SEVERITIES)[number]

export function severityRank(value: string): number {
  const index = (SEVERITIES as readonly string[]).indexOf(value)
  return index < 0 ? SEVERITIES.length : index
}

/**
 * Channel kinds this build can actually deliver to
 * (`tp_app::services::notification::DELIVERABLE_KINDS`).
 */
export const DELIVERABLE_KINDS = ['email', 'webhook'] as const

/** Kinds the schema allows and this build has no transport for. */
export const UNIMPLEMENTED_KINDS = ['slack', 'teams', 'web_push', 'prometheus'] as const

export interface ChannelView {
  object: string
  id: string
  /** Null for an instance-level channel: visible here, not editable here. */
  workspace_id: string | null
  kind: string
  name: string
  enabled: boolean
  min_severity: string
  config: unknown
  /** A stored signing secret. The secret itself is never returned. */
  has_credential: boolean
  last_success_at: string | null
  last_failure_at: string | null
  consecutive_failures: number
  created_at: string
  updated_at: string
}

export interface PolicyView {
  object: string
  user_id: string
  min_severity: string
  /** `HH:MM:SS` in `quiet_hours_tz`, or null when no window is set. */
  quiet_hours_start: string | null
  quiet_hours_end: string | null
  quiet_hours_tz: string
  digest_cadence: string
  digest_send_at: string
  channels_enabled: string[]
  /** `workspace_policy` | `account_preference` | `default`. */
  source: string
  critical_ignores_quiet_hours: boolean
}

export interface DeliveryView {
  object: string
  id: string
  channel_id: string | null
  user_id: string | null
  incident_id: string | null
  kind: string
  subject: string
  severity: string
  /**
   * `sent` | `failed` | `queued` | `suppressed_quiet_hours` |
   * `suppressed_digest` | `suppressed_duplicate`.
   */
  status: string
  /** True exactly when a row was held and nothing has carried it yet. */
  awaiting_digest: boolean
  attempted_at: string
  delivered_at: string | null
  error: unknown
  created_at: string
}

// ── formatting shared by both operations screens ────────────────────────────

/** A duration in seconds, at the coarseness an operator reads it at. */
export function duration(seconds: number): string {
  const value = Math.max(0, Math.floor(seconds))
  if (value < 60) return `${value}s`
  if (value < 3600) return `${Math.floor(value / 60)}m`
  if (value < 86_400) return `${Math.floor(value / 3600)}h`
  return `${Math.floor(value / 86_400)}d`
}

/** An absolute instant, for a log line where "3h ago" is not precise enough. */
export function stamp(iso: string | null | undefined): string {
  if (!iso) return '—'
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return '—'
  return at.toISOString().replace('T', ' ').slice(0, 19)
}

/** Pretty JSON for an evidence block, or null when there is nothing to show. */
export function evidence(value: unknown): string | null {
  if (value === null || value === undefined) return null
  try {
    const text = JSON.stringify(value, null, 2)
    return text === '{}' || text === 'null' ? null : text
  } catch {
    return null
  }
}
