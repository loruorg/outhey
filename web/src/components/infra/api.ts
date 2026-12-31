import { apiFetch } from '../../lib/session'
/**
 * The API surface the sending-infrastructure screens read.
 *
 * Every shape here was copied from the handlers in
 * `backend/crates/tp-api/src/v1/{mailboxes,domains}.rs` rather than guessed, so
 * a field that is optional on the wire is optional here too. The API speaks
 * RFC 9457, which means the sentence worth showing an operator lives in
 * `detail` or — for every validation refusal — in `errors[]`, never in `title`
 * and never in an HTTP status text. See `problemText`.
 */

const BASE = '/api/v1'

/** RFC 9457 problem document. */
interface Problem {
  title?: string
  detail?: string
  status?: number
  /**
   * design-api.md §1.11 validation entries.
   *
   * A `422` carries its sentence **here and not in `detail`**: `ApiError::field`
   * in `crates/tp-api/src/error.rs` builds a validation problem, and
   * `to_problem_json` only writes `detail` when the error was given one — which
   * a field error never is.
   */
  errors?: { pointer?: string; code?: string; detail?: string }[]
}

/** An API failure carrying the status, so a 404 can be told from a 503. */
export class ApiError extends Error {
  readonly status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

/**
 * The one sentence worth putting in front of a person.
 *
 * `detail` first, then the validation entries, then `title` — and the middle
 * step is the one that had to be added. Every refusal this API authors as a
 * *field* error leaves `detail` unset, so `problem.detail ?? problem.title`
 * rendered all of them as the bare code title and discarded the only text that
 * said what to do: "`sale_opt_out` is CCPA/CPRA §1798.120 and cannot be
 * recorded as a `gdpr` right", "`access` is not executed by this build", "`x`
 * is not an export group; the groups are […]". A refusal that names what would
 * fix it is worth nothing if the client throws the naming away.
 */
function problemText(problem: Problem | null, status: number): string {
  if (problem?.detail) return problem.detail
  const fields = (problem?.errors ?? [])
    .map((entry) => entry.detail?.trim())
    .filter((text): text is string => text !== undefined && text !== '')
  if (fields.length > 0) return fields.join(' ')
  return problem?.title ?? `Request failed with ${status}`
}

async function unwrap<T>(res: Response): Promise<T> {
  if (!res.ok) {
    const problem = (await res.json().catch(() => null)) as Problem | null
    throw new ApiError(problemText(problem, res.status), res.status)
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

/** Read. */
export async function apiGet<T>(path: string, signal?: AbortSignal): Promise<T> {
  const res = await apiFetch(`${BASE}${path}`, {
    headers: { accept: 'application/json' },
    credentials: 'same-origin',
    signal,
  })
  return unwrap<T>(res)
}

/** Write. */
export async function apiSend<T>(
  method: 'POST' | 'PATCH' | 'DELETE',
  path: string,
  body?: unknown,
): Promise<T> {
  const res = await apiFetch(`${BASE}${path}`, {
    method,
    headers: {
      accept: 'application/json',
      // Sent on every write. Routes marked `Idem: req` in design-api.md refuse
      // a keyless request with `422`, and the rest treat it as a retry guard —
      // so a key is never wrong here, and its absence is a silent 422 on the
      // one route an operator most needs to work.
      'idempotency-key': idempotencyKey(),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    },
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  return unwrap<T>(res)
}

/** A fresh key per write, so a retry replays rather than acting twice. */
function idempotencyKey(): string {
  if (typeof globalThis.crypto?.randomUUID === 'function') {
    return globalThis.crypto.randomUUID()
  }
  if (typeof globalThis.crypto?.getRandomValues === 'function') {
    const bytes = globalThis.crypto.getRandomValues(new Uint8Array(16))
    return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
  }
  throw new Error('This browser exposes no secure random source.')
}

/** The sentence to show the operator when something threw. */
export function errorText(cause: unknown, fallback: string): string {
  if (cause instanceof Error) return cause.message
  return fallback
}

/** True when a fetch was aborted rather than having failed. */
export function isAbort(cause: unknown): boolean {
  return cause instanceof DOMException && cause.name === 'AbortError'
}

// ── mailboxes ───────────────────────────────────────────────────────────────

/** `GET /mailboxes` row. Carries no secret of any kind, by API design. */
export interface Mailbox {
  id: string
  email: string
  provider: string
  status: string
  status_reason?: string | null
  /** Every structural reason it may not send. Complete, not first-reason-only. */
  sending_blockers: string[]
  sender_first_name?: string | null
  sender_last_name?: string | null
  reply_to?: string | null
  daily_campaign_limit: number
  min_gap_across_campaigns_minutes: number
  warmup_state: string
  tags: string[]
  domain_id?: string | null
  esp?: string | null
  imap_idle_supported?: boolean | null
  supports_verp?: boolean | null
  enabled_for_campaigns: boolean
  retired_at?: string | null
  last_success_at?: string | null
  connected_at?: string | null
  created_at: string
}

export interface MailboxList {
  data: Mailbox[]
}

/** One health signal, with its `no_data` state intact. */
export interface HealthSignal {
  key: string
  /** `measured` | `no_data` | `not_applicable`. */
  state: string
  no_data_reason?: string | null
  value?: number | null
  numerator?: number | null
  denominator?: number | null
  coverage_rate?: number | null
  /** `ok` | `warn` | `critical` | `gate` | `unmeasured`. */
  severity: string
  evidence_count?: number | null
  computed_at: string
}

export interface MailboxHealth {
  signals: HealthSignal[]
  /** The single worst signal by severity class — not an average, not a blend. */
  attention?: string | null
  stated_limit: string
}

/** One readiness gate. */
export interface ReadinessGate {
  key: string
  /** `pass` | `fail` | `unverified` | `no_data` | `not_applicable`. */
  outcome: string
  /** `hard` | `conditional` | `advisory` | `informational`. */
  hardness: string
  blocking: boolean
  value: unknown
  threshold: unknown
  detail?: string | null
  eta_days?: number | null
}

export interface MailboxReadiness {
  ready: boolean
  gates: ReadinessGate[]
}

export interface TimelineEntry {
  dimension: string
  from_value?: string | null
  to_value: string
  reason_code: string
  reason_detail?: string | null
  actor_kind: string
  occurred_at: string
}

export interface MailboxTimeline {
  data: TimelineEntry[]
}

/**
 * The bulk patch body. `undefined` = leave unchanged, `null` = clear.
 *
 * This is the whole point of the endpoint: the parity target resets blanks to
 * defaults and silently wipes signatures across an estate.
 */
export interface MailboxPatch {
  sender_first_name?: string | null
  sender_last_name?: string | null
  reply_to?: string | null
  signature_html?: string | null
  daily_campaign_limit?: number
  min_gap_across_campaigns_minutes?: number
  tags?: string[]
  enabled_for_campaigns?: boolean
}

export interface BulkResult {
  updated: number
  not_found: number
}

export interface CapacityWarning {
  code: string
  detail: string
}

export interface CapacityPlan {
  target_daily_sends: number
  mailboxes_required: number
  domains_required: number
  mailboxes_to_add: number
  domains_to_add: number
  current_daily_capacity: number
  warnings: CapacityWarning[]
  assumptions: {
    per_mailbox_ceiling: number
    mailboxes_per_domain: number
    note: string
  }
}

// ── domains ─────────────────────────────────────────────────────────────────

export interface Domain {
  id: string
  domain: string
  registrable_domain: string
  purpose: string
  provider_preset: string
  provider_dkim_selectors: string[]
  /** `unchecked` | `pass` | `warn` | `fail`. */
  status: string
  auto_check_enabled: boolean
  /** `fast` | `medium` | `slow` | `paused`. */
  check_cadence: string
  next_check_at: string
  last_checked_at?: string | null
  dmarc_ladder_stage: string
  dmarc_ladder_gate_days: number
  dmarc_ladder_gate_required: number
  dmarc_ladder_blocked_reason?: string | null
  created_at: string
}

export interface DomainList {
  data: Domain[]
}

export interface DnsRecord {
  record_kind: string
  dns_type: string
  /** Fully qualified. Never `@` — half the catalogue comes from that field. */
  host: string
  value: string
  /** Pre-split into 255-octet strings, for hosts that need it. */
  split_value: string[]
  ttl_seconds?: number | null
  mx_priority?: number | null
  /** `replace` | `merge` | `append_only`. SPF is always `merge`. */
  merge_policy: string
  required: boolean
  dig_command: string
}

export interface DnsRecordList {
  data: DnsRecord[]
  zone_file: string
  dkim_status: string | null
}

export interface Finding {
  /** `namespace.name`, keyed into the catalogue. */
  code: string
  /** One sentence naming what was observed, with the value interpolated. */
  detail: string
  data: unknown
  /** Heuristic evidence: the finding asks rather than asserts. */
  advisory: boolean
}

export interface DnsCheck {
  overall: string
  pass_count: number
  info_count: number
  warn_count: number
  fail_count: number
  resolvers_used: string[]
  findings: Finding[]
}

export interface FailureGroup {
  code: string
  domain_count: number
}

export interface FailureGroupList {
  data: FailureGroup[]
}
