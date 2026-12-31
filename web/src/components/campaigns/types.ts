import { apiFetch } from '../../lib/session'
/**
 * The campaigns surface's API shapes.
 *
 * Every interface here is transcribed field-for-field from the handlers in
 * `backend/crates/tp-api/src/v1/campaigns.rs` and `.../mailboxes.rs`. Where a
 * view is only partially declared it is because this surface only reads part of
 * it — no field name here is invented, and none is renamed on the way in.
 *
 * The API speaks RFC 9457, so every failure carries `detail` (one sentence for
 * a human) and optionally `errors[]` (stable codes a client may branch on). A
 * blocked launch arrives as `errors[].code` per blocking check, which is the
 * difference between "cannot launch" and "cannot launch because DKIM is
 * unverified on two mailboxes".
 */

export interface ProblemDetail {
  title?: string
  detail?: string
  errors?: { pointer?: string; code?: string; detail?: string }[]
}

/** A failure carrying whatever the API was able to say about it. */
export class ApiError extends Error {
  readonly status: number
  readonly codes: string[]

  constructor(status: number, message: string, codes: string[] = []) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.codes = codes
  }
}

async function problemOf(response: Response): Promise<ApiError> {
  const problem = (await response.json().catch(() => null)) as ProblemDetail | null
  const codes = (problem?.errors ?? [])
    .map((entry) => entry.code)
    .filter((code): code is string => typeof code === 'string')
  return new ApiError(
    response.status,
    problem?.errors?.find((entry) => entry.detail)?.detail ??
      problem?.detail ??
      problem?.title ??
      `Request failed with ${response.status}`,
    codes,
  )
}

/** GET, JSON in and out. */
export async function getJson<T>(path: string, signal?: AbortSignal): Promise<T> {
  const response = await apiFetch(path, {
    headers: { accept: 'application/json' },
    credentials: 'same-origin',
    ...(signal ? { signal } : {}),
  })
  if (!response.ok) throw await problemOf(response)
  return (await response.json()) as T
}

/**
 * POST, JSON in and out.
 *
 * **An `Idempotency-Key` goes on every write, without an opt-in.** Routes marked
 * `Idem: req` — `POST /campaigns/{id}/activate` is one — refuse a keyless
 * request with `422`, and the rest treat the key as a retry guard, so a key is
 * never wrong here while its absence is a silent `422` on the one call an
 * operator most needs to work. This mirrors `infra/api.ts`'s `apiSend`, which
 * gained the same unconditional header after a missing key would have broken
 * the connect button. The previous opt-in flag defaulted to *off*, which is the
 * wrong default for a header that is only ever helpful.
 *
 * Pass `idempotencyKey` to make a retry a genuine retry: the caller that holds
 * one key across every attempt at a single launch gets its first answer replayed
 * instead of starting a second campaign's worth of sending. Omit it and each
 * call is its own fresh intent.
 */
export async function postJson<T>(path: string, body: unknown, idempotencyKey?: string): Promise<T> {
  const headers: Record<string, string> = {
    accept: 'application/json',
    'content-type': 'application/json',
    'Idempotency-Key': idempotencyKey ?? newIdempotencyKey(),
  }
  const response = await apiFetch(path, {
    method: 'POST',
    headers,
    credentials: 'same-origin',
    body: JSON.stringify(body),
  })
  if (!response.ok) throw await problemOf(response)
  return (await response.json()) as T
}

/**
 * DELETE with a JSON body, in and out.
 *
 * `DELETE /campaigns/{id}/audience` takes its lead ids in a body rather than a
 * query string, and it goes through the same `Idempotent` extractor as the
 * enrolment call — a keyless request is `422`, so the key is unconditional here
 * for exactly the reason it is unconditional on `postJson`.
 */
export async function deleteJson<T>(path: string, body: unknown, idempotencyKey?: string): Promise<T> {
  const response = await apiFetch(path, {
    method: 'DELETE',
    headers: {
      accept: 'application/json',
      'content-type': 'application/json',
      'Idempotency-Key': idempotencyKey ?? newIdempotencyKey(),
    },
    credentials: 'same-origin',
    body: JSON.stringify(body),
  })
  if (!response.ok) throw await problemOf(response)
  return (await response.json()) as T
}

/** 8–255 printable ASCII, per the extractor. */
function newIdempotencyKey(): string {
  const uuid = globalThis.crypto?.randomUUID?.()
  if (uuid) return uuid
  return `k-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`
}

// ─────────────────────────────────────────────────────────────────────────────
// campaign
// ─────────────────────────────────────────────────────────────────────────────

export interface Campaign {
  object: string
  id: string
  name: string
  /** `draft` | `active` | `paused` | `completed` | `blocked`. */
  status: string
  status_reason?: string | null
  /** The display diagnosis: `sending`, `throttled`, `winding_down`, … */
  activity_state: string
  owner_user_id?: string | null
  /** `manual` | `at_time` | `on_clearance`. */
  start_mode: string
  starts_at?: string | null
  ends_at?: string | null
  draft_sequence_version_id?: string | null
  live_sequence_version_id?: string | null
  active_clearance_run_id?: string | null
  audience_revision: number
  is_stopping: boolean
  row_version: number
  first_launched_at?: string | null
  created_at: string
  updated_at: string
}

export interface CampaignListResponse {
  object: string
  data: Campaign[]
  has_more: boolean
}

// ─────────────────────────────────────────────────────────────────────────────
// clearance
// ─────────────────────────────────────────────────────────────────────────────

/** `pass` | `fail` | `degraded` | `skipped`. */
export type CheckOutcome = string

export interface ClearanceCheck {
  code: string
  /** `sending_identity` | `content` | `audience` | `capacity`. */
  group: string
  /** `blocking` | `warning` | `info`. */
  severity: string
  outcome: CheckOutcome
  subject_label?: string | null
  observed?: number | null
  expected?: number | null
  message?: string | null
  /** Where the Fix button goes: the control, not the tab. */
  fix_target?: string | null
}

export interface Forecast {
  audience_size: number
  daily_capacity: number
  sending_days_required: number
  /** Absent when capacity is zero — an honest "never" rather than a date. */
  completion_date?: string | null
}

export interface Clearance {
  object: string
  id: string
  /** `running` | `cleared` | `blocked` | `stale` | `degraded` | `cancelled`. */
  status: string
  launchable: boolean
  clearance_hash: string
  checks_total: number
  checks_passed: number
  blocking_count: number
  warning_count: number
  finished_at?: string | null
  expires_at?: string | null
  checks: ClearanceCheck[]
  forecast?: Forecast | null
}

// ─────────────────────────────────────────────────────────────────────────────
// policy, schedule, audience, limits, capacity
// ─────────────────────────────────────────────────────────────────────────────

/** The subset of `campaign_policy` this surface renders. Names are the columns. */
export interface Policy {
  object: string
  revision: number
  daily_limit?: number | null
  per_domain_daily_limit?: number | null
  limit_per_company_per_day?: number | null
  time_gap_minutes: number
  random_extra_minutes_max: number
  mailbox_min_gap_seconds: number
  mailbox_max_gap_seconds: number
  stop_on_reply: boolean
  stop_on_auto_reply: boolean
  stop_company_on_reply: boolean
  stop_on_goal_reached: boolean
  ooo_defer_days: number
  open_tracking: boolean
  link_tracking: boolean
  tracking_domain_id?: string | null
  delivery_optimization: string
  same_thread_followups: boolean
  provider_matching: boolean
  provider_matching_wait_minutes: number
  allow_risky_emails: boolean
  bounce_shield: boolean
  sticky_mailbox: boolean
  insert_unsubscribe_header: boolean
  insert_unsubscribe_link: boolean
  sender_identification_block: boolean
  per_lead_timezone: boolean
  timezone_mode: string
  fallback_tz: string
  variant_assignment_mode: string
  variant_daily_balancing: boolean
  slow_ramp_enabled: boolean
  slow_ramp_start: number
  slow_ramp_step: number
  protection_enabled: boolean
}

export interface PolicyDefault {
  field: string
  value: string
  /** One line, rendered verbatim next to the control. */
  reason: string
}

export interface PolicyDefaultsResponse {
  object: string
  data: PolicyDefault[]
}

export interface ScheduleWindow {
  name?: string | null
  /** ISO-8601 weekdays, Monday = 1. */
  days: number[]
  from_time: string
  to_time: string
  schedule_tz: string
  priority: number
  enabled: boolean
}

export interface Schedule {
  object: string
  windows: ScheduleWindow[]
}

export interface AudienceBucket {
  reason: string
  count: number
}

export interface Audience {
  object: string
  held: AudienceBucket[]
  excluded: AudienceBucket[]
  missing_variables: AudienceBucket[]
}

// ─────────────────────────────────────────────────────────────────────────────
// enrolment: the sources an audience is built from, and what a write reported
//
// Transcribed from `v1/lead_lists.rs`, `v1/segments.rs`, `v1/leads.rs` and the
// enrolment half of `v1/campaigns.rs`. Every count in this block arrives with
// its own provenance — `count_is_estimate`, `total_source`, `at_least` — and
// those fields are carried through to the screen rather than dropped, because
// a number whose provenance was thrown away is indistinguishable from a guess.
// ─────────────────────────────────────────────────────────────────────────────

/** A row of `GET /lead_lists`. */
export interface LeadListRow {
  object: string
  id: string
  name: string
  description?: string | null
  tags: string[]
  /** Cached membership. Includes suppressed leads; enrolment does not. */
  lead_count: number
  /** The row says whether its own count is an estimate. */
  count_is_estimate: boolean
  counted_at?: string | null
}

export interface LeadListsResponse {
  object: string
  data: LeadListRow[]
}

/** A segment's count, inseparable from what kind of number it is. */
export interface SegmentCount {
  count: number
  /** `true` when the count stopped at `limit`: the real total is that or more. */
  at_least: boolean
  /** `exact` | `bounded_floor`. Never a planner estimate. */
  count_source: string
  limit: number
  counted_at?: string | null
}

/** A row of `GET /segments`. */
export interface SegmentRow {
  object: string
  id: string
  name: string
  description?: string | null
  /** `lead`. Only lead segments can name a campaign's audience. */
  entity: string
  /** `private` | `workspace`. */
  visibility: string
  /** The last stored count, when one was ever exact enough to store. */
  count?: SegmentCount | null
}

export interface SegmentListResponse {
  object: string
  data: SegmentRow[]
  has_more: boolean
  next_cursor?: string | null
}

/** `POST /segments/{id}/count`. */
export interface SegmentCountResponse extends SegmentCount {
  object: string
  segment_id?: string | null
}

/** The part of `LeadView` this panel reads. */
export interface LeadRow {
  id: string
  email?: string | null
  first_name?: string | null
  last_name?: string | null
  company_name?: string | null
  /** `suppressed_at is not null` — the gate enrolment applies first. */
  suppressed: boolean
}

export interface LeadsPage {
  object: string
  data: LeadRow[]
  next_cursor?: string | null
  /** Only when `include_total=true` was asked for. */
  total?: number | null
  /** `exact` | `planner_estimate`. Always present when `total` is. */
  total_source?: string | null
}

/** `POST /campaigns/{id}/audience`. Every lead named is in exactly one counter. */
export interface EnrolmentReport {
  object: string
  matched: number
  enrolled: number
  already_enrolled: number
  suppressed: number
  excluded: number
  unknown: number
  /** The per-call ceiling bit and more leads matched than were taken. */
  truncated: boolean
  audience_revision: number
}

/** `DELETE /campaigns/{id}/audience`. */
export interface AudienceRemovalReport {
  object: string
  removed: number
  not_enrolled: number
  cancelled_sends: number
  /** While true, messages already on the wire **will** arrive. */
  in_flight_remaining: boolean
  audience_revision: number
}

/** The part of `StepView` needed to count messages. */
export interface SequenceStep {
  object: string
  id: string
  track_id: string
  position: number
  /** `email` | `manual_task` | `branch` | `wait` | `update` | `webhook` | `goal` | `exit`. */
  type: string
  /** A disabled step is skipped, not deleted. */
  enabled: boolean
}

export interface StepListResponse {
  object: string
  data: SequenceStep[]
  has_more: boolean
}

export interface LimitTerm {
  term: string
  limit?: number | null
  observed?: number | null
  remaining?: number | null
  binding: boolean
  defer_reason?: string | null
  detail: string
}

export interface Limits {
  object: string
  verdict: { terms: LimitTerm[]; retry_at?: string | null }
  binding_term?: string | null
}

export interface CapacityWarning {
  code: string
  detail: string
}

export interface CapacityPlan {
  object: string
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
    /** Stated as a convention, not a measurement. Rendered verbatim. */
    note: string
  }
}

// ─────────────────────────────────────────────────────────────────────────────
// formatting
// ─────────────────────────────────────────────────────────────────────────────

/** A short relative age. Returns an em dash rather than guessing. */
export function relative(iso: string | null | undefined, now: number): string {
  if (!iso) return 'Unknown'
  const then = Date.parse(iso)
  if (Number.isNaN(then)) return 'Unknown'
  const mins = Math.floor((now - then) / 60000)
  if (mins < 0) return 'in ' + absoluteShort(iso)
  if (mins < 1) return 'now'
  if (mins < 60) return `${mins}m ago`
  const hours = Math.floor(mins / 60)
  if (hours < 24) return `${hours}h ago`
  return `${Math.floor(hours / 24)}d ago`
}

/** `2026-08-07 14:05 UTC`-shaped, in the reader's own zone. */
export function absoluteShort(iso: string | null | undefined): string {
  if (!iso) return 'Unknown'
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return 'Unknown'
  return at.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** A `YYYY-MM-DD` calendar date, kept as a date rather than an instant. */
export function calendarDate(value: string | null | undefined): string {
  if (!value) return 'Unknown'
  const parts = value.split('-')
  const year = parts[0]
  const month = parts[1]
  const day = parts[2]
  if (!year || !month || !day) return value
  const at = new Date(Number(year), Number(month) - 1, Number(day))
  if (Number.isNaN(at.getTime())) return value
  return at.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: '2-digit' })
}

const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] as const

/** ISO weekday numbers to labels. Monday = 1. */
export function weekdays(days: number[]): string {
  if (days.length === 0) return 'no days'
  return days.map((day) => WEEKDAYS[day - 1] ?? String(day)).join(' ')
}

/** `09:00:00` → `09:00`. */
export function clockTime(value: string): string {
  const parts = value.split(':')
  const hour = parts[0]
  const minute = parts[1]
  if (!hour || !minute) return value
  return `${hour}:${minute}`
}

/** A stable, readable label for a snake_case code from the API. */
export function humanize(code: string): string {
  const spaced = code.replace(/_/g, ' ')
  return spaced.charAt(0).toUpperCase() + spaced.slice(1)
}
