import { apiFetch } from '../../lib/session'
/**
 * The warmup API surface.
 *
 * Every shape below was copied from the handlers in
 * `backend/crates/tp-api/src/v1/{warmup,warmup_messages}.rs` rather than
 * guessed, so a field that is `Option<T>` in Rust is `| null` here. That
 * matters more on this screen than on any other: two of these responses
 * deliberately return `null` where a competitor returns `0` — an unresolved
 * placement ratio and an unmeasured gate — and `?? 0` over either one is the
 * exact defect this file exists to make impossible.
 *
 * It lives beside `./api.ts` rather than inside it because four of these
 * endpoints are `Idem: yes` writes, and "enable warmup" is a control an
 * operator will double-click.
 */

import { apiGet } from './api'
import type { ApiError } from './api'

const BASE = '/api/v1'

/** RFC 9457 problem document. The sentence worth showing lives in `detail`. */
interface Problem {
  title?: string
  detail?: string
  status?: number
}

/**
 * 8–255 printable ASCII, matching `crate::extract::idempotency`.
 *
 * `crypto.randomUUID` is unavailable on a plain-HTTP self-hosted install, which
 * is a supported deployment, so there is a fallback rather than a crash.
 */
function newIdempotencyKey(): string {
  const uuid = globalThis.crypto?.randomUUID?.()
  if (uuid) return uuid
  return `k-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`
}

async function send<T>(
  method: 'POST' | 'PATCH',
  path: string,
  body: unknown,
  idempotent: boolean,
): Promise<T> {
  const res = await apiFetch(`${BASE}${path}`, {
    method,
    headers: {
      accept: 'application/json',
      ...(idempotent ? { 'idempotency-key': newIdempotencyKey() } : {}),
      ...(body === undefined ? {} : { 'content-type': 'application/json' }),
    },
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!res.ok) {
    const problem = (await res.json().catch(() => null)) as Problem | null
    const error = new Error(
      problem?.detail ?? problem?.title ?? `Request failed with ${res.status}`,
    ) as Error & { status: number }
    error.name = 'ApiError'
    error.status = res.status
    throw error
  }
  if (res.status === 204) return undefined as T
  return (await res.json()) as T
}

/** POST, carrying an `Idempotency-Key`. */
export function apiPost<T>(path: string, body?: unknown): Promise<T> {
  return send<T>('POST', path, body, true)
}

/** PATCH. Idempotent only where the handler reads a key. */
export function apiPatch<T>(path: string, body: unknown, idempotent = false): Promise<T> {
  return send<T>('PATCH', path, body, idempotent)
}

/** The HTTP status of a thrown API failure, when it carries one. */
export function statusOf(cause: unknown): number | null {
  const status = (cause as Partial<ApiError> | null)?.status
  return typeof status === 'number' ? status : null
}

export { apiGet }

// ── the ramp ────────────────────────────────────────────────────────────────

export interface RampDay {
  ramp_day: number
  ceiling_emails: number
}

/**
 * Where a mailbox sits on the ramp today, and what is holding the ceiling down.
 *
 * `capped_by` is why this is a view and not a number.
 */
export interface Ramp {
  object: string
  on_date: string
  /** **Accrued** ramp days. Idle days do not accrue. */
  ramp_day: number
  ceiling_emails: number
  curve_emails: number
  daily_limit: number
  /** `ramp` | `pool_size` | `weekend` | `holiday` | `receive_caps` | `operator`. */
  capped_by?: string | null
  capped_detail?: string | null
  pool_capacity_emails?: number | null
  pool_undersized: boolean
  schedule: RampDay[]
  /** The volume sentence, returned by the API rather than written here. */
  note: string
}

// ── settings ────────────────────────────────────────────────────────────────

export interface WarmupSettings {
  object: string
  mailbox_id: string
  pool_id?: string | null
  enabled: boolean
  ramp_start: number
  ramp_growth: number
  increase_by_day: number
  daily_limit: number
  plateau_from_day: number
  disable_slow_warmup: boolean
  reply_rate_pct: number
  open_rate_pct: number
  /** An instruction to intervene, not a measurement. */
  spam_protection_pct: number
  mark_important_pct: number
  read_emulation: boolean
  weekdays_only: boolean
  weekend_damping_pct: number
  holiday_damping_pct: number
  holiday_calendar?: string | null
  pair_cooldown_days: number
  receive_cap_multiplier: number
  warm_tracking_domain: boolean
  steady_state_floor: number
  steady_state_share: number
  steady_state_ceiling: number
  auto_disabled_at?: string | null
  auto_disabled_reason?: string | null
  started_at?: string | null
  filter_tag?: string | null
  filter_tag_effective_from?: string | null
  ramp: Ramp
  warnings: string[]
}

/** `POST /mailboxes/{id}/warmup/reactivate` — settings, flattened, plus what was cleared. */
export interface Reactivation extends WarmupSettings {
  cleared_reason?: string | null
  cleared_at?: string | null
}

/**
 * The patchable subset of §4.9.1.
 *
 * `enabled` is deliberately absent: enrolment is `enable`/`disable`, per
 * mailbox, because joining a pool and minting a filter tag are one transaction.
 */
export interface WarmupSettingsPatch {
  pool_id?: string
  ramp_start?: number
  increase_by_day?: number
  daily_limit?: number
  disable_slow_warmup?: boolean
  reply_rate_pct?: number
  open_rate_pct?: number
  spam_protection_pct?: number
  mark_important_pct?: number
  read_emulation?: boolean
  weekdays_only?: boolean
  weekend_damping_pct?: number
  /** Absent leaves it alone; explicit `null` clears it. */
  holiday_calendar?: string | null
  warm_tracking_domain?: boolean
}

export interface BulkWarmupResult {
  object: string
  updated: number
  not_found: number
  not_found_ids: string[]
}

export interface FilterTag {
  object: string
  filter_tag: string
  effective_from: string
}

// ── readiness ───────────────────────────────────────────────────────────────

/** One named, individually-thresholded condition. There is no aggregate. */
export interface WarmupGate {
  key: string
  /** `pass` | `fail` | `unverified` | `no_data` | `not_applicable`. */
  outcome: string
  /** `hard` | `conditional` | `advisory` | `informational`. */
  hardness: string
  blocking: boolean
  /** What was measured. `null` when nothing was — never defaulted to zero. */
  value: unknown
  threshold: unknown
  /** The evidence line, which is where the sample size is stated. */
  detail: string
  eta_days?: number | null
}

export interface WarmupReadiness {
  object: string
  mailbox_id: string
  /** No gate is blocking. Not "every gate passed". */
  ready: boolean
  checks: WarmupGate[]
  /** The failing conditions, by name. */
  blocked_by: string[]
  eta_days?: number | null
  ramp: Ramp
}

// ── pools ───────────────────────────────────────────────────────────────────

export interface WarmupPool {
  object: string
  id: string
  name: string
  /** `workspace` or `instance`. */
  visibility: string
  description?: string | null
  is_default: boolean
  min_participants_for_full_volume: number
  /** Participants in this operator's own pool. There is no network figure. */
  participant_count: number
  provider_count: number
  domain_count: number
  concentrated: boolean
  created_at: string
}

export interface WarmupPoolList {
  object: string
  data: WarmupPool[]
}

export interface WarmupPoolMember {
  object: string
  id: string
  mailbox_id: string
  /** `active` | `paused` | `left`. */
  state: string
  receive_cap_per_day: number
  received_today: number
  receive_headroom: number
  same_workspace: boolean
  /** Only for members of the calling workspace. */
  email?: string | null
  esp?: string | null
  sending_domain?: string | null
}

// ── the message and pairing logs ────────────────────────────────────────────

export interface WarmupMessage {
  object: string
  id: string
  sent_at: string
  /** `sent` | `received`, from the path mailbox's point of view. */
  direction: string
  pool_id: string
  pairing_id?: string | null
  sender_mailbox_id: string
  recipient_mailbox_id: string
  partner_in_this_workspace: boolean
  thread_root_id: string
  depth: number
  message_id: string
  filter_tag: string
  subject_template_key?: string | null
  carries_tracking_domain: boolean
  send_status: string
  /** `pending` is neither a placement nor a failure. */
  placement: string
  placement_at?: string | null
  placement_folder?: string | null
  probe_attempts: number
  rescued: boolean
  rescued_at?: string | null
  marked_read_at?: string | null
  marked_important_at?: string | null
  replied_at?: string | null
  /** A real external verdict when the two sides sit on different providers. */
  authentication_results?: string | null
}

export interface WarmupPairing {
  object: string
  id: string
  paired_on: string
  direction: string
  pool_id: string
  partner_mailbox_id: string
  partner_in_this_workspace: boolean
  partner_esp?: string | null
  /** `null` when the partner belongs to another workspace. */
  partner_domain?: string | null
  own_domain: string
  planned_count: number
  /** Below `planned_count` when the day was capped. Capped, never faked. */
  sent_count: number
  pair_count_to_date: number
  created_at: string
}

/** `crate::extract::ListResponse`. */
export interface Page<T> {
  object: string
  data: T[]
  has_more: boolean
  next_cursor?: string | null
  prev_cursor?: string | null
  /** An estimate, never a fact. */
  total_estimate?: number | null
}

// ── analytics ───────────────────────────────────────────────────────────────

export interface WarmupDay {
  on: string
  sent: number
  received: number
  replied: number
  landed_inbox: number
  landed_spam: number
  landed_promotions: number
  landed_other: number
  rescued_from_spam: number
  /** Counted, not assumed delivered. */
  not_found: number
  /** In no placement bucket and in no denominator. */
  still_pending: number
  /** `null` when nothing resolved. Never `0` for unmeasured. */
  placement_ratio?: number | null
  volume_capped_by?: string | null
}

export interface WarmupTotals {
  sent: number
  received: number
  replied: number
  landed_inbox: number
  landed_spam: number
  landed_promotions: number
  landed_other: number
  rescued_from_spam: number
  not_found: number
  still_pending: number
  /** The published denominator of the ratio. */
  resolved_placements: number
}

export interface MeasuredAgainst {
  pool_participants: number
  pool_providers: number
  pool_domains: number
  concentrated: boolean
}

export interface WarmupAnalytics {
  object: string
  mailbox_id: string
  /** Always `day`. This API does not resample what it never measured. */
  granularity: string
  days: number
  /** Days with no warmup activity have no row and are not back-filled. */
  series: WarmupDay[]
  totals: WarmupTotals
  /** Inbox share **inside the operator's own pool**, or `null`. */
  placement_ratio_in_pool?: number | null
  /** Part of the contract. Rendered verbatim beside the ratio. */
  caveat: string
  measured_against: MeasuredAgainst
}

// ── filter recipes ──────────────────────────────────────────────────────────

export interface RecipeStep {
  n?: number
  text?: string
  note?: string
}

export interface FilterRecipe {
  object: string
  provider: string
  title: string
  /** `[{n, text, note?}]` on the wire; validated before it is walked. */
  steps: unknown
  /** `{tag}` is left intact when the mailbox has no current tag. */
  filter_query: string
  target_folder: string
  caveat?: string | null
}

export interface FilterRecipeList {
  object: string
  data: FilterRecipe[]
}

/** Steps, only where the API actually returned a list of them. */
export function recipeSteps(steps: unknown): RecipeStep[] {
  if (!Array.isArray(steps)) return []
  return steps.filter((step): step is RecipeStep => typeof step === 'object' && step !== null)
}

// ── calls ───────────────────────────────────────────────────────────────────
//
// **Every path below is a literal argument to `apiGet`/`apiPost`/`apiPatch`.**
// `scripts/check-api-contract.mjs` extracts calls by grepping for a client name
// and a path literal, so a path assembled out of variables before the call is
// invisible to the one gate that would catch this UI requesting a route the API
// does not serve.
//
// This note used to add that a type argument at the call site also hid a call.
// That was true and is no longer: the scan now steps over one, because the
// campaigns barrel writes every call that way and the gate was quietly reading
// none of it. Declaring the response type on the wrapper is still the clearer
// habit — it just is not load-bearing any more.

export const getPools = (signal?: AbortSignal): Promise<WarmupPoolList> => apiGet('/warmup/pools', signal)

export const createPool = (name: string, visibility: string): Promise<WarmupPool> =>
  apiPost('/warmup/pools', { name, visibility })

export const getPoolMembers = (
  poolId: string,
  limit: number,
  signal?: AbortSignal,
  cursor?: string,
): Promise<Page<WarmupPoolMember>> =>
  apiGet(
    `/warmup/pools/${encodeURIComponent(poolId)}/members?limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`,
    signal,
  )

export const getFilterRecipes = (mailboxId: string, signal?: AbortSignal): Promise<FilterRecipeList> =>
  apiGet(`/warmup/filter_recipes?mailbox_id=${encodeURIComponent(mailboxId)}`, signal)

export const getSettings = (mailboxId: string, signal?: AbortSignal): Promise<WarmupSettings> =>
  apiGet(`/mailboxes/${encodeURIComponent(mailboxId)}/warmup`, signal)

export const patchSettings = (mailboxId: string, changes: WarmupSettingsPatch): Promise<WarmupSettings> =>
  apiPatch(`/mailboxes/${encodeURIComponent(mailboxId)}/warmup`, changes)

export const patchWarmupBulk = (ids: string[], changes: WarmupSettingsPatch): Promise<BulkWarmupResult> =>
  apiPatch('/mailboxes/warmup/bulk', { ids, changes }, true)

export const enableWarmup = (mailboxId: string, poolId?: string): Promise<WarmupSettings> =>
  apiPost(`/mailboxes/${encodeURIComponent(mailboxId)}/warmup/enable`, poolId ? { pool_id: poolId } : {})

export const disableWarmup = (mailboxId: string, reason?: string): Promise<WarmupSettings> =>
  apiPost(`/mailboxes/${encodeURIComponent(mailboxId)}/warmup/disable`, {
    reason: reason && reason.length > 0 ? reason : null,
  })

export const reactivateWarmup = (mailboxId: string): Promise<Reactivation> =>
  apiPost(`/mailboxes/${encodeURIComponent(mailboxId)}/warmup/reactivate`)

export const regenerateFilterTag = (mailboxId: string): Promise<FilterTag> =>
  apiPost(`/mailboxes/${encodeURIComponent(mailboxId)}/warmup/regenerate_tag`)

export const getWarmupReadiness = (mailboxId: string, signal?: AbortSignal): Promise<WarmupReadiness> =>
  apiGet(`/mailboxes/${encodeURIComponent(mailboxId)}/warmup/readiness`, signal)

export const getWarmupAnalytics = (
  mailboxId: string,
  days: number,
  signal?: AbortSignal,
): Promise<WarmupAnalytics> =>
  apiGet(
    `/mailboxes/${encodeURIComponent(mailboxId)}/warmup/analytics?days=${days}&granularity=day`,
    signal,
  )

export const getWarmupMessages = (
  mailboxId: string,
  limit: number,
  signal?: AbortSignal,
  cursor?: string,
): Promise<Page<WarmupMessage>> =>
  apiGet(
    `/mailboxes/${encodeURIComponent(mailboxId)}/warmup/messages?limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`,
    signal,
  )

export const getWarmupPairings = (
  mailboxId: string,
  limit: number,
  signal?: AbortSignal,
  cursor?: string,
): Promise<Page<WarmupPairing>> =>
  apiGet(
    `/mailboxes/${encodeURIComponent(mailboxId)}/warmup/pairings?limit=${limit}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`,
    signal,
  )

// ── vocabulary ──────────────────────────────────────────────────────────────

/** What lowered today's ceiling, in words. Keys are `RampView::capped_by`. */
export const CAPPED_BY: Readonly<Record<string, string>> = {
  ramp: 'the ramp curve',
  pool_size: 'the size of the pool',
  weekend: 'the weekend rule',
  holiday: 'the holiday calendar',
  receive_caps: "partners' receive caps",
  operator: 'an operator setting',
}

/** Where a warmup message was found. `pending` is not a placement. */
export const PLACEMENT: Readonly<Record<string, string>> = {
  pending: 'Still being looked for',
  inbox: 'Peer inbox',
  spam: 'Peer spam folder',
  promotions: 'Peer promotions tab',
  updates: 'Peer updates tab',
  social: 'Peer social tab',
  other_folder: 'Another peer folder',
  undelivered: 'Never found',
}

/** Membership state of a pool member. */
export const MEMBER_STATE: Readonly<Record<string, string>> = {
  active: 'Active',
  paused: 'Paused',
  left: 'Left',
}

/** Hardness, as a sentence about consequence rather than a badge. */
export const HARDNESS: Readonly<Record<string, string>> = {
  hard: 'Blocks campaign sending when it fails.',
  conditional: 'Blocks when it fails on a measurement; warns when it cannot be measured.',
  advisory: 'Reported, never blocking.',
  informational: 'Shown for context only.',
}

/** What an outcome means. `no_data` is not a pass and does not read like one. */
export const OUTCOME: Readonly<Record<string, string>> = {
  pass: 'pass',
  fail: 'fail',
  unverified: 'not verified',
  no_data: 'not measured',
  not_applicable: 'not applicable',
}

/**
 * Gates whose value and threshold are fractions of one.
 *
 * Formatting a count as a percentage, or a ratio as a bare `0.9`, are both
 * ways of publishing a number the operator will misread, so the unit is
 * declared per gate rather than inferred from the magnitude.
 */
export const RATIO_GATES: ReadonlySet<string> = new Set(['pool_placement_ratio'])
