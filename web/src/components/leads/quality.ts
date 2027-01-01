import { localDay, localStamp } from '../../lib/time'

/**
 * The shapes `/api/v1/verification`, `/api/v1/imports`, `/api/v1/import_templates`
 * and `/api/v1/providers` actually return, plus the few pure helpers the two
 * lead-data-quality screens share.
 *
 * Transcribed from `backend/crates/tp-api/src/v1/{verification,imports,providers}.rs`
 * rather than guessed. Rust `Option<T>` serialises to `null`, not to an absent
 * key, so every optional field is `| null` and not `?` — under
 * `noUncheckedIndexedAccess` the difference decides whether a screen knows
 * something or merely was not told, and those are different sentences.
 *
 * Two rules are enforced here rather than in the components, because a helper
 * is harder to forget than a convention:
 *
 * 1. **Money is never floating point.** Every amount crosses the wire as a
 *    decimal string, and `decimalTimes` multiplies it with `BigInt`. A cost
 *    ceiling of `0.30000000000000004` would be a fabricated figure in the most
 *    literal sense.
 * 2. **A price this product did not obtain is not rendered.** `price_source`
 *    is `operator_rate_card` or `none`. There is no third value and nothing
 *    here invents one.
 */

// ── paging ───────────────────────────────────────────────────────────────────

/** `crate::extract::ListResponse<T>` — the keyset page every listing returns. */
export interface ListPage<T> {
  object: string
  data: T[]
  /** Authoritative. `next_cursor` is `null` exactly when this is `false`. */
  has_more: boolean
  next_cursor: string | null
  prev_cursor: string | null
  /** Named `_estimate` because above 50,000 rows it is one. */
  total_estimate: number | null
}

// ── verification: the send-time policy ───────────────────────────────────────

/**
 * `policy` is one of `sendable`, `sendable_with_warning`, `catch_all_contract`,
 * `excluded`, `held_pending_verification`. That value — not the status word —
 * is the answer to "what happens at send time?".
 */
export interface StatusPolicyRow {
  status: string
  sub_status: string | null
  policy: string
  sends: boolean
  /** The `drop_reason` code a held or excluded lead is reported as. */
  drop_reason_code: string | null
  reason: string
}

export interface PolicyResponse {
  object: string
  /** Changes what `unknown` and `unverified` mean. Never inferred client-side. */
  verification_configured: boolean
  available_adapters: string[]
  statuses: StatusPolicyRow[]
  excluded_means: string
}

/** The words a policy value is rendered as. The API supplies the reason. */
export const POLICY_LABEL: Record<string, string> = {
  sendable: 'Sends',
  sendable_with_warning: 'Sends, with a warning',
  catch_all_contract: 'Sends under the catch-all contract',
  excluded: 'Never sent',
  held_pending_verification: 'Held until it is checked',
}

/**
 * The ink a policy is written in — derived from what the row *does*, not from
 * the status word. `risky` is amber because it is held, not because "risky"
 * sounds amber; a build that changed the policy would change the colour with it.
 */
export function policyTone(policy: string): string {
  switch (policy) {
    case 'sendable':
      return 'text-verified'
    case 'excluded':
      return 'text-revision'
    case 'sendable_with_warning':
    case 'catch_all_contract':
    case 'held_pending_verification':
      return 'text-conformance'
    default:
      return 'text-body-quiet'
  }
}

// ── verification: cost ───────────────────────────────────────────────────────

export interface ObservedSpend {
  /** Absent when those calls recorded unit counts only. */
  currency: string | null
  amount: string
  calls: number
  cached_calls: number
}

export interface ProviderPrice {
  provider_id: string
  slug: string
  display_name: string
  enabled: boolean
  priority: number
  /** The most that is ever revealed about a key. */
  has_key: boolean
  /** `false` with `has_key: true` is a stored key this build cannot use. */
  adapter_available: boolean
  unit_price: string | null
  currency: string | null
  /** `operator_rate_card` | `none`. */
  price_source: string
  rate_card_set_at: string | null
  observed_spend: ObservedSpend[]
}

export interface PricingResponse {
  object: string
  observed_window_days: number
  providers: ProviderPrice[]
  billing_note: string
}

/**
 * The full `provider_config` object from `GET /providers/{kind}/{slug}`.
 *
 * **Never any key material**, by construction: the API returns `has_key`, the
 * master key version that sealed it and when it was last rotated, and nothing
 * else. There is no field on this type that could hold a secret because there
 * is no such field in the response.
 *
 * This shape matters on the client for one specific reason: `PUT` on a provider
 * is a **replace**, not a merge. Sending only the field you meant to change
 * resets every field you left out — the display name to the slug, the base URL
 * to null, the rate limits to nothing. Any edit must therefore read the current
 * configuration, change one thing, and send the whole of it back.
 */
export interface ProviderRecord {
  object: string
  id: string
  workspace_id: string
  kind: string
  slug: string
  display_name: string
  enabled: boolean
  priority: number
  base_url: string | null
  options: Record<string, unknown>
  config_version: number
  rate_card: Record<string, unknown>
  rate_card_currency: string | null
  rate_card_set_at: string | null
  max_rps: string | null
  max_concurrency: number | null
  monthly_spend_cap: string | null
  has_key: boolean
  key_version: string | null
  key_rotated_at: string | null
  health_state: string
  health_checked_at: string | null
  consecutive_auth_failures: number
  quarantined_until: string | null
  quarantine_reason: string | null
  calls_total: number
  calls_succeeded: number
  created_at: string
  updated_at: string
}

export interface Accuracy {
  provider_id: string
  asserted_valid: number
  falsified: number
  soonest_falsification_days: number | null
  /** `false` means a rate computed from this sample would be noise. */
  above_sample_floor: boolean
  sample_floor: number
}

export interface StatsResponse {
  object: string
  window_days: number
  counts_by_status: Record<string, number>
  spend: ObservedSpend[]
  provider_accuracy: Accuracy[]
}

// ── verification: runs ───────────────────────────────────────────────────────

export interface VerificationJob {
  object: string
  id: string
  /** `queued` | `running` | `paused` | `completed` | `failed` | `cancelled`. */
  state: string
  scope_mode: string
  lead_list_id: string | null
  plan: unknown
  units_total: number
  /** Unit state → count, from the unit rows. */
  counts: Record<string, number>
  projected_calls_min: number | null
  projected_calls_max: number | null
  projected_cost_min: string | null
  projected_cost_max: string | null
  /** `operator_rate_card` | `none`. */
  projected_cost_source: string
  actual_cost_amount: string
  actual_cost_currency: string | null
  budget_cap_amount: string | null
  budget_cap_currency: string | null
  on_budget_cap: string
  budget_cap_reached: boolean
  pause_reason: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
  /** The per-lead rows expire; the counts above are kept forever. */
  units_retained_until: string | null
}

export interface VerificationUnit {
  object: string
  id: string
  lead_id: string
  state: string
  attempts: number
  answered_by_provider_id: string | null
  outcome_reason_code: string | null
  cost_amount: string
  cache_hit: boolean
  updated_at: string
}

export interface JobSubmission {
  object: string
  job: VerificationJob
  units: number
  /** Lower than `units` when a lead has no address, or one was already queued. */
  enqueued: number
  /** Addresses that matched no lead. Reported, never silently dropped. */
  unmatched_emails: string[]
  provider_configured: boolean
}

/** Unit states that will not change again. Everything else is still in flight. */
export const UNIT_TERMINAL: ReadonlySet<string> = new Set([
  'ok',
  'not_found',
  'failed',
  'skipped',
  'cancelled',
])

/** The order the unit states are scanned in, worst news first. */
export const UNIT_STATE_ORDER = [
  'failed',
  'not_found',
  'skipped',
  'deferred',
  'running',
  'claimed',
  'queued',
  'cancelled',
  'ok',
] as const

/** Run states that can still move. Drives polling, and nothing else. */
export const JOB_LIVE: ReadonlySet<string> = new Set(['queued', 'running', 'paused'])

/**
 * How far a run has got, counted from the unit rows.
 *
 * Returns `null` rather than a plausible number when the run reports no units:
 * a progress bar at 0% and a progress bar for a run with nothing in it are
 * different facts and must not render the same.
 */
export function runProgress(job: VerificationJob): { done: number; total: number } | null {
  if (job.units_total <= 0) return null
  let done = 0
  for (const [state, value] of Object.entries(job.counts)) {
    if (UNIT_TERMINAL.has(state)) done += value
  }
  return { done: Math.min(done, job.units_total), total: job.units_total }
}

// ── imports ──────────────────────────────────────────────────────────────────

export interface ImportCounts {
  rows_in_file: number
  rows_parsed: number
  rows_unparseable: number
  rows_created: number
  rows_updated: number
  rows_dropped: number
  rows_recovered_from_parent: number
  counts_are_estimate: boolean
  scanned_rows: number
  /** Recomputed server-side. `false` means the sheet does not add up. */
  parse_balances: boolean
  apply_balances: boolean
}

export interface ImportRecord {
  object: string
  id: string
  workspace_id: string
  sequence_number: number
  parent_import_batch_id: string | null
  import_template_id: string | null
  source_kind: string
  file_name: string | null
  file_bytes: number | null
  state: string
  has_written_leads: boolean
  detected_encoding: string | null
  detected_delimiter: string | null
  detection_overridden: boolean
  counts: ImportCounts
  custom_fields_created: string[]
  target_lead_list_id: string | null
  target_campaign_id: string | null
  dedupe_mode: string
  dedupe_scope: string
  lawful_basis: string
  raw_retention_days: number
  revertible_until: string | null
  reverted_at: string | null
  created_by_user_id: string | null
  created_at: string
  reconciled_at: string | null
  confirmed_at: string | null
  applied_at: string | null
  failed_at: string | null
  failure_reason: string | null
}

export interface LedgerRow {
  object: string
  row_number: number
  raw: Record<string, string> | null
  mapped: Record<string, unknown> | null
  outcome: string
  /** Never absent on a drop — the schema will not store one without it. */
  reason_code: string | null
  reason_detail: string | null
  suggested_fix: string | null
  lead_id: string | null
  existing_lead_id: string | null
  repaired_at: string | null
  restored_at: string | null
  resolved_at: string | null
}

/** `GET /imports/{id}/rows` keysets on `row_number`, never `OFFSET`. */
export interface LedgerPage {
  object: string
  data: LedgerRow[]
  next_after: number | null
  has_more: boolean
}

export interface TallyLine {
  key: string
  count: number
}

export interface Tallies {
  object: string
  by_outcome: TallyLine[]
  by_reason: TallyLine[]
  note: string
}

export interface DropReason {
  object: string
  code: string
  phase: string
  label: string
  explanation: string
  is_policy_choice: boolean
  /** The third leg of the rule: can these rows be got back? */
  is_recoverable: boolean
  display_order: number
}

export interface DropReasonList {
  object: string
  data: DropReason[]
}

export interface MappingTemplate {
  object: string
  id: string
  workspace_id: string
  name: string
  mapping: Record<string, string>
  transforms: unknown
  rules: Record<string, unknown>
  created_by_user_id: string | null
  created_at: string
  updated_at: string
}

export interface TemplateList {
  object: string
  data: MappingTemplate[]
  has_more: boolean
}

/** The import states the API accepts as a filter, in lifecycle order. */
export const IMPORT_STATES = [
  'staging',
  'reconciling',
  'awaiting_review',
  'applying',
  'applied',
  'held',
  'failed',
  'cancelled',
  'reverted',
] as const

/** The row outcomes the ledger stores. */
export const ROW_OUTCOMES = ['created', 'updated', 'dropped', 'deferred', 'repaired', 'pending'] as const

/** The ink an import state is written in. */
export function importStateTone(state: string): string {
  switch (state) {
    case 'applied':
      return 'text-verified'
    case 'failed':
      return 'text-revision'
    case 'awaiting_review':
    case 'held':
    case 'staging':
    case 'reconciling':
    case 'applying':
      return 'text-conformance'
    default:
      return 'text-body-quiet'
  }
}

/** The ink a row outcome is written in. */
export function outcomeTone(outcome: string): string {
  switch (outcome) {
    case 'created':
    case 'updated':
    case 'repaired':
      return 'text-verified'
    case 'dropped':
      return 'text-revision'
    case 'deferred':
    case 'pending':
      return 'text-conformance'
    default:
      return 'text-body-quiet'
  }
}

// ── decimals, without floating point ─────────────────────────────────────────

/**
 * `amount × times`, exactly.
 *
 * Every amount in this product crosses the wire as a decimal string precisely
 * so nobody multiplies money in binary floating point. `BigInt` keeps that
 * promise on the client: the scale of the input is preserved, and the result is
 * the digits the arithmetic produced rather than the nearest double.
 *
 * Returns `null` for anything that is not a plain decimal, because a cost
 * ceiling computed from an unparseable price is worse than no ceiling at all.
 */
export function decimalTimes(amount: string, times: number): string | null {
  if (!Number.isSafeInteger(times) || times < 0) return null
  const match = /^(-?)(\d+)(?:\.(\d+))?$/.exec(amount.trim())
  if (match === null) return null
  const sign = match[1] === '-' ? '-' : ''
  const whole = match[2] ?? '0'
  const frac = match[3] ?? ''
  const scaled = BigInt(whole + frac) * BigInt(times)
  const digits = scaled.toString().padStart(frac.length + 1, '0')
  if (frac.length === 0) return `${sign}${digits}`
  const cut = digits.length - frac.length
  return `${sign}${digits.slice(0, cut)}.${digits.slice(cut)}`
}

/** True when a decimal string is exactly zero, whatever its scale. */
export function isZeroDecimal(amount: string): boolean {
  return /^-?0*(?:\.0*)?$/.test(amount.trim())
}

/**
 * Compare two decimal strings. Used to pick the highest recorded rate, never to
 * add two currencies together — that sum would be a number nobody can spend.
 */
export function compareDecimal(left: string, right: string): number {
  const a = Number.parseFloat(left)
  const b = Number.parseFloat(right)
  if (Number.isNaN(a) || Number.isNaN(b)) return 0
  return a === b ? 0 : a < b ? -1 : 1
}

/**
 * An amount with its currency, or the amount alone when the ledger recorded
 * unit counts and no currency. A bare number with an assumed currency is how a
 * euro run gets read as dollars.
 */
export function money(amount: string, currency: string | null): string {
  return currency === null ? amount : `${amount} ${currency.toUpperCase()}`
}

// ── time ─────────────────────────────────────────────────────────────────────

/** The local day of an instant. A plain date stays as it is. */
export function day(iso: string | null): string {
  if (iso === null || iso === '') return 'N/A'
  const at = new Date(iso)
  return iso.length <= 10 || Number.isNaN(at.getTime()) ? iso : localDay(at)
}

/** Day and minute — enough to tell two runs of the same afternoon apart. */
export function stamp(iso: string | null): string {
  if (iso === null || iso === '') return 'N/A'
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return iso
  return localStamp(at)
}

/** A byte count at the precision a file listing wants. */
export function bytes(value: number | null): string {
  if (value === null) return 'N/A'
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} kB`
  return `${(value / (1024 * 1024)).toFixed(1)} MB`
}
