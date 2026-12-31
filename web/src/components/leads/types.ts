/**
 * The shapes `/api/v1/leads` and `/api/v1/lead_lists` actually return.
 *
 * Transcribed from `backend/crates/tp-api/src/v1/leads.rs` and
 * `lead_lists.rs` rather than guessed. Rust `Option<T>` serialises to `null`,
 * not to an absent key, so every optional field below is `| null` and not `?`
 * — the difference matters under `noUncheckedIndexedAccess` and it matters more
 * when a screen is deciding whether it knows something or merely was not told.
 */

/** RFC 9457. The API speaks it everywhere, so the useful text is `detail`. */
export interface Problem {
  type?: string
  title?: string
  status?: number
  detail?: string
}

export interface LeadLocation {
  city: string | null
  state: string | null
  country: string | null
}

export interface LeadEngagement {
  sent: number
  /**
   * Present in the payload; deliberately not rendered as a column. See
   * `verification.ts` — post Apple MPP and Gmail proxying an open is not a
   * measurement, and a column implies it is.
   */
  opened: number
  clicked: number
  replied: number
  bounced: number
  last_contacted_at: string | null
}

export interface Lead {
  object: string
  id: string
  workspace_id: string
  email: string | null
  email_status: string
  email_status_source: string
  email_status_sub: string | null
  email_checked_at: string | null
  first_name: string | null
  last_name: string | null
  title: string | null
  company_name: string | null
  company_domain: string | null
  website: string | null
  location: LeadLocation
  timezone: string | null
  timezone_source: string
  list_ids: string[]
  custom_fields: Record<string, unknown>
  engagement: LeadEngagement
  suppressed: boolean
  deleted_at: string | null
  delete_reason_code: string | null
  recoverable_until: string | null
  row_version: number
  created_at: string
  updated_at: string
}

export interface LeadPage {
  object: string
  data: Lead[]
  next_cursor: string | null
  /** Only computed when the caller asked; a count is a second query. */
  total: number | null
  /** `exact` | `planner_estimate`. Always present when `total` is. */
  total_source: string | null
}

export interface LeadList {
  object: string
  id: string
  name: string
  description: string | null
  tags: string[]
  lead_count: number
  count_is_estimate: boolean
  counted_at: string | null
}

export interface LeadListsResponse {
  object: string
  data: LeadList[]
}

export interface MembershipChange {
  object: string
  changed: number
  /** Reported separately, so a smaller number is never a mystery. */
  unchanged: number
}

export interface RestoreResult {
  object: string
  restored: string[]
  refused: { lead_id: string; reason: string }[]
}

// ── Import ───────────────────────────────────────────────────────────────────

export interface ImportPreview {
  object: string
  detected_delimiter: string
  columns: string[]
  /** A suggestion, never an application. Source column → target field. */
  suggested_mapping: Record<string, string>
  sample_rows: Record<string, string>[]
  rows_seen: number
  unparseable_rows: number
}

export interface ImportBatch {
  object: string
  id: string
  sequence_number: number
  state: string
  /** `false` until an operator confirms. The whole point of this screen. */
  has_written_leads: boolean
  rows_in_file: number
  rows_parsed: number
  rows_unparseable: number
  rows_created: number
  rows_updated: number
  rows_dropped: number
  counts_are_estimate: boolean
  custom_fields_created: string[]
  revertible_until: string | null
  reconciled_at: string | null
  confirmed_at: string | null
  applied_at: string | null
  created_at: string
}

export interface ReconciliationLine {
  /** `projected` before the write, `resolved` after, `delta` between. */
  phase: string
  /** `rows_in_file` | `candidates` | `created` | `updated` | `dropped` | `will_import`. */
  section: string
  reason_code: string | null
  label: string
  row_count: number
  /** Whether an operator may flip this bucket back on before confirming. */
  is_policy_choice: boolean
  is_included: boolean
  count_is_estimate: boolean
  scanned_rows: number | null
  denominator_rows: number | null
  display_order: number
}

export interface ReconciliationResponse {
  object: string
  data: ReconciliationLine[]
  /** Recomputed server-side from the stored lines, not asserted. */
  balances: boolean
}

export interface ImportRow {
  row_number: number
  raw: Record<string, string> | null
  outcome: string
  reason_code: string | null
  reason_detail: string | null
  suggested_fix: string | null
  existing_lead_id: string | null
}

export interface BucketFlip {
  object: string
  reason_code: string
  included: boolean
  rows_restored: number
}

export interface ImportRevert {
  object: string
  leads_recycled: number
  note: string
}

// ── "Why is this lead not here?" ─────────────────────────────────────────────

export interface ExplanationEvent {
  import_batch_id: string
  row_number: number
  outcome: string
  reason_code: string | null
  reason_label: string | null
  explanation: string | null
  is_recoverable: boolean
  detail: string | null
  suggested_fix: string | null
  existing_lead_id: string | null
  at: string
}

export interface Explanation {
  object: string
  email: string
  headline: string
  lead: Lead | null
  suppression: {
    entry_type: string
    reason: string
    value: string | null
    instance_level: boolean
  } | null
  events: ExplanationEvent[]
}
