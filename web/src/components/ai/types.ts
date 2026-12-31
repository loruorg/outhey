/**
 * The shapes `/api/v1/ai/*` and `/api/v1/briefs` actually return.
 *
 * Transcribed from `backend/crates/tp-api/src/v1/ai.rs` and `briefs.rs` rather
 * than guessed. Rust `Option<T>` serialises to `null`, not to an absent key, so
 * every optional field is `| null` and not `?`. Under `noUncheckedIndexedAccess`
 * that distinction is load-bearing, and it matters more when a screen is
 * deciding whether it knows something or merely was not told.
 *
 * `Decimal` arrives as a string (`#[schema(value_type = String)]`). It is kept
 * as a string all the way to the DOM: parsing money into a float to print it is
 * how a cost becomes subtly wrong.
 */

/** RFC 9457. The API speaks it everywhere, so the useful text is `detail`. */
export interface Problem {
  type?: string
  title?: string
  status?: number
  detail?: string
}

/** The standard list envelope from `extract/pagination.rs`. */
export interface ListEnvelope<T> {
  object: string
  data: T[]
  has_more: boolean
  next_cursor: string | null
  prev_cursor: string | null
  /** **An estimate** above 50,000 rows. Named so no screen renders it as a fact. */
  total_estimate: number | null
}

// ─────────────────────────────────────────────────────────────────────────────
// Model configuration
// ─────────────────────────────────────────────────────────────────────────────

/**
 * `GET /ai/model`. What this instance can actually do.
 *
 * `configured: false` is a correctly working self-hosted instance with no
 * provider attached, not a broken one, and this screen says so in those words.
 */
export interface ModelStatus {
  object: string
  configured: boolean
  limit_resets_at: string | null
  /** `workspace_provider` | `instance` | `none`. */
  source: string
  provider: string | null
  model_id: string | null
  base_url: string | null
  /** True when the endpoint is a private address — prospect data stays inside. */
  is_local: boolean
  /**
   * Whether spend can be priced. `false` means every generation records
   * `cost_source: "none"`, which is "nobody priced this" and **not** "free".
   */
  can_price_spend: boolean
  /** A plain sentence from the API, shown verbatim. */
  detail: string
}

// ─────────────────────────────────────────────────────────────────────────────
// Prompts and their immutable versions
// ─────────────────────────────────────────────────────────────────────────────

/** `static` | `expression` | `exclude_lead` — from `FALLBACK_KINDS`. */
export type FallbackKind = 'static' | 'expression' | 'exclude_lead'

export interface Prompt {
  object: string
  id: string
  workspace_id: string
  name: string
  output_custom_field_id: string | null
  fallback_kind: string
  fallback_value: string | null
  require_review: boolean
  current_version_id: string | null
  deleted: boolean
  created_at: string
  updated_at: string
}

export interface PromptVersion {
  object: string
  id: string
  ai_prompt_id: string
  version: number
  template: string
  /** Placeholders the server parsed out of the template. */
  placeholders: string[]
  provider_id: string | null
  model_id: string
  params: unknown
  input_fields: string[]
  preconditions: unknown
  validators: unknown
  max_output_tokens: number | null
  created_at: string
  /** Retired versions stay readable and stay cited by everything they produced. */
  retired_at: string | null
}

export interface PromptCreated {
  prompt: Prompt
  version: PromptVersion
}

// ─────────────────────────────────────────────────────────────────────────────
// Runs
// ─────────────────────────────────────────────────────────────────────────────

/** From `GENERATION_STATUSES`. */
export type GenerationStatus =
  'queued' | 'running' | 'ok' | 'skipped_no_input' | 'held_validator' | 'failed' | 'cancelled'

/** From `REVIEW_STATES`. */
export type ReviewState = 'not_required' | 'pending' | 'approved' | 'bulk_approved' | 'edited' | 'rejected'

/** One row of a dry run. Nothing behind this was written down. */
export interface PreviewUnit {
  object: string
  lead_id: string
  /** The prompt exactly as it was sent, so a bad answer is reproducible. */
  rendered_prompt: string
  status: string
  output: string | null
  /** Declared inputs this lead did not have. Non-empty ⇒ skipped, unbilled. */
  missing_inputs: string[]
  validator_failures: string[]
  advisory_flags: string[]
  tokens_in: number
  tokens_out: number
  cost_amount: string
  cost_currency: string | null
  cost_source: string
  /** Why it failed, when it did. Never rendered as output. */
  error: string | null
}

export interface PreviewRun {
  object: string
  version: number
  brief_id: string | null
  /** Always `false` from `/preview`. The promise that nothing was written. */
  committed: boolean
  data: PreviewUnit[]
}

export interface Generation {
  object: string
  id: string
  lead_id: string
  ai_prompt_id: string
  ai_prompt_version_id: string
  status: string
  output: string | null
  /** A reviewer's replacement, stored beside the original rather than over it. */
  edited_output: string | null
  tokens_in: number
  tokens_out: number
  cost_amount: string
  cost_currency: string | null
  /** `provider_reported` | `operator_rate_card` | `none`. */
  cost_source: string
  /** What the endpoint answered as. Differs when the provider routed elsewhere. */
  model_id_returned: string | null
  validator_failures: string[]
  advisory_flags: string[]
  review_state: string
  reviewed_at: string | null
  generated_at: string | null
  created_at: string
  updated_at: string
}

export interface GenerationRun {
  object: string
  version: number
  brief_id: string | null
  data: Generation[]
}

// ─────────────────────────────────────────────────────────────────────────────
// Spend
// ─────────────────────────────────────────────────────────────────────────────

export interface UsageLine {
  model_id: string
  generations: number
  ok_count: number
  tokens_in: number
  tokens_out: number
  cost_amount: string
  /** Null means the rows span currencies and the total must not be added up. */
  cost_currency: string | null
  /**
   * How many rows anybody priced. `generations - priced_count` is the number
   * whose cost is unknown — shown, never assumed to be zero.
   */
  priced_count: number
}

export interface PromptUsage {
  object: string
  data: UsageLine[]
  /** `ok` cells still awaiting a human. A campaign preflight blocks on this. */
  unreviewed: number
}

// ─────────────────────────────────────────────────────────────────────────────
// Briefs — the durable business context generation is grounded on
// ─────────────────────────────────────────────────────────────────────────────

export interface Brief {
  object: string
  id: string
  workspace_id: string
  name: string
  tone: string | null
  offer: string | null
  audience: string | null
  qualifying_criteria: string | null
  disqualifying_criteria: string | null
  company_context: string | null
  /** Verifiable claims, stored as a JSON array of strings. */
  facts: unknown
  is_default: boolean
  archived: boolean
  archived_at: string | null
  created_at: string
  updated_at: string
}

// ─────────────────────────────────────────────────────────────────────────────
// Leads — only the fields the preview picker needs
// ─────────────────────────────────────────────────────────────────────────────

export interface PreviewLead {
  id: string
  email: string | null
  first_name: string | null
  last_name: string | null
  company_name: string | null
  title: string | null
}

export interface LeadPage {
  object: string
  data: PreviewLead[]
  next_cursor: string | null
}

/** Normalise `facts`, which the API types as free JSON. */
export function factsOf(brief: Brief): string[] {
  if (!Array.isArray(brief.facts)) return []
  return brief.facts.filter((fact): fact is string => typeof fact === 'string')
}

/** A lead's most identifying label, without inventing one. */
export function leadLabel(lead: PreviewLead | undefined, id: string): string {
  if (!lead) return id
  const name = [lead.first_name, lead.last_name].filter(Boolean).join(' ')
  if (name !== '') return name
  if (lead.email !== null && lead.email !== '') return lead.email
  return id
}
