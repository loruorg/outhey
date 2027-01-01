/**
 * The API surface the pipeline screen reads.
 *
 * Every shape here was copied from the handlers in
 * `backend/crates/tp-api/src/v1/{crm,deals}.rs` rather than guessed, so a field
 * that is nullable on the wire is nullable here too. Nothing in this file
 * invents a field the API does not send, and nothing substitutes a number for
 * one it did not: an absent owner renders as unassigned, not as a name.
 *
 * The transport lives in `../infra/api` and the idempotent POST in
 * `../infra/opsApi`. Both are shared rather than re-implemented — a second copy
 * of the RFC 9457 unwrapping is how two screens end up showing different text
 * for the same failure. `POST /crm/deals/{id}/move` and `POST /crm/deals/bulk`
 * are both `Idem: req`, and a move that ran twice would put two intervals into
 * a deal's history and two `deal_stage_changed` deliveries into a subscriber's
 * CRM, so they go through `apiAction`.
 */

import { apiGet, errorText, isAbort, ApiError } from '../infra/api'
import { apiAction } from '../infra/opsApi'

export { apiGet, errorText, isAbort, ApiError }

// ── pipelines ───────────────────────────────────────────────────────────────

/** `StageView` in `v1/deals.rs`. */
export interface Stage {
  id: string
  name: string
  /** Left to right, from zero. */
  position: number
  /** The operator's own estimate. Never multiplied into a forecast. */
  probability_pct: number
  is_won: boolean
  is_lost: boolean
  /** The one column automation may open a deal in. */
  entry_stage: boolean
}

/** `PipelineView` — `GET /crm/pipelines`. */
export interface Pipeline {
  id: string
  name: string
  is_default: boolean
  /** Whether a positive, high-confidence reply opens a deal without being asked. */
  auto_create_deals: boolean
  stages: Stage[]
}

interface PipelineList {
  data: Pipeline[]
}

/** `BoardColumnView` — one column of `GET /crm/pipelines/{id}/board`. */
export interface BoardColumn {
  stage_id: string
  name: string
  position: number
  probability_pct: number
  is_won: boolean
  is_lost: boolean
  entry_stage: boolean
  /** **Open** deals sitting in it, counted from rows. */
  deal_count: number
  /** The sum of their `value_amount`, minor units, unweighted. */
  value_total: number
}

/** `BoardView`. */
export interface Board {
  pipeline_id: string
  /** The pipeline's default currency — what the totals are labelled with. */
  currency: string
  columns: BoardColumn[]
  open_deals: number
  open_value_total: number
}

// ── deals ───────────────────────────────────────────────────────────────────

/** `DealView` — `GET /crm/deals`. */
export interface Deal {
  id: string
  pipeline_id: string
  stage_id: string
  lead_id: string | null
  title: string
  /** Minor units, exactly as an operator typed it. */
  value_amount: number
  value_currency: string
  /** `open`, `won`, `lost` — follows the stage's terminality. */
  status: string
  owner_user_id: string | null
  source_campaign_id: string | null
  source_step_index: number | null
  source_variant_id: string | null
  source_thread_id: string | null
  /** `automatic`, `human`, `automation`, `api`. */
  created_by: string
  closed_at: string | null
  created_at: string
  updated_at: string
}

export interface DealPage {
  data: Deal[]
  /** A fact read from one row more than was asked for, not a guess. */
  has_more: boolean
  next_cursor: string | null
}

/** `StageHistoryView` — one interval a deal spent in one column. */
export interface StageInterval {
  stage_id: string
  /** Absent on the interval it opened in. */
  from_stage_id: string | null
  entered_at: string
  /** `null` while it is still there. */
  left_at: string | null
  /** `human`, `api`, `automation` or `classification`. */
  source: string
}

interface StageHistory {
  data: StageInterval[]
}

/** `BulkResultView`. `affected` can be lower than `requested`; it is reported. */
export interface BulkResult {
  requested: number
  affected: number
}

// ── the people and campaigns a deal points at ───────────────────────────────

/** The fields of `MemberView` this screen uses. */
export interface Member {
  user_id: string
  name: string
  email: string
}

/** The fields of `CampaignView` this screen uses. */
export interface Campaign {
  id: string
  name: string
}

/** The fields of `LeadView` this screen uses. */
export interface Lead {
  id: string
  email: string | null
  first_name: string | null
  last_name: string | null
  title: string | null
  company_name: string | null
}

// ── reads ───────────────────────────────────────────────────────────────────

export async function fetchPipelines(signal?: AbortSignal): Promise<Pipeline[]> {
  const list = await apiGet<PipelineList>('/crm/pipelines', signal)
  return list.data ?? []
}

export function fetchBoard(pipelineId: string, signal?: AbortSignal): Promise<Board> {
  return apiGet<Board>(`/crm/pipelines/${pipelineId}/board`, signal)
}

export interface DealQuery {
  pipelineId: string
  /** `open`, `won`, `lost`, or absent for every status. */
  status?: string
  /** Title match. */
  q?: string
  limit: number
  cursor?: string | null
}

export function fetchDeals(query: DealQuery, signal?: AbortSignal): Promise<DealPage> {
  const params = new URLSearchParams({
    pipeline_id: query.pipelineId,
    limit: String(query.limit),
  })
  if (query.status) params.set('status', query.status)
  if (query.q) params.set('q', query.q)
  if (query.cursor) params.set('cursor', query.cursor)
  return apiGet<DealPage>(`/crm/deals?${params.toString()}`, signal)
}

export async function fetchHistory(dealId: string, signal?: AbortSignal): Promise<StageInterval[]> {
  const history = await apiGet<StageHistory>(`/crm/deals/${dealId}/history`, signal)
  return history.data ?? []
}

export function fetchLead(leadId: string, signal?: AbortSignal): Promise<Lead> {
  return apiGet<Lead>(`/leads/${leadId}`, signal)
}

/**
 * Names for the ids a deal carries.
 *
 * Both are a nicety: a workspace where the reader lacks `member:read` or
 * `campaign:read` still gets a working board, with the id shown instead of a
 * name. So these resolve to an empty map rather than throwing.
 */
export async function fetchMemberNames(signal?: AbortSignal): Promise<Map<string, string>> {
  try {
    const list = await apiGet<{ data: Member[] }>('/members?limit=200', signal)
    return new Map((list.data ?? []).map((member) => [member.user_id, member.name]))
  } catch {
    return new Map()
  }
}

export async function fetchCampaignNames(signal?: AbortSignal): Promise<Map<string, string>> {
  try {
    const list = await apiGet<{ data: Campaign[] }>('/campaigns?limit=200', signal)
    return new Map((list.data ?? []).map((campaign) => [campaign.id, campaign.name]))
  } catch {
    return new Map()
  }
}

// ── writes ──────────────────────────────────────────────────────────────────

/**
 * Move one deal.
 *
 * The API records the source as `human` on its own and refuses any other source
 * for any stage but the entry one, which is why this takes no source argument:
 * a client able to name one could route a classifier's guess around that
 * refusal.
 */
export function moveDeal(dealId: string, stageId: string, note?: string): Promise<Deal> {
  return apiAction<Deal>(`/crm/deals/${dealId}/move`, {
    stage_id: stageId,
    ...(note ? { note } : {}),
  })
}

/** Move up to 500 deals. Same rule, same recorded source. */
export function moveDealsBulk(ids: string[], stageId: string): Promise<BulkResult> {
  return apiAction<BulkResult>('/crm/deals/bulk', {
    ids,
    action: 'move',
    params: { stage_id: stageId },
  })
}

// ── formatting ──────────────────────────────────────────────────────────────

/**
 * An amount in minor units, in its own currency.
 *
 * The exponent comes from `Intl` rather than a hardcoded 100, because JPY has
 * none and KWD has three. An unknown code falls back to stating the minor units
 * plainly rather than dividing by a guess.
 */
export function money(minorUnits: number, currency: string): string {
  const code = currency.toUpperCase()
  try {
    const format = new Intl.NumberFormat(undefined, { style: 'currency', currency: code })
    const digits = format.resolvedOptions().maximumFractionDigits ?? 2
    return format.format(minorUnits / 10 ** digits)
  } catch {
    return `${new Intl.NumberFormat(undefined).format(minorUnits)} ${code} (minor units)`
  }
}

/**
 * A deal's value, or the fact that nobody gave it one.
 *
 * A new deal starts at the pipeline's `default_value_amount`, which is `0`
 * unless somebody set it, so printing "$0.00" would render an unanswered
 * question as an answer — this deal is worth nothing. It is not the same fact.
 */
export function dealValue(minorUnits: number, currency: string): string | null {
  return minorUnits === 0 ? null : money(minorUnits, currency)
}

/** How long an interval lasted, at the coarsest useful precision. */
export function span(fromIso: string, toIso: string | null, now: number): string | null {
  const from = Date.parse(fromIso)
  const to = toIso ? Date.parse(toIso) : now
  if (Number.isNaN(from) || Number.isNaN(to) || to < from) return null
  const mins = Math.floor((to - from) / 60000)
  if (mins < 1) return 'under a minute'
  if (mins < 60) return `${mins} min`
  const hours = Math.floor(mins / 60)
  if (hours < 48) return `${hours}h`
  return `${Math.floor(hours / 24)} days`
}

/** A timestamp written out, for the places a relative one is not enough. */
export function stamp(iso: string): string {
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return 'N/A'
  return at.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/**
 * Who moved a deal, at the granularity the API answers in.
 *
 * `GET /crm/deals/{id}/history` returns the *kind* of actor, not which person —
 * the user is recorded on the row but not projected onto `StageHistoryView`.
 * The screen says so rather than implying a name it was never given.
 */
export function sourceLabel(source: string): string {
  switch (source) {
    case 'human':
      return 'A person'
    case 'api':
      return 'An API client'
    case 'automation':
      return 'An automation'
    case 'classification':
      return 'A reply classifier'
    default:
      return source
  }
}

/** How a deal came to exist, from `created_by`. */
export function createdByLabel(createdBy: string): string {
  switch (createdBy) {
    case 'human':
      return 'Opened by hand'
    case 'automatic':
    case 'automation':
      return 'Opened by automation, in the entry stage'
    case 'api':
      return 'Opened through the API'
    default:
      return `Opened by ${createdBy}`
  }
}

/** The ink a deal status is written in. */
export function statusInk(status: string): string {
  switch (status) {
    case 'won':
      return 'text-verified'
    case 'lost':
      return 'text-body-quiet'
    default:
      return 'text-body'
  }
}

/**
 * A short, stable stand-in for an id whose name could not be read.
 *
 * Shown in the record face with the full id in `title`, because a truncated
 * UUID is at least the real value — inventing "Unknown user" would not be.
 */
export function shortId(id: string): string {
  return id.slice(0, 8)
}
