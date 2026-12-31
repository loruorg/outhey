/**
 * The wire shapes of `v1/analytics.rs` and `v1/reports.rs`.
 *
 * These are transcriptions, not a model. Every field the backend computes —
 * the verdict, the baseline, the badge explanations, the reconciliation note —
 * arrives already worded, and this surface renders it verbatim. Nothing here is
 * re-derived in the client, because two implementations of "what good looks
 * like" is how a reporting surface starts lying.
 *
 * `rust_decimal` serialises as a string by default, so every Decimal-backed
 * field is typed `Decimalish` and read through `num()`.
 */

/** A `rust_decimal::Decimal` on the wire, or a plain JSON number. */
export type Decimalish = string | number

/** Read a Decimal-or-number, tolerating null. */
export function num(value: Decimalish | null | undefined): number | null {
  if (value === null || value === undefined) return null
  const n = typeof value === 'number' ? value : Number.parseFloat(value)
  return Number.isFinite(n) ? n : null
}

export type BadgeKey =
  | 'low_n'
  | 'partial_window'
  | 'tracking_off'
  | 'proxy_inflated'
  | 'classifier_derived'
  | 'provider_gap'
  | 'attribution_model'
  | 'backfilled'
  | 'stale'

export type VerdictKey = 'healthy' | 'watch' | 'acting' | 'not_readable'

export type DirectionKey = 'higher_is_better' | 'lower_is_better' | 'neutral'

export interface BadgeNote {
  badge: BadgeKey
  /** Fixed server-side text. Rendered verbatim; never generated. */
  explanation: string
  /** Where to go about it. Empty string means "a caveat, not a task". */
  fix_path: string
}

export interface ActionRow {
  key: string
  label: string
  rationale: string
  /** Changes sending behaviour, so it must confirm its blast radius first. */
  is_remedy: boolean
}

export type Baseline =
  | { kind: 'cited'; target: number; ceiling: number | null; source: string; statement: string }
  | { kind: 'own_trailing'; value: number | null; denominator: number; note: string }
  | { kind: 'none'; reason: string }

export interface Delta {
  absolute: number
  relative: number | null
  z: number
  significant: boolean
  /** Spelled out server-side. Rendered verbatim. */
  verdict: string
}

export interface Explanation {
  what_this_counts: string
  formula: string
  definition_anchor: string
  what_can_distort_it: BadgeNote[]
  compared_to_what: string
  what_moved_it_available: boolean
  what_to_do: ActionRow[]
  nothing_to_do: string | null
}

export interface MetricValue {
  object: string
  key: string
  title: string
  /** `rate`, `count` or `currency_cents`. */
  unit: string
  /** Null when the denominator is zero. Never rendered as `0%`. */
  value: number | null
  numerator: number
  numerator_label: string
  denominator: number
  denominator_label: string
  /** `3.4% · 142 of 4,180`. Never the percentage alone. */
  formatted: string
  reliability: string
  /** Open rate is the only metric where this is false. */
  headline_allowed: boolean
  direction: DirectionKey
  badges: BadgeKey[]
  baseline: Baseline
  delta: Delta | null
  verdict: VerdictKey
  verdict_reason: string
  definition_hash: string
  as_of: string
  rollup_lag_seconds: number
  explanation: Explanation
}

export interface Measures {
  attempted: number
  accepted: number
  deferred: number
  warmup_attempted: number
  warmup_accepted: number
  hard_bounce: number
  soft_bounce: number
  block: number
  throttle: number
  tls_fail: number
  complaint: number
  unsub: number
  opens_proxy: number
  opens_unclassified: number
  opens_human: number
  clicks: number
  clicks_scanner: number
  leads_contacted: number
  leads_replied: number
  leads_auto_replied: number
  leads_positive: number
  opportunities: number
  opportunity_value_cents: number
}

export interface Overview {
  object: string
  from: string
  to: string
  timezone: string
  measures: Measures
  metrics: MetricValue[]
  rollup_lag_seconds: number
  as_of: string
}

export interface SeriesPoint {
  day: string
  measures: Measures
}

export interface Mover {
  segment_id: string | null
  segment_index: number | null
  label: string
  rate_now: number | null
  rate_before: number | null
  weight_now: number
  weight_before: number
  rate_effect: number
  mix_effect: number
  contribution: number
}

export interface Decomposition {
  object: string
  metric_key: string
  dimension: string
  total_delta: number
  movers: Mover[]
  reconciled_total: number
  reconciles: boolean
  reconciliation_note: string
}

export interface HealthSignal {
  signal_key: string
  label: string
  source_description: string
  direction: string
  unit: string
  /** `measured`, `no_data`, … — a signal that was never measured says so. */
  state: string
  no_data_reason: string | null
  value: Decimalish | null
  numerator: number | null
  denominator: number | null
  coverage_rate: Decimalish | null
  window_start: string | null
  window_end: string | null
  threshold_warn: Decimalish | null
  threshold_action: Decimalish | null
  severity: string
  evidence_kind: string | null
  evidence_count: number | null
  evidence_query: unknown
  stated_limit: string | null
  unmeasurable_note: string | null
  detail: string | null
  computed_at: string
}

export interface LadderRung {
  rung_index: number
  signal_key: string
  multiplier: number | null
  running_weight: number | null
  contribution: number | null
  is_gate: boolean
  gate_reason: string | null
  signal_state: string
  signal_value: number | null
  threshold_applied: number | null
  evidence_count: number | null
  evidence_query: unknown
  note: string | null
}

export interface MailboxHealth {
  object: string
  mailbox_id: string
  signals: HealthSignal[]
  attention: string | null
  rotation_weight: number | null
  coverage_floor_applied: boolean
  /** `[measured, total]`, or null when nothing has been computed yet. */
  measured_of_total: [number, number] | null
  rungs: LadderRung[]
  no_composite_note: string
}

export interface MailboxRow {
  id: string
  email: string
  provider: string
  status: string
}

export interface AttemptRow {
  id: string
  attempt_no: number
  mailbox_id: string
  mime_message_id: string
  provider_message_id: string | null
  transport: string
  dkim_signed: boolean
  started_at: string
  finished_at: string | null
  outcome: string | null
  definitely_not_delivered: boolean
  failure_stage: string | null
  smtp_code: number | null
  smtp_enhanced: string | null
  smtp_response: string | null
  transcript_id: string | null
}

export interface TimelineEvent {
  id: string
  occurred_at: string
  kind: string
  classified_as: string | null
  bot_reason: string | null
  provider_bucket: number
  meta: unknown
}

export interface BounceRow {
  id: string
  class: string
  unconfirmed: boolean
  dsn_action: string | null
  block_scope: string | null
  smtp_code: number | null
  enhanced_code: string | null
  diagnostic_text: string | null
  remote_mta: string | null
  classified_by: string
  correlation_method: string
  correlation_confidence: string
  suppressed: boolean
  occurred_at: string
}

export interface MessageTimeline {
  scheduled_send_id: string
  status: string
  campaign_id: string | null
  lead_id: string | null
  mailbox_id: string
  step_index: number | null
  scheduled_for: string
  attempts: AttemptRow[]
  events: TimelineEvent[]
  bounces: BounceRow[]
}

export interface TlsInfo {
  protocol: string
  cipher_suite: string
  peer_chain_len: number
  implicit: boolean
}

export interface Exchange {
  at_ms: number
  /** As sent. `AUTH` arguments were redacted at capture, not at display. */
  command: string
  stage: string
  code: number | null
  enhanced: string | null
  lines: string[]
  classification: string | null
  reason: string | null
}

export interface Transcript {
  id: string
  send_attempt_id: string | null
  started_at: string
  finished_at: string | null
  remote_host: string | null
  tls: TlsInfo | null
  esmtp_capabilities: string[]
  exchanges: Exchange[]
  final_code: number | null
  final_enhanced: string | null
  final_lines: string[]
  capture_class: string
  truncated: boolean
  truncation_reason: string | null
  retain_until: string | null
}

export interface Incident {
  id: string
  code: string
  scope_kind: string
  scope_id: string
  severity: string
  state: string
  opened_at: string
  triggered_value: Decimalish | null
  threshold_value: Decimalish | null
  sample_size: number | null
  evidence: unknown
  action_taken: string
  action_at: string | null
  acknowledged_by: string | null
  acknowledged_at: string | null
  resolved_at: string | null
  resolution: string | null
}

export interface TaxonomyRow {
  class: string
  meaning: string
  count: number
  rate: number | null
  formatted: string
  suppresses_lead: boolean
}

export interface NamedAbsence {
  key: string
  measurable: boolean
  reason: string
  remedy: string
}

export interface DeliverabilityReport {
  object: string
  from: string
  to: string
  attempted: number
  accepted: number
  taxonomy: TaxonomyRow[]
  metrics: MetricValue[]
  named_absences: NamedAbsence[]
  rollup_lag_seconds: number
}

export interface MetricDefinition {
  object: string
  key: string
  title: string
  unit: string
  numerator: string
  denominator: string | null
  window_rule: string
  sample_floor: number
  caveat: string | null
  reliability: string
  headline_allowed: boolean
  registry_version: number
  definition_hash: string
}

export interface DefinitionsResponse {
  object: string
  data: MetricDefinition[]
  preamble: string
}

/** The window every endpoint on this surface accepts. */
export interface Range {
  from: string
  to: string
  timezone: string
}
