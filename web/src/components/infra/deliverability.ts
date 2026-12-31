import { apiFetch } from '../../lib/session'
/**
 * The API surface the two deliverability-operations screens read: tracking
 * domains and protection incidents.
 *
 * Every shape here was copied from the handlers in
 * `backend/crates/tp-api/src/v1/{tracking_domains,incidents}.rs` rather than
 * guessed, so a field that is nullable on the wire is nullable here too. It
 * lives beside `./api.ts` rather than inside it because these two resources
 * have one thing the domain and mailbox surfaces do not: **write endpoints that
 * demand an `Idempotency-Key`**, and a verify button is the easiest control in
 * the product to double-click.
 *
 * Nothing in this file computes a metric. Every number a screen shows comes
 * back from an endpoint; the helpers below only choose the unit to print it in,
 * and refuse to print one when the rule's unit is not known.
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

/**
 * POST with an `Idempotency-Key`.
 *
 * `/incidents/{id}/acknowledge` and `/resolve` **require** the header rather
 * than merely accepting it: a client that posted, lost the connection and
 * posted again must get its first answer back, not resume a campaign twice.
 * `/tracking_domains/verify` accepts one, and every verify is several live DNS
 * queries charged against an expensive rate class.
 */
export async function postIdempotent<T>(path: string, body?: unknown): Promise<T> {
  const res = await apiFetch(`${BASE}${path}`, {
    method: 'POST',
    headers: {
      accept: 'application/json',
      'idempotency-key': newIdempotencyKey(),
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

/** The HTTP status of a thrown API failure, when it carries one. */
export function statusOf(cause: unknown): number | null {
  const status = (cause as Partial<ApiError> | null)?.status
  return typeof status === 'number' ? status : null
}

export { apiGet }

// ── tracking domains ────────────────────────────────────────────────────────

/** The record the operator has to publish, ready to paste. */
export interface TrackingRecord {
  object: string
  /** `CNAME`, or `A`/`AAAA` where the public URL is a bare address. */
  dns_type: string
  /** Fully qualified. Never `@`. */
  host: string
  value: string
  ttl_seconds: number
  dig_command: string
  /** The one thing that silently breaks this record, in the API's own words. */
  warning: string
}

export interface TrackingVerification {
  dns_verified_at: string | null
  /**
   * Always `null` in this build: verification is DNS-only by policy, because
   * fetching a caller-supplied hostname is a request-forgery primitive.
   */
  well_known_verified_at: string | null
  last_attempt_at: string | null
  failure_reason: string | null
  verification_token: string
}

export interface TrackingProxy {
  detected: boolean
  /** `definite` — a CNAME to a known proxy — or `advisory`, an address-range match. */
  confidence: string | null
  observed_value: string | null
  cdn_list_version: string | null
}

export interface CertificateSummary {
  state: string
  /** While this is false, links on this host do not work, however good the DNS looks. */
  serving: boolean
  expires_at: string | null
}

export interface TrackingDomain {
  object: string
  id: string
  hostname: string
  domain_id: string
  /** `pending_dns` | `dns_ok` | `issuing_cert` | `active` | `renewing` | `renewal_failing` | `failed`. */
  state: string
  state_reason: string | null
  serving_links: boolean
  record: TrackingRecord
  verification: TrackingVerification
  proxy: TrackingProxy
  certificate: CertificateSummary
  warm_in_warmup: boolean
  next_check_at: string
  created_by: string | null
  created_at: string
  updated_at: string
}

export interface TrackingDomainPage {
  object: string
  data: TrackingDomain[]
  has_more: boolean
  next_cursor: string | null
}

export interface Certificate {
  object: string
  state: string
  /** `acme_http01` | `acme_dns01` | `operator_terminated`. */
  mode: string
  /** `app_acme` when this process is the TLS edge, `reverse_proxy` when something in front is. */
  managed_by: string
  serving: boolean
  issued_at: string | null
  expires_at: string | null
  days_remaining: number | null
  serial: string | null
  issuer: string | null
  last_error: unknown
  detail: string
}

export interface TrackingCheck {
  object: string
  id: string
  /** `cname` | `well_known` | `certificate`. */
  kind: string
  ok: boolean
  observed_value: string | null
  resolver_count: number
  /** `2 of 3` is a propagation report; `0 of 3` is not. */
  resolver_agreement: number
  latency_ms: number | null
  finding_code: string | null
  error: string | null
  checked_at: string
}

export interface TrackingCheckPage {
  object: string
  data: TrackingCheck[]
  has_more: boolean
  next_cursor: string | null
}

/**
 * The lifecycle, in the order it is actually walked. Rendered as a progression
 * so the operator can see which step they are stuck on, rather than a single
 * word that means nothing until you know the enum.
 */
export const TRACKING_STEPS = [
  {
    id: 'pending_dns',
    label: 'DNS published',
    detail: 'The record below has to exist and resolve to the value shown.',
  },
  {
    id: 'dns_ok',
    label: 'DNS verified',
    detail: 'Your resolvers agree the record points here.',
  },
  {
    id: 'issuing_cert',
    label: 'Certificate issued',
    detail: 'A certificate for this exact hostname. Without one, every tracked link fails.',
  },
  { id: 'active', label: 'Serving links', detail: 'Tracked links on this host work.' },
] as const

const STEP_ORDER: Readonly<Record<string, number>> = {
  pending_dns: 0,
  dns_ok: 1,
  issuing_cert: 2,
  active: 3,
  // A renewal keeps serving; a failing renewal is still serving until it is not,
  // and the API says so through `certificate.serving` rather than the state word.
  renewing: 3,
  renewal_failing: 2,
  failed: 0,
}

/** How far along the lifecycle a state is. `-1` for a state we do not know. */
export function stepIndex(state: string): number {
  return STEP_ORDER[state] ?? -1
}

/**
 * States where DNS is satisfied and links still do not work.
 *
 * This is the generalisation of the inbox's `OPERATOR_ONLY`: a set of things
 * the UI may not assert on the system's behalf. A verified CNAME does not imply
 * a certificate, and one green tick covering both is exactly how a dead
 * tracking host ships unnoticed for a month of sending.
 */
export const DNS_OK_BUT_NOT_SERVING: ReadonlySet<string> = new Set([
  'dns_ok',
  'issuing_cert',
  'renewal_failing',
  'failed',
])

export const TRACKING_STATE_LABEL: Readonly<Record<string, string>> = {
  pending_dns: 'waiting for DNS',
  dns_ok: 'DNS verified, no certificate yet',
  issuing_cert: 'issuing a certificate',
  active: 'serving links',
  renewing: 'renewing the certificate',
  renewal_failing: 'renewal is failing',
  failed: 'failed',
}

export const CERT_STATE_LABEL: Readonly<Record<string, string>> = {
  none: 'none issued',
  issuing: 'issuing',
  issued: 'issued',
  renewing: 'renewing',
  renewal_failing: 'renewal failing',
  expired: 'expired',
  failed: 'failed',
}

export const CERT_MODE_LABEL: Readonly<Record<string, string>> = {
  acme_http01: 'ACME HTTP-01',
  acme_dns01: 'ACME DNS-01',
  operator_terminated: 'terminated by your own proxy',
}

export const CHECK_KIND_LABEL: Readonly<Record<string, string>> = {
  cname: 'CNAME lookup',
  well_known: 'well-known proof',
  certificate: 'certificate',
}

// ── incidents ───────────────────────────────────────────────────────────────

/** `rust_decimal` serialises as a string; older builds sent a number. Accept both. */
export type Decimalish = string | number | null

export interface Incident {
  object: string
  id: string
  /** The rule's stable code as it read when this fired, e.g. `BOUNCE-CAMPAIGN`. */
  code: string
  scope_kind: string
  scope_id: string
  /** `info` | `warning` | `critical`. */
  severity: string
  /** `open` | `acknowledged` | `resolved` | `expired`. */
  state: string
  opened_at: string
  /** What was measured. `null` when the rule records no value — never zero. */
  triggered_value: Decimalish
  threshold_value: Decimalish
  sample_size: number | null
  action_taken: string
  action_at: string | null
  acknowledged_by: string | null
  acknowledged_at: string | null
  resolved_at: string | null
  resolution: string | null
  resume_mode: string | null
  resume_reason: string | null
  resume_by: string | null
  resume_at: string | null
  cooldown_until: string | null
}

export interface IncidentPage {
  object: string
  data: Incident[]
  has_more: boolean
  next_cursor: string | null
  prev_cursor: string | null
  /** Named `_estimate` on the wire so no client renders it as a fact. */
  total_estimate: number | null
}

/** The rule as it read at fire time, inside the frozen evidence snapshot. */
export interface RuleSnapshot {
  code?: string
  signal?: string
  scope_kind?: string
  window_kind?: string
  window_size?: number
  min_sample?: number
  warn_threshold?: Decimalish
  act_threshold?: Decimalish
  /** The other half of the hysteresis pair. Strictly lower than `act_threshold`. */
  clear_threshold?: Decimalish
  cooldown_seconds?: number
  action?: string
  auto_action_enabled?: boolean
  /** `instance_default` | `workspace_override`. */
  source?: string
}

export interface EvidenceMeasurement {
  value?: number
  numerator?: number
  sample?: number
  window_since?: string | null
  hard_bounce?: number | null
  block?: number | null
  complaint?: number | null
  deferred?: number | null
}

/** The frozen snapshot. Stored at fire time, never recomputed. */
export interface Evidence {
  evaluated_at?: string
  rule?: RuleSnapshot
  scope?: { kind?: string; id?: string }
  measurement?: EvidenceMeasurement
}

/** The rule's settings **now**. Absent when the rule has since been deleted. */
export interface CurrentRule {
  code: string
  signal: string
  window_kind: string
  window_size: number
  min_sample: number
  warn_threshold: Decimalish
  act_threshold: Decimalish
  action: string
  auto_action_enabled: boolean
  enabled: boolean
  is_builtin: boolean
}

export interface IncidentDetail extends Incident {
  evidence: Evidence | null
  current_rule: CurrentRule | null
  /** Computed server-side, so nobody compares two documents by eye. */
  rule_changed_since: boolean
}

/**
 * The resume decision the product will never make for you.
 *
 * The same idea as the inbox's `OPERATOR_ONLY`: a commitment only a human may
 * assert. Resuming at the rate that just produced an incident is the decision
 * most likely to reopen it, so `full_rate` is never preselected and the API
 * refuses it without a written reason of at least ten characters.
 */
export const OPERATOR_ONLY: ReadonlySet<string> = new Set(['full_rate'])

/** Matches `MIN_RESUME_REASON_CHARS` and the `incident_resume_reason` constraint. */
export const MIN_RESUME_REASON_CHARS = 10

export const RESUME_MODES = [
  {
    id: 'half_rate',
    label: 'Resume at half rate',
    detail: 'The default. Sending restarts at half the rate that produced this incident.',
  },
  {
    id: 'kept_paused',
    label: 'Stay paused',
    detail: 'Clear the incident but leave sending stopped. Nothing restarts.',
  },
  {
    id: 'full_rate',
    label: 'Resume at full rate',
    detail:
      'Back to the rate that produced this incident. Needs a written reason, which is stored on the incident.',
  },
] as const

export const SEVERITY_LABEL: Readonly<Record<string, string>> = {
  info: 'info',
  warning: 'warning',
  critical: 'critical',
}

export const INCIDENT_STATE_LABEL: Readonly<Record<string, string>> = {
  open: 'open',
  acknowledged: 'acknowledged',
  resolved: 'resolved',
  expired: 'expired',
}

export const SCOPE_LABEL: Readonly<Record<string, string>> = {
  campaign: 'Campaign',
  mailbox: 'Mailbox',
  domain: 'Domain',
  provider: 'Provider',
  recipient_domain: 'Recipient domain',
  workspace: 'Workspace',
  instance: 'Instance',
}

/**
 * What each automatic action actually did. Copied from the seeded registry in
 * `migrations/0110_protection_incident.sql`; an action this table does not know
 * is printed verbatim rather than guessed at.
 */
export const ACTION_LABEL: Readonly<Record<string, string>> = {
  none: 'Nothing was stopped',
  raise_incident_only: 'Nothing was stopped — this rule only opens an incident',
  pause_campaign: 'The campaign was paused',
  pause_domain_campaigns: 'Every campaign sending from this domain was paused',
  pause_workspace_sending: 'All sending in this workspace was paused',
  quarantine_mailbox: 'The mailbox was quarantined — warmup continues',
  remove_from_rotation: 'The mailbox was taken out of rotation',
  stop_campaign_sends: 'Campaign sending from this mailbox stopped — warmup continues',
  halt_domain_provider: 'Sending from this domain through that provider was halted',
  back_off_recipient_domain: 'Sending to that recipient domain was backed off — no lead was suppressed',
  reduce_provider_rate: 'The send rate to that provider was reduced',
  block_send: 'The send was blocked',
}

/** The unit a signal is measured in. Absent means: print the raw value only. */
type SignalUnit = 'ratio' | 'sigma' | 'seconds' | 'count'

const SIGNAL_UNIT: Readonly<Record<string, SignalUnit>> = {
  hard_bounce_rate: 'ratio',
  complaint_rate: 'ratio',
  block_rate: 'ratio',
  throttle_rate: 'ratio',
  deferral_rate: 'ratio',
  correlated_mailbox_failure: 'ratio',
  unsubscribe_rate_sigma: 'sigma',
  reply_rate_sigma_below: 'sigma',
  warmup_inbox_share_sigma: 'sigma',
  analytics_rollup_lag_seconds: 'seconds',
  oldest_queued_age_seconds: 'seconds',
  auth_check_failed: 'count',
  auth_failure: 'count',
  blocklist_listing: 'count',
  tls_failure: 'count',
  dead_lettered_jobs: 'count',
}

export const SIGNAL_LABEL: Readonly<Record<string, string>> = {
  hard_bounce_rate: 'Hard bounce rate',
  complaint_rate: 'Complaint rate',
  block_rate: 'Block rate',
  throttle_rate: 'Throttle rate',
  deferral_rate: 'Deferral rate',
  correlated_mailbox_failure: 'Share of mailboxes failing together',
  unsubscribe_rate_sigma: 'Unsubscribe rate, in standard deviations',
  reply_rate_sigma_below: 'Reply rate, standard deviations below normal',
  warmup_inbox_share_sigma: 'Warmup inbox share, in standard deviations',
  analytics_rollup_lag_seconds: 'Analytics rollup lag',
  oldest_queued_age_seconds: 'Age of the oldest queued job',
  auth_check_failed: 'Consecutive failed authentication checks',
  auth_failure: 'Consecutive authentication failures',
  blocklist_listing: 'Blocklist listings',
  tls_failure: 'Consecutive TLS failures',
  dead_lettered_jobs: 'Dead-lettered jobs',
}

/** A wire decimal as a number, or `null`. `null` never becomes `0`. */
export function decimal(value: Decimalish | undefined): number | null {
  if (value === null || value === undefined) return null
  const parsed = typeof value === 'number' ? value : Number.parseFloat(value)
  return Number.isFinite(parsed) ? parsed : null
}

/**
 * A measured value in the unit its rule is written in.
 *
 * An unknown signal prints the raw number and no unit. Guessing that every
 * decimal under one is a percentage is how a 2.0σ threshold gets rendered as
 * "200%".
 */
export function signalValue(signal: string | undefined, value: Decimalish | undefined): string {
  const parsed = decimal(value)
  if (parsed === null) return 'not recorded'
  const unit = signal ? SIGNAL_UNIT[signal] : undefined
  switch (unit) {
    case 'ratio': {
      const pct = parsed * 100
      if (pct > 0 && pct < 0.01) return '<0.01%'
      return `${pct.toFixed(pct < 1 ? 3 : pct < 10 ? 2 : 1)}%`
    }
    case 'sigma':
      return `${parsed}σ`
    case 'seconds':
      return parsed >= 3600
        ? `${(parsed / 3600).toFixed(1)}h`
        : parsed >= 60
          ? `${Math.round(parsed / 60)}m`
          : `${parsed}s`
    case 'count':
      return String(parsed)
    default:
      return String(parsed)
  }
}

/** How the window the measurement was taken over is described in words. */
export function windowText(rule: RuleSnapshot | undefined): string | null {
  if (!rule?.window_kind || rule.window_size === undefined) return null
  const size = rule.window_size
  switch (rule.window_kind) {
    case 'attempts':
      return `the last ${size} delivery attempts`
    case 'delivered':
      return `the last ${size} delivered messages`
    case 'duration_seconds':
      return size >= 3600 ? `the last ${(size / 3600).toFixed(1)} hours` : `the last ${size} seconds`
    case 'consecutive_checks':
      return `${size} consecutive checks`
    default:
      return `${size} ${rule.window_kind}`
  }
}

/** A duration in seconds, in words. */
export function duration(seconds: number | undefined | null): string | null {
  if (seconds === undefined || seconds === null) return null
  if (seconds === 0) return 'no cooldown'
  if (seconds < 60) return `${seconds}s`
  if (seconds < 3600) return `${Math.round(seconds / 60)} minutes`
  if (seconds < 86400) return `${Math.round(seconds / 3600)} hours`
  return `${Math.round(seconds / 86400)} days`
}

/**
 * Why nothing was stopped, when nothing was stopped.
 *
 * Three different facts share one `action_taken: "none"`, and conflating them
 * is how an operator concludes the protection system is asleep. Derived from
 * the frozen snapshot, so it describes the rule **as it fired**.
 */
export function autoActionAccount(
  incident: Pick<Incident, 'action_taken'>,
  rule: RuleSnapshot | undefined,
): { acted: boolean; headline: string; because: string } {
  const ruleAction = rule?.action
  const armed = rule?.auto_action_enabled
  if (incident.action_taken !== 'none') {
    return {
      acted: true,
      headline: ACTION_LABEL[incident.action_taken] ?? incident.action_taken,
      because: 'Automatic action fires on reputation signals only, so this was a deliverability signal — not underperformance.',
    }
  }
  if (ruleAction === 'none' || ruleAction === 'raise_incident_only') {
    return {
      acted: false,
      headline: 'Nothing was stopped',
      because:
        'This rule never acts. It watches performance, and automatic action is reserved for reputation — an unsubscribe spike or a reply collapse opens an incident and leaves sending exactly where it was.',
    }
  }
  if (ruleAction !== undefined && armed === false) {
    return {
      acted: false,
      headline: 'Nothing was stopped',
      because: `This rule can act — it is set to ${ACTION_LABEL[ruleAction] ?? ruleAction} — but automatic action was disarmed when it fired.`,
    }
  }
  return {
    acted: false,
    headline: 'Nothing was stopped',
    because: 'The frozen evidence does not record which action this rule was set to.',
  }
}
