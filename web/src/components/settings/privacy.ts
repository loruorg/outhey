/**
 * The privacy API, as the Data and privacy panel uses it.
 *
 * Every shape below was copied out of the handlers in
 * `backend/crates/tp-api/src/v1/{exports,gdpr}.rs` and checked against
 * `docs/api/openapi.json`, not guessed. A field that is `Option<T>` in the Rust
 * view is `T | null` here and is rendered as an absence, never substituted with
 * a size, a digest or a date this screen made up.
 *
 * # Five routes, and the two permissions behind them
 *
 * The panel reads and writes exactly these, and nothing else:
 *
 *   POST /exports                                — `lead_export`
 *   GET  /exports                                — `lead_export`
 *   GET  /exports/{id}                           — `lead_export`
 *   POST /gdpr/subject_requests                  — `lead_export`, session only
 *   GET  /gdpr/subject_requests                  — `audit_read`
 *   GET  /gdpr/subject_requests/{id}/certificate — `audit_read`
 *   GET  /gdpr/directives                        — `suppression_read`
 *   POST /gdpr/directives                        — `suppression_write`
 *
 * The permissions differ **within** a section — lodging an erasure needs
 * `lead_export` while reading the register needs `audit_read` — so each read is
 * resolved on its own and a `403` on one is reported in that section rather
 * than blanking the screen. A panel that prints "no exports" when it means "you
 * may not see them" is the failure `settings/api.ts` already names.
 *
 * # What is deliberately not here
 *
 * **No copy of `WORKSPACE_TABLES`.** `POST /exports` takes `include[]` to narrow
 * an archive to named groups, and the group names live in one place — the
 * source that walks the tables. Restating them in TypeScript would be a second
 * copy of a list, which is the failure the shell's shortcut map already taught
 * this repository ("a copy of a list is a list that will eventually disagree
 * with it"), and the disagreement here would be an archive missing a table
 * somebody believed they had asked for. This panel asks for the whole archive
 * and says, in words, that narrowing is an API-only option whose refusal names
 * the groups this build has.
 *
 * The directive vocabularies below *are* restated, and the difference is that
 * they are statutory rather than structural: four rights out of two named
 * statutes, three regimes, six intake channels. A new one is a legislative act,
 * not a migration. The server is still the authority — every value here is sent
 * verbatim and an unknown one comes back as a `422` naming the accepted set,
 * which is what the form shows.
 */

import { ApiError, apiGet, apiSend, errorText, isAbort } from '../infra/api'

export { ApiError, errorText, isAbort }

// ── exports ─────────────────────────────────────────────────────────────────

/** How far along the walk is, while it runs. `job.result.progress`. */
export interface ExportProgress {
  stage: string
  tables_done: number
  tables_total: number
  rows_written: number
}

/**
 * `GET /exports` row. An export **is** a job, so `status` is a job status and
 * there is no second id space.
 */
export interface ExportView {
  object: string
  id: string
  workspace_id: string
  /** `queued` | `running` | `succeeded` | `failed` | `cancelled` | `expired` | `dead_lettered`. */
  status: string
  /** Present while it runs. Null before the first stage is recorded. */
  progress: ExportProgress | null
  /** The signed URL. Absolute, and the token in it is the whole authorisation. */
  download_url: string | null
  /** When that URL stops working. The file on disk outlives it. */
  expires_at: string | null
  byte_size: number | null
  /** Hex digest of the archive, so a download can be verified. */
  sha256: string | null
  created_at: string
  finished_at: string | null
}

export interface ExportListResponse {
  object: string
  data: ExportView[]
}

/** Job statuses that will not change again without a new request. */
const TERMINAL = new Set(['succeeded', 'failed', 'cancelled', 'expired', 'dead_lettered'])

/** Whether this row is still moving, and therefore still worth polling. */
export function settled(status: string): boolean {
  return TERMINAL.has(status)
}

/** This workspace's exports, newest first. */
export async function listExports(signal?: AbortSignal): Promise<ExportListResponse> {
  return apiGet('/exports?limit=25', signal)
}

/** One export, for watching a walk that is still running. */
export async function getExport(id: string, signal?: AbortSignal): Promise<ExportView> {
  return apiGet(`/exports/${encodeURIComponent(id)}`, signal)
}

/**
 * Start the full-fidelity archive.
 *
 * `include` is left empty on purpose — see the module note. `scope` and
 * `format` are sent explicitly rather than left to the server's defaults, so
 * that the day a second scope or format exists this call still asks for the one
 * the surrounding copy describes.
 */
export async function requestExport(): Promise<ExportView> {
  return apiSend('POST', '/exports', { scope: 'workspace', format: 'jsonl', include: [] })
}

// ── erasure ─────────────────────────────────────────────────────────────────

/** `GET /gdpr/subject_requests` row. Carries no address, by design. */
export interface SubjectRequestView {
  object: string
  id: string
  workspace_id: string
  /** `erasure` — the only type this build executes. */
  request_type: string
  status: string
  created_at: string
  completed_at: string | null
  certificate_available: boolean
}

export interface SubjectRequestListResponse {
  object: string
  data: SubjectRequestView[]
}

/** One line of the certificate's coverage: a table name and two counts. */
export interface Coverage {
  table: string
  rows_deleted: number
  rows_anonymized: number
}

/**
 * `GET /gdpr/subject_requests/{id}/certificate`.
 *
 * Names no address: the subject is a digest, the coverage is table names and
 * counts, and the signature is over exactly those.
 */
export interface CertificateView {
  object: string
  id: string
  subject_sha256: string
  tables_touched: Coverage[]
  rows_deleted: number
  rows_anonymized: number
  suppression_hash_retained: boolean
  completed_at: string
  signature: string
  /** False means the row was edited, or the key that signed it is not loaded. */
  signature_valid: boolean
}

export async function listSubjectRequests(
  signal?: AbortSignal,
): Promise<SubjectRequestListResponse> {
  return apiGet('/gdpr/subject_requests?limit=25', signal)
}

/**
 * Lodge an erasure.
 *
 * `type` is fixed. `access` and `rectification` are refused by this build with
 * a `422`, and offering a control that only ever earns a refusal would be worse
 * than the panel saying plainly that neither is executed here.
 */
export async function requestErasure(email: string, note: string): Promise<SubjectRequestView> {
  return apiSend('POST', '/gdpr/subject_requests', {
    email,
    type: 'erasure',
    ...(note.trim() === '' ? {} : { note: note.trim() }),
  })
}

export async function getCertificate(id: string, signal?: AbortSignal): Promise<CertificateView> {
  return apiGet(`/gdpr/subject_requests/${encodeURIComponent(id)}/certificate`, signal)
}

// ── directives ──────────────────────────────────────────────────────────────

/** `GET /gdpr/directives` row. Hash-only, like the erasure register. */
export interface DirectiveView {
  object: string
  id: string
  subject_sha256: string
  kind: string
  regime: string
  /** The article or section, verbatim, as the server states it. */
  citation: string
  /** `suppression` | `register_only`. */
  enforcement: string
  /** Whether mail to this subject is now stopped by it. */
  stops_sending: boolean
  source: string
  requested_at: string
  recorded_at: string
  actor_kind: string
  evidence_ref: string | null
  revoked_at: string | null
  revocation_reason: string | null
}

export interface DirectiveListResponse {
  object: string
  data: DirectiveView[]
}

/**
 * One standing instruction, as the form offers it.
 *
 * `enforcement` is stated on the form rather than only on the row that comes
 * back, because the difference between "this stops mail" and "this is recorded
 * and nothing consults it" is the single most misleading thing a privacy screen
 * can leave until after the click.
 */
export interface DirectiveKindOption {
  readonly value: string
  readonly label: string
  /** Verbatim, and identical to the `citation` the server returns for this kind. */
  readonly citation: string
  readonly enforcement: 'suppression' | 'register_only'
  /** What actually happens, in the register the rest of this product is written in. */
  readonly effect: string
  /** The statute this kind may be filed under, besides `other`. */
  readonly regime: 'gdpr' | 'ccpa'
}

/** The four kinds, from `DIRECTIVE_KINDS` and `DirectiveKind::citation`. */
export const DIRECTIVE_KINDS: readonly DirectiveKindOption[] = [
  {
    value: 'processing_restriction',
    label: 'Restriction of processing',
    citation: 'GDPR Art. 18',
    enforcement: 'suppression',
    effect:
      'Writes a hash-only suppression entry on the removable global-do-not-contact reason. Mail to this subject stops at enqueue and again at send.',
    regime: 'gdpr',
  },
  {
    value: 'marketing_objection',
    label: 'Objection to direct marketing',
    citation: 'GDPR Art. 21(2)',
    enforcement: 'suppression',
    effect:
      'Writes a hash-only suppression entry on the unsubscribe reason, which no operator here can remove. Art. 21(2) is absolute and the decision is the subject’s.',
    regime: 'gdpr',
  },
  {
    value: 'sale_opt_out',
    label: 'Opt out of sale or sharing',
    citation: 'CCPA/CPRA §1798.120',
    enforcement: 'register_only',
    effect:
      'Recorded against the subject’s digest and readable back. Nothing in this build consults it for you, because nothing in this build sells or shares — the disclosure happens wherever you configured one.',
    regime: 'ccpa',
  },
  {
    value: 'sensitive_pi_limit',
    label: 'Limit sensitive personal information',
    citation: 'CCPA/CPRA §1798.121',
    enforcement: 'register_only',
    effect:
      'Recorded and readable back. Same caveat: acting on it happens at the boundaries you built, not here.',
    regime: 'ccpa',
  },
]

/** `DIRECTIVE_SOURCES`. How the instruction arrived. */
export const DIRECTIVE_SOURCES: readonly { value: string; label: string }[] = [
  { value: 'web_form', label: 'Web form' },
  { value: 'email', label: 'Email' },
  { value: 'phone', label: 'Phone' },
  { value: 'api', label: 'API' },
  { value: 'operator', label: 'Operator' },
  // §1798.135(b) requires a Global Privacy Control signal be treated as a valid
  // opt-out, so it is recorded as its own intake channel rather than as "web form".
  { value: 'gpc', label: 'Global Privacy Control signal' },
]

/**
 * Which statutes this kind may be filed under.
 *
 * A mirror of `regime_permitted` in `v1/gdpr.rs`, and the reason it is mirrored
 * rather than left to the server: the server's refusal is correct and well
 * worded, but a select that offers "Art. 18 restriction, CCPA" is a form that
 * invites a person to make a false statement about which right was exercised
 * and then tells them off for it. `other` is always allowed — an operator may
 * honour any of these contractually where neither statute applies, and
 * recording that truthfully beats making it wear a law that does not apply.
 */
export function regimesFor(kind: DirectiveKindOption): readonly { value: string; label: string }[] {
  return [
    kind.regime === 'gdpr'
      ? { value: 'gdpr', label: 'GDPR' }
      : { value: 'ccpa', label: 'CCPA / CPRA' },
    { value: 'other', label: 'Neither — a promise made outside both statutes' },
  ]
}

export async function listDirectives(
  includeRevoked: boolean,
  signal?: AbortSignal,
): Promise<DirectiveListResponse> {
  return apiGet(
    `/gdpr/directives?limit=50&include_revoked=${includeRevoked ? 'true' : 'false'}`,
    signal,
  )
}

/** What the record form sends. Every field is a word the server checks. */
export interface NewDirective {
  email: string
  kind: string
  regime: string
  source: string
  evidence_ref: string
}

export async function recordDirective(input: NewDirective): Promise<DirectiveView> {
  return apiSend('POST', '/gdpr/directives', {
    email: input.email,
    kind: input.kind,
    regime: input.regime,
    source: input.source,
    ...(input.evidence_ref.trim() === '' ? {} : { evidence_ref: input.evidence_ref.trim() }),
  })
}

// ── formatting ──────────────────────────────────────────────────────────────

/**
 * Bytes, at the precision a person can act on.
 *
 * Binary units, because the number is compared against a disk. Bytes are exact
 * below a kibibyte — a 412-byte archive is a walk that found nothing, and
 * rounding it to `0 KiB` would hide exactly the case worth noticing — and one
 * decimal is kept up to three figures, so a 12.4 MiB archive is not reported as
 * "12 MiB" on a screen whose whole subject is fidelity.
 */
export function bytes(value: number): string {
  if (value < 1024) return `${value} B`
  let scaled = value / 1024
  let unit = 'KiB'
  for (const next of ['MiB', 'GiB', 'TiB']) {
    if (scaled < 1024) break
    scaled /= 1024
    unit = next
  }
  return `${scaled.toFixed(scaled < 100 ? 1 : 0)} ${unit}`
}

/** A timestamp written out in full. Exports and erasures are dated evidence. */
export function stamp(iso: string | null | undefined): string {
  if (!iso) return '—'
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return '—'
  return at.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  })
}

/** True once a signed URL has stopped working, so the row can say so. */
export function expired(iso: string | null, now: number): boolean {
  if (!iso) return false
  const at = Date.parse(iso)
  return !Number.isNaN(at) && at <= now
}
