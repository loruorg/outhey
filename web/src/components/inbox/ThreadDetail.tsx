import { WriteMessage, processing, type Outgoing as PendingReply } from './Outbox'
import { requestKey, replyText, replyRecipient } from './message'
import { failure } from '../crm/Forms'
import { apiFetch, api as request } from '../../lib/session'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { ChevronDown, ChevronRight, CornerUpLeft, X } from 'lucide-react'
import Composer, { problemDetail, type ComposerMailbox, type ReplyDraft } from './Composer'

/**
 * The thread pane.
 *
 * Three things here are the product's argument rather than decoration:
 *
 * 1. **Every message says which mailbox it went out from, on screen.** An
 *    operator running two hundred inboxes cannot hold that in their head, and a
 *    tooltip is not readable while scanning. `docs/spec/design-ux-flows.md`
 *    §2.9.2 makes the same call for the row.
 * 2. **Failure is evidence.** A send that failed can be opened down to the
 *    enhanced status code with its RFC 3463 registry meaning, the DSN's verbatim
 *    diagnostic text, and the SMTP transcript. No hosted competitor exposes any
 *    of it; hiding it behind "Delivery failed" is the thing this product exists
 *    not to do.
 * 3. **A model's label and a person's label are not the same fact.** They are
 *    rendered differently, the confidence is labelled as self-reported rather
 *    than calibrated, and an abstention says so instead of guessing.
 */

/* ------------------------------------------------------------------ shapes */

/** `GET /threads/{id}` — `ThreadView` in `tp-api/src/v1/threads.rs`. */
interface ThreadView {
  id: string
  folder: string
  status: string
  subject: string | null
  lead_id: string | null
  campaign_id: string | null
  mailbox_id: string | null
  label_id: string | null
  /** `ai`, `rule`, `human` or `deterministic`. */
  label_set_by: string | null
  label_confidence: number | null
  match_method: string | null
  match_confidence: string | null
  assignee_user_id: string | null
  message_count: number
  unread_count: number
  note_count: number
  has_attachments: boolean
  is_auto_reply: boolean
  needs_you: boolean
  snoozed_until: string | null
  first_message_at: string | null
  last_message_at: string | null
}

/** `GET /threads/{id}/messages` — `MessageView`, oldest first, capped at 200. */
interface MessageView {
  id: string
  direction: 'inbound' | 'outbound' | string
  from_email: string
  reply_to_email?: string | null
  from_name: string | null
  to_emails: string[]
  subject: string | null
  body_html: string | null
  body_text: string | null
  snippet: string | null
  has_attachments: boolean
  is_auto_reply: boolean
  occurred_at: string
  read_at: string | null
  raw_available: boolean
  scheduled_send_id?: string | null
}

/** `GET /threads/{id}/notes` — `NoteView`. */
interface NoteView {
  id: string
  author_user_id: string | null
  body: string
  created_at: string
  edited_at: string | null
}

/** `GET /analytics/messages/{scheduled_send_id}` — `MessageTimeline`. */
interface AttemptRow {
  id: string
  attempt_no: number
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

interface BounceRow {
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

interface TimelineEvent {
  id: string
  occurred_at: string
  kind: string
  classified_as: string | null
  bot_reason: string | null
}

interface MessageTimeline {
  status: string
  scheduled_for: string
  attempts: AttemptRow[]
  events: TimelineEvent[]
  bounces: BounceRow[]
}

/** `GET /analytics/attempts/{attempt_id}/transcript` — `TranscriptRow`. */
interface TranscriptRow {
  started_at: string
  finished_at: string | null
  remote_host: string | null
  esmtp_capabilities: string[]
  exchanges: unknown
  final_code: number | null
  final_enhanced: string | null
  final_lines: string[]
  capture_class: string
  truncated: boolean
  truncation_reason: string | null
  retain_until: string | null
}

interface Exchange {
  at_ms: number
  command: string
  stage: string
  code: number | null
  enhanced: string | null
  lines: string[]
  reason: string | null
}

/* ----------------------------------------------------------------- helpers */

const api = (path: string) => `/api/v1${path}`

const FETCH: RequestInit = {
  headers: { accept: 'application/json' },
  credentials: 'same-origin',
}

/**
 * RFC 3463 enhanced status codes, registered in RFC 5248 and RFC 7372.
 *
 * Ported verbatim from `tp-domain::smtp::status::EnhancedStatus::meaning`, which
 * is the same table the bounce classifier decides on. Two surfaces disagreeing
 * about what `5.7.1` means would be worse than neither showing it.
 */
const ENHANCED: Readonly<Record<string, string>> = {
  '5.1.1': 'bad destination mailbox address',
  '5.1.2': 'bad destination system address (domain does not exist)',
  '5.1.3': 'bad destination mailbox address syntax',
  '5.1.6': 'destination mailbox has moved, no forwarding address',
  '5.1.10': 'recipient address has null MX (RFC 7505)',
  '5.2.1': 'mailbox disabled, not accepting messages',
  '5.2.2': 'mailbox full',
  '5.2.3': 'message length exceeds administrative limit',
  '5.3.4': 'message too big for system',
  '5.4.4': 'unable to route',
  '5.5.0': 'other or undefined protocol status',
  '5.5.1': 'invalid command',
  '5.5.2': 'syntax error',
  '5.5.3': 'too many recipients',
  '5.5.4': 'invalid command arguments',
  '5.7.1': 'delivery not authorized, message refused',
  '5.7.13': 'user account disabled',
  '5.7.20': 'no passing DKIM signature found (RFC 7372)',
  '5.7.21': 'no acceptable DKIM signature found (RFC 7372)',
  '5.7.22': 'no valid author-matched DKIM signature found (RFC 7372)',
  '5.7.23': 'SPF validation failed (RFC 7372)',
  '5.7.24': 'SPF validation error (RFC 7372)',
  '5.7.25': 'reverse DNS validation failed (RFC 7372)',
  '5.7.26': 'multiple authentication checks failed (RFC 7372)',
  '5.7.27': 'sender address has null MX (RFC 7372)',
  '5.7.28': 'unusual rate of unsolicited mail from this source',
  '5.7.29': 'message not sent over a TLS connection',
  '5.7.233': 'tenant exceeded its daily external recipient limit',
  '4.2.1': 'mailbox disabled, not accepting messages (temporary)',
  '4.2.2': 'mailbox full',
  '4.3.1': 'mail system full',
  '4.3.2': 'system not accepting network messages',
  '4.4.1': 'no answer from host',
  '4.4.2': 'bad connection',
  '4.4.7': 'message expired in queue',
  '4.5.3': 'too many recipients',
  '4.7.0': 'policy — temporarily refused',
  '4.7.1': 'delivery not authorized, temporarily refused',
  '4.7.26': 'unauthenticated per DMARC policy, DNS temporary failure',
  '4.7.28': 'rate limited: unusual volume or unsolicited mail',
}

/**
 * The registry meaning, or the class digit. Falling back to the class is the
 * right answer for a code nobody has registered — it still tells the operator
 * whether to retry.
 */
function enhancedMeaning(code: string): string {
  const known = ENHANCED[code]
  if (known !== undefined) return known
  switch (code.charAt(0)) {
    case '2':
      return 'success — class 2, detail not in the registry'
    case '4':
      return 'transient failure, may clear on retry — class 4, detail not in the registry'
    case '5':
      return 'permanent failure, do not retry this address — class 5, detail not in the registry'
    default:
      return 'not a well-formed RFC 3463 code'
  }
}

/** `2026-08-07 14:03` in the reader's own zone. Record-shaped, sortable by eye. */
function stamp(iso: string | null): string {
  if (iso === null) return '—'
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return '—'
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())} ${pad(at.getHours())}:${pad(at.getMinutes())}`
}

/**
 * Confidence bands, half-open, from design-ux-flows §2.9.7. They are bands over
 * a **self-reported** number, which is why the UI says so wherever it prints one.
 */
function bandOf(confidence: number | null): { id: 'high' | 'medium' | 'low'; label: string } {
  if (confidence === null) return { id: 'low', label: 'no confidence reported' }
  if (confidence >= 0.85) return { id: 'high', label: 'high band (≥ 0.85)' }
  if (confidence >= 0.7) return { id: 'medium', label: 'medium band (0.70–0.85)' }
  return { id: 'low', label: 'low band (< 0.70)' }
}

function parseExchanges(value: unknown): Exchange[] {
  if (!Array.isArray(value)) return []
  const out: Exchange[] = []
  for (const raw of value) {
    if (raw === null || typeof raw !== 'object') continue
    const row = raw as Record<string, unknown>
    const lines = Array.isArray(row['lines'])
      ? row['lines'].filter((line): line is string => typeof line === 'string')
      : []
    out.push({
      at_ms: typeof row['at_ms'] === 'number' ? row['at_ms'] : 0,
      command: typeof row['command'] === 'string' ? row['command'] : '',
      stage: typeof row['stage'] === 'string' ? row['stage'] : '',
      code: typeof row['code'] === 'number' ? row['code'] : null,
      enhanced: typeof row['enhanced'] === 'string' ? row['enhanced'] : null,
      lines,
      reason: typeof row['reason'] === 'string' ? row['reason'] : null,
    })
  }
  return out
}

/**
 * Which identity this message belongs to.
 *
 * Outbound: the envelope sender **is** the sending mailbox. Inbound: the
 * recipient is the mailbox that received it. Both are facts already on the
 * message, so neither is guessed.
 */
function mailboxOf(message: MessageView): { verb: string; address: string | null } {
  if (message.direction === 'outbound') {
    return { verb: 'Sent from', address: message.from_email }
  }
  const first = message.to_emails[0]
  return { verb: 'Received at', address: first ?? null }
}

/* ------------------------------------------------------- label list probe */

interface LabelOption {
  id: string
  name: string
  system_key: string | null
}

/**
 * Tier 2 labels are facts about the world, not readings of a message, so the
 * classifier may never set them (design-ux-flows §2.9.7). Only an operator can.
 */
const TIER_TWO: ReadonlySet<string> = new Set(['meeting_booked', 'meeting_completed', 'won', 'lost'])

/**
 * `POST /threads/{id}/classify` addresses a label by id, so a correction needs
 * the workspace's label list. This build exposes no route that returns one
 * (`v1/labels.rs` is still a stub), so the correction panel probes once per page
 * load and states the truth when the probe fails rather than offering a picker
 * that cannot be honoured.
 */
let labelProbe: Promise<LabelOption[] | string> | null = null

function loadLabels(): Promise<LabelOption[] | string> {
  labelProbe ??= (async (): Promise<LabelOption[] | string> => {
    try {
      // `/lead_labels`, not `/labels` — design-api.md §4.13 and the canonical
      // name in SPEC.md §3. The short form 404s, so the label picker failed
      // closed and showed "this instance returned no label list", which reads
      // like a configuration answer rather than a broken request.
      const res = await apiFetch(api('/lead_labels'), FETCH)
      if (!res.ok) {
        return await problemDetail(res, 'This instance returned no label list')
      }
      const payload = (await res.json()) as unknown
      const rows =
        payload !== null && typeof payload === 'object'
          ? (payload as Record<string, unknown>)['data']
          : null
      if (!Array.isArray(rows)) return 'The label list came back in a shape this screen cannot read.'
      const out: LabelOption[] = []
      for (const raw of rows) {
        if (raw === null || typeof raw !== 'object') continue
        const row = raw as Record<string, unknown>
        if (typeof row['id'] !== 'string' || typeof row['name'] !== 'string') continue
        out.push({
          id: row['id'],
          name: row['name'],
          system_key: typeof row['system_key'] === 'string' ? row['system_key'] : null,
        })
      }
      return out
    } catch (cause) {
      return cause instanceof Error ? cause.message : 'The label list could not be read.'
    }
  })()
  return labelProbe
}

/* ------------------------------------------------------- delivery evidence */

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="record text-body-quiet">{label}</dt>
      <dd className="record break-words text-body">{children}</dd>
    </>
  )
}

/** The verbatim SMTP conversation for one attempt, fetched on demand. */
function Transcript({ attemptId }: { attemptId: string }) {
  const [state, setState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [row, setRow] = useState<TranscriptRow | null>(null)
  const [error, setError] = useState('')

  const open = useCallback(async () => {
    if (state === 'loading') return
    setState('loading')
    try {
      const res = await apiFetch(
        api(`/analytics/attempts/${encodeURIComponent(attemptId)}/transcript`),
        FETCH,
      )
      if (!res.ok) {
        // A 410 is a different fact from "there never was one", and the API's
        // own detail says which. It must not render as an empty panel.
        throw new Error(await problemDetail(res, 'The transcript could not be read'))
      }
      const payload = (await res.json()) as { data?: TranscriptRow }
      setRow(payload.data ?? null)
      setState('ready')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The transcript could not be read.')
      setState('error')
    }
  }, [attemptId, state])

  if (state === 'idle') {
    return (
      <button
        type="button"
        onClick={() => void open()}
        className="record text-body-quiet underline decoration-stock-rule underline-offset-4 transition-colors duration-150 hover:text-body"
      >
        Open the SMTP transcript
      </button>
    )
  }
  if (state === 'loading') return <p className="record text-body-quiet">Reading the transcript…</p>
  if (state === 'error') return <p className="record text-revision">{error}</p>
  if (row === null) return <p className="record text-body-quiet">No transcript was returned.</p>

  const exchanges = parseExchanges(row.exchanges)
  return (
    <div className="mt-2">
      <dl className="grid grid-cols-[9rem_1fr] gap-x-4">
        <Field label="Remote host">{row.remote_host ?? 'not recorded'}</Field>
        <Field label="Opened">{stamp(row.started_at)}</Field>
        <Field label="Closed">{stamp(row.finished_at)}</Field>
        <Field label="Capture">
          {row.capture_class}
          {row.truncated ? ` · truncated: ${row.truncation_reason ?? 'reason not recorded'}` : ''}
        </Field>
        <Field label="Retained until">
          {row.retain_until === null ? 'kept indefinitely' : stamp(row.retain_until)}
        </Field>
        {row.esmtp_capabilities.length > 0 && (
          <Field label="ESMTP">{row.esmtp_capabilities.join(' ')}</Field>
        )}
      </dl>

      <div className="mt-3 overflow-x-auto border-t border-stock-rule pt-3">
        {exchanges.length === 0 ? (
          <p className="record text-body-quiet">
            The transcript carries no exchange lines — the connection failed before a command was sent.
          </p>
        ) : (
          <ol className="record">
            {exchanges.map((exchange, index) => (
              <li key={`${exchange.stage}-${index}`} className="whitespace-pre">
                <span className="text-body-quiet">{String(exchange.at_ms).padStart(6, ' ')}ms </span>
                <span className="text-body">{exchange.command}</span>
                {exchange.lines.map((line, lineIndex) => (
                  <span key={lineIndex} className="block text-body-quiet">
                    {'        '}
                    {line}
                  </span>
                ))}
                {exchange.reason !== null && (
                  <span className="block text-revision">
                    {'        → '}
                    {exchange.reason}
                  </span>
                )}
              </li>
            ))}
          </ol>
        )}
      </div>

      {row.final_lines.length > 0 && (
        <p className="record mt-3 whitespace-pre-wrap text-body">
          Final: {row.final_code ?? ''} {row.final_enhanced ?? ''}
          {'\n'}
          {row.final_lines.join('\n')}
        </p>
      )}
      {/* AUTH arguments were redacted when the transcript was written, not here.
          Direct SQL access to your own instance is a feature of this product, so
          a redaction that only existed in the renderer would be theatre. */}
      <p className="measure record mt-2 text-body-quiet">
        AUTH arguments were redacted at capture, in the stored row — not by this screen.
      </p>
    </div>
  )
}

/** Everything the send engine recorded about one outbound message. */
function DeliveryEvidence({ message }: { message: MessageView }) {
  const [open, setOpen] = useState(false)
  const [state, setState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [timeline, setTimeline] = useState<MessageTimeline | null>(null)
  const [error, setError] = useState('')
  const sendId = message.scheduled_send_id ?? null

  const load = useCallback(async () => {
    if (sendId === null) return
    setState('loading')
    try {
      const res = await apiFetch(api(`/analytics/messages/${encodeURIComponent(sendId)}`), FETCH)
      if (!res.ok) throw new Error(await problemDetail(res, 'The delivery record could not be read'))
      const payload = (await res.json()) as { data?: MessageTimeline }
      setTimeline(payload.data ?? null)
      setState('ready')
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'The delivery record could not be read.')
      setState('error')
    }
  }, [sendId])

  const toggle = useCallback(() => {
    setOpen((was) => {
      if (!was && state === 'idle' && sendId !== null) void load()
      return !was
    })
  }, [load, sendId, state])

  const opened = useMemo(
    () => timeline?.events.some((event) => event.kind.includes('open')) ?? false,
    [timeline],
  )

  return (
    <div className="mt-2">
      <button
        type="button"
        onClick={toggle}
        aria-expanded={open}
        className="record flex items-center gap-1 text-body-quiet transition-colors duration-150 hover:text-body"
      >
        {open ? (
          <ChevronDown aria-hidden="true" className="size-3.5" />
        ) : (
          <ChevronRight aria-hidden="true" className="size-3.5" />
        )}
        Delivery evidence
      </button>

      {open && (
        <div className="mt-2 border-l-2 border-stock-rule pl-4">
          {sendId === null && (
            <p className="measure record text-body-quiet">This message has no linked delivery record.</p>
          )}

          {state === 'loading' && <p className="record text-body-quiet">Reading the send record…</p>}
          {state === 'error' && <p className="record text-revision">{error}</p>}

          {state === 'ready' && timeline !== null && (
            <>
              <dl className="grid grid-cols-[9rem_1fr] gap-x-4">
                <Field label="Send status">{timeline.status}</Field>
                <Field label="Planned for">{stamp(timeline.scheduled_for)}</Field>
              </dl>

              {timeline.attempts.length === 0 ? (
                <p className="record mt-3 text-body-quiet">No transmission has been attempted yet.</p>
              ) : (
                timeline.attempts.map((attempt) => (
                  <div key={attempt.id} className="mt-4 border-t border-stock-rule pt-3">
                    <p className="record text-body">
                      Attempt {attempt.attempt_no} · {attempt.transport} ·{' '}
                      <span className={attempt.outcome === 'accepted' ? 'text-verified' : 'text-revision'}>
                        {attempt.outcome ?? 'in flight'}
                      </span>
                    </p>
                    <dl className="mt-1 grid grid-cols-[9rem_1fr] gap-x-4">
                      <Field label="Started">{stamp(attempt.started_at)}</Field>
                      <Field label="Finished">{stamp(attempt.finished_at)}</Field>
                      <Field label="DKIM signed">{attempt.dkim_signed ? 'yes' : 'no'}</Field>
                      {attempt.failure_stage !== null && (
                        <Field label="Failed at">{attempt.failure_stage}</Field>
                      )}
                      {attempt.smtp_code !== null && <Field label="SMTP code">{attempt.smtp_code}</Field>}
                      {attempt.smtp_enhanced !== null && (
                        <Field label="Enhanced code">
                          {attempt.smtp_enhanced} — {enhancedMeaning(attempt.smtp_enhanced)}
                        </Field>
                      )}
                      {attempt.smtp_response !== null && (
                        <Field label="Server said">
                          <span className="whitespace-pre-wrap">{attempt.smtp_response}</span>
                        </Field>
                      )}
                      <Field label="Delivered">
                        {attempt.definitely_not_delivered
                          ? 'no — the receiver refused before the message body was accepted'
                          : attempt.outcome === 'accepted'
                            ? 'accepted by the receiving server; what it did next is not observable'
                            : 'not known'}
                      </Field>
                    </dl>
                    {attempt.transcript_id !== null && (
                      <div className="mt-2">
                        <Transcript attemptId={attempt.id} />
                      </div>
                    )}
                  </div>
                ))
              )}

              {timeline.bounces.map((bounce) => (
                <div key={bounce.id} className="mt-4 border-t border-revision pt-3">
                  <p className="record text-revision">
                    Bounce · {bounce.class}
                    {bounce.unconfirmed ? ' (unconfirmed — the classifier fell through to 5xx)' : ''}
                  </p>
                  <dl className="mt-1 grid grid-cols-[9rem_1fr] gap-x-4">
                    <Field label="When">{stamp(bounce.occurred_at)}</Field>
                    {bounce.dsn_action !== null && <Field label="DSN action">{bounce.dsn_action}</Field>}
                    {bounce.smtp_code !== null && <Field label="SMTP code">{bounce.smtp_code}</Field>}
                    {bounce.enhanced_code !== null && (
                      <Field label="Enhanced code">
                        {bounce.enhanced_code} — {enhancedMeaning(bounce.enhanced_code)}
                      </Field>
                    )}
                    {bounce.diagnostic_text !== null && (
                      <Field label="Diagnostic">
                        <span className="whitespace-pre-wrap">{bounce.diagnostic_text}</span>
                      </Field>
                    )}
                    {bounce.remote_mta !== null && <Field label="Reported by">{bounce.remote_mta}</Field>}
                    <Field label="Classified by">{bounce.classified_by}</Field>
                    <Field label="Correlated">
                      {bounce.correlation_method} · {bounce.correlation_confidence} confidence
                    </Field>
                    <Field label="Blocks">{bounce.block_scope ?? 'not recorded'}</Field>
                    <Field label="Lead suppressed">{bounce.suppressed ? 'yes' : 'no'}</Field>
                  </dl>
                </div>
              ))}

              {timeline.events.length > 0 && (
                <div className="mt-4 border-t border-stock-rule pt-3">
                  <ol className="record">
                    {timeline.events.map((event) => (
                      <li key={event.id} className="text-body-quiet">
                        {stamp(event.occurred_at)} · <span className="text-body">{event.kind}</span>
                        {event.classified_as !== null ? ` · ${event.classified_as}` : ''}
                        {event.bot_reason !== null ? ` · ${event.bot_reason}` : ''}
                      </li>
                    ))}
                  </ol>
                  {/* PRODUCT.md is binding here: any surface showing an open must
                      say why an open is not a fact. */}
                  {opened && (
                    <p className="measure record mt-2 text-body-quiet">
                      Opens are unreliable. Apple Mail Privacy Protection pre-fetches images for every
                      recipient who enables it, and Gmail proxies them, so an open may be a machine and a
                      real read may leave no trace. Each row above carries what the classifier decided and
                      why. Do not report these as a rate.
                    </p>
                  )}
                </div>
              )}
            </>
          )}
        </div>
      )}
    </div>
  )
}

/* --------------------------------------------------------- classification */

function Classification({ thread, onCorrected }: { thread: ThreadView; onCorrected: () => void }) {
  const [why, setWhy] = useState(false)
  const [correcting, setCorrecting] = useState(false)
  const [labels, setLabels] = useState<LabelOption[] | null>(null)
  const [labelProblem, setLabelProblem] = useState<string | null>(null)
  const [chosen, setChosen] = useState('')
  const [phrase, setPhrase] = useState('')
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)

  const abstained = thread.label_id === null
  const byOperator = thread.label_set_by === 'human'
  const band = bandOf(thread.label_confidence)

  useEffect(() => {
    if (!correcting || labels !== null || labelProblem !== null) return
    let live = true
    void loadLabels().then((result) => {
      if (!live) return
      if (typeof result === 'string') setLabelProblem(result)
      else setLabels(result)
    })
    return () => {
      live = false
    }
  }, [correcting, labels, labelProblem])

  const submit = useCallback(async () => {
    if (chosen.length === 0) return
    setSaving(true)
    setSaveError(null)
    try {
      const res = await apiFetch(api(`/threads/${encodeURIComponent(thread.id)}/classify`), {
        ...FETCH,
        method: 'POST',
        headers: { ...FETCH.headers, 'content-type': 'application/json' },
        body: JSON.stringify({
          label_id: chosen,
          trigger_phrase: phrase.trim().length > 0 ? phrase.trim() : null,
        }),
      })
      if (!res.ok) throw new Error(await problemDetail(res, 'The correction was not saved'))
      setCorrecting(false)
      setPhrase('')
      onCorrected()
    } catch (cause) {
      setSaveError(cause instanceof Error ? cause.message : 'The correction was not saved.')
    } finally {
      setSaving(false)
    }
  }, [chosen, onCorrected, phrase, thread.id])

  const tierOne = (labels ?? []).filter(
    (label) => label.system_key === null || !TIER_TWO.has(label.system_key),
  )
  const tierTwo = (labels ?? []).filter(
    (label) => label.system_key !== null && TIER_TWO.has(label.system_key),
  )

  return (
    <section aria-label="Classification" className="border-b border-stock-rule px-6 py-3">
      <div className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
        {abstained ? (
          <span className="record text-body">Needs review</span>
        ) : byOperator ? (
          <>
            <span className="keyword">Yours</span>
            <span className="record text-body">
              Set by an operator. This outranks the classifier and is not reverted.
            </span>
          </>
        ) : (
          <>
            <span className="keyword">Classified</span>
            <span className="record text-body-quiet">
              {thread.label_set_by ?? 'source not recorded'} ·{' '}
              {thread.label_confidence === null
                ? 'no confidence reported'
                : `${(thread.label_confidence * 100).toFixed(0)}% self-reported · ${band.label}`}
            </span>
          </>
        )}

        <button
          type="button"
          onClick={() => setWhy((was) => !was)}
          aria-expanded={why}
          className="record text-body-quiet underline decoration-stock-rule underline-offset-4 transition-colors duration-150 hover:text-body"
        >
          Why this?
        </button>
        <button
          type="button"
          onClick={() => setCorrecting((was) => !was)}
          aria-expanded={correcting}
          className="record text-body-quiet underline decoration-stock-rule underline-offset-4 transition-colors duration-150 hover:text-body"
        >
          {byOperator ? 'Change the label' : 'Correct this'}
        </button>
      </div>

      {why && (
        <dl className="mt-3 grid max-w-3xl grid-cols-[10rem_1fr] gap-x-4 border-l-2 border-stock-rule pl-4">
          <Field label="Label set by">{thread.label_set_by ?? 'No label'}</Field>
          <Field label="Confidence">
            {thread.label_confidence === null
              ? 'No confidence score'
              : `${thread.label_confidence.toFixed(2)} · ${band.label}`}
          </Field>
          <Field label="Thread matched by">{thread.match_method ?? 'not recorded'}</Field>
          <Field label="Match confidence">{thread.match_confidence ?? 'not recorded'}</Field>
          <Field label="Auto-responder">{thread.is_auto_reply ? 'yes' : 'no'}</Field>
        </dl>
      )}

      {why && (
        <p className="measure record mt-2 ml-4 text-body-quiet">
          The model estimates this score before you correct the label.
        </p>
      )}

      {correcting && (
        <div className="mt-3 border-l-2 border-conformance pl-4">
          {labels === null && labelProblem === null && (
            <p className="record text-body-quiet">Reading the workspace&rsquo;s labels…</p>
          )}

          {labelProblem !== null && (
            <p className="measure record text-revision">
              {labelProblem} Reload the conversation to try again.
            </p>
          )}

          {labels !== null && labels.length === 0 && (
            <p className="measure record text-body-quiet">No labels are available in this workspace.</p>
          )}

          {labels !== null && labels.length > 0 && (
            <>
              <fieldset className="border-0 p-0">
                <legend className="record text-body">This conversation is</legend>
                <div className="mt-1 flex flex-wrap gap-x-5 gap-y-1">
                  {tierOne.map((label) => (
                    <label key={label.id} className="record flex items-center gap-2 text-body">
                      <input
                        type="radio"
                        name="correction"
                        value={label.id}
                        checked={chosen === label.id}
                        onChange={() => setChosen(label.id)}
                        className="accent-[var(--color-conformance)]"
                      />
                      {label.name}
                    </label>
                  ))}
                </div>
              </fieldset>

              {tierTwo.length > 0 && (
                <fieldset className="mt-3 border-0 p-0">
                  <legend className="record text-body-quiet">
                    Facts about the world — only you can assert these
                  </legend>
                  <div className="mt-1 flex flex-wrap gap-x-5 gap-y-1">
                    {tierTwo.map((label) => (
                      <label key={label.id} className="record flex items-center gap-2 text-body">
                        <input
                          type="radio"
                          name="correction"
                          value={label.id}
                          checked={chosen === label.id}
                          onChange={() => setChosen(label.id)}
                          className="accent-[var(--color-conformance)]"
                        />
                        {label.name}
                      </label>
                    ))}
                  </div>
                </fieldset>
              )}

              <label className="record mt-3 block text-body-quiet">
                The phrase that made it obvious (optional)
                <input
                  type="text"
                  value={phrase}
                  onChange={(event) => setPhrase(event.target.value)}
                  className="record mt-1 block w-full max-w-md border border-stock-rule bg-stock px-2 py-1 text-body"
                />
              </label>
              <p className="measure record text-body-quiet">
                Corrections sharing a phrase propose a rule later, with the corrections as its proof.
              </p>

              <button
                type="button"
                onClick={() => void submit()}
                disabled={chosen.length === 0 || saving}
                className="record mt-3 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-60"
              >
                {saving ? 'Saving…' : 'Save correction'}
              </button>
              {saveError !== null && <p className="record mt-2 text-revision">{saveError}</p>}
            </>
          )}
        </div>
      )}
    </section>
  )
}

/* --------------------------------------------------------------- the pane */

interface ThreadDetailProps {
  revision?: number
  threadId: string
  /** Shown before the fetch resolves, so the pane is never blank on open. */
  fallbackSubject?: string
  fallbackLead?: string
  onClose: () => void
  /** Fired once the thread has been marked read, so the list row can catch up. */
  onRead?: (threadId: string) => void
}

export default function ThreadDetail({
  revision = 0,
  threadId,
  fallbackSubject,
  fallbackLead,
  onClose,
  onRead,
}: ThreadDetailProps) {
  const [thread, setThread] = useState<ThreadView | null>(null)
  const [messages, setMessages] = useState<MessageView[]>([])
  const [notes, setNotes] = useState<NoteView[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')

  const [mailbox, setMailbox] = useState<ComposerMailbox | null>(null)
  const [mailboxProblem, setMailboxProblem] = useState<string | null>(null)

  const [composerOpen, setComposerOpen] = useState(false)
  const [sending, setSending] = useState(false)
  const [sendError, setSendError] = useState<string | null>(null)
  const [forward, setForward] = useState('')
  const [pending, setPending] = useState<PendingReply[]>([])

  const [suggestion, setSuggestion] = useState('')
  const [actionError, setActionError] = useState('')
  const [refresh, setRefresh] = useState(0)
  const attempt = useRef<{ key: string; body: string } | null>(null)
  const active = useRef(false)
  const paneRef = useRef<HTMLElement | null>(null)
  const readMarked = useRef<string | null>(null)

  const loadMessages = useCallback(async (id: string): Promise<MessageView[]> => {
    const res = await apiFetch(api(`/threads/${encodeURIComponent(id)}/messages`), FETCH)
    if (!res.ok) throw new Error(await problemDetail(res, 'The conversation could not be read'))
    const payload = (await res.json()) as { data?: MessageView[] }
    return payload.data ?? []
  }, [])

  const generation = useRef(0)
  const lastRevision = useRef(revision)
  const load = useCallback(
    async (id: string, background = false) => {
      const version = ++generation.current
      if (!background) setState('loading')
      setError('')
      try {
        const threadRes = await apiFetch(api(`/threads/${encodeURIComponent(id)}`), FETCH)
        if (!threadRes.ok) {
          throw new Error(await problemDetail(threadRes, 'The conversation could not be opened'))
        }
        const threadView = (await threadRes.json()) as ThreadView

        const [messageRows, noteRows] = await Promise.all([
          loadMessages(id),
          (async () => {
            const res = await apiFetch(api(`/threads/${encodeURIComponent(id)}/notes`), FETCH)
            if (!res.ok) return []
            const payload = (await res.json()) as { data?: NoteView[] }
            return payload.data ?? []
          })(),
        ])

        if (version !== generation.current) return
        setThread(threadView)
        setMessages(messageRows)
        setNotes(noteRows)
        setState('ready')
      } catch (cause) {
        if (version !== generation.current) return
        if (background) {
          setActionError(failure(cause))
          return
        }
        setError(cause instanceof Error ? cause.message : 'The conversation could not be opened.')
        setState('error')
      }
    },
    [loadMessages],
  )

  useEffect(() => {
    setThread(null)
    setMessages([])
    setNotes([])
    setPending([])
    setComposerOpen(false)
    setSendError(null)
    setMailbox(null)
    setMailboxProblem(null)
    void load(threadId)
  }, [threadId, load])

  useEffect(() => {
    if (lastRevision.current === revision || state !== 'ready' || sending) return
    lastRevision.current = revision
    readMarked.current = null
    void load(threadId, true)
    setRefresh((value) => value + 1)
  }, [load, threadId, revision, state, sending])

  // The originating mailbox, read back by id. The composer shows the address it
  // resolved rather than the one the row happened to print.
  useEffect(() => {
    if (thread === null) return undefined
    if (thread.mailbox_id === null) {
      setMailboxProblem(
        'This conversation has no originating mailbox, so there is no address to reply from.',
      )
      return undefined
    }
    let live = true
    void (async () => {
      try {
        const res = await apiFetch(api(`/mailboxes/${encodeURIComponent(thread.mailbox_id ?? '')}`), FETCH)
        if (!res.ok) throw new Error(await problemDetail(res, 'The mailbox could not be read'))
        const view = (await res.json()) as {
          id: string
          email: string
          status: string
          sending_blockers?: string[]
        }
        if (!live) return
        setMailbox({
          id: view.id,
          address: view.email,
          status: view.status,
          blockers: view.sending_blockers ?? [],
        })
        setMailboxProblem(null)
      } catch (cause) {
        if (!live) return
        setMailboxProblem(
          cause instanceof Error ? cause.message : 'The originating mailbox could not be read.',
        )
      }
    })()
    return () => {
      live = false
    }
  }, [thread])

  useEffect(() => {
    if (thread === null || thread.unread_count === 0 || readMarked.current === thread.id) return
    readMarked.current = thread.id
    void request('threads/' + thread.id + '/read', { method: 'POST' })
      .then(() => onRead?.(thread.id))
      .catch((e) => setActionError(failure(e)))
  }, [thread, onRead])

  async function handle() {
    try {
      await request('threads/' + threadId + '/handle', { method: 'POST' })
      onClose()
    } catch (e) {
      setActionError(failure(e))
    }
  }

  const counterparty = replyRecipient(messages, fallbackLead)

  useEffect(() => {
    const controller = new AbortController()
    void request<{ data: PendingReply[] }>(
      'scheduled_messages?status=outbox&thread_id=' + encodeURIComponent(threadId),
      { signal: controller.signal },
    )
      .then((page) => {
        if (!controller.signal.aborted) setPending(page.data)
      })
      .catch((e) => {
        if (!controller.signal.aborted) setActionError(failure(e))
      })
    return () => controller.abort()
  }, [threadId, refresh])

  useEffect(() => {
    const activeRows = pending.filter(processing)
    if (!activeRows.length) return
    const until = Math.min(...activeRows.map((row) => Date.parse(row.send_at))) - Date.now() + 4000
    const timer = window.setTimeout(
      () => {
        setRefresh((n) => n + 1)
        void loadMessages(threadId)
          .then(setMessages)
          .catch((e) => setActionError(failure(e)))
      },
      Math.min(2147483647, Math.max(15000, until)),
    )
    return () => window.clearTimeout(timer)
  }, [threadId, pending, loadMessages])

  async function cancel(id: string) {
    setActionError('')
    try {
      await request('scheduled_messages/' + id, { method: 'DELETE' })
      setPending((rows) => rows.filter((row) => row.id !== id))
    } catch (e) {
      setActionError(failure(e))
      setRefresh((n) => n + 1)
    }
  }

  async function send(draft: ReplyDraft) {
    if (!thread || !mailbox || !counterparty || active.current) return
    const body = JSON.stringify({
      to: [counterparty],
      mailbox_id: mailbox.id,
      ...replyText(draft.body),
      send_at: draft.sendAt,
    })
    if (attempt.current?.body !== body) {
      attempt.current = { key: requestKey(), body }
    }
    active.current = true
    setSending(true)
    setSendError(null)
    setActionError('')
    try {
      const accepted = await request<PendingReply>('threads/' + threadId + '/reply', {
        method: 'POST',
        headers: { 'idempotency-key': attempt.current.key },
        body,
      })
      attempt.current = null
      setPending((rows) => [accepted, ...rows.filter((row) => row.id !== accepted.id)])
      setRefresh((n) => n + 1)
      setComposerOpen(false)
      setSuggestion('')
    } catch (e) {
      setSendError(failure(e))
    } finally {
      active.current = false
      setSending(false)
    }
  }

  const addNote = useCallback(
    async (body: string): Promise<string | null> => {
      if (thread === null) return 'No conversation is open.'
      try {
        const res = await apiFetch(api(`/threads/${encodeURIComponent(thread.id)}/notes`), {
          ...FETCH,
          method: 'POST',
          headers: { ...FETCH.headers, 'content-type': 'application/json' },
          body: JSON.stringify({ body, mentions: [] }),
        })
        if (!res.ok) return await problemDetail(res, 'The note was not saved')
        const view = (await res.json()) as NoteView
        setNotes((prev) => [...prev, view])
        return null
      } catch (cause) {
        return cause instanceof Error ? cause.message : 'The note was not saved.'
      }
    },
    [thread],
  )

  // `r` opens the composer. Inert while typing, like every other binding on this
  // surface; once the composer is open it owns its own subtree's keys.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))
      ) {
        return
      }
      if (event.key === 'r') {
        event.preventDefault()
        setComposerOpen(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const subject = thread?.subject ?? fallbackSubject ?? '(no subject)'
  const capped = messages.length >= 200

  return (
    <section ref={paneRef} aria-label="Conversation" className="flex min-h-0 flex-1 flex-col bg-stock">
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-stock-rule px-4 py-3">
        <div className="min-w-0">
          <h2 className="truncate font-display text-lg font-semibold text-body">{subject}</h2>
          <p className="record truncate text-body-quiet">
            {counterparty}
            {thread !== null && (
              <>
                {' · '}
                {thread.folder}
                {' · '}
                {thread.status}
                {thread.needs_you ? ' · needs you' : ''}
                {thread.snoozed_until !== null ? ` · snoozed to ${stamp(thread.snoozed_until)}` : ''}
              </>
            )}
          </p>
          {/* Which identity this conversation belongs to, in the header, because
              at two hundred mailboxes it is the first thing you need. */}
          <p className="record truncate text-body-quiet">
            {mailbox !== null
              ? `Mailbox ${mailbox.address}`
              : (mailboxProblem ?? 'Resolving the originating mailbox…')}
          </p>
        </div>

        <div className="flex shrink-0 items-center gap-4">
          <button
            type="button"
            onClick={() => setComposerOpen(true)}
            className="record flex items-center gap-1 text-body-quiet transition-colors duration-150 hover:text-body"
          >
            <CornerUpLeft aria-hidden="true" className="size-3.5" />
            Reply <kbd className="text-[0.625rem]">r</kbd>
          </button>
          <button
            type="button"
            disabled={sending || composerOpen}
            onClick={() => void handle()}
            className="record text-body-quiet transition-colors duration-150 hover:text-body"
          >
            Mark handled
          </button>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close the conversation"
            className="record flex items-center gap-1 text-body-quiet transition-colors duration-150 hover:text-body"
          >
            <X aria-hidden="true" className="size-3.5" />
            <kbd className="text-[0.625rem]">Esc</kbd>
          </button>
        </div>
      </header>

      {state === 'loading' && (
        <p className="record px-6 py-10 text-body-quiet">Reading the conversation…</p>
      )}

      {state === 'error' && (
        <div className="px-6 py-10">
          <p className="record text-revision">The conversation did not open.</p>
          <p className="measure record mt-2 text-body-quiet">{error}</p>
          <button
            type="button"
            onClick={() => void load(threadId)}
            className="record mt-4 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
          >
            Try again
          </button>
        </div>
      )}

      {state === 'ready' && thread !== null && (
        <>
          {thread.lead_id && (
            <a className="record text-accent px-4 py-2" href={'/app/calendar?lead=' + thread.lead_id}>
              Schedule a follow-up
            </a>
          )}
          <Classification thread={thread} onCorrected={() => void load(threadId)} />

          <div className="min-h-0 flex-1 overflow-y-auto">
            {messages.length === 0 && pending.length === 0 && (
              <div className="px-6 py-10">
                <p className="font-display text-lg font-semibold">No messages stored yet</p>
                <p className="measure record mt-2 text-body-quiet">
                  This conversation exists but none of its messages have been ingested into this instance.
                  Messages appear here as the mailbox&rsquo;s IMAP sync reads them.
                </p>
              </div>
            )}

            {/* Oldest first: a conversation is read forwards, and the newest
                message is where the composer already is. */}
            {messages.map((message) => {
              const identity = mailboxOf(message)
              const outbound = message.direction === 'outbound'
              return (
                <article
                  key={message.id}
                  className="border-b border-stock-rule px-6 py-4"
                  aria-label={`${outbound ? 'Sent' : 'Received'} ${stamp(message.occurred_at)}`}
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
                    <p className="min-w-0 truncate text-body">
                      <span className="keyword mr-2">{outbound ? 'Sent' : 'Received'}</span>
                      {message.from_name ?? message.from_email}
                      {message.from_name !== null && (
                        <span className="record ml-2 text-body-quiet">{message.from_email}</span>
                      )}
                    </p>
                    <p className="record shrink-0 text-body-quiet">{stamp(message.occurred_at)}</p>
                  </div>

                  {/* The mailbox, on screen, per message. */}
                  <p className="record text-body-quiet">
                    {identity.verb} {identity.address ?? 'Address unavailable'}
                    {message.is_auto_reply ? ' · scored as an auto-responder' : ''}
                    {message.has_attachments ? ' · has attachments' : ''}
                  </p>

                  {message.body_text !== null && message.body_text.length > 0 ? (
                    <p className="measure mt-3 whitespace-pre-wrap text-body">{message.body_text}</p>
                  ) : message.snippet !== null && message.snippet.length > 0 ? (
                    <>
                      <p className="measure mt-3 whitespace-pre-wrap text-body">{message.snippet}</p>
                      <p className="measure record mt-1 text-body-quiet">
                        Only an HTML body was stored. This pane renders plain text, so remote content is
                        never fetched — loading a sender&rsquo;s images tells them you opened their mail.
                      </p>
                    </>
                  ) : (
                    <p className="measure record mt-3 text-body-quiet">
                      No body was stored for this message.
                      {message.raw_available ? ' The raw MIME is still retained.' : ''}
                    </p>
                  )}

                  {mailbox && message.body_text && (
                    <button
                      className="work-button mt-2"
                      onClick={() =>
                        setForward(
                          [
                            '',
                            'Forwarded message',
                            'From ' + message.from_email,
                            'Sent ' + stamp(message.occurred_at),
                            message.subject ?? subject,
                            '',
                            message.body_text,
                          ].join('\n'),
                        )
                      }
                    >
                      Forward
                    </button>
                  )}
                  {outbound && <DeliveryEvidence message={message} />}
                </article>
              )
            })}

            {capped && (
              <p className="record px-6 py-3 text-body-quiet">
                Showing the first 200 messages of this conversation.
              </p>
            )}

            {/* Optimistic replies, marked as what they are. */}
            {notes.length > 0 && (
              <section aria-label="Internal notes" className="px-6 py-4">
                <h3 className="record text-body">Internal notes · {notes.length}</h3>
                <ul className="mt-2 border-l-2 border-conformance pl-4">
                  {notes.map((note) => (
                    <li key={note.id} className="mt-2 first:mt-0">
                      <p className="record text-body-quiet">
                        {stamp(note.created_at)}
                        {note.edited_at !== null ? ` · edited ${stamp(note.edited_at)}` : ''}
                      </p>
                      <p className="measure whitespace-pre-wrap text-body">{note.body}</p>
                      {note.body.startsWith('Suggested reply\n') && !composerOpen && (
                        <button
                          className="work-button mt-2"
                          onClick={() => {
                            setSuggestion(note.body.slice('Suggested reply\n'.length))
                            setSendError(null)
                            setComposerOpen(true)
                          }}
                        >
                          Use this draft
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </div>

          {actionError && (
            <p className="work-error" role="alert">
              {actionError}
            </p>
          )}
          {forward && mailbox && (
            <WriteMessage
              forward={{ threadId, from: mailbox.address, text: forward }}
              onClose={() => setForward('')}
              onQueue={(row) => {
                setPending((items) => [row, ...items])
                setRefresh((n) => n + 1)
              }}
            />
          )}
          <div aria-live="polite" className="max-h-40 overflow-auto">
            {pending.map((row) => (
              <div key={row.id} className="work-line work-appear border-t border-stock-rule px-5 py-2">
                <span>
                  {row.delivery_status === 'planned' ? 'Queued for ' + stamp(row.send_at) : row.dispatch} ·{' '}
                  {row.to.join(', ')}
                </span>
                {row.delivery_status === 'planned' && (
                  <button className="work-button" onClick={() => void cancel(row.id)}>
                    Cancel send
                  </button>
                )}
                <details>
                  <summary>View reply</summary>
                  <p className="whitespace-pre-wrap">{row.body_text}</p>
                </details>
              </div>
            ))}
          </div>
          <Composer
            key={suggestion || 'manual'}
            initialBody={suggestion}
            open={composerOpen}
            subject={subject}
            to={counterparty}
            mailbox={mailbox}
            mailboxProblem={mailboxProblem}
            sending={sending}
            sendError={sendError}
            onSend={send}
            onNote={addNote}
            onClose={() => {
              setComposerOpen(false)
              setSendError(null)
              setSuggestion('')
            }}
          />

          {!composerOpen && (
            <p className="record border-t border-stock-rule px-6 py-2 text-body-quiet">
              <kbd>r</kbd> reply · <kbd>Esc</kbd> close · <kbd>j</kbd> / <kbd>k</kbd> next conversation
            </p>
          )}
        </>
      )}
    </section>
  )
}
