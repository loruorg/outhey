import type { ReactNode } from 'react'
import {
  AlertTriangle,
  CircleAlert,
  CircleCheck,
  CircleHelp,
  CircleSlash,
  Clock,
  type LucideIcon,
} from 'lucide-react'

/**
 * The presentation primitives this surface repeats, and the two rules carried
 * here rather than left to each screen.
 *
 * - **State is never colour alone.** Every status and every review verdict
 *   ships an icon and a word, so a colour-blind operator, a greyscale print and
 *   a `forced-colors` session all read the same thing.
 * - **No cards.** Structure is hairlines and headings, the way a specification
 *   is structured. A box drawn round a number adds no information.
 */

type Face = { label: string; icon: LucideIcon; className: string; note: string }

const UNKNOWN: Face = {
  label: 'Unknown',
  icon: CircleHelp,
  className: 'text-body-quiet',
  note: 'The API returned a state this build does not recognise. It is shown verbatim rather than mapped onto a guess.',
}

/**
 * Generation statuses, from `GENERATION_STATUSES` in the backend.
 *
 * `skipped_no_input` is deliberately not styled as a failure. A lead missing a
 * declared input was skipped **before any token was spent**, which is the
 * system working; rendering it in red teaches the operator to fix the wrong
 * thing.
 */
const STATUS: Record<string, Face> = {
  queued: { label: 'Queued', icon: Clock, className: 'text-body-quiet', note: 'Accepted, not yet sent to the model.' },
  running: { label: 'Running', icon: Clock, className: 'text-body-quiet', note: 'Sent to the model; no answer yet.' },
  ok: { label: 'Produced', icon: CircleCheck, className: 'text-verified', note: 'The model returned text and every validator passed.' },
  skipped_no_input: {
    label: 'Skipped',
    icon: CircleSlash,
    className: 'text-body-quiet',
    note: 'This lead was missing a declared input, so the row was skipped before any token was spent. Nothing was charged and nothing was written.',
  },
  held_validator: {
    label: 'Held',
    icon: AlertTriangle,
    className: 'text-conformance',
    note: 'The model answered but the output failed a validator you declared, so it is held rather than used.',
  },
  failed: { label: 'Failed', icon: CircleAlert, className: 'text-revision', note: 'The provider call did not return usable output. The error is shown; it is never rendered as the generation.' },
  cancelled: { label: 'Cancelled', icon: CircleSlash, className: 'text-body-quiet', note: 'Stopped before it produced anything.' },
}

/**
 * Review states, from `REVIEW_STATES`.
 *
 * `bulk_approved` is kept visibly distinct from `approved`. The backend stores
 * them separately because they are different facts — one person read this line,
 * or one person waved through the batch it was in — and collapsing them in the
 * UI would destroy the only record of which happened.
 */
const REVIEW: Record<string, Face> = {
  not_required: {
    label: 'Review not required',
    icon: CircleSlash,
    className: 'text-body-quiet',
    note: 'This prompt has review switched off, so nothing here was read before it became usable.',
  },
  pending: {
    label: 'Awaiting review',
    icon: Clock,
    className: 'text-conformance',
    note: 'Produced output that no human has read. A campaign preflight blocks on this count.',
  },
  approved: { label: 'Approved', icon: CircleCheck, className: 'text-verified', note: 'A person opened this line and approved it.' },
  bulk_approved: {
    label: 'Approved in bulk',
    icon: AlertTriangle,
    className: 'text-conformance',
    note: 'Approved as part of a batch, without this individual line being opened. Recorded separately from a read-and-approved line, because it is a different claim.',
  },
  edited: { label: 'Edited', icon: CircleCheck, className: 'text-verified', note: 'A reviewer rewrote it. The model original is kept beside the replacement, not overwritten.' },
  rejected: { label: 'Rejected', icon: CircleAlert, className: 'text-revision', note: 'A reviewer refused it. It will not be used.' },
}

function Mark({ face, raw }: { face: Face | undefined; raw: string }): ReactNode {
  const resolved = face ?? UNKNOWN
  const Icon = resolved.icon
  return (
    <span className={`record inline-flex items-center gap-1.5 ${resolved.className}`} title={resolved.note}>
      <Icon aria-hidden="true" className="size-3.5 shrink-0" strokeWidth={2} />
      <span className="font-semibold tracking-[0.06em] uppercase">
        {face ? resolved.label : raw}
      </span>
    </span>
  )
}

/** A generation or preview status, as an icon and a word. */
export function StatusMark({ status }: { status: string }): ReactNode {
  return <Mark face={STATUS[status]} raw={status} />
}

/** A review verdict, as an icon and a word. */
export function ReviewMark({ state }: { state: string }): ReactNode {
  return <Mark face={REVIEW[state]} raw={state} />
}

/** The sentence explaining a status, for the places that have room for it. */
export function statusNote(status: string): string {
  return (STATUS[status] ?? UNKNOWN).note
}

/** The sentence explaining a review state. */
export function reviewNote(state: string): string {
  return (REVIEW[state] ?? UNKNOWN).note
}

/** Plain label for a status, for prose and `aria-label`s. */
export function statusLabel(status: string): string {
  return STATUS[status]?.label ?? status
}

/** Plain label for a review state. */
export function reviewLabel(state: string): string {
  return REVIEW[state]?.label ?? state
}

/**
 * Money, or the honest absence of it.
 *
 * `cost_source: "none"` means nobody priced this row. Printing `0.00` there
 * would state that the run was free, which is a different and unearned claim —
 * so the amount is suppressed entirely and the reason takes its place.
 */
export function costText(amount: string, currency: string | null, source: string): string {
  if (source === 'none') return 'not priced'
  const money = currency === null ? amount : `${amount} ${currency}`
  return source === 'operator_rate_card' ? `${money} (your rate card)` : money
}

/** Integers with the operator's separators. Never a rounded "1.2k". */
export function count(value: number): string {
  return new Intl.NumberFormat(undefined, { maximumFractionDigits: 0 }).format(value)
}

/** An absolute timestamp, because a record is cited by when it happened. */
export function stamp(iso: string | null): string {
  if (iso === null) return '—'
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

/** A section of the page. Headings and rules do the structuring, not boxes. */
export function Section({
  id,
  title,
  lede,
  actions,
  children,
}: {
  id?: string
  title: string
  lede?: ReactNode
  actions?: ReactNode
  children: ReactNode
}): ReactNode {
  return (
    <section id={id} className="border-b border-stock-rule px-6 py-8 last:border-b-0">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 className="font-display text-lg font-semibold text-body">{title}</h2>
        {actions}
      </div>
      {lede && <p className="measure mt-2 text-sm text-body-quiet">{lede}</p>}
      <div className="mt-6">{children}</div>
    </section>
  )
}

/** A label/value pair in the spec-sheet register. */
export function Field({ label, children }: { label: string; children: ReactNode }): ReactNode {
  return (
    <div className="grid grid-cols-[minmax(9rem,14rem)_1fr] gap-x-4 border-b border-stock-rule py-1.5 last:border-b-0">
      <dt className="record text-body-quiet">{label}</dt>
      <dd className="record min-w-0 break-words text-body">{children}</dd>
    </div>
  )
}

/** The shared loading line. */
export function Loading({ what }: { what: string }): ReactNode {
  return <p className="record text-body-quiet">Loading {what}…</p>
}

/**
 * The shared failure block.
 *
 * `detail` is the RFC 9457 problem detail, verbatim. A generic "something went
 * wrong" would throw away the one sentence that tells the operator whether the
 * endpoint refused the key, the template was rejected or their session expired.
 *
 * It is a live region because it replaces content that was loading a moment
 * ago: a screen reader that has already moved past this point would otherwise
 * be left believing the request is still in flight. `polite`, not `assertive`
 * — these panels reload on tab changes and a retry, and an assertive region
 * would interrupt whatever the operator is reading each time.
 */
export function Failed({
  what,
  detail,
  onRetry,
}: {
  what: string
  detail: string
  onRetry?: () => void
}): ReactNode {
  return (
    <div role="status" aria-live="polite">
      <p className="record text-revision">{what} did not load.</p>
      <p className="measure record mt-1 text-body-quiet">{detail}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="record mt-3 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
        >
          Try again
        </button>
      )}
    </div>
  )
}

/**
 * The empty state.
 *
 * It says what will appear here and what to do to make it appear. It never
 * draws a placeholder generation: on this screen a fabricated sample would not
 * only be an invented number, it would teach the operator to trust output they
 * have not read.
 */
export function Empty({ title, children }: { title: string; children: ReactNode }): ReactNode {
  return (
    <div>
      <p className="font-display text-base font-semibold text-body">{title}</p>
      <div className="measure record mt-2 space-y-2 text-body-quiet">{children}</div>
    </div>
  )
}

/** The primary action fill. Amber on ink-deep, the one committed action colour. */
export function Primary({
  children,
  disabled,
  onClick,
  title,
  type = 'button',
}: {
  children: ReactNode
  disabled?: boolean
  onClick?: () => void
  title?: string
  type?: 'button' | 'submit'
}): ReactNode {
  return (
    <button
      type={type}
      disabled={disabled}
      onClick={onClick}
      title={title}
      className="record inline-flex items-center gap-2 bg-conformance px-4 py-1.5 font-semibold text-ink-deep transition-opacity duration-150 hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
    >
      {children}
    </button>
  )
}

/** A secondary action. Hairline, not a card. */
export function Secondary({
  children,
  disabled,
  onClick,
  title,
}: {
  children: ReactNode
  disabled?: boolean
  onClick?: () => void
  title?: string
}): ReactNode {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      title={title}
      className="record inline-flex items-center gap-2 border border-stock-rule px-3 py-1.5 text-body transition-colors duration-150 hover:bg-stock-sunk disabled:cursor-not-allowed disabled:opacity-40"
    >
      {children}
    </button>
  )
}

/** A labelled text input in the document register. */
export function TextField({
  label,
  hint,
  value,
  onChange,
  placeholder,
  id,
}: {
  label: string
  hint?: ReactNode
  value: string
  onChange: (next: string) => void
  placeholder?: string
  id: string
}): ReactNode {
  return (
    <div className="mt-4 first:mt-0">
      <label htmlFor={id} className="record block text-body-quiet">
        {label}
      </label>
      {hint && <p className="measure record mt-0.5 text-body-quiet/80">{hint}</p>}
      <input
        id={id}
        type="text"
        value={value}
        placeholder={placeholder}
        onChange={(event) => onChange(event.target.value)}
        className="record mt-1 w-full max-w-xl border border-stock-rule bg-stock px-3 py-1.5 text-body"
      />
    </div>
  )
}

/** A labelled multi-line input. */
export function AreaField({
  label,
  hint,
  value,
  onChange,
  placeholder,
  rows = 4,
  id,
}: {
  label: string
  hint?: ReactNode
  value: string
  onChange: (next: string) => void
  placeholder?: string
  rows?: number
  id: string
}): ReactNode {
  return (
    <div className="mt-4 first:mt-0">
      <label htmlFor={id} className="record block text-body-quiet">
        {label}
      </label>
      {hint && <p className="measure record mt-0.5 text-body-quiet/80">{hint}</p>}
      <textarea
        id={id}
        value={value}
        rows={rows}
        placeholder={placeholder}
        onChange={(event) => onChange(event.target.value)}
        className="record mt-1 w-full border border-stock-rule bg-stock px-3 py-1.5 text-body"
      />
    </div>
  )
}

/**
 * The one authored motion moment this surface uses, as a class.
 *
 * A settle, not a bounce — the same `--ease-settle` the cover plate uses. It is
 * applied to blocks that *arrive as the answer to something the operator just
 * asked for*, so the movement carries the fact that state changed. Content is
 * visible by default, so a failed animation costs the reader nothing, and the
 * whole rule sits inside `prefers-reduced-motion: no-preference`.
 */
export const SETTLE_CSS = `
  @media (prefers-reduced-motion: no-preference) {
    .tp-settle { animation: tp-settle 320ms var(--ease-settle) both; }
    @keyframes tp-settle {
      from { opacity: 0; transform: translateY(0.5rem); filter: blur(4px); }
      to   { opacity: 1; transform: none; filter: none; }
    }
    /* Evidence expanding out of the row it belongs to: the panel grows from
       nothing rather than being teleported into place. It is mounted only when
       open — a collapsed panel kept in the DOM is a tab stop into invisible
       content, which is a worse bug than a missing animation. */
    .tp-reveal { display: grid; animation: tp-reveal 220ms var(--ease-settle) both; }
    .tp-reveal > * { min-height: 0; overflow: hidden; }
    @keyframes tp-reveal {
      from { grid-template-rows: 0fr; opacity: 0; }
      to   { grid-template-rows: 1fr; opacity: 1; }
    }
  }
`
