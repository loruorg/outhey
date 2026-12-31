import type { ReactNode } from 'react'
import {
  AlertTriangle,
  CircleAlert,
  CircleCheck,
  CircleHelp,
  type LucideIcon,
} from 'lucide-react'
import type { VerdictKey } from './types'

/**
 * The few presentation primitives this surface repeats.
 *
 * Two rules are carried here rather than left to each screen:
 *
 * - **State is never colour alone.** Every verdict and every severity ships an
 *   icon and a word. A colour-blind operator, a greyscale print and a
 *   `forced-colors` session all read the same thing.
 * - **No cards.** Structure is hairlines and headings, the way a specification
 *   is structured. A box drawn round a number adds no information.
 */

interface VerdictFace {
  label: string
  icon: LucideIcon
  className: string
}

const VERDICT: Record<VerdictKey, VerdictFace> = {
  healthy: { label: 'Healthy', icon: CircleCheck, className: 'text-verified' },
  watch: { label: 'Watch', icon: AlertTriangle, className: 'text-conformance' },
  acting: { label: 'Acting', icon: CircleAlert, className: 'text-revision' },
  not_readable: { label: 'Not readable', icon: CircleHelp, className: 'text-body-quiet' },
}

/** A verdict, as an icon and a word. */
export function VerdictMark({ verdict }: { verdict: VerdictKey }): ReactNode {
  const face = VERDICT[verdict] ?? VERDICT.not_readable
  const Icon = face.icon
  return (
    <span className={`record inline-flex items-center gap-1.5 ${face.className}`}>
      <Icon aria-hidden="true" className="size-3.5 shrink-0" strokeWidth={2} />
      <span className="font-semibold tracking-[0.06em] uppercase">{face.label}</span>
    </span>
  )
}

/** Map a `severity`/`state` string onto the same three-way face. */
export function severityVerdict(severity: string): VerdictKey {
  switch (severity) {
    case 'ok':
    case 'healthy':
    case 'info':
      return 'healthy'
    case 'warn':
    case 'warning':
      return 'watch'
    case 'action':
    case 'critical':
    case 'serious':
      return 'acting'
    default:
      return 'not_readable'
  }
}

/** A section of the page. Headings and rules do the structuring, not boxes. */
export function Section({
  id,
  title,
  lede,
  children,
  actions,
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
 * range was rejected, the rollup is behind or their session expired.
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
    <div>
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
 * This instance is pre-release and a fresh one has no data at all. The rule
 * from PRODUCT.md is that an empty state says what will appear and why it is
 * empty — it never draws a placeholder series, because a demo curve on an
 * analytics screen is indistinguishable from a claim.
 */
export function Empty({ title, children }: { title: string; children: ReactNode }): ReactNode {
  return (
    <div>
      <p className="font-display text-base font-semibold text-body">{title}</p>
      <div className="measure record mt-2 space-y-2 text-body-quiet">{children}</div>
    </div>
  )
}
