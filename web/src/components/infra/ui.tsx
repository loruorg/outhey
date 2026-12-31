import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Check, Copy } from 'lucide-react'

/**
 * The small shared parts of the sending-infrastructure surfaces.
 *
 * Operate mode: nothing here is expressive. Rules and weight carry structure —
 * no cards, no pills, no glyph icons. The two lucide icons that appear are on
 * a copy control, where an icon is the familiar affordance and a word would be
 * wider than the thing it labels.
 */

// ── clipboard ───────────────────────────────────────────────────────────────

/**
 * Copy, with a confirmation that decays.
 *
 * `navigator.clipboard` is unavailable on a plain-HTTP self-hosted install, so
 * failure is reported rather than swallowed — an operator who thinks they
 * copied a DKIM key and pasted nothing loses ten minutes to a "record absent".
 */
export function useCopy(): {
  copied: string | null
  failed: boolean
  copy: (key: string, text: string) => void
} {
  const [copied, setCopied] = useState<string | null>(null)
  const [failed, setFailed] = useState(false)
  const timer = useRef<number | undefined>(undefined)

  useEffect(() => () => window.clearTimeout(timer.current), [])

  const copy = useCallback((key: string, text: string) => {
    const done = (ok: boolean) => {
      setFailed(!ok)
      setCopied(ok ? key : null)
      window.clearTimeout(timer.current)
      timer.current = window.setTimeout(() => setCopied(null), 1600)
    }
    if (!navigator.clipboard?.writeText) {
      done(false)
      return
    }
    navigator.clipboard.writeText(text).then(
      () => done(true),
      () => done(false),
    )
  }, [])

  return { copied, failed, copy }
}

export function CopyButton({
  value,
  label,
  copyKey,
  state,
  onCopy,
}: {
  value: string
  /** Read out to assistive tech; the button itself shows an icon. */
  label: string
  copyKey: string
  state: { copied: string | null; failed: boolean }
  onCopy: (key: string, text: string) => void
}) {
  const isCopied = state.copied === copyKey
  return (
    <button
      type="button"
      onClick={() => onCopy(copyKey, value)}
      aria-label={label}
      title={label}
      className="inline-flex shrink-0 items-center gap-1 text-body-quiet transition-colors duration-150 hover:text-body"
    >
      {isCopied ? (
        <Check aria-hidden="true" className="size-3.5 text-verified" />
      ) : (
        <Copy aria-hidden="true" className="size-3.5" />
      )}
    </button>
  )
}

// ── states ──────────────────────────────────────────────────────────────────

export function Loading({ what }: { what: string }) {
  return <p className="record px-6 py-8 text-body-quiet">Loading {what}…</p>
}

export function Failed({
  what,
  detail,
  onRetry,
}: {
  what: string
  detail: string
  onRetry: () => void
}) {
  return (
    <div className="px-6 py-8">
      <p className="record text-revision">{what}</p>
      <p className="measure record mt-2 text-body-quiet">{detail}</p>
      <button
        type="button"
        onClick={onRetry}
        className="record mt-4 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
      >
        Try again
      </button>
    </div>
  )
}

/**
 * An empty state says what will appear here and why it is empty. It never
 * shows a sample row: a fake row in an empty state is a number the operator
 * did not measure.
 */
export function Empty({
  headline,
  children,
}: {
  headline: string
  children: ReactNode
}) {
  return (
    <div className="px-6 py-8">
      <p className="font-display text-lg font-semibold text-body">{headline}</p>
      <div className="measure record mt-2 space-y-2 text-body-quiet">{children}</div>
    </div>
  )
}

/**
 * A clause that is specified but not built here.
 *
 * DESIGN.md makes the margin revision bar mean exactly this, and keeping it
 * accurate in both directions is a maintenance obligation — flip it when the
 * endpoint lands.
 */
export function NotBuilt({ children }: { children: ReactNode }) {
  return (
    <div className="revised measure record ml-5 text-body-quiet">
      <span className="keyword mr-2">Not built</span>
      {children}
    </div>
  )
}

// ── typography helpers ──────────────────────────────────────────────────────

/** Section heading. No eyebrow above it, ever. */
export function Heading({ children }: { children: ReactNode }) {
  return <h2 className="font-display text-base font-semibold text-body">{children}</h2>
}

export function Row({ children }: { children: ReactNode }) {
  return <div className="border-b border-stock-rule px-6 py-4">{children}</div>
}

// ── formatting ──────────────────────────────────────────────────────────────

export function relative(iso: string | null | undefined, now: number): string {
  if (!iso) return 'never'
  const then = Date.parse(iso)
  if (Number.isNaN(then)) return '—'
  const delta = now - then
  const ahead = delta < 0
  const mins = Math.floor(Math.abs(delta) / 60000)
  const stamp =
    mins < 1
      ? 'now'
      : mins < 60
        ? `${mins}m`
        : mins < 1440
          ? `${Math.floor(mins / 60)}h`
          : `${Math.floor(mins / 1440)}d`
  if (stamp === 'now') return 'just now'
  return ahead ? `in ${stamp}` : `${stamp} ago`
}

/** A ratio, at the precision the threshold is set at. Never rounded to 0%. */
export function ratio(value: number): string {
  const pct = value * 100
  if (pct > 0 && pct < 0.1) return '<0.1%'
  return `${pct.toFixed(pct < 10 ? 2 : 1)}%`
}

/** Integers with separators, so 1840 is not read as 184. */
export function count(value: number): string {
  return new Intl.NumberFormat(undefined).format(value)
}

/** The ink a severity is written in. Signals are rare and mean one thing. */
export function severityInk(severity: string): string {
  switch (severity) {
    case 'gate':
    case 'critical':
    case 'fail':
      return 'text-revision'
    case 'warn':
      return 'text-conformance'
    case 'ok':
    case 'pass':
      return 'text-verified'
    default:
      return 'text-body-quiet'
  }
}

/** Render an unknown JSON value from the API compactly and safely. */
export function asText(value: unknown): string {
  if (value === null || value === undefined) return '—'
  if (typeof value === 'string') return value
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  try {
    const json = JSON.stringify(value)
    return json === '{}' ? '—' : json
  } catch {
    return '—'
  }
}
