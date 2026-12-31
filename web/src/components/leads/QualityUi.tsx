import type { ReactNode } from 'react'

/**
 * The shared apparatus of the two lead-data-quality screens.
 *
 * Operate mode, so nothing here is expressive: rules and weight carry the
 * structure, there are no cards, no pills and no glyph icons. What *is* here is
 * the motion vocabulary, defined once, because DESIGN.md fixes it and a second
 * copy of a keyframe is how two surfaces start easing differently.
 *
 * Every animation below is inside `@media (prefers-reduced-motion:
 * no-preference)` and every animated element is visible and correct without it.
 * A failed or suppressed animation costs the reader nothing.
 */

/**
 * The motion definitions. Mounted once per screen.
 *
 * Three moments, each of which explains a state change rather than decorating
 * one:
 *
 * - `tp-q-settle` — a panel that just opened settles the way a printed page
 *   does. It says "this is new since you clicked", which is otherwise invisible
 *   on a dense surface.
 * - `tp-q-meter` — a batch's progress bar eases to its new width, so a run
 *   moving through the queue reads as movement rather than as a redraw.
 * - `tp-q-changed` — a value that changed on this poll is briefly underlined in
 *   conformance amber. On a screen that polls, the alternative is a number that
 *   silently differs from the one the operator memorised.
 */
export function QualityMotion() {
  return (
    <style>{`
      @media (prefers-reduced-motion: no-preference) {
        .tp-q-settle { animation: tp-q-settle 320ms cubic-bezier(0.16, 1, 0.3, 1) both; }
        @keyframes tp-q-settle {
          from { opacity: 0; transform: translateY(0.4rem); filter: blur(4px); }
          to   { opacity: 1; transform: none; filter: none; }
        }
        .tp-q-meter > span { transition: width 420ms cubic-bezier(0.16, 1, 0.3, 1); }
        .tp-q-changed { animation: tp-q-changed 1400ms cubic-bezier(0.16, 1, 0.3, 1) both; }
        @keyframes tp-q-changed {
          0%   { box-shadow: inset 0 -2px 0 var(--color-conformance); }
          70%  { box-shadow: inset 0 -2px 0 var(--color-conformance); }
          100% { box-shadow: inset 0 -2px 0 transparent; }
        }
      }
    `}</style>
  )
}

/**
 * Where the operator is, among the three surfaces that answer for lead data.
 *
 * The rail carries the sections; these three are one section's worth of screens
 * and belong to each other, so they cross-link here rather than each acquiring
 * a rail entry of its own.
 */
export function QualityNav({ current }: { current: 'leads' | 'verification' | 'imports' }) {
  const tabs = [
    { id: 'leads', label: 'Grid', href: '/app/leads' },
    { id: 'verification', label: 'Verification', href: '/app/verification' },
    { id: 'imports', label: 'Imports', href: '/app/imports' },
  ] as const

  return (
    <nav
      aria-label="Lead data"
      className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-2"
    >
      {tabs.map((tab) => (
        <a
          key={tab.id}
          href={tab.href}
          aria-current={tab.id === current ? 'page' : undefined}
          className={`record transition-colors duration-150 ${
            tab.id === current
              ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
              : 'text-body-quiet hover:text-body'
          }`}
        >
          {tab.label}
        </a>
      ))}
    </nav>
  )
}

/** A numbered clause of the screen. The numbering is the information. */
export function Section({
  index,
  title,
  children,
  action,
}: {
  index: number
  title: string
  children: ReactNode
  action?: ReactNode
}) {
  return (
    <section className="border-b border-stock-rule px-6 py-6">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 className="font-display text-lg font-semibold text-body">
          {index} · {title}
        </h2>
        {action}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  )
}

export function Loading({ what }: { what: string }) {
  return <p className="record text-body-quiet">Loading {what}…</p>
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
    <div>
      <p className="record text-revision">{what}</p>
      <p className="measure record mt-2 text-body-quiet">{detail}</p>
      <button
        type="button"
        onClick={onRetry}
        className="record mt-3 bg-ink px-4 py-1.5 text-reverse transition-colors duration-150 hover:bg-ink-raised"
      >
        Try again
      </button>
    </div>
  )
}

/**
 * An empty state names what will appear here and what to do next.
 *
 * It never renders a sample row, a placeholder chart or an illustrative figure.
 * A fake row in an empty state is a number the operator did not measure, and
 * this product exists to replace the tools that ship them.
 */
export function Empty({ headline, children }: { headline: string; children: ReactNode }) {
  return (
    <div>
      <p className="font-display text-base font-semibold text-body">{headline}</p>
      <div className="measure record mt-2 space-y-2 text-body-quiet">{children}</div>
    </div>
  )
}

/**
 * A determinate meter, drawn only from two counts the caller actually has.
 *
 * There is no indeterminate mode on purpose: a bar that moves without knowing
 * anything is the decorative animation DESIGN.md refuses. When a caller has no
 * denominator it must render words instead.
 */
export function Meter({
  done,
  total,
  label,
  tone = 'conformance',
}: {
  done: number
  total: number
  label: string
  tone?: 'conformance' | 'verified' | 'revision'
}) {
  const share = total <= 0 ? 0 : Math.min(1, Math.max(0, done / total))
  const fill =
    tone === 'verified'
      ? 'bg-verified'
      : tone === 'revision'
        ? 'bg-revision'
        : 'bg-conformance'
  return (
    <div
      role="progressbar"
      aria-valuemin={0}
      aria-valuemax={total}
      aria-valuenow={done}
      aria-label={label}
      className="tp-q-meter h-1.5 w-full bg-stock-sunk"
    >
      <span
        className={`block h-full ${fill}`}
        style={{ width: `${(share * 100).toFixed(2)}%` }}
      />
    </div>
  )
}

/**
 * The one place an async result is announced.
 *
 * `aria-live="polite"` rather than `assertive`: these screens poll, and an
 * assertive region would interrupt a screen-reader user mid-sentence every few
 * seconds.
 */
export function Announce({ message }: { message: string }) {
  return (
    <p aria-live="polite" className="sr-only">
      {message}
    </p>
  )
}

/** A figure. `tabular-nums` so a column of counts lines up under itself. */
export function Figure({ children }: { children: ReactNode }) {
  return <span className="record tabular-nums">{children}</span>
}

/**
 * A clause that is specified but not built on this screen. DESIGN.md makes the
 * margin revision bar mean exactly this, and keeping it accurate in both
 * directions is a maintenance obligation.
 */
export function NotBuilt({ children }: { children: ReactNode }) {
  return (
    <div className="revised measure record ml-5 text-body-quiet">
      <span className="keyword mr-2">Not built</span>
      {children}
    </div>
  )
}
