import { useCallback, useRef } from 'react'
import type { ReactNode } from 'react'

/**
 * The parts the two instance-operations surfaces share.
 *
 * Everything here is Operate mode: rules and weight carry structure, no cards,
 * no pills, no glyph icons. The only authored motion is the disclosure — an
 * incident's evidence unfolding from the line that named it — because that
 * movement explains a state change. Nothing animates for decoration, and the
 * global `prefers-reduced-motion` reset in `global.css` collapses every
 * transition below to nothing.
 */

/**
 * Evidence, folded away until asked for.
 *
 * `grid-template-rows: 0fr → 1fr` is what makes an unknown-height block
 * animate at all; a `max-height` guess either clips a long SMTP transcript or
 * animates a height nothing occupies.
 *
 * Closed content is made `inert` rather than `hidden`: `hidden` would remove it
 * from the box on the same frame the collapse starts, so the close would jump
 * while the open animated. `inert` takes it out of the accessibility tree and
 * out of the tab order — a screen reader is never walked through a collapsed
 * panel — while leaving the box for the transition to close over.
 */
export function Disclosure({ open, children }: { open: boolean; children: ReactNode }) {
  return (
    <div
      className={`grid transition-[grid-template-rows] duration-200 ease-[var(--ease-settle)] ${
        open ? 'grid-rows-[1fr]' : 'grid-rows-[0fr]'
      }`}
    >
      <div className="overflow-hidden">
        <div inert={!open} aria-hidden={!open}>
          {children}
        </div>
      </div>
    </div>
  )
}

/**
 * The shell's `g`-then-a-letter model, respected from inside a screen.
 *
 * `App.astro` owns sequence shortcuts and expires a pending `g` after 1200ms.
 * A screen that binds a bare letter the shell also uses — `r` for retry, `c` for
 * cancel — would fire on the second keystroke of `g r`, so pressing "go to
 * measure" would retry a job. This mirrors the shell's own timing and answers
 * true for any keystroke that belongs to a sequence, which the caller then
 * leaves alone.
 */
export function useGoToGuard(): (event: KeyboardEvent) => boolean {
  const pressedAt = useRef(0)
  return useCallback((event: KeyboardEvent) => {
    const now = Date.now()
    if (event.key.toLowerCase() === 'g') {
      pressedAt.current = now
      return true
    }
    if (now - pressedAt.current < 1200) {
      pressedAt.current = 0
      return true
    }
    return false
  }, [])
}

/**
 * A first-class warning: something an operator must not have to infer from two
 * timestamps.
 *
 * `tone` is not decoration. Revision red means the instance is not doing work it
 * was asked to do; conformance amber means something needs a decision but
 * nothing is lost yet. They are rare on this screen by design — a warning block
 * that is always on is a warning block nobody reads.
 */
export function Warning({
  tone,
  headline,
  children,
}: {
  tone: 'stopped' | 'attention'
  headline: string
  children: ReactNode
}) {
  const rule = tone === 'stopped' ? 'border-l-revision' : 'border-l-conformance'
  const ink = tone === 'stopped' ? 'text-revision' : 'text-conformance'
  return (
    <section className={`border-l-2 ${rule} bg-stock-sunk px-5 py-4`}>
      <h3 className={`font-display text-base font-semibold ${ink}`}>{headline}</h3>
      <div className="measure record mt-1 space-y-2 text-body">{children}</div>
    </section>
  )
}

/** The ink a job state is written in. */
export function stateInk(state: string): string {
  switch (state) {
    case 'failed':
    case 'dead_lettered':
    case 'expired':
      return 'text-revision'
    case 'running':
      return 'text-conformance'
    case 'succeeded':
      return 'text-verified'
    default:
      return 'text-body-quiet'
  }
}

/** The ink a delivery status is written in. */
export function deliveryInk(status: string): string {
  switch (status) {
    case 'failed':
      return 'text-revision'
    case 'sent':
      return 'text-verified'
    case 'queued':
      return 'text-conformance'
    default:
      // Every `suppressed_*` status. Held is not failed, and colouring it red
      // would teach an operator to ignore red.
      return 'text-body-quiet'
  }
}

/**
 * The result of an action, announced.
 *
 * A retry that answered `202` and a cancel that answered `cancel_requested`
 * rather than `cancelled` are different promises, and an operator who acted
 * from the keyboard never saw the row change. This is the live region that
 * tells them which one happened.
 */
export function ActionResult({
  message,
  tone,
}: {
  message: string
  tone: 'ok' | 'refused'
}) {
  return (
    <p
      role="status"
      aria-live="polite"
      className={`record px-6 py-2 ${tone === 'refused' ? 'text-revision' : 'text-body'}`}
    >
      {message || ' '}
    </p>
  )
}

/** A column heading in a data table. Left-aligned, quiet, never a graphic. */
export function Th({
  children,
  numeric,
}: {
  children: ReactNode
  numeric?: boolean
}) {
  return (
    <th
      scope="col"
      className={`record border-b border-stock-rule py-2 font-normal text-body-quiet ${
        numeric ? 'text-right' : 'text-left'
      }`}
    >
      {children}
    </th>
  )
}

/**
 * A horizontally scrollable wrapper for a wide table.
 *
 * The queue table has nine columns and the operator's window is often half a
 * screen next to a terminal. The table scrolls inside its own box; the page
 * body never scrolls sideways.
 */
export function TableScroll({ children }: { children: ReactNode }) {
  return <div className="overflow-x-auto">{children}</div>
}
