/**
 * The lifecycle a row actually has.
 *
 * The backend keeps two orthogonal fields and this surface must not collapse
 * them: `status` is the authority (`draft` | `active` | `paused` | `completed`
 * | `blocked`) and is what the send path reads, while `activity_state` is the
 * display diagnosis (`sending`, `throttled`, `idle`, `winding_down`, …). A
 * campaign that is throttled is still `active` — it wants to send and a limit
 * is holding it — which is a completely different operator situation from one
 * that is sending, and the competitor's single progress bar shows them
 * identically.
 *
 * Nothing here invents a number. Each state carries a sentence describing the
 * mechanism, not a rate.
 */

import {
  CalendarClock,
  CircleCheck,
  CircleDashed,
  Clock,
  FilePen,
  Gauge,
  Hourglass,
  OctagonAlert,
  Pause,
  Send,
  ShieldCheck,
} from 'lucide-react'

export type LifecycleId =
  | 'draft'
  | 'ready'
  | 'scheduled'
  | 'running'
  | 'idle'
  | 'throttled'
  | 'winding_down'
  | 'paused'
  | 'blocked'
  | 'completed'
  | 'unknown'

/**
 * How loud the state is allowed to be.
 *
 * `signal` is conformance amber and `alarm` is revision red — both are rare by
 * design and mean the same thing everywhere they appear.
 */
export type Tone = 'quiet' | 'live' | 'signal' | 'alarm'

export interface Lifecycle {
  id: LifecycleId
  label: string
  /** One line stating what the system is doing, rendered under the label. */
  meaning: string
  tone: Tone
}

const LIFECYCLES: Record<LifecycleId, Lifecycle> = {
  draft: {
    id: 'draft',
    label: 'Draft',
    meaning: 'Never launched. Nothing has been sent from it.',
    tone: 'quiet',
  },
  ready: {
    id: 'ready',
    label: 'Cleared',
    meaning: 'Pre-flight passed. Not launched yet.',
    tone: 'quiet',
  },
  scheduled: {
    id: 'scheduled',
    label: 'Scheduled',
    meaning: 'Launched with a start time still ahead of it.',
    tone: 'quiet',
  },
  running: {
    id: 'running',
    label: 'Running',
    meaning: 'Placing sends now, inside its sending window.',
    tone: 'live',
  },
  idle: {
    id: 'idle',
    label: 'Running · idle',
    meaning: 'Active, with nothing due right now. No limit is holding it.',
    tone: 'live',
  },
  throttled: {
    id: 'throttled',
    label: 'Throttled',
    meaning: 'Wants to send and a limit is holding it. Open it to see which one.',
    tone: 'signal',
  },
  winding_down: {
    id: 'winding_down',
    label: 'Winding down',
    meaning: 'Stop requested. Messages already on the wire will still arrive.',
    tone: 'signal',
  },
  paused: {
    id: 'paused',
    label: 'Paused',
    meaning: 'Unclaimed sends were withdrawn. Nothing new is being placed.',
    tone: 'quiet',
  },
  blocked: {
    id: 'blocked',
    label: 'Blocked',
    meaning: 'The system stopped it. The reason is on the row.',
    tone: 'alarm',
  },
  completed: {
    id: 'completed',
    label: 'Completed',
    meaning: 'Every enrolled lead reached the end of the sequence.',
    tone: 'quiet',
  },
  unknown: {
    id: 'unknown',
    label: 'Unrecognised',
    meaning: 'This build does not know this state. It is shown rather than hidden.',
    tone: 'quiet',
  },
}

/**
 * Fold `status` and `activity_state` into one display state.
 *
 * `status` wins wherever the two could disagree, because it is the field the
 * send path reads; `activity_state` only refines an `active` campaign.
 */
export function lifecycleOf(status: string, activityState: string): Lifecycle {
  switch (status) {
    case 'blocked':
      return LIFECYCLES.blocked
    case 'paused':
      return activityState === 'winding_down' ? LIFECYCLES.winding_down : LIFECYCLES.paused
    case 'completed':
      return LIFECYCLES.completed
    case 'draft':
      return activityState === 'ready' ? LIFECYCLES.ready : LIFECYCLES.draft
    case 'active':
      switch (activityState) {
        case 'scheduled':
          return LIFECYCLES.scheduled
        case 'throttled':
          return LIFECYCLES.throttled
        case 'idle':
          return LIFECYCLES.idle
        case 'winding_down':
          return LIFECYCLES.winding_down
        case 'finished':
          return LIFECYCLES.completed
        case 'sending':
          return LIFECYCLES.running
        default:
          return LIFECYCLES.running
      }
    default:
      return LIFECYCLES.unknown
  }
}

/**
 * Text colour for a tone.
 *
 * Conformance amber is `oklch(66% 0.148 62)`, which measures **3.04:1** on the
 * stock ground — over the 3:1 floor for an icon or a rule and under the 4.5:1
 * floor for a word. So the word itself stays in body ink and the tone is
 * carried by the mark beside it: the icon, and the 2px inset marker on the row.
 * Revision red measures 5.72:1 and is allowed to be text.
 */
export function toneText(tone: Tone): string {
  switch (tone) {
    case 'alarm':
      return 'text-revision'
    case 'quiet':
      return 'text-body-quiet'
    default:
      return 'text-body'
  }
}

/** Colour for the icon and the marker, where the 3:1 non-text floor applies. */
export function toneIcon(tone: Tone): string {
  switch (tone) {
    case 'live':
      return 'text-verified'
    case 'signal':
      return 'text-conformance'
    case 'alarm':
      return 'text-revision'
    default:
      return 'text-body-quiet'
  }
}

/**
 * The 2px inset marker that makes a throttled row unmistakable from a running
 * one at a glance, without spending a column on it.
 */
export function toneMarker(tone: Tone): string {
  switch (tone) {
    case 'signal':
      return 'shadow-[inset_2px_0_0_var(--color-conformance)]'
    case 'alarm':
      return 'shadow-[inset_2px_0_0_var(--color-revision)]'
    case 'live':
      return 'shadow-[inset_2px_0_0_var(--color-verified)]'
    default:
      return ''
  }
}

/** One mark per state. Icons, never glyphs. */
export const LIFECYCLE_ICON: Record<LifecycleId, typeof Send> = {
  draft: FilePen,
  ready: ShieldCheck,
  scheduled: CalendarClock,
  running: Send,
  idle: Clock,
  throttled: Gauge,
  winding_down: Hourglass,
  paused: Pause,
  blocked: OctagonAlert,
  completed: CircleCheck,
  unknown: CircleDashed,
}

/** The status values `GET /campaigns?status=` accepts, plus an unfiltered view. */
export const STATUS_FILTERS = [
  { id: 'all', label: 'All' },
  { id: 'active', label: 'Active' },
  { id: 'draft', label: 'Draft' },
  { id: 'paused', label: 'Paused' },
  { id: 'blocked', label: 'Blocked' },
  { id: 'completed', label: 'Completed' },
] as const

export type StatusFilterId = (typeof STATUS_FILTERS)[number]['id']
