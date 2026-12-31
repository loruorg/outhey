/**
 * Verification status, and what each one does **at send time**.
 *
 * Every sentence here is transcribed from the policy table in
 * `docs/spec/design-ux-flows.md` §2.6.6, which is the same table the backend's
 * default policy implements. None of it is a measurement, a benchmark or a
 * rate: it is a statement of what this software will do with a row, which is
 * the only thing a status column is entitled to promise.
 *
 * `unverified` and `unknown` are kept apart on purpose. `unknown` is a check
 * that ran and failed to conclude; `unverified` is a check that never ran. A
 * product that folds them together cannot tell a broken integration from an
 * unconfigured one.
 */

export type StatusTone = 'verified' | 'revision' | 'conformance' | 'quiet'

export interface StatusPolicy {
  /** The stored `email_status`, optionally refined by `email_status_sub`. */
  id: string
  label: string
  /** What happens when a campaign reaches this row. */
  atSendTime: string
  /** The reason, in the words the spec commits to showing inline. */
  because: string
  tone: StatusTone
}

const RISKY_DEFAULT: StatusPolicy = {
  id: 'risky',
  label: 'Risky',
  atSendTime: 'Held out. A campaign can opt in behind a typed confirmation.',
  because: 'Accepted, but flagged. Opting in raises bounce risk.',
  tone: 'conformance',
}

export const STATUS_POLICY: Record<string, StatusPolicy> = {
  valid: {
    id: 'valid',
    label: 'Valid',
    atSendTime: 'Sends.',
    because: 'A check ran and concluded the mailbox exists.',
    tone: 'verified',
  },
  invalid: {
    id: 'invalid',
    label: 'Invalid',
    atSendTime: 'Never sent. Kept, labelled, never deleted.',
    because: 'Sending here bounces. Bounces are the fastest way to lose a domain.',
    tone: 'revision',
  },
  catch_all: {
    id: 'catch_all',
    label: 'Catch-all',
    atSendTime: 'Sends under the catch-all contract: its own bucket, capped share, paused on bounces.',
    because:
      'This domain accepts all mail, so acceptance proves nothing. These ramp separately and stop if they bounce.',
    tone: 'conformance',
  },
  risky: RISKY_DEFAULT,
  unknown: {
    id: 'unknown',
    label: 'Unknown',
    atSendTime:
      'Held out where a verification provider is configured; sendable with a warning where none is.',
    because: 'A failed check is not a pass.',
    tone: 'conformance',
  },
  unverified: {
    id: 'unverified',
    label: 'Unverified',
    atSendTime:
      'Held pending verification where a verify chain exists; sendable with a warning on an instance with no provider.',
    because: 'Not checked yet. Verification runs before the first send, not as a sweep over rows nobody will email.',
    tone: 'quiet',
  },
}

/** The `risky:*` refinements the spec names individually. */
const RISKY_SUB: Record<string, Pick<StatusPolicy, 'label' | 'atSendTime' | 'because'>> = {
  role: {
    label: 'Risky · role address',
    atSendTime: 'Held out.',
    because: 'Shared mailboxes (info@, sales@) generate complaints, not replies.',
  },
  disposable: {
    label: 'Risky · disposable',
    atSendTime: 'Held out.',
    because: 'Throwaway domain.',
  },
  full_mailbox: {
    label: 'Risky · full mailbox',
    atSendTime: RISKY_DEFAULT.atSendTime,
    because: RISKY_DEFAULT.because,
  },
  low_confidence: {
    label: 'Risky · low confidence',
    atSendTime: RISKY_DEFAULT.atSendTime,
    because: RISKY_DEFAULT.because,
  },
  greylisted: {
    label: 'Risky · greylisted',
    atSendTime: RISKY_DEFAULT.atSendTime,
    because: RISKY_DEFAULT.because,
  },
}

/** The status filter offered in the grid, in the order operators scan it. */
export const STATUS_ORDER = ['valid', 'catch_all', 'risky', 'unknown', 'unverified', 'invalid']

export function policyFor(status: string, sub: string | null): StatusPolicy {
  const base = STATUS_POLICY[status]
  if (base === undefined) {
    // A status this build does not know came from a newer backend. Say that,
    // rather than rendering it as if it had a policy we can vouch for.
    return {
      id: status,
      label: status,
      atSendTime: 'Unknown to this version of the interface.',
      because: 'This status was introduced after this page was built. Treat it as unverified.',
      tone: 'quiet',
    }
  }
  if (status === 'risky' && sub !== null) {
    const refinement = RISKY_SUB[sub]
    if (refinement !== undefined) return { ...base, ...refinement }
  }
  return base
}

export const TONE_CLASS: Record<StatusTone, string> = {
  verified: 'text-verified',
  revision: 'text-revision',
  conformance: 'text-conformance',
  quiet: 'text-body-quiet',
}

/**
 * Why there is no open-rate column on this surface.
 *
 * PRODUCT.md makes this binding: any surface showing an open rate must say it
 * is unreliable. The cheapest way to honour that is not to show one — and to
 * say why, so its absence reads as a decision rather than a missing feature.
 */
export const OPEN_RATE_NOTE =
  'Opens are not a column here. Apple Mail Privacy Protection and Gmail image proxying fetch tracking pixels ' +
  'on the recipient’s behalf, so an “open” counts a proxy as often as a person. Replies and bounces are events ' +
  'a server actually recorded, so those are what this grid shows.'
