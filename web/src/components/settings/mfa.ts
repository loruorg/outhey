/**
 * The second-factor API, as the security screen uses it.
 *
 * Every shape here was copied from the handlers in
 * `backend/crates/tp-api/src/v1/auth.rs`, not guessed. The five routes are the
 * ones registered in that file's `routes()`, and `scripts/check-api-contract.mjs`
 * fails the build if any of them stops being served.
 *
 * # The one rule this file exists to hold
 *
 * A recovery code and an enrolment secret arrive exactly once, in the body of
 * the response that created them, and there is no endpoint that will ever say
 * them again. Nothing here caches them, writes them to storage or puts them in
 * a URL. They live in React state on the screen that asked for them and are
 * gone on navigation — which is why the screen states that in words before the
 * user has a chance to navigate away.
 */

import { ApiError, apiGet, apiSend, errorText, isAbort } from '../infra/api'

export { ApiError, errorText, isAbort }

/** `GET /auth/mfa`. Carries the count, never a code. */
export interface MfaStatus {
  object: string
  enabled: boolean
  recovery_codes_remaining: number
  /**
   * Whether the active workspace demands a fresh second factor for its
   * sensitive operations, or `null` when there is no active workspace and so no
   * policy to report.
   *
   * Enrolling a factor and being *required* to use one are separate facts. The
   * backend's `Tenant::require_fresh_mfa` returns `Ok(())` immediately when
   * this is `false`, so without this field the screen would show a wall of
   * second-factor controls while staying silent about whether any of them
   * actually gate anything. `null` is not `false`: it means unknown-here, not
   * off.
   */
  workspace_requires_mfa: boolean | null
}

/** `POST /auth/mfa/totp/start`. The only response that ever carries the seed. */
export interface TotpEnrolment {
  object: string
  /** Base32, for typing in when a camera will not focus. */
  secret: string
  /** What the QR encodes. Rendered locally — it never leaves the browser. */
  otpauth_uri: string
}

/** `POST /auth/mfa/totp/confirm` and `POST /auth/mfa/recovery_codes`. */
export interface RecoveryCodes {
  object: string
  recovery_codes: string[]
}

/**
 * A step-up proof. Exactly one field may be set.
 *
 * The API answers `409 conflicting_parameters` to more than one, so the screen
 * offers a single input and names which kind it is sending.
 */
export type Proof =
  | { password: string }
  | { code: string }
  | { recovery_code: string }

/** Read the account's second-factor state. */
export function readMfaStatus(signal?: AbortSignal): Promise<MfaStatus> {
  return apiGet<MfaStatus>('/auth/mfa', signal)
}

/**
 * Begin an enrolment.
 *
 * The factor this creates is inert: it is not a second factor until a code
 * confirms it, so abandoning this screen costs nothing and locks nobody out.
 */
export function startTotp(): Promise<TotpEnrolment> {
  return apiSend<TotpEnrolment>('POST', '/auth/mfa/totp/start')
}

/** Confirm the enrolment with a code from the app, and receive the first batch. */
export function confirmTotp(code: string): Promise<RecoveryCodes> {
  return apiSend<RecoveryCodes>('POST', '/auth/mfa/totp/confirm', { code })
}

/** Supersede the current batch of recovery codes with a fresh one. */
export function regenerateRecoveryCodes(proof: Proof): Promise<RecoveryCodes> {
  return apiSend<RecoveryCodes>('POST', '/auth/mfa/recovery_codes', proof)
}

/**
 * Turn the second factor off.
 *
 * This ends every session including the current one — an MFA change is what
 * somebody does when they think they have been compromised — so the caller has
 * to send the user back to sign in rather than continuing as though nothing
 * happened.
 */
export function disableTotp(proof: Proof): Promise<void> {
  return apiSend<void>('DELETE', '/auth/mfa/totp', proof)
}
