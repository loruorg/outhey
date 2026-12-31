/**
 * What the settings hub reads, and the discipline it reads it with.
 *
 * Every shape below was copied from the handlers in
 * `backend/crates/tp-api/src/v1/{system,ai,verification}.rs`, not guessed. A
 * field that is `Option<T>` in the Rust view is `T | null` here and is rendered
 * as "not recorded" — never substituted with a number, a version or a date this
 * screen made up.
 *
 * The second discipline is the one this file exists for. Three of the four
 * configuration facts come from three different endpoints, two of which are
 * permission-scoped, so a failure to read is **not** evidence that something is
 * unconfigured. `Fact<T>` keeps "false" and "we could not look" apart, because
 * collapsing them would let a 403 print as "no AI provider configured" on an
 * instance that has one.
 */

import { ApiError, apiGet, errorText, isAbort } from '../infra/api'
import type { ModelStatus } from '../ai/types'

export { ApiError, apiGet, errorText, isAbort }
export type { ModelStatus }

// ── system ──────────────────────────────────────────────────────────────────

/** Which optional credentials are present. Booleans only — never a value. */
export interface ProvidersConfigured {
  google_oauth: boolean
  microsoft_oauth: boolean
  oidc: boolean
  /** The instance's own transactional relay. False is a working instance. */
  transactional_smtp: boolean
  /** A model provider. False is a working instance. */
  llm: boolean
  /** False means the `local` provider, which is fully supported and default. */
  object_storage: boolean
}

/** Instance-wide switches. */
export interface Features {
  tracking: boolean
  acme: boolean
  public_share_links: boolean
  mcp: boolean
  workspace_provider_keys: boolean
  default_timezone: string
}

/** `GET /system/info`. Unauthenticated; nothing here is a secret. */
export interface SystemInfo {
  object: string
  version: string
  /** Null on a build that was not given one. Never a fabricated sha. */
  git_sha: string | null
  /** Null on a build that was not given one. */
  built_at: string | null
  schema_version: number
  migration_count: number
  public_url: string
  mode: string
  billing_enabled: boolean
  registration_disabled: boolean
  password_login_enabled: boolean
  providers_configured: ProvidersConfigured
  features: Features
  job_kinds: string[]
  uptime_seconds: number
}

// ── verification ────────────────────────────────────────────────────────────

/** The part of `GET /verification/policy` this screen needs. */
export interface VerificationPolicy {
  object: string
  /** Whether a provider with a usable adapter and a key exists for this workspace. */
  verification_configured: boolean
  /** Adapter slugs this build ships. Shipping one is not configuring one. */
  available_adapters: string[]
}

// ── facts ───────────────────────────────────────────────────────────────────

/**
 * One configuration fact, with the reason it is unknown kept intact.
 *
 * `unknown` is a first-class outcome and is rendered as "could not read",
 * because this panel's whole value is that an operator can trust what it says.
 * A panel that prints "not configured" when it means "you are not allowed to
 * see this" is worse than no panel.
 */
export type Fact<T> =
  | { readonly known: true; readonly value: T }
  | { readonly known: false; readonly why: 'forbidden' | 'unavailable'; readonly detail: string }

function unknownFrom(cause: unknown, fallback: string): Fact<never> {
  const forbidden = cause instanceof ApiError && (cause.status === 401 || cause.status === 403)
  return {
    known: false,
    why: forbidden ? 'forbidden' : 'unavailable',
    detail: errorText(cause, fallback),
  }
}

/** Runs a read and turns any failure into an explicit unknown. Never throws for `AbortError`. */
async function fact<T>(read: Promise<T>, fallback: string): Promise<Fact<T>> {
  try {
    return { known: true, value: await read }
  } catch (cause) {
    if (isAbort(cause)) throw cause
    return unknownFrom(cause, fallback)
  }
}

/** Everything the instance-state panel renders, each fact resolved independently. */
export interface InstanceState {
  system: Fact<SystemInfo>
  model: Fact<ModelStatus>
  verification: Fact<VerificationPolicy>
}

/**
 * Reads the three endpoints in parallel. One failing does not blank the others:
 * an operator without `agent:read` still gets a truthful billing and relay line.
 */
export async function readInstanceState(signal?: AbortSignal): Promise<InstanceState> {
  const [system, model, verification] = await Promise.all([
    fact(apiGet<SystemInfo>('/system/info', signal), 'The instance did not answer.'),
    fact(apiGet<ModelStatus>('/ai/model', signal), 'The model status did not load.'),
    fact(
      apiGet<VerificationPolicy>('/verification/policy', signal),
      'The verification policy did not load.',
    ),
  ])
  return { system, model, verification }
}
