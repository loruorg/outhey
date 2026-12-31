import { useCallback, useEffect, useState } from 'react'
import { encodeQr } from './qr'
import {
  confirmTotp,
  disableTotp,
  errorText,
  isAbort,
  readMfaStatus,
  regenerateRecoveryCodes,
  startTotp,
  type MfaStatus,
  type Proof,
  type TotpEnrolment,
} from './mfa'
import { CopyButton, Failed, Loading, useCopy } from '../infra/ui'
import { useGoToGuard } from '../infra/opsUi'

/**
 * Account security: the second factor, and the codes that get you back in
 * without it.
 *
 * Operate mode. Two things on this screen are irreversible from the user's side
 * — the recovery codes are shown once and never again, and disabling MFA ends
 * every session including this one — so both are stated in words *before* the
 * action, not confirmed after it. The recovery list is the sharper of the two:
 * a user who closes it without saving has no way to recover an account whose
 * phone is lost, and no support desk on a self-hosted instance to ask.
 *
 * What this screen deliberately does not do:
 *
 *   - It never re-renders codes it has already shown. There is no endpoint that
 *     returns them, and inventing a "show again" affordance backed by nothing
 *     would be the worst kind of lie.
 *   - It shows the count of remaining codes from `GET /auth/mfa` and never
 *     estimates it. Before that route existed the count had no source at all.
 *   - The QR is drawn from the `otpauth://` URI in the browser. No image
 *     service is contacted, because doing so would put the seed in a third
 *     party's request log.
 */

type Phase =
  | { kind: 'idle' }
  | { kind: 'enrolling'; enrolment: TotpEnrolment }
  | { kind: 'codes'; codes: string[]; reason: 'enrolled' | 'regenerated' }

export default function Security() {
  const [status, setStatus] = useState<MfaStatus | null>(null)
  const [loadError, setLoadError] = useState('')
  const [reloads, setReloads] = useState(0)
  const [phase, setPhase] = useState<Phase>({ kind: 'idle' })
  const guard = useGoToGuard()

  useEffect(() => {
    const controller = new AbortController()
    readMfaStatus(controller.signal)
      .then((next) => {
        setStatus(next)
        setLoadError('')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setLoadError(errorText(cause, 'The second-factor state did not load.'))
      })
    return () => controller.abort()
  }, [reloads])

  // The `g` prefix belongs to the shell. Without this guard the trailing letter
  // of `g k` would be eaten by any local handler this screen adds later.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      guard(event)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [guard])

  const reload = useCallback(() => setReloads((n) => n + 1), [])

  if (loadError !== '' && status === null) {
    return <Failed what="The second-factor state did not load." detail={loadError} onRetry={reload} />
  }
  if (status === null) return <Loading what="your security settings" />

  return (
    <div className="mx-auto w-full max-w-3xl px-6 py-8">
      {phase.kind === 'codes' ? (
        <RecoveryCodeSheet
          codes={phase.codes}
          reason={phase.reason}
          onDone={() => {
            setPhase({ kind: 'idle' })
            reload()
          }}
        />
      ) : phase.kind === 'enrolling' ? (
        <Enrolment
          enrolment={phase.enrolment}
          onCancel={() => setPhase({ kind: 'idle' })}
          onConfirmed={(codes) => setPhase({ kind: 'codes', codes, reason: 'enrolled' })}
        />
      ) : (
        <Overview
          status={status}
          onStarted={(enrolment) => setPhase({ kind: 'enrolling', enrolment })}
          onRegenerated={(codes) => setPhase({ kind: 'codes', codes, reason: 'regenerated' })}
          onChanged={reload}
        />
      )}
    </div>
  )
}

// ── Overview ────────────────────────────────────────────────────────────────

function Overview({
  status,
  onStarted,
  onRegenerated,
  onChanged,
}: {
  status: MfaStatus
  onStarted: (enrolment: TotpEnrolment) => void
  onRegenerated: (codes: string[]) => void
  onChanged: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const begin = async () => {
    setBusy(true)
    setError('')
    try {
      onStarted(await startTotp())
    } catch (cause) {
      setError(errorText(cause, 'The enrolment could not be started.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <section>
        <h2 className="font-display text-lg font-semibold text-body">Two-factor authentication</h2>
        <p className="measure record mt-2 text-body-quiet">
          A time-based code from an authenticator app, required after your password. It is the one
          control that still holds when a password has been reused, phished or leaked.
        </p>

        <dl className="mt-6 border-t border-stock-rule">
          <div className="flex items-baseline justify-between gap-4 border-b border-stock-rule py-3">
            <dt className="record text-body-quiet">Status</dt>
            <dd className={`record ${status.enabled ? 'text-verified' : 'text-body-quiet'}`}>
              {status.enabled ? 'Enabled' : 'Not enabled'}
            </dd>
          </div>
          <div className="flex items-baseline justify-between gap-4 border-b border-stock-rule py-3">
            <dt className="record text-body-quiet">Required for sensitive operations</dt>
            <dd
              className={`record ${
                status.workspace_requires_mfa === true ? 'text-verified' : 'text-body-quiet'
              }`}
            >
              {status.workspace_requires_mfa === null
                ? 'No active workspace'
                : status.workspace_requires_mfa
                  ? 'Yes, in this workspace'
                  : 'No, in this workspace'}
            </dd>
          </div>
          {status.enabled && (
            <div className="flex items-baseline justify-between gap-4 border-b border-stock-rule py-3">
              <dt className="record text-body-quiet">Recovery codes remaining</dt>
              <dd
                className={`record ${
                  status.recovery_codes_remaining === 0
                    ? 'text-revision'
                    : status.recovery_codes_remaining <= 2
                      ? 'text-conformance'
                      : 'text-body'
                }`}
              >
                {status.recovery_codes_remaining}
              </dd>
            </div>
          )}
        </dl>

        {/*
          Enrolling a factor and being required to use one are separate facts,
          and conflating them is the failure this paragraph exists to prevent: a
          user reading a screen full of second-factor controls will otherwise
          assume the operations below are gated when the workspace switch is
          off and `require_fresh_mfa` returns immediately. Only the operations
          that actually call it are named — billing and mailbox connection are
          deliberately absent because no call site gates them today.

          The "no endpoint sets it" sentence is not a hedge: `workspace_preference`
          is written by exactly one statement in the whole backend, an insert of
          a bare row, and there is no `update workspace_preference` anywhere. So
          on any instance that has not been edited by hand, this reads "No", and
          telling the user an owner could switch it on in the UI would be
          pointing them at a control that does not exist.
        */}
        <p className="measure record mt-6 text-body-quiet">
          {status.workspace_requires_mfa === null
            ? 'Re-entering a second factor before a sensitive operation is a per-workspace setting, and you have no active workspace, so there is no policy to report here.'
            : status.workspace_requires_mfa
              ? 'This workspace requires a recently-entered second factor before deleting the workspace, transferring ownership, changing or removing a member, sending an invite, and creating, editing, rolling or revoking an API key.'
              : 'This workspace does not require a second factor for sensitive operations, so deleting the workspace, transferring ownership, changing members, sending invites and managing API keys need only your existing session — enrolling below protects your sign-in, not those operations. This build ships no endpoint that turns the requirement on, and it is off by default, so changing it today means editing the workspace record in the database directly.'}{' '}
          An API key is exempt either way, by design: a key cannot present a
          second factor, so requests authenticated with one are never asked for
          it. Treat a key as equivalent to the operations its scopes allow.
        </p>

        {status.enabled && status.recovery_codes_remaining === 0 && (
          <p className="measure record mt-4 text-revision">
            You have no recovery codes left. If you lose your authenticator you will not be able to
            sign in, and a self-hosted instance has no support desk that can let you back in.
            Generate a new set.
          </p>
        )}
        {status.enabled && status.recovery_codes_remaining > 0 && status.recovery_codes_remaining <= 2 && (
          <p className="measure record mt-4 text-conformance">
            Only {status.recovery_codes_remaining} recovery{' '}
            {status.recovery_codes_remaining === 1 ? 'code is' : 'codes are'} left. Generating a new
            set replaces the old one.
          </p>
        )}

        {error !== '' && <p className="measure record mt-4 text-revision">{error}</p>}

        {!status.enabled && (
          <button
            type="button"
            onClick={() => void begin()}
            disabled={busy}
            className="record mt-6 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-60"
          >
            {busy ? 'Starting…' : 'Set up two-factor authentication'}
          </button>
        )}
      </section>

      {status.enabled && (
        <>
          <ProofAction
            title="Generate new recovery codes"
            description="Replaces every code in your current set. The old codes stop working immediately, and the new ones are shown once."
            submitLabel="Generate new codes"
            onSubmit={async (proof) => {
              const result = await regenerateRecoveryCodes(proof)
              onRegenerated(result.recovery_codes)
            }}
          />
          <ProofAction
            title="Turn off two-factor authentication"
            description="Your account will be protected by its password alone. Every session is ended, including this one, so you will be signed out and have to sign in again."
            submitLabel="Turn off two-factor"
            destructive
            onSubmit={async (proof) => {
              await disableTotp(proof)
              // Every session was just revoked, this one included. Staying on
              // the page would show a screen backed by a dead cookie.
              window.location.href = '/'
            }}
            onDone={onChanged}
          />
        </>
      )}
    </div>
  )
}

// ── Enrolment ───────────────────────────────────────────────────────────────

function Enrolment({
  enrolment,
  onCancel,
  onConfirmed,
}: {
  enrolment: TotpEnrolment
  onCancel: () => void
  onConfirmed: (codes: string[]) => void
}) {
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const copy = useCopy()

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const result = await confirmTotp(code)
      onConfirmed(result.recovery_codes)
    } catch (cause) {
      setError(errorText(cause, 'That code was not accepted.'))
      setCode('')
    } finally {
      setBusy(false)
    }
  }

  return (
    <section>
      <h2 className="font-display text-lg font-semibold text-body">
        Set up two-factor authentication
      </h2>
      <p className="measure record mt-2 text-body-quiet">
        Scan this with an authenticator app, then enter the six-digit code it shows. Nothing is
        enabled until that code is accepted — if the scan went wrong, the code will not match and
        your account is untouched.
      </p>

      <div className="mt-6 flex flex-col gap-6 sm:flex-row sm:items-start">
        <Qr uri={enrolment.otpauth_uri} />

        <div className="min-w-0 flex-1">
          <h3 className="record text-body">Or enter the key by hand</h3>
          <p className="measure record mt-1 text-body-quiet">
            Use this if the camera will not focus, or if your app has no scanner.
          </p>
          <div className="mt-3 flex items-start gap-2">
            <code className="record min-w-0 flex-1 break-all border border-stock-rule bg-stock-sunk px-3 py-2 text-body">
              {enrolment.secret.replace(/(.{4})/g, '$1 ').trim()}
            </code>
            <CopyButton
              value={enrolment.secret}
              label="Copy the setup key"
              copyKey="secret"
              state={copy}
              onCopy={copy.copy}
            />
          </div>
          {copy.failed && (
            <p className="record mt-2 text-revision">
              This browser would not let the page copy. Select the key and copy it yourself.
            </p>
          )}
        </div>
      </div>

      <form onSubmit={(event) => void submit(event)} className="mt-8 border-t border-stock-rule pt-6">
        <label htmlFor="totp-code" className="record block text-body">
          Six-digit code from your app
        </label>
        <div className="mt-2 flex flex-wrap items-center gap-3">
          <input
            id="totp-code"
            value={code}
            onChange={(event) => setCode(event.target.value)}
            inputMode="numeric"
            autoComplete="one-time-code"
            // Not `maxLength=6`: the field accepts the spaced grouping some apps
            // display, and the server strips spaces and hyphens before checking.
            maxLength={16}
            autoFocus
            aria-describedby={error === '' ? undefined : 'totp-error'}
            className="record w-40 border border-stock-rule bg-stock px-3 py-2 tracking-widest text-body focus:border-ink focus:outline-none"
          />
          <button
            type="submit"
            disabled={busy || code.trim() === ''}
            className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-60"
          >
            {busy ? 'Checking…' : 'Confirm and enable'}
          </button>
          <button
            type="button"
            onClick={onCancel}
            className="record px-2 py-2 text-body-quiet underline decoration-stock-rule underline-offset-4 transition-colors duration-150 hover:text-body"
          >
            Cancel
          </button>
        </div>
        {error !== '' && (
          <p id="totp-error" role="alert" className="measure record mt-3 text-revision">
            {error}
          </p>
        )}
      </form>
    </section>
  )
}

/**
 * The enrolment QR, drawn as an SVG from the matrix.
 *
 * `shape-rendering="crispEdges"` matters: without it a browser antialiases the
 * module boundaries and a phone camera reads the blur as noise.
 */
function Qr({ uri }: { uri: string }) {
  let matrix: boolean[][]
  try {
    matrix = encodeQr(uri)
  } catch {
    // An encoder that cannot represent this URI must say so, not draw a QR that
    // scans to the wrong secret. The manual key beside it still works.
    return (
      <p className="measure record max-w-56 border border-stock-rule bg-stock-sunk px-3 py-3 text-revision">
        This enrolment URI is too long to draw as a QR code. Enter the key by hand instead — it is
        the same secret.
      </p>
    )
  }

  const quiet = 4 // The standard's four-module quiet zone; scanners rely on it.
  const span = matrix.length + quiet * 2

  return (
    <svg
      viewBox={`0 0 ${span} ${span}`}
      width="208"
      height="208"
      role="img"
      aria-label="QR code for enrolling an authenticator app"
      className="shrink-0 border border-stock-rule"
      shapeRendering="crispEdges"
    >
      <rect width={span} height={span} fill="var(--color-stock)" />
      {matrix.map((row, r) =>
        row.map((dark, c) =>
          dark ? (
            <rect
              key={`${r}-${c}`}
              x={c + quiet}
              y={r + quiet}
              width={1}
              height={1}
              fill="var(--color-ink)"
            />
          ) : null,
        ),
      )}
    </svg>
  )
}

// ── Recovery codes, shown once ──────────────────────────────────────────────

function RecoveryCodeSheet({
  codes,
  reason,
  onDone,
}: {
  codes: string[]
  reason: 'enrolled' | 'regenerated'
  onDone: () => void
}) {
  const [acknowledged, setAcknowledged] = useState(false)
  const copy = useCopy()
  const asText = codes.join('\n')

  return (
    <section>
      <h2 className="font-display text-lg font-semibold text-body">
        {reason === 'enrolled'
          ? 'Two-factor authentication is on'
          : 'Your new recovery codes'}
      </h2>

      {/* The whole point of this screen. Stated before the codes, in the
          strongest terms the copy allows, because it is true and irreversible. */}
      <p className="measure record mt-3 border-l-2 border-revision pl-3 text-body">
        <strong className="font-semibold">These codes are shown once.</strong> This is the only time
        they will ever be displayed. There is no page and no endpoint that can show them again — if
        you lose them and lose your authenticator, nobody can get you back into this account. Save
        them somewhere you will still have if your phone is gone.
      </p>

      <p className="measure record mt-3 text-body-quiet">
        Each code works once, in place of a six-digit code.{' '}
        {reason === 'regenerated' && 'Your previous codes have stopped working. '}
        Using one does not turn two-factor off.
      </p>

      <ul className="mt-5 grid grid-cols-2 gap-x-6 gap-y-1 border-y border-stock-rule py-4 sm:grid-cols-2">
        {codes.map((code) => (
          <li key={code} className="record text-body tabular-nums">
            {code}
          </li>
        ))}
      </ul>

      <div className="mt-4 flex flex-wrap items-center gap-4">
        <button
          type="button"
          onClick={() => copy.copy('codes', asText)}
          className="record border border-stock-rule px-3 py-2 text-body transition-colors duration-150 hover:bg-stock-sunk"
        >
          {copy.copied === 'codes' ? 'Copied' : 'Copy all'}
        </button>
        <a
          // A download is the affordance that survives a closed tab. The blob is
          // built from state already in the page; nothing is uploaded.
          href={`data:text/plain;charset=utf-8,${encodeURIComponent(
            `outhey recovery codes\nSaved ${new Date().toISOString()}\nEach code works once.\n\n${asText}\n`,
          )}`}
          download="outhey-recovery-codes.txt"
          className="record text-body underline decoration-stock-rule underline-offset-4 transition-colors duration-150 hover:text-conformance"
        >
          Download as a text file
        </a>
      </div>
      {copy.failed && (
        <p className="record mt-2 text-revision">
          This browser would not let the page copy. Select the codes and copy them yourself, or use
          the download.
        </p>
      )}

      <label className="record mt-8 flex items-start gap-2 text-body">
        <input
          type="checkbox"
          checked={acknowledged}
          onChange={(event) => setAcknowledged(event.target.checked)}
          className="mt-1"
        />
        <span className="measure">I have saved these codes somewhere safe.</span>
      </label>

      <button
        type="button"
        onClick={onDone}
        disabled={!acknowledged}
        className="record mt-4 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-60"
      >
        Done
      </button>
    </section>
  )
}

// ── A step-up-protected action ──────────────────────────────────────────────

/**
 * An action the API will only take with a fresh proof of identity.
 *
 * Collapsed until asked for, because both actions it hosts are ones a user
 * should have to mean. The proof kind is chosen explicitly rather than guessed
 * from the input's shape: the API refuses a body carrying more than one, and
 * "six digits" is ambiguous between a TOTP code and part of a password.
 */
function ProofAction({
  title,
  description,
  submitLabel,
  destructive = false,
  onSubmit,
  onDone,
}: {
  title: string
  description: string
  submitLabel: string
  destructive?: boolean
  onSubmit: (proof: Proof) => Promise<void>
  onDone?: () => void
}) {
  const [open, setOpen] = useState(false)
  const [kind, setKind] = useState<'code' | 'password' | 'recovery_code'>('code')
  const [value, setValue] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const proof: Proof =
        kind === 'password'
          ? { password: value }
          : kind === 'recovery_code'
            ? { recovery_code: value }
            : { code: value }
      await onSubmit(proof)
      setValue('')
      setOpen(false)
      onDone?.()
    } catch (cause) {
      setError(errorText(cause, 'That proof was not accepted.'))
      setValue('')
    } finally {
      setBusy(false)
    }
  }

  const label =
    kind === 'password'
      ? 'Your account password'
      : kind === 'recovery_code'
        ? 'One of your recovery codes'
        : 'A six-digit code from your app'

  return (
    <section className="mt-10 border-t border-stock-rule pt-6">
      <h3 className={`record ${destructive ? 'text-revision' : 'text-body'}`}>{title}</h3>
      <p className="measure record mt-1 text-body-quiet">{description}</p>

      {!open ? (
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="record mt-3 border border-stock-rule px-3 py-2 text-body transition-colors duration-150 hover:bg-stock-sunk"
        >
          {submitLabel}
        </button>
      ) : (
        <form onSubmit={(event) => void submit(event)} className="mt-4">
          <fieldset>
            <legend className="record text-body-quiet">Confirm with</legend>
            <div className="mt-2 flex flex-wrap gap-4">
              {(
                [
                  ['code', 'Authenticator code'],
                  ['password', 'Password'],
                  ['recovery_code', 'Recovery code'],
                ] as const
              ).map(([option, optionLabel]) => (
                <label key={option} className="record flex items-center gap-2 text-body">
                  <input
                    type="radio"
                    name={`${title}-proof`}
                    checked={kind === option}
                    onChange={() => {
                      setKind(option)
                      setValue('')
                    }}
                  />
                  {optionLabel}
                </label>
              ))}
            </div>
          </fieldset>

          <label htmlFor={`${title}-value`} className="record mt-4 block text-body">
            {label}
          </label>
          <div className="mt-2 flex flex-wrap items-center gap-3">
            <input
              id={`${title}-value`}
              value={value}
              onChange={(event) => setValue(event.target.value)}
              type={kind === 'password' ? 'password' : 'text'}
              inputMode={kind === 'code' ? 'numeric' : 'text'}
              autoComplete={kind === 'password' ? 'current-password' : 'one-time-code'}
              className="record w-64 border border-stock-rule bg-stock px-3 py-2 text-body focus:border-ink focus:outline-none"
            />
            <button
              type="submit"
              disabled={busy || value === ''}
              className={`record px-4 py-2 text-reverse transition-colors duration-150 disabled:opacity-60 ${
                destructive ? 'bg-revision hover:opacity-90' : 'bg-ink hover:bg-ink-raised'
              }`}
            >
              {busy ? 'Working…' : submitLabel}
            </button>
            <button
              type="button"
              onClick={() => {
                setOpen(false)
                setValue('')
                setError('')
              }}
              className="record px-2 py-2 text-body-quiet underline decoration-stock-rule underline-offset-4 transition-colors duration-150 hover:text-body"
            >
              Cancel
            </button>
          </div>
          {error !== '' && (
            <p role="alert" className="measure record mt-3 text-revision">
              {error}
            </p>
          )}
        </form>
      )}
    </section>
  )
}
