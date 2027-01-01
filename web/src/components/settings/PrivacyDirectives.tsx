import { useCallback, useEffect, useState } from 'react'
import {
  DIRECTIVE_KINDS,
  DIRECTIVE_SOURCES,
  errorText,
  isAbort,
  listDirectives,
  recordDirective,
  regimesFor,
  stamp,
  type DirectiveKindOption,
  type DirectiveView,
} from './privacy'
import { Failed, Loading } from '../infra/ui'

/**
 * The register of standing directives: what a subject has told you to do about
 * themselves, indefinitely.
 *
 * Four kinds, out of two statutes that do not line up, and the whole point of
 * the surface is that it refuses to flatten them into one switch. Two of them
 * stop mail leaving this instance because they write a suppression entry the
 * send path already consults. Two of them stop nothing here, because this build
 * contains no code that sells or shares personal information — so there is no
 * disclosure of its own for them to gate, and the acting happens wherever the
 * operator wired a third party in.
 *
 * That difference is shown on the form before the click, not discovered on the
 * row afterwards. A privacy screen that let somebody believe a sale opt-out had
 * been enforced would be the exact failure `docs/self-host/privacy.md` calls
 * "the honest label", and it grades those two **Register only** for this reason.
 */
export default function PrivacyDirectives() {
  const [rows, setRows] = useState<DirectiveView[] | null>(null)
  const [loadError, setLoadError] = useState('')
  const [includeRevoked, setIncludeRevoked] = useState(false)
  const [reloads, setReloads] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    listDirectives(includeRevoked, controller.signal)
      .then((page) => {
        setRows(page.data)
        setLoadError('')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setLoadError(errorText(cause, 'The privacy requests did not load.'))
      })
    return () => controller.abort()
  }, [reloads, includeRevoked])

  const reload = useCallback(() => setReloads((n) => n + 1), [])

  return (
    <section aria-labelledby="directives" className="mt-14">
      <h2 id="directives" className="heading">
        Privacy requests
      </h2>

      <p className="measure record mt-2 text-body-quiet">
        A person can tell you not to sell, share or use their data. Outhey records the request under a code
        made from their address, never the address.
      </p>

      <RecordForm onRecorded={reload} />

      <div className="mt-8 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-2">
        <h3 className="record text-body">Register</h3>
        <label className="record flex items-center gap-2 text-body-quiet">
          <input
            type="checkbox"
            checked={includeRevoked}
            onChange={(event) => setIncludeRevoked(event.target.checked)}
          />
          Include withdrawn
        </label>
      </div>

      {loadError !== '' && rows === null && (
        <Failed what="The privacy requests did not load." detail={loadError} onRetry={reload} />
      )}
      {loadError === '' && rows === null && <Loading what="the directive register" />}

      {rows !== null && rows.length === 0 && (
        <p className="measure record mt-4 text-body-quiet">
          {includeRevoked
            ? 'No directive has been recorded in this workspace.'
            : 'No live directive is on file in this workspace.'}
        </p>
      )}

      {rows !== null && rows.length > 0 && (
        <ul className="mt-4">
          {rows.map((row) => (
            <li key={row.id} className="py-4">
              <Directive row={row} />
            </li>
          ))}
        </ul>
      )}

      <p className="measure record mt-6 text-body-quiet">
        To withdraw a request, use{' '}
        <code className="text-body">DELETE /api/v1/gdpr/directives/&#123;id&#125;?reason=…</code>. The
        person stays blocked from email until you unblock them.
      </p>

      <p className="measure record mt-3 text-body-quiet">
        To look a person up, use{' '}
        <code className="text-body">GET /api/v1/gdpr/directives/check?email=…</code>. Check it before you
        send their data to another service.
      </p>
    </section>
  )
}

// ── the form ────────────────────────────────────────────────────────────────

function RecordForm({ onRecorded }: { onRecorded: () => void }) {
  const [email, setEmail] = useState('')
  const [kindValue, setKindValue] = useState<string>(DIRECTIVE_KINDS[0]?.value ?? '')
  // Widened deliberately: `other` is always a permitted regime, so the state is
  // the server's vocabulary rather than the default kind's own statute.
  const [regime, setRegime] = useState<string>(DIRECTIVE_KINDS[0]?.regime ?? 'gdpr')
  const [source, setSource] = useState('web_form')
  const [evidence, setEvidence] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [refused, setRefused] = useState('')

  const kind: DirectiveKindOption | undefined = DIRECTIVE_KINDS.find((option) => option.value === kindValue)
  const regimes = kind === undefined ? [] : regimesFor(kind)

  const submit = async (event: React.FormEvent) => {
    event.preventDefault()
    setBusy(true)
    setNotice('')
    setRefused('')
    try {
      const recorded = await recordDirective({
        email,
        kind: kindValue,
        regime,
        source,
        evidence_ref: evidence,
      })
      setNotice(
        recorded.stops_sending
          ? 'Recorded. Email to this person has stopped.'
          : 'Recorded. Check this list before you share data with another service.',
      )
      setEmail('')
      setEvidence('')
      onRecorded()
    } catch (cause) {
      setRefused(errorText(cause, 'The directive was not recorded.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form onSubmit={(event) => void submit(event)} className="mt-5">
      <div className="flex flex-col gap-4 sm:max-w-md">
        <label className="record block">
          <span className="text-body-quiet">Email address</span>
          <input
            type="email"
            required
            value={email}
            onChange={(event) => setEmail(event.target.value)}
            className="field mt-1 w-full"
            autoComplete="off"
            spellCheck={false}
          />
        </label>

        <label className="record block">
          <span className="text-body-quiet">What they asked for</span>
          <select
            value={kindValue}
            onChange={(event) => {
              setKindValue(event.target.value)
              const next = DIRECTIVE_KINDS.find((option) => option.value === event.target.value)
              // The statute follows the right. Leaving a stale `ccpa` under an
              // Art. 18 restriction would earn a 422 that is entirely the
              // form's fault.
              setRegime(next?.regime ?? 'other')
            }}
            className="field mt-1 w-full"
          >
            {DIRECTIVE_KINDS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}: {option.citation}
              </option>
            ))}
          </select>
        </label>

        <label className="record block">
          <span className="text-body-quiet">Filed under</span>
          <select
            value={regime}
            onChange={(event) => setRegime(event.target.value)}
            className="field mt-1 w-full"
          >
            {regimes.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>

        <label className="record block">
          <span className="text-body-quiet">How it arrived</span>
          <select
            value={source}
            onChange={(event) => setSource(event.target.value)}
            className="field mt-1 w-full"
          >
            {DIRECTIVE_SOURCES.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>

        <label className="record block">
          <span className="text-body-quiet">Reference (optional)</span>
          <input
            type="text"
            value={evidence}
            onChange={(event) => setEvidence(event.target.value)}
            className="field mt-1 w-full"
            placeholder="A form id, a ticket, a message id"
          />
          <span className="mt-1 block text-body-quiet">Do not enter an email address here.</span>
        </label>
      </div>

      {kind !== undefined && (
        <p className="measure record mt-4 text-body">
          <span className="keyword mr-2">
            {kind.enforcement === 'suppression' ? 'Stops mail' : 'Register only'}
          </span>
          {kind.effect}
        </p>
      )}

      <button type="submit" disabled={busy} className="action mt-4">
        {busy ? 'Recording…' : 'Record this directive'}
      </button>

      <p role="status" aria-live="polite" className="measure record mt-3 text-body">
        {notice || ' '}
      </p>
      {refused !== '' && <p className="measure record mt-1 text-revision">{refused}</p>}

      <p className="measure record mt-3 text-body-quiet">
        If you record the same request twice, Outhey keeps one.
      </p>
    </form>
  )
}

// ── one row ─────────────────────────────────────────────────────────────────

function Directive({ row }: { row: DirectiveView }) {
  const withdrawn = row.revoked_at !== null
  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p className="record text-body">
          {label(row.kind)} <span className="text-body-quiet">· {row.citation}</span>
        </p>
        <p
          className={`record ${withdrawn ? 'text-body-quiet' : row.stops_sending ? 'text-verified' : 'text-conformance'}`}
        >
          {withdrawn ? 'withdrawn' : row.stops_sending ? 'stops mail' : 'register only'}
        </p>
      </div>

      <dl className="record mt-2 grid grid-cols-[9rem_1fr] gap-x-4 gap-y-1">
        <dt className="text-body-quiet">Subject</dt>
        <dd className="min-w-0">
          <code className="break-all text-body">{row.subject_sha256}</code>
        </dd>
        <dt className="text-body-quiet">Filed under</dt>
        <dd className="text-body">{regimeLabel(row.regime)}</dd>
        <dt className="text-body-quiet">Requested</dt>
        <dd className="text-body">{stamp(row.requested_at)}</dd>
        <dt className="text-body-quiet">Recorded</dt>
        <dd className="text-body">
          {stamp(row.recorded_at)} <span className="text-body-quiet">by {row.actor_kind}</span>
        </dd>
        <dt className="text-body-quiet">Intake</dt>
        <dd className="text-body">
          {sourceLabel(row.source)}
          {row.evidence_ref !== null && <span className="text-body-quiet"> · {row.evidence_ref}</span>}
        </dd>
        {withdrawn && (
          <>
            <dt className="text-body-quiet">Withdrawn</dt>
            <dd className="text-body">
              {stamp(row.revoked_at)}
              {row.revocation_reason !== null && (
                <span className="text-body-quiet"> · {row.revocation_reason}</span>
              )}
            </dd>
          </>
        )}
      </dl>

      {withdrawn && row.enforcement === 'suppression' && (
        <p className="measure record mt-2 text-body-quiet">
          This request was withdrawn. The person stays blocked from email until you unblock them.
        </p>
      )}
    </div>
  )
}

/** The kind, in words, falling back to the server's own token if it is newer. */
function label(kind: string): string {
  return DIRECTIVE_KINDS.find((option) => option.value === kind)?.label ?? kind
}

function regimeLabel(regime: string): string {
  switch (regime) {
    case 'gdpr':
      return 'GDPR'
    case 'ccpa':
      return 'CCPA / CPRA'
    case 'other':
      return 'Neither statute'
    default:
      return regime
  }
}

function sourceLabel(source: string): string {
  return DIRECTIVE_SOURCES.find((option) => option.value === source)?.label ?? source
}
