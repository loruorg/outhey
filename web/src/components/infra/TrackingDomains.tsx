import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CopyButton, Empty, Failed, Heading, Loading, relative, useCopy } from './ui'
import { errorText, isAbort } from './api'
import {
  CERT_MODE_LABEL,
  CERT_STATE_LABEL,
  CHECK_KIND_LABEL,
  DNS_OK_BUT_NOT_SERVING,
  TRACKING_STATE_LABEL,
  TRACKING_STEPS,
  apiGet,
  postIdempotent,
  stepIndex,
} from './deliverability'
import type {
  Certificate,
  TrackingCheckPage,
  TrackingDomain,
  TrackingDomainPage,
} from './deliverability'

/**
 * Tracking domains: the record to publish, whether it resolves, and whether a
 * certificate exists for it.
 *
 * **The two facts are kept apart on purpose.** A tracking host whose CNAME is
 * perfect and whose certificate is missing serves nothing — every tracked link
 * in every message on that host fails with a TLS error — and one green tick
 * covering both is how that ships unnoticed. `DNS_OK_BUT_NOT_SERVING` is the
 * set of states where the DNS looks finished and the links do not work; the
 * screen refuses to imply otherwise.
 *
 * **The proxied CNAME is named, not merely failed.** Cloudflare's orange cloud
 * (and every equivalent) terminates the TLS handshake at the provider, so
 * on-demand issuance for this hostname never runs here. The symptom looks
 * nothing like the cause, which is why "verification failed" is the least
 * useful thing this screen could say, and why the API returns `proxy.detected`
 * with the value it actually saw.
 */

/** How long the confirmation flash on a state change lasts. */
const FLASH_MS = 1400

/**
 * How many hosts and how many checks one page asks for.
 *
 * Named rather than inlined because the truncation notice prints the number
 * back to the operator ("showing the newest N"). Spelling it twice is how that
 * sentence quietly starts lying the day somebody changes the query string.
 */
const HOST_PAGE = 200
const CHECK_PAGE = 25

export default function TrackingDomains() {
  const [hosts, setHosts] = useState<TrackingDomain[]>([])
  const [hasMore, setHasMore] = useState(false)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')

  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [cursor, setCursor] = useState(0)

  const [hostname, setHostname] = useState('')
  const [adding, setAdding] = useState(false)
  const [addError, setAddError] = useState('')

  const [verifying, setVerifying] = useState(false)
  const [verifyError, setVerifyError] = useState('')
  /** What the last verify changed, for the live region. Never a stale sentence. */
  const [announcement, setAnnouncement] = useState('')
  const [flash, setFlash] = useState(false)

  const [cert, setCert] = useState<Certificate | null>(null)
  const [certState, setCertState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [certError, setCertError] = useState('')

  const [checks, setChecks] = useState<TrackingCheckPage | null>(null)
  const [checksError, setChecksError] = useState('')

  const [now, setNow] = useState(() => Date.now())
  const clipboard = useCopy()
  const flashTimer = useRef<number | undefined>(undefined)
  const rowRefs = useRef<Map<string, HTMLButtonElement>>(new Map())

  // A tab left open all afternoon is the normal case here: the operator is in
  // the registrar's tab, not this one.
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30_000)
    return () => window.clearInterval(timer)
  }, [])
  useEffect(() => () => window.clearTimeout(flashTimer.current), [])

  const load = useCallback((signal?: AbortSignal) => {
    setState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
    setError('')
    apiGet<TrackingDomainPage>(`/tracking_domains?limit=${HOST_PAGE}`, signal)
      .then((page) => {
        const next = page.data ?? []
        setHosts(next)
        setHasMore(Boolean(page.has_more))
        setSelectedId((prev) => prev ?? next[0]?.id ?? null)
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setError(errorText(cause, 'Tracking domains could not be read.'))
        setState('error')
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  const selected = useMemo(
    () => hosts.find((entry) => entry.id === selectedId) ?? null,
    [hosts, selectedId],
  )

  // Certificate and check history follow the selection. Both are separate
  // requests because both are separate facts.
  useEffect(() => {
    if (!selectedId) return undefined
    const controller = new AbortController()
    setCertState('loading')
    setCertError('')
    setCert(null)
    setChecks(null)
    setChecksError('')
    setVerifyError('')
    setAnnouncement('')

    apiGet<Certificate>(`/tracking_domains/${selectedId}/certificate`, controller.signal)
      .then((next) => {
        setCert(next)
        setCertState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setCertError(errorText(cause, 'Certificate status could not be read.'))
        setCertState('error')
      })

    apiGet<TrackingCheckPage>(
      `/tracking_domains/${selectedId}/checks?limit=${CHECK_PAGE}`,
      controller.signal,
    )
      .then(setChecks)
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        // The history is context; its failure must not take the record away.
        setChecksError(errorText(cause, 'The check history could not be read.'))
      })

    return () => controller.abort()
  }, [selectedId])

  const register = async () => {
    const trimmed = hostname.trim()
    if (trimmed.length === 0) return
    setAdding(true)
    setAddError('')
    try {
      const created = await postIdempotent<TrackingDomain>('/tracking_domains', {
        hostname: trimmed,
      })
      setHosts((prev) => [created, ...prev.filter((entry) => entry.id !== created.id)])
      setSelectedId(created.id)
      setCursor(0)
      setHostname('')
    } catch (cause) {
      setAddError(errorText(cause, 'That host could not be registered.'))
    } finally {
      setAdding(false)
    }
  }

  const verify = async () => {
    if (!selected) return
    const before = selected.state
    const beforeServing = selected.serving_links
    setVerifying(true)
    setVerifyError('')
    setAnnouncement('')
    try {
      const next = await postIdempotent<TrackingDomain>(
        `/tracking_domains/${selected.id}/verify`,
      )
      setHosts((prev) => prev.map((entry) => (entry.id === next.id ? next : entry)))
      // Motion has to mean something: the stepper only flashes when the step
      // actually moved. A flash on an unchanged result would teach the operator
      // to ignore it.
      if (next.state !== before || next.serving_links !== beforeServing) {
        setFlash(true)
        window.clearTimeout(flashTimer.current)
        flashTimer.current = window.setTimeout(() => setFlash(false), FLASH_MS)
      }
      setAnnouncement(
        next.serving_links
          ? `${next.hostname} is serving links.`
          : `${next.hostname}: ${TRACKING_STATE_LABEL[next.state] ?? next.state}. ${
              next.proxy.detected
                ? 'The record resolves through a proxy.'
                : (next.verification.failure_reason ?? 'No certificate is serving yet.')
            }`,
      )
      // The certificate is a different subsystem and may have moved too.
      apiGet<Certificate>(`/tracking_domains/${next.id}/certificate`)
        .then(setCert)
        .catch(() => {
          /* the summary on the row is still true; the long form is optional */
        })
      apiGet<TrackingCheckPage>(`/tracking_domains/${next.id}/checks?limit=${CHECK_PAGE}`)
        .then(setChecks)
        .catch(() => {
          /* history is context */
        })
    } catch (cause) {
      setVerifyError(errorText(cause, 'The check did not run.'))
    } finally {
      setVerifying(false)
    }
  }

  // Keyboard model, matching the shell and the inbox: j/k walk the list, Enter
  // opens, and everything is inert while the operator is typing a hostname.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))
      ) {
        return
      }
      if (hosts.length === 0) return

      const step = (delta: number) => {
        setCursor((prev) => {
          const next = Math.min(Math.max(prev + delta, 0), hosts.length - 1)
          const row = hosts[next]
          if (row) rowRefs.current.get(row.id)?.scrollIntoView({ block: 'nearest' })
          return next
        })
      }

      switch (event.key) {
        case 'j':
          event.preventDefault()
          step(1)
          break
        case 'k':
          event.preventDefault()
          step(-1)
          break
        case 'Enter':
        case 'o': {
          const row = hosts[cursor]
          if (row) {
            event.preventDefault()
            setSelectedId(row.id)
          }
          break
        }
        default:
          break
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [cursor, hosts])

  return (
    <div className="flex min-h-0 flex-1 flex-col xl:flex-row">
      {/* Register + list */}
      <div className="flex min-h-0 shrink-0 flex-col border-stock-rule xl:w-80 xl:border-r">
        <div className="border-b border-stock-rule px-6 py-4">
          <Heading>Register a tracking host</Heading>
          <p className="measure record mt-1 text-body-quiet">
            It must be a subdomain of a domain you already send from. An unrelated tracking
            hostname is the shape of a phishing link and moves link reputation off the domain
            that earns it.
          </p>
          <label className="record mt-3 block text-body-quiet" htmlFor="tracking-hostname">
            Hostname
          </label>
          <input
            id="tracking-hostname"
            type="text"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            value={hostname}
            onChange={(event) => setHostname(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') void register()
            }}
            placeholder="links.yourdomain.com"
            className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
          />
          <button
            type="button"
            disabled={adding || hostname.trim().length === 0}
            onClick={() => void register()}
            className="record mt-2 w-full bg-ink px-4 py-1.5 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:cursor-not-allowed disabled:opacity-50"
          >
            {adding ? 'Registering…' : 'Register'}
          </button>
          {addError ? <p className="measure record mt-2 text-revision">{addError}</p> : null}
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto">
          {state === 'loading' && <Loading what="tracking hosts" />}
          {state === 'error' && (
            <Failed what="Tracking domains did not load." detail={error} onRetry={() => load()} />
          )}
          {state === 'ready' && hosts.length === 0 && (
            <Empty headline="No tracking hosts yet">
              <p>
                Register one above. You will get the exact record to paste into your registrar,
                and this screen re-checks it on a two-minute cadence, so the row changes while
                you are still in the other tab.
              </p>
              <p>
                Until a tracking host is active, campaigns that use link tracking have nowhere to
                send the click through.
              </p>
            </Empty>
          )}
          {state === 'ready' && hosts.length > 0 && (
            <>
              <ul>
                {hosts.map((entry, index) => {
                  const isCursor = index === cursor
                  return (
                    <li key={entry.id}>
                      <button
                        type="button"
                        ref={(node) => {
                          if (node) rowRefs.current.set(entry.id, node)
                          else rowRefs.current.delete(entry.id)
                        }}
                        onClick={() => {
                          setSelectedId(entry.id)
                          setCursor(index)
                        }}
                        aria-current={entry.id === selectedId ? 'true' : undefined}
                        className={`block w-full border-b border-stock-rule px-6 py-2 text-left transition-colors duration-150 ${
                          entry.id === selectedId || isCursor
                            ? 'bg-stock-sunk'
                            : 'hover:bg-stock-sunk'
                        }`}
                      >
                        <span className="record block truncate text-body">{entry.hostname}</span>
                        <span
                          className={`record block ${
                            entry.serving_links
                              ? 'text-verified'
                              : entry.proxy.detected || entry.state === 'failed'
                                ? 'text-revision'
                                : 'text-conformance'
                          }`}
                        >
                          {TRACKING_STATE_LABEL[entry.state] ?? entry.state}
                        </span>
                      </button>
                    </li>
                  )
                })}
              </ul>
              {hasMore ? (
                <p className="record px-6 py-3 text-body-quiet">
                  Showing the newest {HOST_PAGE}. Older hosts exist and are not on this page.
                </p>
              ) : null}
            </>
          )}
        </div>

        <p className="record border-t border-stock-rule px-6 py-2 text-body-quiet">
          <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>Enter</kbd> open · <kbd>?</kbd> all shortcuts
        </p>
      </div>

      {/* Detail */}
      <div className="min-h-0 min-w-0 flex-1 overflow-y-auto">
        {state === 'ready' && hosts.length > 0 && !selected && (
          <p className="record px-6 py-8 text-body-quiet">Choose a tracking host.</p>
        )}

        {selected && (
          <>
            <section
              className={`border-b border-stock-rule px-6 py-5 transition-colors duration-700 ${
                flash ? 'bg-conformance/15' : 'bg-transparent'
              }`}
            >
              <Heading>{selected.hostname}</Heading>

              {/* The single sentence that matters. Serving or not serving —
                  never inferred from the DNS half alone. */}
              <p
                className={`record mt-1 ${
                  selected.serving_links ? 'text-verified' : 'text-conformance'
                }`}
              >
                {selected.serving_links
                  ? 'Tracked links on this host work right now.'
                  : 'Tracked links on this host do not work yet.'}
              </p>
              {DNS_OK_BUT_NOT_SERVING.has(selected.state) && !selected.serving_links ? (
                <p className="measure record mt-1 text-body-quiet">
                  DNS is not the whole job. This host needs a certificate for its exact name
                  before a click can be redirected, and that is a separate subsystem — see below.
                </p>
              ) : null}
              {selected.state_reason ? (
                <p className="measure record mt-1 text-body-quiet">{selected.state_reason}</p>
              ) : null}

              <Lifecycle state={selected.state} />

              <p className="record mt-4 text-body-quiet">
                Last checked {relative(selected.verification.last_attempt_at, now)} · next
                automatic check {relative(selected.next_check_at, now)} ·{' '}
                {selected.warm_in_warmup
                  ? 'warmup mail carries this host, so it earns its own reputation'
                  : 'warmup mail does not carry this host'}
              </p>

              <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2">
                <button
                  type="button"
                  disabled={verifying}
                  onClick={() => void verify()}
                  className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {verifying ? 'Checking DNS…' : 'Verify now'}
                </button>
                <span className="record text-body-quiet">
                  DNS only. This instance never fetches your tracking host to prove it.
                </span>
              </div>
              {verifyError ? (
                <p className="measure record mt-2 text-revision">{verifyError}</p>
              ) : null}

              {/* Async results are announced, because the operator is often
                  looking at the registrar tab when this resolves. */}
              <p role="status" aria-live="polite" className="sr-only">
                {announcement}
              </p>
            </section>

            {selected.proxy.detected ? <ProxyFinding host={selected} /> : null}

            {!selected.proxy.detected && selected.verification.failure_reason ? (
              <section className="border-b border-stock-rule px-6 py-5">
                <Heading>What the check found</Heading>
                <p className="measure record mt-1 text-revision">
                  {selected.verification.failure_reason}
                </p>
              </section>
            ) : null}

            <RecordToPublish host={selected} clipboard={clipboard} />

            <CertificateSection
              state={certState}
              cert={cert}
              error={certError}
              summaryState={selected.certificate.state}
              summaryServing={selected.certificate.serving}
              now={now}
            />

            <ChecksTable page={checks} error={checksError} now={now} />
          </>
        )}
      </div>
    </div>
  )
}

// ── the lifecycle, as a progression ─────────────────────────────────────────

/**
 * Four steps, drawn as a rail that fills.
 *
 * The motion is the point and is not decorative: the fill width transitions
 * when a verify moves the host from one step to the next, which is the only
 * moment in this flow where something changed without the operator doing it in
 * this tab. The global reduced-motion reset collapses the transition to
 * nothing, and the labels carry the same information with no animation at all.
 */
function Lifecycle({ state }: { state: string }) {
  const reached = stepIndex(state)
  const failed = state === 'failed' || state === 'renewal_failing'
  const fill = reached < 0 ? 0 : (reached / (TRACKING_STEPS.length - 1)) * 100

  return (
    <div className="mt-4">
      <div
        className="relative h-px w-full bg-stock-rule"
        aria-hidden="true"
      >
        <div
          className={`absolute inset-y-0 left-0 transition-[width] duration-700 ease-[var(--ease-settle)] ${
            failed ? 'bg-revision' : 'bg-verified'
          }`}
          style={{ width: `${fill}%` }}
        />
      </div>
      <ol className="mt-2 grid gap-x-4 gap-y-2 sm:grid-cols-4">
        {TRACKING_STEPS.map((step, index) => {
          const done = reached >= index
          return (
            <li key={step.id}>
              <p
                className={`record ${
                  done
                    ? failed && index === reached
                      ? 'text-revision'
                      : 'text-verified'
                    : 'text-body-quiet'
                }`}
              >
                {index + 1}. {step.label}
                {done ? (failed && index === reached ? ' — stuck' : ' — done') : ''}
              </p>
              <p className="record text-body-quiet">{step.detail}</p>
            </li>
          )
        })}
      </ol>
    </div>
  )
}

// ── the proxied CNAME, named ────────────────────────────────────────────────

/**
 * The single failure that generates the most support load.
 *
 * An advisory match asks; a definite match states. The difference is real: a
 * definite match saw a CNAME to a known proxy hostname, an advisory match only
 * saw an address inside a bundled range list that may be out of date, and a
 * stale list accusing an innocent record is worse than no detection.
 */
function ProxyFinding({ host }: { host: TrackingDomain }) {
  const advisory = host.proxy.confidence === 'advisory'
  const [entered, setEntered] = useState(false)
  useEffect(() => {
    const frame = window.requestAnimationFrame(() => setEntered(true))
    return () => window.cancelAnimationFrame(frame)
  }, [])

  return (
    <section
      className={`revised ml-5 border-b border-stock-rule py-5 pr-6 transition-all duration-500 ease-[var(--ease-settle)] ${
        entered ? 'translate-y-0 opacity-100' : 'translate-y-1 opacity-0'
      }`}
    >
      <Heading>
        {advisory
          ? 'This record may be proxied'
          : 'This record is proxied, and that is why it cannot work'}
      </Heading>
      <div className="measure record mt-2 space-y-2 text-body">
        <p>
          {advisory
            ? 'The address this host resolves to falls inside a CDN range this instance carries a bundled list for. That is a hint, not proof — the list can be out of date.'
            : 'The lookup answered with a proxy hostname, not with this instance.'}{' '}
          A proxied record (Cloudflare&rsquo;s orange cloud, and every equivalent) terminates the
          TLS handshake at the provider. Certificate issuance for this hostname never runs here,
          so every tracked link fails with a TLS error that says nothing about DNS.
        </p>
        <p className="text-body-quiet">
          <span className="keyword mr-2">Fix</span>
          In your DNS provider, set this record to DNS-only — in Cloudflare, click the orange
          cloud so it turns grey — then verify again. Do not change the value; the value is
          correct.
        </p>
      </div>
      <dl className="record mt-3 grid grid-cols-[9rem_1fr] gap-x-4 text-body-quiet">
        <dt>What was seen</dt>
        <dd className="break-all text-body">{host.proxy.observed_value ?? 'not recorded'}</dd>
        <dt>Confidence</dt>
        <dd className="text-body">
          {host.proxy.confidence ?? 'not recorded'}
          {advisory ? ' — an address-range match, so this asks rather than accuses' : ''}
        </dd>
        {host.proxy.cdn_list_version ? (
          <>
            <dt>Range list</dt>
            <dd className="text-body">{host.proxy.cdn_list_version}</dd>
          </>
        ) : null}
        {host.verification.failure_reason ? (
          <>
            <dt>Reported as</dt>
            <dd className="text-body">{host.verification.failure_reason}</dd>
          </>
        ) : null}
      </dl>
    </section>
  )
}

// ── the record ──────────────────────────────────────────────────────────────

function RecordToPublish({
  host,
  clipboard,
}: {
  host: TrackingDomain
  clipboard: ReturnType<typeof useCopy>
}) {
  const record = host.record
  const wholeLine = `${record.host}\t${record.ttl_seconds}\tIN\t${record.dns_type}\t${record.value}`

  return (
    <section className="border-b border-stock-rule px-6 py-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4">
        <Heading>The record to create</Heading>
        <div className="flex items-center gap-2">
          <span className="record text-body-quiet">copy the whole line</span>
          <CopyButton
            value={wholeLine}
            copyKey="whole-line"
            label="Copy the whole record as a zone line"
            state={clipboard}
            onCopy={clipboard.copy}
          />
        </div>
      </div>
      <p className="measure record mt-1 text-body-quiet">
        The host below is fully qualified and is never written as{' '}
        <span className="text-body">@</span>. Many registrars append the zone to whatever you put
        in their Host field; if yours does, paste only the leading label, or you will create the
        record one zone deeper than intended and it will read as absent when it is not.
      </p>

      <dl className="mt-4 border-t border-stock-rule">
        <Field label="Type" value={record.dns_type} clipboard={clipboard} copyKey="type" />
        <Field label="Host" value={record.host} clipboard={clipboard} copyKey="host" />
        <Field label="Value" value={record.value} clipboard={clipboard} copyKey="value" />
        <Field
          label="TTL"
          value={`${record.ttl_seconds} seconds`}
          clipboard={clipboard}
          copyKey="ttl"
          copyValue={String(record.ttl_seconds)}
        />
        <Field
          label="Proxy"
          value="Off — DNS only"
          clipboard={clipboard}
          copyKey="proxy"
          copyValue="DNS only"
        />
        <Field
          label="Check it yourself"
          value={record.dig_command}
          clipboard={clipboard}
          copyKey="dig"
        />
      </dl>

      <p className="measure record mt-3 text-conformance">{record.warning}</p>

      {clipboard.failed ? (
        <p className="measure record mt-2 text-revision">
          The browser refused clipboard access — usually because this page is served over plain
          HTTP. Select the value and copy it by hand.
        </p>
      ) : null}
    </section>
  )
}

function Field({
  label,
  value,
  copyKey,
  copyValue,
  clipboard,
}: {
  label: string
  value: string
  copyKey: string
  copyValue?: string
  clipboard: ReturnType<typeof useCopy>
}) {
  return (
    <div className="flex items-baseline gap-3 border-b border-stock-rule py-2">
      <dt className="record w-32 shrink-0 text-body-quiet">{label}</dt>
      <dd className="record min-w-0 flex-1 break-all text-body">{value}</dd>
      <CopyButton
        value={copyValue ?? value}
        copyKey={copyKey}
        label={`Copy ${label.toLowerCase()}`}
        state={clipboard}
        onCopy={clipboard.copy}
      />
    </div>
  )
}

// ── the certificate ─────────────────────────────────────────────────────────

function CertificateSection({
  state,
  cert,
  error,
  summaryState,
  summaryServing,
  now,
}: {
  state: 'idle' | 'loading' | 'ready' | 'error'
  cert: Certificate | null
  error: string
  summaryState: string
  summaryServing: boolean
  now: number
}) {
  return (
    <section className="border-b border-stock-rule px-6 py-5">
      <Heading>Certificate</Heading>
      <p className="measure record mt-1 text-body-quiet">
        Separate from DNS on purpose. A verified record with no certificate serves nothing.
      </p>

      {state === 'loading' && <p className="record mt-3 text-body-quiet">Reading status…</p>}
      {state === 'error' && (
        <>
          <p className="measure record mt-3 text-revision">{error}</p>
          <p className="record mt-1 text-body-quiet">
            The summary on the host still says{' '}
            <span className="text-body">{CERT_STATE_LABEL[summaryState] ?? summaryState}</span>,
            and {summaryServing ? 'a certificate is serving' : 'nothing is serving'}.
          </p>
        </>
      )}

      {state === 'ready' && cert && (
        <>
          <p className={`record mt-3 ${cert.serving ? 'text-verified' : 'text-conformance'}`}>
            {CERT_STATE_LABEL[cert.state] ?? cert.state}
            {cert.serving ? ' · serving' : ' · not serving'}
          </p>
          <p className="measure record mt-1 text-body">{cert.detail}</p>

          <dl className="record mt-3 grid grid-cols-[9rem_1fr] gap-x-4 text-body-quiet">
            <dt>Issued by</dt>
            <dd className="text-body">{cert.issuer ?? 'not known here'}</dd>
            <dt>Mode</dt>
            <dd className="text-body">{CERT_MODE_LABEL[cert.mode] ?? cert.mode}</dd>
            <dt>Managed by</dt>
            <dd className="text-body">
              {cert.managed_by === 'reverse_proxy'
                ? 'a reverse proxy in front of this process — it cannot inspect the certificate'
                : 'this instance'}
            </dd>
            <dt>Issued</dt>
            <dd className="text-body">{relative(cert.issued_at, now)}</dd>
            <dt>Expires</dt>
            <dd className="text-body">
              {relative(cert.expires_at, now)}
              {cert.days_remaining !== null ? ` · ${cert.days_remaining} days remaining` : ''}
            </dd>
            {cert.serial ? (
              <>
                <dt>Serial</dt>
                <dd className="break-all text-body">{cert.serial}</dd>
              </>
            ) : null}
          </dl>

          {cert.last_error !== null && cert.last_error !== undefined ? (
            <div className="mt-3">
              <p className="record text-revision">The last issuance or renewal failed.</p>
              <pre className="record mt-1 overflow-x-auto border border-stock-rule bg-stock-sunk p-3 text-body">
                {JSON.stringify(cert.last_error, null, 2)}
              </pre>
            </div>
          ) : null}
        </>
      )}
    </section>
  )
}

// ── the check history ───────────────────────────────────────────────────────

/**
 * The history matters because the failure that hurts is intermittent: a record
 * that verified in March and was orange-clouded in June looks fine in the
 * current state and was wrong for every message sent in between.
 */
function ChecksTable({
  page,
  error,
  now,
}: {
  page: TrackingCheckPage | null
  error: string
  now: number
}) {
  return (
    <section className="px-6 py-5">
      <Heading>Every check that has run</Heading>
      {error ? <p className="measure record mt-2 text-revision">{error}</p> : null}
      {!error && !page ? <p className="record mt-2 text-body-quiet">Reading history…</p> : null}
      {page && page.data.length === 0 ? (
        <p className="measure record mt-2 text-body-quiet">
          Nothing has been checked yet. The first automatic check runs within two minutes of
          registration, or press Verify now.
        </p>
      ) : null}
      {page && page.data.length > 0 ? (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <caption className="sr-only">
              Tracking domain checks, newest first, with what each lookup saw
            </caption>
            <thead>
              <tr className="border-b border-stock-rule">
                <th scope="col" className="record py-2 pr-4 font-normal text-body-quiet">
                  When
                </th>
                <th scope="col" className="record py-2 pr-4 font-normal text-body-quiet">
                  Check
                </th>
                <th scope="col" className="record py-2 pr-4 font-normal text-body-quiet">
                  Result
                </th>
                <th scope="col" className="record py-2 pr-4 font-normal text-body-quiet">
                  Resolvers agreeing
                </th>
                <th scope="col" className="record py-2 font-normal text-body-quiet">
                  What was seen
                </th>
              </tr>
            </thead>
            <tbody>
              {page.data.map((check) => (
                <tr key={check.id} className="border-b border-stock-rule align-baseline">
                  <td className="record py-2 pr-4 whitespace-nowrap text-body-quiet">
                    {relative(check.checked_at, now)}
                  </td>
                  <td className="record py-2 pr-4 text-body">
                    {CHECK_KIND_LABEL[check.kind] ?? check.kind}
                  </td>
                  <td
                    className={`record py-2 pr-4 whitespace-nowrap ${
                      check.ok ? 'text-verified' : 'text-revision'
                    }`}
                  >
                    {check.ok ? 'pass' : 'fail'}
                    {check.latency_ms !== null ? ` · ${check.latency_ms}ms` : ''}
                  </td>
                  <td className="record py-2 pr-4 whitespace-nowrap text-body-quiet">
                    {check.resolver_count > 0
                      ? `${check.resolver_agreement} of ${check.resolver_count}`
                      : 'none asked'}
                    {check.resolver_count > 0 &&
                    check.resolver_agreement > 0 &&
                    check.resolver_agreement < check.resolver_count
                      ? ' · still propagating'
                      : ''}
                  </td>
                  <td className="record py-2 break-all text-body">
                    {check.observed_value ?? check.error ?? '—'}
                    {check.finding_code ? (
                      <span className="block text-body-quiet">{check.finding_code}</span>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      {page?.has_more ? (
        <p className="record mt-3 text-body-quiet">
          Older checks exist beyond these {page.data.length}.
        </p>
      ) : null}
    </section>
  )
}
