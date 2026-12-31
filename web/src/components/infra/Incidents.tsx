import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Empty, Failed, Heading, Loading, count, relative } from './ui'
import { errorText, isAbort } from './api'
import {
  ACTION_LABEL,
  INCIDENT_STATE_LABEL,
  MIN_RESUME_REASON_CHARS,
  OPERATOR_ONLY,
  RESUME_MODES,
  SCOPE_LABEL,
  SIGNAL_LABEL,
  apiGet,
  autoActionAccount,
  decimal,
  duration,
  postIdempotent,
  signalValue,
  statusOf,
  windowText,
} from './deliverability'
import type { Incident, IncidentDetail, IncidentPage, RuleSnapshot } from './deliverability'

/**
 * Incidents: what the protection system stopped, and the evidence that
 * justified stopping it.
 *
 * The operator who opens this screen usually arrives at 09:00 to a campaign
 * that stopped at 02:00. Their question is not "what happened" but **"show
 * me"**, and the honest answer is the three numbers frozen at the moment of the
 * decision — `triggered_value`, `threshold_value`, `sample_size` — none of them
 * recomputed. A rate that has recovered since does not erase the reason it
 * fired, and a screen that re-measured would quietly disagree with the action
 * that was actually taken.
 *
 * Two things this screen works hard to make legible, because both are read
 * wrongly by default:
 *
 * 1. **The act/clear gap.** Sending does not resume the instant the metric dips
 *    back under the threshold that stopped it; it has to fall to a strictly
 *    lower clear threshold. That gap is deliberate, and an operator who cannot
 *    see it reads a single decisive pause as flapping.
 * 2. **The asymmetry.** Automatic action fires on reputation signals only.
 *    Unsubscribe spikes and reply collapse open an incident and never stop
 *    anything. So a paused campaign always means something was genuinely
 *    wrong — not merely underperforming — and that guarantee is only worth
 *    something if it is visible.
 */

const STATE_FILTERS = [
  { id: 'live', label: 'Live', query: 'live=true' },
  { id: 'open', label: 'Open', query: 'state=open' },
  { id: 'acknowledged', label: 'Acknowledged', query: 'state=acknowledged' },
  { id: 'resolved', label: 'Resolved', query: 'state=resolved' },
  { id: 'all', label: 'Everything', query: 'live=false' },
] as const

type FilterId = (typeof STATE_FILTERS)[number]['id']

const SEVERITIES = ['critical', 'warning', 'info'] as const

export default function Incidents() {
  const [filter, setFilter] = useState<FilterId>('live')
  const [severity, setSeverity] = useState<string>('')
  const [rows, setRows] = useState<Incident[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [loadingMore, setLoadingMore] = useState(false)

  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [cursor, setCursor] = useState(0)
  const [now, setNow] = useState(() => Date.now())
  const rowRefs = useRef<Map<string, HTMLButtonElement>>(new Map())

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30_000)
    return () => window.clearInterval(timer)
  }, [])

  const query = useMemo(() => {
    const chosen = STATE_FILTERS.find((entry) => entry.id === filter)
    const parts = [chosen?.query ?? 'live=true', 'limit=100']
    if (severity) parts.push(`severity=${encodeURIComponent(severity)}`)
    return parts.join('&')
  }, [filter, severity])

  const load = useCallback(
    (search: string, signal?: AbortSignal) => {
      setState('loading')
      setError('')
      apiGet<IncidentPage>(`/incidents?${search}`, signal)
        .then((page) => {
          const data = page.data ?? []
          setRows(data)
          setNextCursor(page.has_more ? page.next_cursor : null)
          setCursor(0)
          setSelectedId(data[0]?.id ?? null)
          setState('ready')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setError(errorText(cause, 'Incidents could not be read.'))
          setState('error')
        })
    },
    [],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(query, controller.signal)
    return () => controller.abort()
  }, [load, query])

  const loadMore = async () => {
    if (!nextCursor) return
    setLoadingMore(true)
    try {
      const page = await apiGet<IncidentPage>(
        `/incidents?${query}&cursor=${encodeURIComponent(nextCursor)}`,
      )
      setRows((prev) => [...prev, ...(page.data ?? [])])
      setNextCursor(page.has_more ? page.next_cursor : null)
    } catch (cause) {
      setError(errorText(cause, 'The next page could not be read.'))
    } finally {
      setLoadingMore(false)
    }
  }

  /** A write came back; the row it came from has to catch up. */
  const merge = useCallback((updated: Incident) => {
    setRows((prev) => prev.map((row) => (row.id === updated.id ? { ...row, ...updated } : row)))
  }, [])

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
      if (rows.length === 0) return

      const step = (delta: number) => {
        setCursor((prev) => {
          const next = Math.min(Math.max(prev + delta, 0), rows.length - 1)
          const row = rows[next]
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
          const row = rows[cursor]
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
  }, [cursor, rows])

  const acted = useMemo(() => rows.filter((row) => row.action_taken !== 'none').length, [rows])

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* Filters. The count and the filter that produced it are always shown
          together: a list that shrank without saying why is the thing this
          product exists not to do. */}
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-3">
        {STATE_FILTERS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            onClick={() => setFilter(entry.id)}
            aria-current={filter === entry.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              filter === entry.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {entry.label}
          </button>
        ))}
        <label className="record flex items-center gap-2 text-body-quiet">
          <span>Severity</span>
          <select
            value={severity}
            onChange={(event) => setSeverity(event.target.value)}
            className="record border border-stock-rule bg-stock px-2 py-0.5 text-body"
          >
            <option value="">any</option>
            {SEVERITIES.map((entry) => (
              <option key={entry} value={entry}>
                {entry}
              </option>
            ))}
          </select>
        </label>
        <span className="record ml-auto text-body-quiet">
          {state === 'ready'
            ? `${count(rows.length)} shown${nextCursor ? ' of more' : ''} · ${count(acted)} stopped something`
            : ''}
        </span>
      </div>

      {/* The asymmetry, stated once, above everything. It is the reason a
          paused campaign can be trusted to mean something. */}
      <p className="measure record border-b border-stock-rule px-6 py-2 text-body-quiet">
        Automatic action fires on <span className="text-body">reputation</span> signals only —
        bounces, complaints, blocks, broken authentication. An unsubscribe spike or a reply
        collapse opens an incident and never stops sending, because auto-pause protects
        deliverability, never performance.
      </p>

      <div className="flex min-h-0 flex-1 flex-col xl:flex-row">
        <div className="flex min-h-0 shrink-0 flex-col border-stock-rule xl:w-96 xl:border-r">
          <div className="min-h-0 flex-1 overflow-y-auto">
            {state === 'loading' && <Loading what="incidents" />}
            {state === 'error' && (
              <Failed
                what="Incidents did not load."
                detail={error}
                onRetry={() => load(query)}
              />
            )}
            {state === 'ready' && rows.length === 0 && (
              <Empty headline={filter === 'live' ? 'Nothing is live' : 'Nothing matches'}>
                {filter === 'live' ? (
                  <>
                    <p>
                      No protection rule is currently firing. When one does, sending stops first
                      and the incident appears here carrying the numbers that justified it.
                    </p>
                    <p>
                      History does not disappear — switch to Everything to read incidents that
                      have already been resolved.
                    </p>
                  </>
                ) : (
                  <p>
                    No incident in this workspace matches {filter}
                    {severity ? ` and severity ${severity}` : ''}. Widen the filter to see the
                    rest.
                  </p>
                )}
              </Empty>
            )}
            {state === 'ready' && rows.length > 0 && (
              <>
                <ul>
                  {rows.map((row, index) => (
                    <li key={row.id}>
                      <button
                        type="button"
                        ref={(node) => {
                          if (node) rowRefs.current.set(row.id, node)
                          else rowRefs.current.delete(row.id)
                        }}
                        onClick={() => {
                          setSelectedId(row.id)
                          setCursor(index)
                        }}
                        aria-current={row.id === selectedId ? 'true' : undefined}
                        className={`block w-full border-b border-stock-rule px-6 py-3 text-left transition-colors duration-150 ${
                          row.id === selectedId || index === cursor
                            ? 'bg-stock-sunk'
                            : 'hover:bg-stock-sunk'
                        } ${
                          row.action_taken !== 'none'
                            ? 'shadow-[inset_2px_0_0_var(--color-revision)]'
                            : ''
                        }`}
                      >
                        <span className="flex flex-wrap items-baseline gap-x-3">
                          <span className="record text-body">{row.code}</span>
                          <span className={`record ${severityInk(row.severity)}`}>
                            {row.severity}
                          </span>
                          <span className="record text-body-quiet">
                            {INCIDENT_STATE_LABEL[row.state] ?? row.state}
                          </span>
                        </span>
                        <span className="record block truncate text-body-quiet">
                          {SCOPE_LABEL[row.scope_kind] ?? row.scope_kind} · {row.scope_id}
                        </span>
                        <span className="record block text-body-quiet">
                          {relative(row.opened_at, now)} ·{' '}
                          {row.action_taken === 'none'
                            ? 'nothing stopped'
                            : (ACTION_LABEL[row.action_taken] ?? row.action_taken)}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
                {nextCursor ? (
                  <div className="px-6 py-3">
                    <button
                      type="button"
                      disabled={loadingMore}
                      onClick={() => void loadMore()}
                      className="record bg-ink px-4 py-1.5 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {loadingMore ? 'Loading…' : 'Load older incidents'}
                    </button>
                    <p className="record mt-1 text-body-quiet">
                      Older incidents exist beyond these {count(rows.length)}.
                    </p>
                  </div>
                ) : null}
              </>
            )}
          </div>
          <p className="record border-t border-stock-rule px-6 py-2 text-body-quiet">
            <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>Enter</kbd> open · <kbd>?</kbd> all shortcuts
          </p>
        </div>

        <div className="min-h-0 min-w-0 flex-1 overflow-y-auto">
          {selectedId ? (
            <IncidentPane key={selectedId} id={selectedId} now={now} onChanged={merge} />
          ) : state === 'ready' && rows.length > 0 ? (
            <p className="record px-6 py-8 text-body-quiet">Choose an incident.</p>
          ) : null}
        </div>
      </div>
    </div>
  )
}

/** Signals are rare and mean one thing. `warning` is the API's spelling. */
function severityInk(severity: string): string {
  switch (severity) {
    case 'critical':
      return 'text-revision'
    case 'warning':
      return 'text-conformance'
    default:
      return 'text-body-quiet'
  }
}

// ── one incident ────────────────────────────────────────────────────────────

function IncidentPane({
  id,
  now,
  onChanged,
}: {
  id: string
  now: number
  onChanged: (updated: Incident) => void
}) {
  const [detail, setDetail] = useState<IncidentDetail | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [entered, setEntered] = useState(false)

  const [working, setWorking] = useState(false)
  const [actionError, setActionError] = useState('')
  const [announcement, setAnnouncement] = useState('')
  const [resumeMode, setResumeMode] = useState<string>('half_rate')
  const [resumeReason, setResumeReason] = useState('')

  const load = useCallback((signal?: AbortSignal) => {
    setState('loading')
    setError('')
    apiGet<IncidentDetail>(`/incidents/${id}`, signal)
      .then((next) => {
        setDetail(next)
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setError(errorText(cause, 'The incident could not be read.'))
        setState('error')
      })
  }, [id])

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  // The evidence expands out of the row it was opened from. It is created by
  // this component, so there is no state in which it fails to appear.
  useEffect(() => {
    if (state !== 'ready') return undefined
    const frame = window.requestAnimationFrame(() => setEntered(true))
    return () => window.cancelAnimationFrame(frame)
  }, [state])

  const apply = async (path: string, body?: unknown, said?: string) => {
    setWorking(true)
    setActionError('')
    setAnnouncement('')
    try {
      const updated = await postIdempotent<Incident>(path, body)
      setDetail((prev) => (prev ? { ...prev, ...updated } : prev))
      onChanged(updated)
      if (said) setAnnouncement(said)
    } catch (cause) {
      const status = statusOf(cause)
      setActionError(
        status === 409
          ? `${errorText(cause, 'This incident is no longer in that state.')} Reload to see who moved it.`
          : errorText(cause, 'That did not go through.'),
      )
    } finally {
      setWorking(false)
    }
  }

  if (state === 'loading') return <Loading what="the incident" />
  if (state === 'error') {
    return <Failed what="The incident did not load." detail={error} onRetry={() => load()} />
  }
  if (!detail) return null

  const rule: RuleSnapshot | undefined = detail.evidence?.rule
  const signal = rule?.signal
  const account = autoActionAccount(detail, rule)
  const measurement = detail.evidence?.measurement
  const live = detail.state === 'open' || detail.state === 'acknowledged'
  const reasonNeeded = OPERATOR_ONLY.has(resumeMode)
  const reasonShort = resumeReason.trim().length < MIN_RESUME_REASON_CHARS

  return (
    <div
      className={`transition-all duration-500 ease-[var(--ease-settle)] ${
        entered ? 'translate-y-0 opacity-100 blur-none' : 'translate-y-2 opacity-0 blur-[3px]'
      }`}
    >
      {/* The evidence. First, largest, and frozen. */}
      <section className="border-b border-stock-rule px-6 py-5">
        <div className="flex flex-wrap items-baseline justify-between gap-x-4">
          <Heading>{detail.code}</Heading>
          <span className={`record ${severityInk(detail.severity)}`}>
            {detail.severity} · {INCIDENT_STATE_LABEL[detail.state] ?? detail.state}
          </span>
        </div>
        <p className="record mt-1 text-body-quiet">
          {SCOPE_LABEL[detail.scope_kind] ?? detail.scope_kind} · {detail.scope_id} · opened{' '}
          {relative(detail.opened_at, now)}
        </p>

        <h3 className="font-display mt-5 text-base font-semibold text-body">
          What was measured, at the moment this fired
        </h3>
        <dl className="mt-2 grid gap-x-8 gap-y-3 sm:grid-cols-3">
          <div>
            <dt className="record text-body-quiet">Measured</dt>
            <dd className="font-display text-2xl font-semibold text-revision">
              {signalValue(signal, detail.triggered_value)}
            </dd>
          </div>
          <div>
            <dt className="record text-body-quiet">Had to stay under</dt>
            <dd className="font-display text-2xl font-semibold text-body">
              {signalValue(signal, detail.threshold_value)}
            </dd>
          </div>
          <div>
            <dt className="record text-body-quiet">Out of</dt>
            <dd className="font-display text-2xl font-semibold text-body">
              {detail.sample_size === null ? 'not recorded' : count(detail.sample_size)}
            </dd>
          </div>
        </dl>
        <p className="measure record mt-2 text-body-quiet">
          {signal ? (SIGNAL_LABEL[signal] ?? signal) : 'The measured signal'}
          {windowText(rule) ? `, over ${windowText(rule)}` : ''}
          {rule && rule.min_sample !== undefined
            ? `. The rule refuses to act on fewer than ${count(rule.min_sample)} observations.`
            : '.'}
        </p>
        <p className="measure record mt-2 text-body-quiet">
          These three numbers are stored as they read at{' '}
          {new Date(detail.opened_at).toLocaleString()} and are never recomputed. A metric that
          has recovered since does not erase the reason this fired — it is why the pause was
          right, not evidence that it was wrong.
        </p>
      </section>

      <HysteresisGap
        signal={signal}
        triggered={decimal(detail.triggered_value)}
        act={decimal(rule?.act_threshold ?? detail.threshold_value)}
        clear={decimal(rule?.clear_threshold)}
        cooldownSeconds={rule?.cooldown_seconds}
      />

      {/* What it did, and — when it did nothing — which of the three reasons. */}
      <section className="border-b border-stock-rule px-6 py-5">
        <Heading>What happened automatically</Heading>
        <p className={`record mt-2 ${account.acted ? 'text-revision' : 'text-body'}`}>
          {account.headline}
          {detail.action_at ? ` · ${relative(detail.action_at, now)}` : ''}
        </p>
        <p className="measure record mt-1 text-body-quiet">{account.because}</p>
        {detail.cooldown_until ? (
          <p className="measure record mt-2 text-body-quiet">
            This rule will not act on this scope again until{' '}
            {relative(detail.cooldown_until, now)}, so one condition cannot produce a hundred
            actions.
          </p>
        ) : null}
      </section>

      {detail.rule_changed_since ? (
        <section className="revised ml-5 border-b border-stock-rule py-5 pr-6">
          <Heading>The rule was edited after this fired</Heading>
          <p className="measure record mt-2 text-body">
            The threshold stored on this incident is{' '}
            <span className="text-revision">{signalValue(signal, detail.threshold_value)}</span>.
            The rule now reads{' '}
            <span className="text-body">
              {signalValue(detail.current_rule?.signal, detail.current_rule?.act_threshold)}
            </span>
            . The incident is the record of what was true then; the rule is what will happen
            next time. They are shown together because comparing them by memory is how these
            numbers stop adding up.
          </p>
        </section>
      ) : null}

      {/* Acknowledge and resolve. Different acts, said so. */}
      {live ? (
        <section className="border-b border-stock-rule px-6 py-5">
          <Heading>Your decision</Heading>

          {detail.state === 'open' ? (
            <div className="mt-3">
              <button
                type="button"
                disabled={working}
                onClick={() =>
                  void apply(
                    `/incidents/${detail.id}/acknowledge`,
                    undefined,
                    'Acknowledged. Sending is still where the action left it.',
                  )
                }
                className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:cursor-not-allowed disabled:opacity-50"
              >
                {working ? 'Working…' : 'Acknowledge'}
              </button>
              <p className="measure record mt-2 text-body-quiet">
                Acknowledging records that a human has seen this. It deliberately does{' '}
                <span className="text-body">not</span> free the rule to fire again and does not
                restart anything — that is what resolving is for.
              </p>
            </div>
          ) : (
            <p className="record mt-2 text-body-quiet">
              Acknowledged {relative(detail.acknowledged_at, now)}. Still live: the rule cannot
              fire again on this scope until it is resolved.
            </p>
          )}

          <fieldset className="mt-5 border-t border-stock-rule pt-4">
            <legend className="record px-2 text-body-quiet">Resolve, and decide what resumes</legend>
            {RESUME_MODES.map((mode) => (
              <label key={mode.id} className="mt-2 flex items-baseline gap-3">
                <input
                  type="radio"
                  name="resume-mode"
                  value={mode.id}
                  checked={resumeMode === mode.id}
                  onChange={() => setResumeMode(mode.id)}
                  className="accent-[var(--color-conformance)]"
                />
                <span>
                  <span className="record block text-body">{mode.label}</span>
                  <span className="measure record block text-body-quiet">{mode.detail}</span>
                </span>
              </label>
            ))}

            {reasonNeeded ? (
              <div className="mt-3">
                <label className="record block text-body-quiet" htmlFor="resume-reason">
                  Why is full rate safe now?
                </label>
                <textarea
                  id="resume-reason"
                  rows={3}
                  value={resumeReason}
                  onChange={(event) => setResumeReason(event.target.value)}
                  className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
                />
                <p className="record mt-1 text-body-quiet">
                  {reasonShort
                    ? `${MIN_RESUME_REASON_CHARS - resumeReason.trim().length} more characters. `
                    : ''}
                  Stored on the incident. Resuming at the rate that produced this is the decision
                  most likely to reopen it, so the product will not make it for you.
                </p>
              </div>
            ) : null}

            <button
              type="button"
              disabled={working || (reasonNeeded && reasonShort)}
              onClick={() =>
                void apply(
                  `/incidents/${detail.id}/resolve`,
                  {
                    resume_mode: resumeMode,
                    ...(reasonNeeded ? { resume_reason: resumeReason.trim() } : {}),
                  },
                  'Resolved.',
                )
              }
              className="record mt-4 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:cursor-not-allowed disabled:opacity-50"
            >
              {working ? 'Working…' : 'Resolve'}
            </button>
          </fieldset>

          {actionError ? (
            <p className="measure record mt-3 text-revision">{actionError}</p>
          ) : null}
          <p role="status" aria-live="polite" className="sr-only">
            {announcement}
          </p>
        </section>
      ) : (
        <section className="border-b border-stock-rule px-6 py-5">
          <Heading>How this ended</Heading>
          <p className="record mt-2 text-body">
            {detail.resolution ?? detail.state} · {relative(detail.resolved_at, now)}
          </p>
          {detail.resume_mode ? (
            <p className="measure record mt-1 text-body-quiet">
              Resumed as {detail.resume_mode.replace('_', ' ')}
              {detail.resume_reason ? `: “${detail.resume_reason}”` : ''}
            </p>
          ) : null}
        </section>
      )}

      {/* The raw snapshot, for the operator who wants to check our arithmetic. */}
      <section className="px-6 py-5">
        <Heading>The frozen snapshot</Heading>
        {measurement ? (
          <dl className="record mt-2 grid grid-cols-[12rem_1fr] gap-x-4 text-body-quiet">
            {measurement.numerator !== undefined ? (
              <>
                <dt>Matching events</dt>
                <dd className="text-body">{count(measurement.numerator)}</dd>
              </>
            ) : null}
            {measurement.sample !== undefined ? (
              <>
                <dt>Observations</dt>
                <dd className="text-body">{count(measurement.sample)}</dd>
              </>
            ) : null}
            {measurement.hard_bounce !== undefined && measurement.hard_bounce !== null ? (
              <>
                <dt>Hard bounces</dt>
                <dd className="text-body">{count(measurement.hard_bounce)}</dd>
              </>
            ) : null}
            {measurement.block !== undefined && measurement.block !== null ? (
              <>
                <dt>Blocks</dt>
                <dd className="text-body">{count(measurement.block)}</dd>
              </>
            ) : null}
            {measurement.complaint !== undefined && measurement.complaint !== null ? (
              <>
                <dt>Complaints</dt>
                <dd className="text-body">{count(measurement.complaint)}</dd>
              </>
            ) : null}
            {measurement.deferred !== undefined && measurement.deferred !== null ? (
              <>
                <dt>Deferrals</dt>
                <dd className="text-body">{count(measurement.deferred)}</dd>
              </>
            ) : null}
            {measurement.window_since ? (
              <>
                <dt>Window opened</dt>
                <dd className="text-body">{relative(measurement.window_since, now)}</dd>
              </>
            ) : null}
            {rule?.source ? (
              <>
                <dt>Rule came from</dt>
                <dd className="text-body">
                  {rule.source === 'workspace_override'
                    ? 'a workspace override'
                    : 'the shipped instance default'}
                </dd>
              </>
            ) : null}
          </dl>
        ) : (
          <p className="measure record mt-2 text-body-quiet">
            This incident carries no measurement block. The three numbers above are everything
            that was recorded.
          </p>
        )}

        <details className="mt-4">
          <summary className="record cursor-pointer text-body-quiet">
            The snapshot exactly as it was stored
          </summary>
          <pre className="record mt-2 overflow-x-auto border border-stock-rule bg-stock-sunk p-3 text-body">
            {JSON.stringify(detail.evidence ?? {}, null, 2)}
          </pre>
        </details>
      </section>
    </div>
  )
}

// ── the act/clear gap ───────────────────────────────────────────────────────

/**
 * The hysteresis gap, drawn.
 *
 * Two thresholds, not one: a breach at `act` stops the sending, and only a
 * return to the strictly lower `clear` releases it. Without seeing the gap an
 * operator watching the metric dip back under the act threshold reads the
 * continuing pause as the system flapping or stuck. It is neither — the gap is
 * what makes flapping impossible.
 *
 * The markers slide into position once, which is the one place motion here
 * carries information: it shows how far past the line the measurement was.
 */
function HysteresisGap({
  signal,
  triggered,
  act,
  clear,
  cooldownSeconds,
}: {
  signal: string | undefined
  triggered: number | null
  act: number | null
  clear: number | null
  cooldownSeconds: number | undefined
}) {
  const [entered, setEntered] = useState(false)
  useEffect(() => {
    const frame = window.requestAnimationFrame(() => setEntered(true))
    return () => window.cancelAnimationFrame(frame)
  }, [])

  // Nothing is drawn from a number that does not exist.
  if (act === null) {
    return (
      <section className="border-b border-stock-rule px-6 py-5">
        <Heading>Act and clear</Heading>
        <p className="measure record mt-2 text-body-quiet">
          This rule records no act threshold, so there is no gap to show. It reports rather than
          acts.
        </p>
      </section>
    )
  }

  const span = Math.max(triggered ?? 0, act, clear ?? 0) * 1.2 || 1
  const pos = (value: number) => `${Math.min(100, Math.max(0, (value / span) * 100))}%`
  const cooldown = duration(cooldownSeconds)

  return (
    <section className="border-b border-stock-rule px-6 py-5">
      <Heading>Act and clear are different numbers</Heading>
      <p className="measure record mt-1 text-body-quiet">
        Sending does not restart the moment the measurement dips back under the line that stopped
        it. It has to fall to the lower clear threshold and stay there. That gap is deliberate:
        it is what stops one wobbling metric producing a pause every four minutes.
      </p>

      <div className="relative mt-5 h-10" aria-hidden="true">
        <div className="absolute inset-x-0 top-4 h-px bg-stock-rule" />
        {clear !== null ? (
          <div
            className="absolute top-4 h-2 bg-conformance/25"
            style={{
              left: pos(Math.min(clear, act)),
              width: `${Math.max(0, ((Math.abs(act - clear) / span) * 100))}%`,
            }}
          />
        ) : null}
        {clear !== null ? (
          <div className="absolute top-0 h-8 w-px bg-verified" style={{ left: pos(clear) }} />
        ) : null}
        <div className="absolute top-0 h-8 w-px bg-conformance" style={{ left: pos(act) }} />
        {triggered !== null ? (
          <div
            className="absolute top-1 h-6 w-0.5 bg-revision transition-[left] duration-700 ease-[var(--ease-settle)]"
            style={{ left: entered ? pos(triggered) : '0%' }}
          />
        ) : null}
      </div>

      <dl className="record mt-2 grid gap-x-8 gap-y-1 sm:grid-cols-3">
        <div>
          <dt className="text-verified">Clears at</dt>
          <dd className="text-body">
            {clear === null
              ? 'no clear threshold — it clears when the check passes again'
              : signalValue(signal, clear)}
          </dd>
        </div>
        <div>
          <dt className="text-conformance">Acts at</dt>
          <dd className="text-body">{signalValue(signal, act)}</dd>
        </div>
        <div>
          <dt className="text-revision">Measured</dt>
          <dd className="text-body">
            {triggered === null ? 'not recorded' : signalValue(signal, triggered)}
          </dd>
        </div>
      </dl>

      {cooldown ? (
        <p className="measure record mt-3 text-body-quiet">
          After acting, this rule waits {cooldown} before it can act on the same scope again.
        </p>
      ) : null}
    </section>
  )
}
