import MailboxConnection from './MailboxConnection'
import { useCallback, useEffect, useState } from 'react'
import { apiGet, errorText, isAbort } from './api'
import type { Mailbox, MailboxHealth, MailboxReadiness, MailboxTimeline } from './api'
import { GATES, NO_DATA_REASONS, SIGNALS } from './catalog'
import { Failed, Heading, Loading, asText, count, ratio, relative, severityInk } from './ui'

/**
 * One mailbox, opened from the estate.
 *
 * **There is no composite score here and there will not be one.** Two separate
 * things answer two different questions: named health signals, each
 * individually thresholded and each carrying its own `no_data` state; and
 * readiness gates, which decide what the mailbox may do today. A single 0–100
 * number can read healthy while one signal is on fire, which is the exact
 * failure this panel exists to make impossible.
 *
 * Every number is a button. Pressing it shows the inputs that produced it —
 * numerator, denominator, how much of the window's volume was actually
 * observed, and how many rows the evidence query returns. That is a product
 * rule, not a nicety: a number an operator cannot take apart is a number they
 * will eventually stop believing.
 */

type Tab = 'signals' | 'readiness' | 'timeline'

const TABS: readonly { id: Tab; label: string }[] = [
  { id: 'signals', label: 'Health signals' },
  { id: 'readiness', label: 'Readiness' },
  { id: 'timeline', label: 'Timeline' },
]

export default function MailboxDetail({
  mailbox,
  onClose,
  onChecked,
}: {
  mailbox: Mailbox
  onClose: () => void
  onChecked: () => void
}) {
  const [tab, setTab] = useState<Tab>('signals')
  const [health, setHealth] = useState<MailboxHealth | null>(null)
  const [readiness, setReadiness] = useState<MailboxReadiness | null>(null)
  const [timeline, setTimeline] = useState<MailboxTimeline | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [openSignal, setOpenSignal] = useState<string | null>(null)
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000)
    return () => window.clearInterval(timer)
  }, [])

  const load = useCallback(
    (signal?: AbortSignal) => {
      setState('loading')
      setError('')
      Promise.all([
        apiGet<MailboxHealth>(`/mailboxes/${mailbox.id}/health`, signal),
        apiGet<MailboxReadiness>(`/mailboxes/${mailbox.id}/readiness`, signal),
        apiGet<MailboxTimeline>(`/mailboxes/${mailbox.id}/timeline`, signal),
      ])
        .then(([h, r, t]) => {
          setHealth(h)
          setReadiness(r)
          setTimeline(t)
          setState('ready')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setError(errorText(cause, 'This mailbox could not be read.'))
          setState('error')
        })
    },
    [mailbox.id],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    setOpenSignal(null)
    return () => controller.abort()
  }, [load])

  const attentionMeta = health?.attention ? SIGNALS[health.attention] : undefined

  return (
    <section
      aria-label={`Detail for ${mailbox.email}`}
      className="flex min-h-0 flex-col border-l border-stock-rule lg:w-[30rem] lg:shrink-0"
    >
      <div className="flex items-baseline justify-between gap-4 border-b border-stock-rule px-6 py-4">
        <div className="min-w-0">
          <p className="record truncate text-body">{mailbox.email}</p>
          <p className="record truncate text-body-quiet">
            {mailbox.provider}
            {mailbox.esp ? ` · ${mailbox.esp}` : ''}
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          className="record shrink-0 text-body-quiet transition-colors duration-150 hover:text-body"
        >
          Close <kbd className="text-[0.625rem]">Esc</kbd>
        </button>
      </div>

      <MailboxConnection mailbox={mailbox} onChecked={onChecked} />
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-2">
        {TABS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            onClick={() => setTab(entry.id)}
            aria-current={tab === entry.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              tab === entry.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {entry.label}
          </button>
        ))}
      </div>

      {state === 'loading' && <Loading what="this mailbox" />}
      {state === 'error' && (
        <Failed what="The mailbox did not load." detail={error} onRetry={() => load()} />
      )}

      {state === 'ready' && (
        <div className="min-h-0 flex-1 overflow-y-auto">
          {tab === 'signals' && health && (
            <div className="px-6 py-5">
              <Heading>What is happening to this mailbox</Heading>

              <p className="measure record mt-2 text-body-quiet">
                {health.attention ? (
                  <>
                    Needs attention:{' '}
                    <span className="text-body">{attentionMeta?.label ?? health.attention}</span>. That is
                    the single worst signal by severity class — not an average and not a blend.
                  </>
                ) : (
                  'No measured signal is over its threshold. Unmeasured signals are excluded from this ranking and listed below with the reason.'
                )}
              </p>

              <ul className="mt-5 border-t border-stock-rule">
                {health.signals.map((signal) => {
                  const meta = SIGNALS[signal.key]
                  const measured = signal.state === 'measured' && signal.value !== null
                  const open = openSignal === signal.key
                  const reading =
                    measured && signal.value !== null && signal.value !== undefined
                      ? meta?.unit === 'ratio'
                        ? ratio(signal.value)
                        : count(signal.value)
                      : '—'
                  return (
                    <li key={signal.key} className="border-b border-stock-rule py-2">
                      <div className="flex items-baseline justify-between gap-4">
                        <span className="min-w-0 flex-1 text-body">
                          {meta?.label ?? signal.key}
                          {meta?.isGate ? <span className="keyword ml-2">Gate</span> : null}
                        </span>
                        <button
                          type="button"
                          onClick={() => setOpenSignal(open ? null : signal.key)}
                          aria-expanded={open}
                          className={`record shrink-0 underline decoration-dotted underline-offset-4 transition-colors duration-150 hover:text-body ${severityInk(
                            signal.severity,
                          )}`}
                        >
                          {measured ? reading : 'unmeasured'}
                        </button>
                      </div>

                      {!measured && (
                        <p className="measure record mt-1 text-body-quiet">
                          {signal.no_data_reason
                            ? (NO_DATA_REASONS[signal.no_data_reason] ?? signal.no_data_reason)
                            : 'No measurement is available for this signal yet.'}
                          {meta?.unmeasurableNote ? ` ${meta.unmeasurableNote}` : ''}
                        </p>
                      )}

                      {open && (
                        <dl className="record mt-3 grid grid-cols-[10rem_1fr] gap-x-4 gap-y-1 border-l-2 border-stock-rule pl-4 text-body-quiet">
                          <dt>Computed from</dt>
                          <dd className="text-body">{meta?.source ?? 'Not documented here.'}</dd>

                          <dt>Window</dt>
                          <dd className="text-body">{meta?.window ?? '—'}</dd>

                          <dt>Numerator</dt>
                          <dd className="text-body">
                            {signal.numerator === null || signal.numerator === undefined
                              ? '—'
                              : count(signal.numerator)}
                          </dd>

                          <dt>Denominator</dt>
                          <dd className="text-body">
                            {signal.denominator === null || signal.denominator === undefined
                              ? '—'
                              : count(signal.denominator)}
                          </dd>

                          <dt>Volume covered</dt>
                          <dd className="text-body">
                            {signal.coverage_rate === null || signal.coverage_rate === undefined
                              ? 'not stated'
                              : `${ratio(signal.coverage_rate)} of this window's volume`}
                          </dd>

                          <dt>Evidence rows</dt>
                          <dd className="text-body">
                            {signal.evidence_count === null || signal.evidence_count === undefined
                              ? '—'
                              : count(signal.evidence_count)}
                          </dd>

                          <dt>Action at threshold</dt>
                          <dd className="text-body">{meta?.action ?? '—'}</dd>

                          <dt>Affects rotation</dt>
                          <dd className="text-body">
                            {meta === undefined
                              ? '—'
                              : meta.affectsRotation
                                ? 'Yes'
                                : 'No — reported, never an input to rotation'}
                          </dd>

                          <dt>Computed</dt>
                          <dd className="text-body">{relative(signal.computed_at, now)}</dd>

                          {meta?.statedLimit ? (
                            <>
                              <dt>Stated limit</dt>
                              <dd className="text-body">{meta.statedLimit}</dd>
                            </>
                          ) : null}
                        </dl>
                      )}
                    </li>
                  )
                })}
              </ul>

              <p className="measure record mt-5 text-body-quiet">{health.stated_limit}</p>
            </div>
          )}

          {tab === 'readiness' && readiness && (
            <div className="px-6 py-5">
              <Heading>What this mailbox may do today</Heading>
              <p className="measure record mt-2 text-body-quiet">
                {readiness.ready
                  ? 'No gate is blocking. Ready means exactly that — not that every gate passed.'
                  : 'At least one gate is blocking. The gate names itself here, on the estate row, and on any campaign that selected this mailbox.'}
              </p>

              <ul className="mt-5 border-t border-stock-rule">
                {readiness.gates.map((gate) => {
                  const meta = GATES[gate.key]
                  return (
                    <li key={gate.key} className="border-b border-stock-rule py-2">
                      <div className="flex items-baseline justify-between gap-4">
                        <span className="min-w-0 flex-1 text-body">
                          {meta?.label ?? gate.key}
                          {gate.hardness === 'hard' && gate.blocking ? (
                            <span className="keyword ml-2">Blocking</span>
                          ) : null}
                        </span>
                        <span
                          className={`record shrink-0 ${severityInk(
                            gate.outcome === 'pass'
                              ? 'pass'
                              : gate.blocking
                                ? 'fail'
                                : gate.outcome === 'fail'
                                  ? 'warn'
                                  : 'unmeasured',
                          )}`}
                        >
                          {gate.outcome}
                        </span>
                      </div>
                      <p className="measure record text-body-quiet">
                        {meta?.evidence ?? 'Evidence not documented here.'}
                        {' · measured '}
                        {asText(gate.value)}
                        {' against '}
                        {asText(gate.threshold)}
                      </p>
                      {gate.detail ? <p className="measure record text-body-quiet">{gate.detail}</p> : null}
                      {gate.outcome !== 'pass' && meta?.fix ? (
                        <p className="measure record text-body">{meta.fix}</p>
                      ) : null}
                      {gate.eta_days !== null && gate.eta_days !== undefined ? (
                        <p className="record text-body-quiet">
                          Expected to pass in {count(gate.eta_days)} days if nothing changes.
                        </p>
                      ) : null}
                    </li>
                  )
                })}
              </ul>
            </div>
          )}

          {tab === 'timeline' && timeline && (
            <div className="px-6 py-5">
              <Heading>Why it is in this state</Heading>
              {timeline.data.length === 0 ? (
                <p className="measure record mt-2 text-body-quiet">
                  Nothing has changed on this mailbox yet. Every state transition is written here with the
                  reason code that caused it, so "why is this not sending" is one click rather than an
                  investigation.
                </p>
              ) : (
                <ul className="mt-4 border-t border-stock-rule">
                  {timeline.data.map((entry, index) => (
                    <li
                      key={`${entry.occurred_at}-${entry.dimension}-${index}`}
                      className="border-b border-stock-rule py-2"
                    >
                      <div className="flex items-baseline justify-between gap-4">
                        <span className="record min-w-0 flex-1 text-body">
                          {entry.dimension}: {entry.from_value ?? '—'} → {entry.to_value}
                        </span>
                        <span className="record shrink-0 text-body-quiet">
                          {relative(entry.occurred_at, now)}
                        </span>
                      </div>
                      <p className="measure record text-body-quiet">
                        {entry.reason_code}
                        {entry.reason_detail ? ` · ${entry.reason_detail}` : ''} · by {entry.actor_kind}
                      </p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
