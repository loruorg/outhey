import { useCallback, useEffect, useState } from 'react'
import type { FormEvent, ReactNode } from 'react'
import { ApiFailure, getData, isAbort, messageFor } from './api'
import { humanise, millis, stamp } from './format'
import type { AttemptRow, MessageTimeline as Timeline, Transcript } from './types'
import { Empty, Failed, Loading, VerdictMark } from './ui'

/**
 * The whole life of one transmission: queued → delivered → bounced or replied.
 *
 * This is the screen a hosted vendor cannot ship. Handing a customer the
 * verbatim SMTP conversation with a third party's mail server — the greeting,
 * the ESMTP capabilities, the TLS parameters, every response line — means
 * operating a sending platform on infrastructure the customer controls. On a
 * shared platform those transcripts belong to the platform, and what the
 * customer gets instead is a status word. Self-hosting is what makes the real
 * record available, so this surface shows the real record.
 *
 * Three distinctions are kept sharp because collapsing them is how a delivery
 * log becomes a comfort blanket:
 *
 * - **Accepted is not delivered.** A 2xx at end-of-DATA says the receiver took
 *   the message, not where it put it.
 * - **"No transcript was retained" is not "there was no transcript."** The API
 *   answers `410` for the second case with the retention rule in its `detail`,
 *   and that is rendered as its own state rather than as an error.
 * - **A bounce carries how it was correlated back to the send**, with what
 *   confidence, because DSN correlation is guesswork often enough to matter.
 */

export default function MessageTimeline(): ReactNode {
  const [input, setInput] = useState('')
  const [id, setId] = useState('')
  const [state, setState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [detail, setDetail] = useState('')
  const [timeline, setTimeline] = useState<Timeline | null>(null)

  const load = useCallback((scheduledSendId: string) => {
    if (scheduledSendId.trim() === '') return
    setId(scheduledSendId.trim())
    setState('loading')
    getData<Timeline>(`/analytics/messages/${encodeURIComponent(scheduledSendId.trim())}`)
      .then((result) => {
        setTimeline(result)
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setDetail(messageFor(cause))
        setState('error')
      })
  }, [])

  const onSubmit = (event: FormEvent): void => {
    event.preventDefault()
    load(input)
  }

  return (
    <div>
      <form onSubmit={onSubmit} className="flex flex-wrap items-end gap-x-4 gap-y-2">
        <div className="min-w-0 flex-1">
          <label className="record block text-body-quiet" htmlFor="timeline-id">
            Scheduled send id
          </label>
          <input
            id="timeline-id"
            value={input}
            onChange={(event) => setInput(event.target.value)}
            placeholder="00000000-0000-0000-0000-000000000000"
            spellCheck={false}
            autoComplete="off"
            className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1.5 text-body placeholder:text-body-quiet"
          />
        </div>
        <button
          type="submit"
          className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
        >
          Open the record
        </button>
      </form>
      <p className="measure record mt-2 text-body-quiet">
        The id of an outbox row. Every send on this instance has one, and it appears on the
        campaign's activity list and in the `scheduled_send` table of your own database.
      </p>

      <div className="mt-6">
        {state === 'idle' && (
          <Empty title="Nothing opened yet">
            <p>
              Paste a scheduled send id above to see every attempt this instance made, what the
              receiving server said back at each step, the DSN behind any bounce with its RFC 3463
              enhanced status code, and the verbatim SMTP transcript where one was captured.
            </p>
            <p>
              Successful sends are transcribed as a bounded sample. Every failure and every
              deferral is transcribed in full and kept, because those are the ones anybody needs to
              read.
            </p>
          </Empty>
        )}
        {state === 'loading' && <Loading what="the message record" />}
        {state === 'error' && (
          <Failed what="The message record" detail={detail} onRetry={() => load(id)} />
        )}
        {state === 'ready' && timeline && <Record timeline={timeline} />}
      </div>
    </div>
  )
}

interface Moment {
  at: string
  label: string
  detail: string
  tone: 'plain' | 'good' | 'bad'
}

/**
 * The four sources of truth about a send, merged into one chronology.
 *
 * They are stored separately — the outbox row, its attempts, the DSNs
 * correlated to it and the downstream events — and read separately they hide
 * the one thing an operator wants: the order things happened in. Merging is
 * presentation, not inference; every moment below carries the timestamp its own
 * row was written with, and nothing is interpolated between them.
 */
function chronology(timeline: Timeline): Moment[] {
  const moments: Moment[] = [
    {
      at: timeline.scheduled_for,
      label: 'Queued',
      detail: 'The outbox row was scheduled for this instant.',
      tone: 'plain',
    },
  ]

  for (const attempt of timeline.attempts) {
    moments.push({
      at: attempt.started_at,
      label: `Attempt ${attempt.attempt_no} opened`,
      detail: `Connected over ${attempt.transport}.`,
      tone: 'plain',
    })
    if (attempt.finished_at) {
      const refused = attempt.definitely_not_delivered
      const code = [attempt.smtp_code, attempt.smtp_enhanced].filter(Boolean).join(' ')
      moments.push({
        at: attempt.finished_at,
        label: refused
          ? `Attempt ${attempt.attempt_no} refused`
          : `Attempt ${attempt.attempt_no} accepted`,
        detail: refused
          ? `The receiver refused it${code ? ` with ${code}` : ''}.`
          : `The receiver took the message${code ? ` with ${code}` : ''}. Acceptance is not placement.`,
        tone: refused ? 'bad' : 'good',
      })
    }
  }

  for (const bounce of timeline.bounces) {
    moments.push({
      at: bounce.occurred_at,
      label: `${humanise(bounce.class)} bounce`,
      detail: [bounce.enhanced_code, bounce.diagnostic_text].filter(Boolean).join(' — ') ||
        'A DSN was correlated to this send.',
      tone: 'bad',
    })
  }

  for (const event of timeline.events) {
    moments.push({
      at: event.occurred_at,
      label: humanise(event.kind),
      detail: event.classified_as
        ? `Classified ${humanise(event.classified_as)}.`
        : (event.bot_reason ?? ''),
      tone: event.kind === 'replied' ? 'good' : 'plain',
    })
  }

  return moments.sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
}

function Record({ timeline }: { timeline: Timeline }): ReactNode {
  const moments = chronology(timeline)

  return (
    <div className="space-y-8">
      <section>
        <h3 className="font-display text-base font-semibold text-body">Chronology</h3>
        <ol className="record mt-3">
          {moments.map((moment, index) => (
            <li
              key={`${moment.at}-${index}`}
              className={`grid grid-cols-[minmax(9rem,11rem)_1fr] gap-x-4 border-l-2 py-1.5 pl-4 ${
                moment.tone === 'bad'
                  ? 'border-revision'
                  : moment.tone === 'good'
                    ? 'border-verified'
                    : 'border-stock-rule'
              }`}
            >
              <span className="text-body-quiet tabular-nums">{stamp(moment.at)}</span>
              <span className="min-w-0">
                <span className="text-body">{moment.label}</span>
                {moment.detail !== '' && (
                  <span className="block break-words text-body-quiet">{moment.detail}</span>
                )}
              </span>
            </li>
          ))}
        </ol>
      </section>

      <dl>
        <Line label="Status">{humanise(timeline.status)}</Line>
        <Line label="Scheduled for">{stamp(timeline.scheduled_for)}</Line>
        <Line label="Mailbox">{timeline.mailbox_id}</Line>
        <Line label="Campaign">{timeline.campaign_id ?? '—'}</Line>
        <Line label="Lead">{timeline.lead_id ?? '—'}</Line>
        <Line label="Step">{timeline.step_index ?? '—'}</Line>
      </dl>

      <section>
        <h3 className="font-display text-base font-semibold text-body">Attempts</h3>
        {timeline.attempts.length === 0 ? (
          <p className="measure record mt-2 text-body-quiet">
            This row is queued and has not been attempted yet.
          </p>
        ) : (
          <ol className="mt-3">
            {timeline.attempts.map((attempt) => (
              <Attempt key={attempt.id} attempt={attempt} />
            ))}
          </ol>
        )}
      </section>

      <section>
        <h3 className="font-display text-base font-semibold text-body">Bounces</h3>
        {timeline.bounces.length === 0 ? (
          <p className="measure record mt-2 text-body-quiet">No DSN was correlated to this send.</p>
        ) : (
          <ul className="mt-3">
            {timeline.bounces.map((bounce) => (
              <li key={bounce.id} className="border-b border-stock-rule py-4 last:border-b-0">
                <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
                  <h4 className="text-sm font-semibold text-body">
                    {humanise(bounce.class)} bounce
                  </h4>
                  <VerdictMark verdict={bounce.unconfirmed ? 'not_readable' : 'acting'} />
                </div>
                <dl className="mt-2">
                  <Line label="Occurred">{stamp(bounce.occurred_at)}</Line>
                  <Line label="SMTP code">{bounce.smtp_code ?? '—'}</Line>
                  <Line label="Enhanced code">{bounce.enhanced_code ?? '—'}</Line>
                  <Line label="DSN action">{bounce.dsn_action ?? '—'}</Line>
                  <Line label="Remote MTA">{bounce.remote_mta ?? '—'}</Line>
                  <Line label="Diagnostic text">
                    {bounce.diagnostic_text ? (
                      <pre className="whitespace-pre-wrap break-words">
                        {bounce.diagnostic_text}
                      </pre>
                    ) : (
                      '—'
                    )}
                  </Line>
                  <Line label="Classified by">{bounce.classified_by}</Line>
                  <Line label="Correlated by">
                    {bounce.correlation_method} · {bounce.correlation_confidence} confidence
                  </Line>
                  <Line label="Block scope">{bounce.block_scope ?? '—'}</Line>
                  <Line label="Lead suppressed">{bounce.suppressed ? 'Yes' : 'No'}</Line>
                  {bounce.unconfirmed && (
                    <Line label="Unconfirmed">
                      This DSN could not be tied to the send with certainty, so it is recorded but
                      does not count against the bounce rate.
                    </Line>
                  )}
                </dl>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section>
        <h3 className="font-display text-base font-semibold text-body">Events</h3>
        {timeline.events.length === 0 ? (
          <p className="measure record mt-2 text-body-quiet">
            No downstream event has been recorded for this send.
          </p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="record w-full min-w-[36rem] border-collapse text-left">
              <caption className="sr-only">Events for this send, oldest first</caption>
              <thead>
                <tr className="border-b border-stock-rule text-body-quiet">
                  <th scope="col" className="py-1 pr-4 font-normal">
                    Occurred
                  </th>
                  <th scope="col" className="py-1 pr-4 font-normal">
                    Kind
                  </th>
                  <th scope="col" className="py-1 pr-4 font-normal">
                    Classified as
                  </th>
                  <th scope="col" className="py-1 font-normal">
                    Bot reason
                  </th>
                </tr>
              </thead>
              <tbody>
                {timeline.events.map((event) => (
                  <tr key={event.id} className="border-b border-stock-rule last:border-b-0">
                    <td className="py-1 pr-4 text-body-quiet tabular-nums">
                      {stamp(event.occurred_at)}
                    </td>
                    <td className="py-1 pr-4 text-body">{humanise(event.kind)}</td>
                    <td className="py-1 pr-4 text-body-quiet">
                      {event.classified_as ? humanise(event.classified_as) : '—'}
                    </td>
                    <td className="py-1 text-body-quiet">{event.bot_reason ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  )
}

function Attempt({ attempt }: { attempt: AttemptRow }): ReactNode {
  const [open, setOpen] = useState(false)
  return (
    <li className="border-b border-stock-rule py-4 last:border-b-0">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <h4 className="text-sm font-semibold text-body">
          Attempt {attempt.attempt_no} · {attempt.transport}
        </h4>
        <VerdictMark
          verdict={
            attempt.outcome === null
              ? 'not_readable'
              : attempt.definitely_not_delivered
                ? 'acting'
                : attempt.outcome === 'accepted'
                  ? 'healthy'
                  : 'watch'
          }
        />
      </div>
      <dl className="mt-2">
        <Line label="Started">{stamp(attempt.started_at)}</Line>
        <Line label="Finished">{stamp(attempt.finished_at)}</Line>
        <Line label="Outcome">{attempt.outcome ? humanise(attempt.outcome) : 'in flight'}</Line>
        <Line label="Failure stage">{attempt.failure_stage ?? '—'}</Line>
        <Line label="SMTP code">{attempt.smtp_code ?? '—'}</Line>
        <Line label="Enhanced code">{attempt.smtp_enhanced ?? '—'}</Line>
        <Line label="Server said">
          {attempt.smtp_response ? (
            <pre className="whitespace-pre-wrap break-words">{attempt.smtp_response}</pre>
          ) : (
            '—'
          )}
        </Line>
        <Line label="Message-ID">
          <span className="break-all">{attempt.mime_message_id}</span>
        </Line>
        <Line label="Provider id">
          <span className="break-all">{attempt.provider_message_id ?? '—'}</span>
        </Line>
        <Line label="DKIM signed">{attempt.dkim_signed ? 'Yes' : 'No'}</Line>
        <Line label="Definitely not delivered">
          {attempt.definitely_not_delivered
            ? 'Yes — the receiver refused this attempt outright.'
            : 'No. Note that this is not the same as confirmed delivery: acceptance says the message was taken, not where it landed.'}
        </Line>
      </dl>

      {attempt.transcript_id !== null && (
        <>
          <button
            type="button"
            aria-expanded={open}
            onClick={() => setOpen((prev) => !prev)}
            className="record mt-3 text-body-quiet transition-colors duration-150 hover:text-body"
          >
            {open ? 'Hide' : 'Show'} the SMTP transcript
          </button>
          {open && <TranscriptView attemptId={attempt.id} />}
        </>
      )}
      {attempt.transcript_id === null && (
        <p className="measure record mt-3 text-body-quiet">
          No transcript is linked to this attempt.
        </p>
      )}
    </li>
  )
}

/**
 * The verbatim conversation.
 *
 * `410` is its own state. "The transcript existed and the retention pass
 * dropped it" is a different fact from "there was never one", and rendering
 * them the same way would teach operators that the record is unreliable when it
 * is simply aged out — so the API's `detail` sentence, which states the
 * retention rule, is shown as the answer rather than as a failure.
 */
function TranscriptView({ attemptId }: { attemptId: string }): ReactNode {
  const [state, setState] = useState<'loading' | 'ready' | 'gone' | 'error'>('loading')
  const [detail, setDetail] = useState('')
  const [transcript, setTranscript] = useState<Transcript | null>(null)

  const load = useCallback(() => {
    setState('loading')
    getData<Transcript>(`/analytics/attempts/${encodeURIComponent(attemptId)}/transcript`)
      .then((result) => {
        setTranscript(result)
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setDetail(messageFor(cause))
        setState(cause instanceof ApiFailure && cause.status === 410 ? 'gone' : 'error')
      })
  }, [attemptId])

  useEffect(() => {
    load()
  }, [load])

  if (state === 'loading') {
    return (
      <div className="mt-3">
        <Loading what="the transcript" />
      </div>
    )
  }
  if (state === 'gone') {
    return (
      <p className="measure record mt-3 border-l-2 border-conformance pl-4 text-body-quiet">
        {detail}
      </p>
    )
  }
  if (state === 'error') {
    return (
      <div className="mt-3">
        <Failed what="The transcript" detail={detail} onRetry={load} />
      </div>
    )
  }
  if (!transcript) return null

  return (
    <div className="mt-3">
      <dl>
        <Line label="Remote host">{transcript.remote_host ?? '—'}</Line>
        <Line label="TLS">
          {transcript.tls
            ? `${transcript.tls.protocol} · ${transcript.tls.cipher_suite} · ${transcript.tls.peer_chain_len} certificates · ${
                transcript.tls.implicit ? 'implicit' : 'STARTTLS'
              }`
            : 'The connection was not secured.'}
        </Line>
        <Line label="ESMTP capabilities">
          {transcript.esmtp_capabilities.length > 0
            ? transcript.esmtp_capabilities.join(' ')
            : '—'}
        </Line>
        <Line label="Capture class">{transcript.capture_class}</Line>
        {transcript.truncated && (
          <Line label="Truncated">
            {transcript.truncation_reason ?? 'The capture was cut short.'}
          </Line>
        )}
        <Line label="Retained until">
          {transcript.retain_until ? stamp(transcript.retain_until) : 'indefinitely'}
        </Line>
      </dl>

      <div className="mt-4 overflow-x-auto border-l-2 border-stock-rule pl-4">
        <ol className="record">
          {transcript.exchanges.map((exchange, index) => (
            <li key={`${exchange.at_ms}-${index}`} className="py-1">
              <div className="text-body-quiet">
                <span className="tabular-nums">{millis(exchange.at_ms)}</span> ·{' '}
                {exchange.stage}
              </div>
              <pre className="whitespace-pre-wrap break-words text-body">
                {`C: ${exchange.command}`}
              </pre>
              {exchange.lines.map((line, lineIndex) => (
                <pre
                  key={lineIndex}
                  className="whitespace-pre-wrap break-words text-body-quiet"
                >
                  {`S: ${line}`}
                </pre>
              ))}
              {exchange.classification && (
                <p className="text-revision">
                  Classified {exchange.classification}
                  {exchange.reason ? ` by ${exchange.reason}` : ''}
                </p>
              )}
            </li>
          ))}
        </ol>
      </div>

      {transcript.final_lines.length > 0 && (
        <div className="mt-3">
          <p className="record text-body-quiet">
            Final reply {transcript.final_code ?? ''} {transcript.final_enhanced ?? ''}
          </p>
          <pre className="record whitespace-pre-wrap break-words text-body">
            {transcript.final_lines.join('\n')}
          </pre>
        </div>
      )}

      <p className="measure record mt-3 text-body-quiet">
        `AUTH` arguments were redacted when this was captured, not when it was displayed. Direct
        SQL access to your own instance is a feature of this product, so a redaction that only
        existed in the renderer would be theatre.
      </p>
    </div>
  )
}

function Line({ label, children }: { label: string; children: ReactNode }): ReactNode {
  return (
    <div className="grid grid-cols-[minmax(8rem,12rem)_1fr] gap-x-4 border-b border-stock-rule py-1.5 last:border-b-0">
      <dt className="record text-body-quiet">{label}</dt>
      <dd className="record min-w-0 break-words text-body">{children}</dd>
    </div>
  )
}
