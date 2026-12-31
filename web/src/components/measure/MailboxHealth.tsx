import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { getData, isAbort, messageFor } from './api'
import { count, humanise, stamp } from './format'
import { num } from './types'
import type { MailboxHealth as Health, MailboxRow } from './types'
import { Empty, Failed, Loading, VerdictMark, severityVerdict } from './ui'

/**
 * Mailbox health, decomposed.
 *
 * **There is no score.** A single number between 0 and 100 can only fail in the
 * direction that matters: it hides which signal is bad, hides that a signal was
 * never measured at all, and cannot be argued with. What the service returns
 * instead is the named signals with their windows, their thresholds and their
 * evidence counts, followed by the rotation ladder — every rung, the multiplier
 * it applied and the weight that came out the other side. An operator can
 * reconstruct the rotation weight by hand from this table, which is the point.
 *
 * A signal that was not measured says `no data` and gives its reason. It is
 * never rendered as a pass, because "we could not see it" and "it was fine" are
 * the two facts a deliverability tool most needs to keep apart.
 */

export default function MailboxHealth(): ReactNode {
  const [mailboxes, setMailboxes] = useState<MailboxRow[]>([])
  const [listState, setListState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [listDetail, setListDetail] = useState('')
  const [selected, setSelected] = useState<string>('')

  const loadList = useCallback((signal?: AbortSignal) => {
    setListState('loading')
    getData<MailboxRow[]>('/mailboxes', signal)
      .then((rows) => {
        setMailboxes(rows)
        setSelected((prev) => prev || (rows[0]?.id ?? ''))
        setListState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setListDetail(messageFor(cause))
        setListState('error')
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    loadList(controller.signal)
    return () => controller.abort()
  }, [loadList])

  if (listState === 'loading') return <Loading what="the mailbox list" />
  if (listState === 'error') {
    return <Failed what="The mailbox list" detail={listDetail} onRetry={() => loadList()} />
  }
  if (mailboxes.length === 0) {
    return (
      <Empty title="No mailboxes are connected">
        <p>
          Health is computed per mailbox from what receiving servers actually said to it — bounce
          and complaint rates, block responses, authentication results and deferral pressure.
          Connect a mailbox and the named signals appear here as evidence arrives, one at a time,
          each marked measured or not measured.
        </p>
      </Empty>
    )
  }

  return (
    <div>
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-2">
        <label className="record text-body-quiet" htmlFor="health-mailbox">
          Mailbox
        </label>
        <select
          id="health-mailbox"
          value={selected}
          onChange={(event) => setSelected(event.target.value)}
          className="record min-w-0 max-w-full border border-stock-rule bg-stock px-2 py-1 text-body"
        >
          {mailboxes.map((mailbox) => (
            <option key={mailbox.id} value={mailbox.id}>
              {mailbox.email} — {mailbox.status}
            </option>
          ))}
        </select>
      </div>

      {selected !== '' && <HealthDetail mailboxId={selected} />}
    </div>
  )
}

function HealthDetail({ mailboxId }: { mailboxId: string }): ReactNode {
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [detail, setDetail] = useState('')
  const [health, setHealth] = useState<Health | null>(null)

  const load = useCallback(
    (signal?: AbortSignal) => {
      setState('loading')
      getData<Health>(`/analytics/mailboxes/${encodeURIComponent(mailboxId)}/health`, signal)
        .then((result) => {
          setHealth(result)
          setState('ready')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setDetail(messageFor(cause))
          setState('error')
        })
    },
    [mailboxId],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  if (state === 'loading') return <div className="mt-4"><Loading what="the health signals" /></div>
  if (state === 'error') {
    return (
      <div className="mt-4">
        <Failed what="Mailbox health" detail={detail} onRetry={() => load()} />
      </div>
    )
  }
  if (!health) return null

  const measured = health.measured_of_total
  const weight = health.rotation_weight

  return (
    <div className="mt-6 space-y-8">
      <div>
        <p className="measure record text-body-quiet">{health.no_composite_note}</p>
        <dl className="mt-3">
          <SummaryLine label="Rotation weight">
            {weight === null ? (
              <span className="text-body-quiet">
                Not computed yet — no rotation decision has been made for this mailbox.
              </span>
            ) : (
              <span className="tabular-nums">{weight.toFixed(4)}</span>
            )}
          </SummaryLine>
          <SummaryLine label="Signals measured">
            {measured ? `${measured[0]} of ${measured[1]}` : 'None yet'}
          </SummaryLine>
          <SummaryLine label="Coverage floor">
            {health.coverage_floor_applied
              ? 'Applied — too few signals were measurable, so the weight was floored rather than inferred from the ones that were.'
              : 'Not applied.'}
          </SummaryLine>
          {health.attention && (
            <SummaryLine label="Attention">
              <span className="text-revision">{health.attention}</span>
            </SummaryLine>
          )}
        </dl>
      </div>

      <div>
        <h3 className="font-display text-base font-semibold text-body">Named signals</h3>
        {health.signals.length === 0 ? (
          <p className="measure record mt-2 text-body-quiet">
            No signal has been computed for this mailbox yet. Signals appear as receiving servers
            respond to real sends; none is inferred from the others.
          </p>
        ) : (
          <ul className="mt-3">
            {health.signals.map((signal) => {
              const value = num(signal.value)
              const warn = num(signal.threshold_warn)
              const act = num(signal.threshold_action)
              const coverage = num(signal.coverage_rate)
              const unmeasured = signal.state !== 'measured'
              return (
                <li
                  key={signal.signal_key}
                  className="border-b border-stock-rule py-4 last:border-b-0"
                >
                  <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
                    <h4 className="text-sm font-semibold text-body">{signal.label}</h4>
                    <VerdictMark
                      verdict={unmeasured ? 'not_readable' : severityVerdict(signal.severity)}
                    />
                  </div>
                  <p className="measure mt-1 text-sm text-body-quiet">
                    {signal.source_description}
                  </p>
                  <dl className="record mt-2 grid gap-x-8 gap-y-1 sm:grid-cols-2">
                    <Pair label="Value">
                      {unmeasured || value === null ? (
                        <span className="text-body-quiet">
                          not measured{signal.no_data_reason ? ` — ${signal.no_data_reason}` : ''}
                        </span>
                      ) : (
                        <span className="tabular-nums">
                          {value}
                          {signal.unit === 'rate' ? '' : ` ${signal.unit}`}
                          {signal.numerator !== null && signal.denominator !== null && (
                            <span className="text-body-quiet">
                              {' '}
                              · {count(signal.numerator)} of {count(signal.denominator)}
                            </span>
                          )}
                        </span>
                      )}
                    </Pair>
                    <Pair label="Thresholds">
                      {warn === null && act === null ? (
                        <span className="text-body-quiet">none set</span>
                      ) : (
                        <span className="tabular-nums">
                          warn {warn ?? '—'} · act {act ?? '—'}
                        </span>
                      )}
                    </Pair>
                    <Pair label="Window">
                      {signal.window_start
                        ? `${stamp(signal.window_start)} → ${stamp(signal.window_end)}`
                        : '—'}
                    </Pair>
                    <Pair label="Evidence">
                      {signal.evidence_count === null
                        ? '—'
                        : `${count(signal.evidence_count)} ${signal.evidence_kind ?? 'rows'}`}
                    </Pair>
                    {coverage !== null && (
                      <Pair label="Coverage">
                        <span className="tabular-nums">{(coverage * 100).toFixed(1)}%</span> of the
                        volume in this window is measurable for this signal
                      </Pair>
                    )}
                    <Pair label="Computed">{stamp(signal.computed_at)}</Pair>
                  </dl>
                  {signal.stated_limit && (
                    <p className="measure record mt-2 text-body-quiet">
                      Stated limit: {signal.stated_limit}
                    </p>
                  )}
                  {signal.unmeasurable_note && (
                    <p className="measure record mt-1 text-body-quiet">
                      {signal.unmeasurable_note}
                    </p>
                  )}
                  {signal.detail && (
                    <p className="measure record mt-1 text-body">{signal.detail}</p>
                  )}
                </li>
              )
            })}
          </ul>
        )}
      </div>

      <div>
        <h3 className="font-display text-base font-semibold text-body">
          Rotation ladder — how the weight was reached
        </h3>
        <p className="measure mt-1 text-sm text-body-quiet">
          Each rung applies one signal's multiplier to the running weight, in order. A gate rung
          sets the weight outright and the rungs below it do not run. The arithmetic is here so it
          can be checked by hand rather than trusted.
        </p>
        {health.rungs.length === 0 ? (
          <p className="measure record mt-3 text-body-quiet">
            No rotation decision has been recorded for this mailbox yet.
          </p>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="record w-full min-w-[46rem] border-collapse text-left">
              <caption className="sr-only">Rotation ladder rungs in order</caption>
              <thead>
                <tr className="border-b border-stock-rule text-body-quiet">
                  <th scope="col" className="py-1 pr-4 font-normal">
                    Rung
                  </th>
                  <th scope="col" className="py-1 pr-4 font-normal">
                    Signal
                  </th>
                  <th scope="col" className="py-1 pr-4 font-normal">
                    State
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Value
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Threshold
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Multiplier
                  </th>
                  <th scope="col" className="py-1 text-right font-normal">
                    Running weight
                  </th>
                </tr>
              </thead>
              <tbody className="tabular-nums">
                {health.rungs.map((rung) => (
                  <tr
                    key={`${rung.rung_index}-${rung.signal_key}`}
                    className="border-b border-stock-rule last:border-b-0"
                  >
                    <th scope="row" className="py-1 pr-4 font-normal text-body-quiet">
                      {rung.rung_index}
                    </th>
                    <td className="py-1 pr-4 text-body">
                      {humanise(rung.signal_key)}
                      {rung.is_gate && <span className="keyword ml-2">Gate</span>}
                    </td>
                    <td className="py-1 pr-4 text-body-quiet">{humanise(rung.signal_state)}</td>
                    <td className="py-1 pr-4 text-right text-body-quiet">
                      {rung.signal_value ?? '—'}
                    </td>
                    <td className="py-1 pr-4 text-right text-body-quiet">
                      {rung.threshold_applied ?? '—'}
                    </td>
                    <td className="py-1 pr-4 text-right text-body-quiet">
                      {rung.multiplier === null ? '—' : rung.multiplier.toFixed(4)}
                    </td>
                    <td className="py-1 text-right text-body">
                      {rung.running_weight === null ? '—' : rung.running_weight.toFixed(4)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {health.rungs.some((rung) => rung.note || rung.gate_reason) && (
          <ul className="record mt-3 space-y-1 text-body-quiet">
            {health.rungs.map((rung) =>
              rung.note || rung.gate_reason ? (
                <li key={`note-${rung.rung_index}`} className="measure">
                  Rung {rung.rung_index}: {rung.gate_reason ?? rung.note}
                </li>
              ) : null,
            )}
          </ul>
        )}
      </div>
    </div>
  )
}

function SummaryLine({ label, children }: { label: string; children: ReactNode }): ReactNode {
  return (
    <div className="grid grid-cols-[minmax(9rem,12rem)_1fr] gap-x-4 border-b border-stock-rule py-1.5 last:border-b-0">
      <dt className="record text-body-quiet">{label}</dt>
      <dd className="record min-w-0 text-body">{children}</dd>
    </div>
  )
}

function Pair({ label, children }: { label: string; children: ReactNode }): ReactNode {
  return (
    <div className="min-w-0">
      <dt className="inline text-body-quiet">{label}: </dt>
      <dd className="inline text-body">{children}</dd>
    </div>
  )
}
