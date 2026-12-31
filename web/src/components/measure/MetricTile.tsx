import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { ChevronRight, TriangleAlert } from 'lucide-react'
import { getData, isAbort, messageFor, rangeQuery } from './api'
import { count, humanise, lag, metricValue, points, stamp } from './format'
import type { Decomposition, MetricValue, Range } from './types'
import { Failed, Loading, VerdictMark } from './ui'

/**
 * One metric, explaining itself.
 *
 * The competitor's own tutorial tells operators that the way to read its
 * analytics is to paste the question into a chatbot. That is a reporting
 * surface admitting it failed. Everything an operator needs to read this number
 * is on the page **with every AI feature switched off**, because all five slots
 * are computed deterministically server-side and rendered verbatim here:
 *
 * 1. what this counts, and its formula
 * 2. what can distort it — a closed badge set, each with a fixed fix path
 * 3. what good looks like, and whether this one is good
 * 4. what moved it — the rate/mix decomposition, with a line that reconciles
 * 5. what to do
 *
 * Slots 2, 3 and 5 are never collapsed: a caveat behind a disclosure is a
 * caveat the reader will not see, and this product's whole claim is that it
 * does not quietly flatter its own numbers. Slot 1 and slot 4 sit behind the
 * disclosure because they are reference, not warning — and slot 4 costs a
 * request nobody should pay for ten times on first paint.
 */

interface Props {
  metric: MetricValue
  range: Range
  /** Rendered above the value for the metric that may not be a headline. */
  demoted?: boolean
}

export default function MetricTile({ metric, range, demoted = false }: Props): ReactNode {
  const [open, setOpen] = useState(false)
  const value = metricValue(metric.unit, metric.value, metric.numerator)
  const noData = metric.unit === 'rate' && metric.value === null

  return (
    <article
      className={`border-b border-stock-rule py-6 first:pt-0 last:border-b-0 ${
        demoted ? 'border-l-2 border-l-conformance pl-5' : ''
      }`}
    >
      <div className="grid gap-x-8 gap-y-4 lg:grid-cols-[minmax(0,18rem)_1fr]">
        {/* The number, its denominator, and whether it is good. */}
        <div>
          <h3 className="font-display text-base font-semibold text-body">{metric.title}</h3>
          <p
            className={`mt-1 font-display text-3xl leading-none font-semibold ${
              noData ? 'text-body-quiet' : 'text-body'
            }`}
          >
            {noData ? 'No data' : value}
          </p>
          {/* `formatted` is `3.40% · 142 of 4,180` — a rate never appears here
              without the denominator it was computed over. */}
          <p className="record mt-2 text-body-quiet">
            {noData
              ? `0 ${metric.denominator_label} in this range, so there is no rate to report.`
              : metric.formatted}
          </p>
          <div className="mt-3">
            <VerdictMark verdict={metric.verdict} />
          </div>
        </div>

        {/* Everything needed to read it. */}
        <div className="min-w-0 space-y-4">
          <p className="measure text-sm text-body">{metric.verdict_reason}</p>

          <div className="measure text-sm text-body-quiet">
            <span className="record text-body-quiet">What good looks like — </span>
            {metric.explanation.compared_to_what}
            {metric.delta && (
              <>
                {' '}
                <span className="record whitespace-nowrap text-body">
                  {points(metric.delta.absolute)}
                </span>{' '}
                against the prior window. {metric.delta.verdict}
              </>
            )}
          </div>

          {/* Slot 2, never collapsed. For open rate this is the proxy-inflation
              statement, which is the reason open rate is on this page at all
              rather than deleted. */}
          {metric.explanation.what_can_distort_it.length > 0 && (
            <ul className="space-y-3 border-t border-stock-rule pt-3">
              {metric.explanation.what_can_distort_it.map((note) => (
                <li key={note.badge} className="flex gap-3">
                  <TriangleAlert
                    aria-hidden="true"
                    className="mt-1 size-3.5 shrink-0 text-conformance"
                    strokeWidth={2}
                  />
                  <div className="min-w-0">
                    <span className="keyword">{humanise(note.badge)}</span>
                    <p className="measure mt-0.5 text-sm text-body-quiet">{note.explanation}</p>
                    {note.fix_path !== '' && (
                      <p className="record mt-0.5 text-body">Fix: {note.fix_path}</p>
                    )}
                  </div>
                </li>
              ))}
            </ul>
          )}

          {/* Slot 5. Zero rows is a valid state and says so. */}
          {metric.explanation.what_to_do.length > 0 ? (
            <div className="border-t border-stock-rule pt-3">
              <p className="record text-body-quiet">What to do</p>
              <ul className="mt-1 space-y-2">
                {metric.explanation.what_to_do.map((action) => (
                  <li key={action.key} className="measure text-sm">
                    <span className="text-body">{action.label}</span>
                    {action.is_remedy && (
                      <span className="keyword ml-2">Changes sending</span>
                    )}
                    <p className="text-body-quiet">{action.rationale}</p>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            metric.explanation.nothing_to_do && (
              <p className="measure border-t border-stock-rule pt-3 text-sm text-body-quiet">
                {metric.explanation.nothing_to_do}
              </p>
            )
          )}

          <button
            type="button"
            aria-expanded={open}
            onClick={() => setOpen((prev) => !prev)}
            className="record inline-flex items-center gap-1 text-body-quiet transition-colors duration-150 hover:text-body"
          >
            <ChevronRight
              aria-hidden="true"
              className={`size-3.5 transition-transform duration-150 motion-reduce:transition-none ${
                open ? 'rotate-90' : ''
              }`}
              strokeWidth={2}
            />
            Definition and decomposition
          </button>

          {open && <Detail metric={metric} range={range} />}
        </div>
      </div>
    </article>
  )
}

/** Slot 1 and slot 4. */
function Detail({ metric, range }: { metric: MetricValue; range: Range }): ReactNode {
  return (
    <div className="border-t border-stock-rule pt-4">
      <dl>
        <Line label="Counts">{metric.explanation.what_this_counts}</Line>
        <Line label="Formula">{metric.explanation.formula}</Line>
        <Line label="Numerator">
          {count(metric.numerator)} — {metric.numerator_label}
        </Line>
        {metric.unit === 'rate' && (
          <Line label="Denominator">
            {count(metric.denominator)} — {metric.denominator_label}
          </Line>
        )}
        <Line label="Reliability">{metric.reliability}</Line>
        <Line label="Baseline">
          {metric.baseline.kind === 'cited' && (
            <>
              {metric.baseline.statement}{' '}
              <span className="text-body-quiet">Published by {metric.baseline.source}.</span>
            </>
          )}
          {metric.baseline.kind === 'own_trailing' && metric.baseline.note}
          {metric.baseline.kind === 'none' && metric.baseline.reason}
        </Line>
        <Line label="Definition hash">
          <span className="break-all">{metric.definition_hash}</span>
        </Line>
        <Line label="As of">
          {stamp(metric.as_of)} · rollup {lag(metric.rollup_lag_seconds)}
        </Line>
      </dl>

      {metric.explanation.what_moved_it_available && (
        <Movers metricKey={metric.key} range={range} />
      )}
    </div>
  )
}

function Line({ label, children }: { label: string; children: ReactNode }): ReactNode {
  return (
    <div className="grid grid-cols-[minmax(7rem,10rem)_1fr] gap-x-4 border-b border-stock-rule py-1.5 last:border-b-0">
      <dt className="record text-body-quiet">{label}</dt>
      <dd className="record min-w-0 text-body">{children}</dd>
    </div>
  )
}

const DIMENSIONS = [
  { id: 'campaign', label: 'By campaign' },
  { id: 'mailbox', label: 'By mailbox' },
  { id: 'step_variant', label: 'By step and variant' },
] as const

type DimensionId = (typeof DIMENSIONS)[number]['id']

/**
 * Slot 4 — the rate/mix decomposition.
 *
 * A rate can move because the segments got worse or because the mix shifted
 * toward worse segments, and those two call for opposite responses. The service
 * separates them and returns a reconciliation line; if the parts do not add up
 * to the whole, that fact is printed rather than hidden, because a
 * decomposition you cannot check is a decomposition you should not trust.
 */
function Movers({ metricKey, range }: { metricKey: string; range: Range }): ReactNode {
  const [dimension, setDimension] = useState<DimensionId>('campaign')
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [detail, setDetail] = useState('')
  const [data, setData] = useState<Decomposition | null>(null)

  const load = useCallback(
    (which: DimensionId, signal?: AbortSignal) => {
      setState('loading')
      const query = `${rangeQuery(range)}&metric=${encodeURIComponent(metricKey)}&dimension=${which}`
      getData<Decomposition>(`/analytics/movers?${query}`, signal)
        .then((result) => {
          setData(result)
          setState('ready')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setDetail(messageFor(cause))
          setState('error')
        })
    },
    [metricKey, range],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(dimension, controller.signal)
    return () => controller.abort()
  }, [dimension, load])

  return (
    <div className="mt-5">
      <div className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
        <p className="record text-body-quiet">What moved it</p>
        {DIMENSIONS.map((d) => (
          <button
            key={d.id}
            type="button"
            onClick={() => setDimension(d.id)}
            aria-current={dimension === d.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              dimension === d.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {d.label}
          </button>
        ))}
      </div>

      {state === 'loading' && (
        <div className="mt-2">
          <Loading what="the decomposition" />
        </div>
      )}
      {state === 'error' && (
        <div className="mt-2">
          <Failed
            what="The decomposition"
            detail={detail}
            onRetry={() => load(dimension)}
          />
        </div>
      )}
      {state === 'ready' && data && data.movers.length === 0 && (
        <p className="measure record mt-2 text-body-quiet">
          There is no prior window with enough volume to decompose against yet.
        </p>
      )}
      {state === 'ready' && data && data.movers.length > 0 && (
        <>
          <div className="mt-2 overflow-x-auto">
            <table className="record w-full min-w-[42rem] border-collapse text-left">
              <caption className="sr-only">
                Contribution of each {data.dimension} to the change in {metricKey}
              </caption>
              <thead>
                <tr className="border-b border-stock-rule text-body-quiet">
                  <th scope="col" className="py-1 pr-4 font-normal">
                    {humanise(data.dimension)}
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Rate before
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Rate now
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Rate effect
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Mix effect
                  </th>
                  <th scope="col" className="py-1 text-right font-normal">
                    Contribution
                  </th>
                </tr>
              </thead>
              <tbody className="tabular-nums">
                {data.movers.map((mover, index) => (
                  <tr
                    key={mover.segment_id ?? `${mover.label}-${index}`}
                    className="border-b border-stock-rule last:border-b-0"
                  >
                    <th scope="row" className="py-1 pr-4 font-normal text-body">
                      {mover.label}
                    </th>
                    <td className="py-1 pr-4 text-right text-body-quiet">
                      {mover.rate_before === null ? '—' : `${(mover.rate_before * 100).toFixed(2)}%`}
                    </td>
                    <td className="py-1 pr-4 text-right text-body-quiet">
                      {mover.rate_now === null ? '—' : `${(mover.rate_now * 100).toFixed(2)}%`}
                    </td>
                    <td className="py-1 pr-4 text-right text-body-quiet">
                      {points(mover.rate_effect)}
                    </td>
                    <td className="py-1 pr-4 text-right text-body-quiet">
                      {points(mover.mix_effect)}
                    </td>
                    <td className="py-1 text-right text-body">{points(mover.contribution)}</td>
                  </tr>
                ))}
                <tr className="border-t-2 border-stock-rule">
                  <th scope="row" className="py-1 pr-4 font-normal text-body-quiet">
                    Sum of contributions
                  </th>
                  <td colSpan={4} />
                  <td className="py-1 text-right text-body">{points(data.reconciled_total)}</td>
                </tr>
                <tr>
                  <th scope="row" className="py-1 pr-4 font-normal text-body-quiet">
                    Actual change
                  </th>
                  <td colSpan={4} />
                  <td className="py-1 text-right text-body">{points(data.total_delta)}</td>
                </tr>
              </tbody>
            </table>
          </div>
          <p
            className={`measure record mt-2 ${
              data.reconciles ? 'text-body-quiet' : 'text-revision'
            }`}
          >
            {data.reconciliation_note}
          </p>
        </>
      )}
    </div>
  )
}
