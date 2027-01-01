import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { ChevronRight } from 'lucide-react'
import { getData, isAbort, messageFor, rangeQuery } from './api'
import { count, humanise, lag, metricValue, points, stamp } from './format'
import type { Decomposition, MetricValue, Range } from './types'
import { Failed, Loading, VerdictMark } from './ui'

/**
 * One metric: the value with its counts, whether it is good, and what can
 * distort it. The names of the caveats stay in view, because a hidden caveat
 * is one that nobody reads. Their text, the formula and what moved the number
 * are in the details. The last part costs a request, so it loads on demand.
 */

const caveatNames: Record<string, string> = {
  low_n: 'Few emails',
  partial_window: 'Last day not over',
  tracking_off: 'Tracking off',
  proxy_inflated: 'Too high',
  classifier_derived: 'Depends on labels',
  provider_gap: 'Not all providers report',
  attribution_model: 'Depends on the model',
  backfilled: 'Changed later',
  stale: 'Newest events missing',
}
const caveatName = (badge: string) => caveatNames[badge] ?? humanise(badge)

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

  const { what_can_distort_it: caveats } = metric.explanation

  return (
    <article className="rounded-2xl bg-stock-sunk p-4">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
        <div className="min-w-0">
          <h3 className="record text-body-quiet">{metric.title}</h3>
          <p
            className={`text-[26px] leading-tight font-semibold tabular-nums ${
              noData ? 'text-body-quiet' : 'text-body'
            }`}
          >
            {noData ? 'No data' : value}
          </p>
          {metric.unit === 'rate' && (
            <p className="record text-body-quiet">
              {count(metric.numerator)} of {count(metric.denominator)} {metric.denominator_label}
            </p>
          )}
        </div>
        <VerdictMark verdict={metric.verdict} />
      </div>
      <p className="record mt-2 text-body">{metric.verdict_reason}</p>
      {(demoted || caveats.length > 0) && (
        <p className="record mt-1 text-conformance">
          {[...(demoted ? ['Not reliable'] : []), ...caveats.map((note) => caveatName(note.badge))].join(
            ' · ',
          )}
        </p>
      )}
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        className="plain mt-1 -ml-2.5"
      >
        <ChevronRight
          aria-hidden="true"
          className={`size-3.5 transition-transform duration-150 motion-reduce:transition-none ${
            open ? 'rotate-90' : ''
          }`}
          strokeWidth={2}
        />
        Details
      </button>
      {open && <Detail metric={metric} range={range} />}
    </article>
  )
}

/** The definition, the caveats, what to do and what moved the number. */
function Detail({ metric, range }: { metric: MetricValue; range: Range }): ReactNode {
  return (
    <div className="pt-2">
      {metric.explanation.what_can_distort_it.map((note) => (
        <p key={note.badge} className="record mt-1">
          <span className="keyword">{caveatName(note.badge)}.</span> {note.explanation} {note.fix_path}
        </p>
      ))}
      {metric.explanation.what_to_do.map((action) => (
        <p key={action.key} className="record mt-1 text-body-quiet">
          <span className="text-body">{action.label}.</span> {action.rationale}
          {action.is_remedy && ' This changes how Outhey sends.'}
        </p>
      ))}
      <dl className="mt-3">
        <Line label="Counts">{metric.explanation.what_this_counts}</Line>
        <Line label="Formula">{metric.explanation.formula}</Line>
        <Line label="Numerator">
          {count(metric.numerator)} {metric.numerator_label}
        </Line>
        {metric.unit === 'rate' && (
          <Line label="Denominator">
            {count(metric.denominator)} {metric.denominator_label}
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

      {metric.explanation.what_moved_it_available && <Movers metricKey={metric.key} range={range} />}
    </div>
  )
}

function Line({ label, children }: { label: string; children: ReactNode }): ReactNode {
  return (
    <div className="grid grid-cols-[minmax(7rem,10rem)_1fr] gap-x-4 py-1.5">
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
        <p className="record text-body-quiet">What changed</p>
        <div className="tabs">
          {DIMENSIONS.map((d) => (
            <button
              key={d.id}
              type="button"
              onClick={() => setDimension(d.id)}
              aria-current={dimension === d.id ? 'true' : undefined}
            >
              {d.label}
            </button>
          ))}
        </div>
      </div>

      {state === 'loading' && (
        <div className="mt-2">
          <Loading what="the decomposition" />
        </div>
      )}
      {state === 'error' && (
        <div className="mt-2">
          <Failed what="The decomposition" detail={detail} onRetry={() => load(dimension)} />
        </div>
      )}
      {state === 'ready' && data && data.movers.length === 0 && (
        <p className="measure record mt-2 text-body-quiet">There is no earlier period to compare with.</p>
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
                      {mover.rate_before === null ? 'N/A' : `${(mover.rate_before * 100).toFixed(2)}%`}
                    </td>
                    <td className="py-1 pr-4 text-right text-body-quiet">
                      {mover.rate_now === null ? 'N/A' : `${(mover.rate_now * 100).toFixed(2)}%`}
                    </td>
                    <td className="py-1 pr-4 text-right text-body-quiet">{points(mover.rate_effect)}</td>
                    <td className="py-1 pr-4 text-right text-body-quiet">{points(mover.mix_effect)}</td>
                    <td className="py-1 text-right text-body">{points(mover.contribution)}</td>
                  </tr>
                ))}
                <tr className="border-t-2 border-stock-rule">
                  <th scope="row" className="py-1 pr-4 font-normal text-body-quiet">
                    Total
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
          <p className={`measure record mt-2 ${data.reconciles ? 'text-body-quiet' : 'text-revision'}`}>
            {data.reconciliation_note}
          </p>
        </>
      )}
    </div>
  )
}
