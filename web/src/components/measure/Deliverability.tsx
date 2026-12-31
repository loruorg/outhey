import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { EyeOff } from 'lucide-react'
import { getData, isAbort, messageFor, rangeQuery } from './api'
import { count, humanise } from './format'
import type { DeliverabilityReport, Range } from './types'
import { Empty, Failed, Loading } from './ui'
import MetricTile from './MetricTile'

/**
 * The failure taxonomy, and the things this product cannot measure.
 *
 * The second half is the unusual one. Every deliverability dashboard in this
 * category shows an "inbox placement" percentage; no sender-side signal can
 * produce one, because acceptance at the SMTP conversation is not placement and
 * a stranger's provider does not tell you which folder it chose. Rather than
 * quietly omit that — which reads as "we measured everything" — the API returns
 * a list of **named absences**, each with why it is not knowable and what the
 * operator can do to get a real answer instead. They are rendered here as
 * prominently as the numbers.
 */

export default function Deliverability({ range }: { range: Range }): ReactNode {
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [detail, setDetail] = useState('')
  const [report, setReport] = useState<DeliverabilityReport | null>(null)

  const load = useCallback(
    (signal?: AbortSignal) => {
      setState('loading')
      getData<DeliverabilityReport>(`/reports/deliverability?${rangeQuery(range)}`, signal)
        .then((result) => {
          setReport(result)
          setState('ready')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setDetail(messageFor(cause))
          setState('error')
        })
    },
    [range],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  if (state === 'loading') return <Loading what="the deliverability report" />
  if (state === 'error') {
    return <Failed what="The deliverability report" detail={detail} onRetry={() => load()} />
  }
  if (!report) return null

  const anyVolume = report.attempted > 0

  return (
    <div className="space-y-10">
      <section>
        <h3 className="font-display text-base font-semibold text-body">Failure taxonomy</h3>
        <p className="measure mt-1 text-sm text-body-quiet">
          Every way a send can fail, what this instance does about each, and whether it counts
          against the bounce rate. The classes are not interchangeable: a rate limit is the
          receiver asking for less, and treating it as a bounce would suppress leads who did
          nothing wrong.
        </p>

        {!anyVolume ? (
          <div className="mt-4">
            <Empty title="Nothing has been attempted in this range">
              <p>
                Once this instance attempts its first send, each row below fills in with a real
                count from the SMTP conversations it had. No class is shown with a sample figure
                and none is estimated from the others.
              </p>
            </Empty>
          </div>
        ) : (
          <div className="mt-4 overflow-x-auto">
            <table className="record w-full min-w-[44rem] border-collapse text-left">
              <caption className="sr-only">
                Failure classes between {report.from} and {report.to}
              </caption>
              <thead>
                <tr className="border-b border-stock-rule text-body-quiet">
                  <th scope="col" className="py-1 pr-4 font-normal">
                    Class
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Count
                  </th>
                  <th scope="col" className="py-1 pr-4 text-right font-normal">
                    Share of attempts
                  </th>
                  <th scope="col" className="py-1 font-normal">
                    Lead suppressed
                  </th>
                </tr>
              </thead>
              <tbody>
                {report.taxonomy.map((row) => (
                  <tr key={row.class} className="border-b border-stock-rule align-top">
                    <th scope="row" className="max-w-[22rem] py-2 pr-4 font-normal">
                      <span className="text-body">{humanise(row.class)}</span>
                      <p className="text-body-quiet">{row.meaning}</p>
                    </th>
                    <td className="py-2 pr-4 text-right tabular-nums text-body">
                      {count(row.count)}
                    </td>
                    <td className="py-2 pr-4 text-right tabular-nums text-body-quiet">
                      {row.formatted}
                    </td>
                    <td className="py-2 text-body-quiet">{row.suppresses_lead ? 'Yes' : 'No'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="record mt-3 text-body-quiet">
          {count(report.attempted)} attempted · {count(report.accepted)} accepted by a receiving
          server between {report.from} and {report.to}.
        </p>
      </section>

      <section>
        <h3 className="font-display text-base font-semibold text-body">Reputation metrics</h3>
        <div className="mt-4">
          {report.metrics.map((metric) => (
            <MetricTile key={metric.key} metric={metric} range={range} />
          ))}
        </div>
      </section>

      <section>
        <h3 className="font-display text-base font-semibold text-body">
          What this instance cannot measure
        </h3>
        <p className="measure mt-1 text-sm text-body-quiet">
          These are absences, published deliberately. A dashboard that shows only what it can
          measure implies it measured everything.
        </p>
        <ul className="mt-4">
          {report.named_absences.map((absence) => (
            <li key={absence.key} className="flex gap-3 border-b border-stock-rule py-4 last:border-b-0">
              <EyeOff
                aria-hidden="true"
                className="mt-1 size-3.5 shrink-0 text-body-quiet"
                strokeWidth={2}
              />
              <div className="min-w-0">
                <h4 className="text-sm font-semibold text-body">{humanise(absence.key)}</h4>
                <p className="measure mt-1 text-sm text-body-quiet">{absence.reason}</p>
                <p className="record mt-1 text-body">Instead: {absence.remedy}</p>
              </div>
            </li>
          ))}
        </ul>
      </section>
    </div>
  )
}
