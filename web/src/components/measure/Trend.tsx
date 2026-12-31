import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { getData, isAbort, messageFor, rangeQuery } from './api'
import { count } from './format'
import type { Measures, Range, SeriesPoint } from './types'
import { Empty, Failed, Loading } from './ui'

/**
 * The daily series.
 *
 * Deliberately a **count** chart and never a rate chart. The service computes
 * every rate together with its denominator, its sample floor and its verdict;
 * a rate this component divided out day by day would be a second, dumber
 * implementation of the same idea, disagreeing with the tiles above it on any
 * day whose denominator is small. Counts are the one thing the series can be
 * rendered from without re-deriving a judgement.
 *
 * Three honesty properties are load-bearing:
 *
 * - **Days with no activity are absent, not zero.** The API omits them on
 *   purpose, so the chart leaves a gap and the caption says so. A zero-filled
 *   bar is a measurement claim nobody made.
 * - **The only reference line is the operator's own mean** over the window
 *   they selected, labelled as such. There is no industry benchmark line here,
 *   because for send volume there is no industry benchmark to cite.
 * - **A table view carries every value**, so nothing is reachable only by
 *   hovering.
 *
 * Form and marks follow the dataviz method: one series, so no legend box —
 * the control row names what is plotted; columns capped at 24px with a 4px
 * rounded cap and a square baseline; a 2px surface gap between neighbours;
 * solid hairline gridlines one step off the surface; a crosshair-and-tooltip
 * hover layer with a keyboard equivalent. The mark colour is the process ink
 * at 6.9:1 against the page stock, checked with the palette validator rather
 * than by eye.
 */

interface SeriesOption {
  id: keyof Measures
  label: string
  /** What the count is, in the operator's words. */
  note: string
}

const SERIES: readonly SeriesOption[] = [
  {
    id: 'attempted',
    label: 'Sends attempted',
    note: 'Every campaign send this instance handed to a receiving server. Warmup traffic is counted separately and is not in this number.',
  },
  {
    id: 'accepted',
    label: 'Accepted by the receiver',
    note: 'The receiving server returned a 2xx at the end of the SMTP conversation. Acceptance is not placement: it says the message was taken, not where it landed.',
  },
  {
    id: 'hard_bounce',
    label: 'Hard bounces',
    note: 'The address does not exist. These suppress the lead permanently.',
  },
  {
    id: 'block',
    label: 'Blocks',
    note: 'The receiver refused the mail because of who sent it or what it said. The lead is never suppressed for a sender-side block.',
  },
  {
    id: 'complaint',
    label: 'Complaints',
    note: 'A feedback-loop report from a provider that publishes one. Providers that publish none contribute no complaints at all — unmeasured, not clean.',
  },
  {
    id: 'leads_replied',
    label: 'Leads that replied',
    note: 'Distinct leads with at least one human reply in the window. Auto-replies are excluded and counted on their own.',
  },
] as const

const PLOT_HEIGHT = 200
const AXIS_BAND = 26
const LEFT_GUTTER = 56
const RIGHT_GUTTER = 12
const MAX_BAR = 24
const BAR_GAP = 2

export default function Trend({ range }: { range: Range }): ReactNode {
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [detail, setDetail] = useState('')
  const [points, setPoints] = useState<SeriesPoint[]>([])
  const [seriesId, setSeriesId] = useState<keyof Measures>('attempted')
  const [asTable, setAsTable] = useState(false)

  const load = useCallback(
    (signal?: AbortSignal) => {
      setState('loading')
      getData<SeriesPoint[]>(`/analytics/daily?${rangeQuery(range)}`, signal)
        .then((rows) => {
          setPoints(rows)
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

  const series = SERIES.find((s) => s.id === seriesId) ?? SERIES[0]

  return (
    <div>
      <div className="flex flex-wrap items-baseline gap-x-6 gap-y-2">
        <label className="record text-body-quiet" htmlFor="trend-series">
          Series
        </label>
        <select
          id="trend-series"
          value={seriesId}
          onChange={(event) => setSeriesId(event.target.value as keyof Measures)}
          className="record border border-stock-rule bg-stock px-2 py-1 text-body"
        >
          {SERIES.map((s) => (
            <option key={s.id} value={s.id}>
              {s.label}
            </option>
          ))}
        </select>
        <button
          type="button"
          aria-pressed={asTable}
          onClick={() => setAsTable((prev) => !prev)}
          className={`record ml-auto transition-colors duration-150 ${
            asTable
              ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
              : 'text-body-quiet hover:text-body'
          }`}
        >
          Table view
        </button>
      </div>

      <p className="measure mt-2 text-sm text-body-quiet">{series?.note}</p>

      <div className="mt-4">
        {state === 'loading' && <Loading what="the daily series" />}
        {state === 'error' && (
          <Failed what="The daily series" detail={detail} onRetry={() => load()} />
        )}
        {state === 'ready' && points.length === 0 && (
          <Empty title="No days with activity in this range">
            <p>
              A day appears here once this instance has attempted at least one send on it. Days
              with no activity are never drawn as zero — a zero nobody measured is a claim, and
              this surface does not make claims on the operator's behalf.
            </p>
          </Empty>
        )}
        {state === 'ready' && points.length > 0 && series && (
          <>
            {asTable ? (
              <SeriesTable points={points} series={series} />
            ) : (
              <Columns points={points} series={series} />
            )}
            <p className="measure record mt-3 text-body-quiet">
              {points.length} {points.length === 1 ? 'day' : 'days'} with activity between{' '}
              {range.from} and {range.to} ({range.timezone}). Days with no activity are absent from
              the axis rather than drawn as zero.
            </p>
          </>
        )}
      </div>
    </div>
  )
}

/** Nice round ticks: 0, 1,000, 2,000 — never 0, 733, 1,466. */
function ticksFor(max: number): number[] {
  if (max <= 0) return [0, 1]
  const rough = max / 4
  const magnitude = 10 ** Math.floor(Math.log10(rough))
  const step = [1, 2, 5, 10].map((m) => m * magnitude).find((s) => s >= rough) ?? magnitude * 10
  const top = Math.ceil(max / step) * step
  const out: number[] = []
  for (let v = 0; v <= top + step / 2; v += step) out.push(v)
  return out
}

function Columns({
  points,
  series,
}: {
  points: SeriesPoint[]
  series: SeriesOption
}): ReactNode {
  const hostRef = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(720)
  const [active, setActive] = useState<number | null>(null)

  useEffect(() => {
    const host = hostRef.current
    if (!host) return
    const observer = new ResizeObserver((entries) => {
      const entry = entries[0]
      if (entry) setWidth(Math.max(320, Math.round(entry.contentRect.width)))
    })
    observer.observe(host)
    return () => observer.disconnect()
  }, [])

  const values = useMemo(
    () => points.map((point) => point.measures[series.id]),
    [points, series.id],
  )

  const max = values.reduce((a, b) => Math.max(a, b), 0)
  const ticks = ticksFor(max)
  const top = ticks[ticks.length - 1] ?? 1
  const mean = values.length > 0 ? values.reduce((a, b) => a + b, 0) / values.length : 0

  const plotWidth = Math.max(80, width - LEFT_GUTTER - RIGHT_GUTTER)
  const band = plotWidth / points.length
  const barWidth = Math.max(2, Math.min(MAX_BAR, band - BAR_GAP))
  const y = (value: number): number => PLOT_HEIGHT - (value / top) * PLOT_HEIGHT
  const meanY = y(mean)

  const onKey = useCallback(
    (event: React.KeyboardEvent<SVGSVGElement>) => {
      if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft' && event.key !== 'Escape') return
      event.preventDefault()
      if (event.key === 'Escape') {
        setActive(null)
        return
      }
      const delta = event.key === 'ArrowRight' ? 1 : -1
      setActive((prev) => {
        const next = prev === null ? 0 : prev + delta
        return Math.min(Math.max(next, 0), points.length - 1)
      })
    },
    [points.length],
  )

  const activePoint = active === null ? undefined : points[active]
  const activeValue = active === null ? undefined : values[active]

  return (
    <div ref={hostRef} className="relative">
      <svg
        role="img"
        tabIndex={0}
        onKeyDown={onKey}
        onMouseLeave={() => setActive(null)}
        onBlur={() => setActive(null)}
        aria-label={`${series.label} by day. ${points.length} days with activity. Use left and right arrow keys to read each day.`}
        width={width}
        height={PLOT_HEIGHT + AXIS_BAND}
        viewBox={`0 0 ${width} ${PLOT_HEIGHT + AXIS_BAND}`}
        className="block max-w-full"
      >
        {/* Gridlines: solid hairlines one step off the surface. */}
        {ticks.map((tick) => (
          <g key={tick}>
            <line
              x1={LEFT_GUTTER}
              x2={width - RIGHT_GUTTER}
              y1={y(tick)}
              y2={y(tick)}
              stroke="var(--color-stock-rule)"
              strokeWidth={1}
              shapeRendering="crispEdges"
            />
            <text
              x={LEFT_GUTTER - 8}
              y={y(tick) + 4}
              textAnchor="end"
              className="fill-[var(--color-body-quiet)] font-[family-name:var(--font-record)] text-[10px] tabular-nums"
            >
              {count(tick)}
            </text>
          </g>
        ))}

        {/* The operator's own mean. Not a benchmark — there is no citable
            industry figure for how much a given instance should send. */}
        {mean > 0 && (
          <>
            <line
              x1={LEFT_GUTTER}
              x2={width - RIGHT_GUTTER}
              y1={meanY}
              y2={meanY}
              stroke="var(--color-conformance)"
              strokeWidth={2}
            />
            <text
              x={width - RIGHT_GUTTER}
              y={meanY - 6}
              textAnchor="end"
              className="fill-[var(--color-body)] font-[family-name:var(--font-record)] text-[10px] tabular-nums"
            >
              your mean {count(Math.round(mean))}/day
            </text>
          </>
        )}

        {points.map((point, index) => {
          const value = values[index] ?? 0
          const height = value === 0 ? 0 : Math.max(2, PLOT_HEIGHT - y(value))
          const cx = LEFT_GUTTER + band * index + band / 2
          const isActive = index === active
          return (
            <g key={point.day}>
              {height > 0 && (
                <rect
                  x={cx - barWidth / 2}
                  y={PLOT_HEIGHT - height}
                  width={barWidth}
                  height={height}
                  rx={Math.min(4, barWidth / 2)}
                  fill="var(--color-ink)"
                  opacity={active === null || isActive ? 1 : 0.45}
                />
              )}
              {/* Square the bar off at the baseline: the rounded cap belongs to
                  the data end only. */}
              {height > 4 && (
                <rect
                  x={cx - barWidth / 2}
                  y={PLOT_HEIGHT - 4}
                  width={barWidth}
                  height={4}
                  fill="var(--color-ink)"
                  opacity={active === null || isActive ? 1 : 0.45}
                />
              )}
              {/* A hit target wider than the mark. */}
              <rect
                x={LEFT_GUTTER + band * index}
                y={0}
                width={band}
                height={PLOT_HEIGHT}
                fill="transparent"
                onMouseEnter={() => setActive(index)}
              />
            </g>
          )
        })}

        {/* Baseline. */}
        <line
          x1={LEFT_GUTTER}
          x2={width - RIGHT_GUTTER}
          y1={PLOT_HEIGHT}
          y2={PLOT_HEIGHT}
          stroke="var(--color-body-quiet)"
          strokeWidth={1}
          shapeRendering="crispEdges"
        />

        {/* First and last day only: a label under every column is unreadable
            at 28 days and unread at any width. */}
        <text
          x={LEFT_GUTTER}
          y={PLOT_HEIGHT + 16}
          className="fill-[var(--color-body-quiet)] font-[family-name:var(--font-record)] text-[10px] tabular-nums"
        >
          {points[0]?.day}
        </text>
        <text
          x={width - RIGHT_GUTTER}
          y={PLOT_HEIGHT + 16}
          textAnchor="end"
          className="fill-[var(--color-body-quiet)] font-[family-name:var(--font-record)] text-[10px] tabular-nums"
        >
          {points[points.length - 1]?.day}
        </text>
      </svg>

      {activePoint && (
        <div
          className="record pointer-events-none absolute top-0 border border-stock-rule bg-stock px-3 py-1.5 text-body"
          style={{
            left: Math.min(
              Math.max(LEFT_GUTTER + band * (active ?? 0) + band / 2 - 70, 0),
              Math.max(width - 150, 0),
            ),
          }}
        >
          <div className="text-body-quiet">{activePoint.day}</div>
          <div className="tabular-nums">
            {count(activeValue ?? 0)} {series.label.toLowerCase()}
          </div>
        </div>
      )}

      <p aria-live="polite" className="sr-only">
        {activePoint ? `${activePoint.day}: ${count(activeValue ?? 0)} ${series.label}` : ''}
      </p>
    </div>
  )
}

/** The table twin. Every value the chart draws is readable here. */
function SeriesTable({
  points,
  series,
}: {
  points: SeriesPoint[]
  series: SeriesOption
}): ReactNode {
  return (
    <div className="max-h-96 overflow-auto">
      <table className="record w-full border-collapse text-left">
        <caption className="sr-only">{series.label} by day</caption>
        <thead className="sticky top-0 bg-stock">
          <tr className="border-b border-stock-rule text-body-quiet">
            <th scope="col" className="py-1 pr-4 font-normal">
              Day
            </th>
            <th scope="col" className="py-1 text-right font-normal">
              {series.label}
            </th>
          </tr>
        </thead>
        <tbody className="tabular-nums">
          {points.map((point) => (
            <tr key={point.day} className="border-b border-stock-rule last:border-b-0">
              <th scope="row" className="py-1 pr-4 font-normal text-body">
                {point.day}
              </th>
              <td className="py-1 text-right text-body">{count(point.measures[series.id])}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
