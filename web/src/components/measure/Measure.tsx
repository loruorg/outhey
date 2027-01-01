import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { getData, isAbort, messageFor, rangeQuery } from './api'
import { workspaceZone } from '../../lib/session'
import { lastDays } from '../../lib/time'
import { count, lag, stamp } from './format'
import type { Overview, Range } from './types'
import { Empty, Failed, Loading, Section } from './ui'
import MetricTile from './MetricTile'
import Trend from './Trend'
import Deliverability from './Deliverability'
import MailboxHealth from './MailboxHealth'
import MessageTimeline from './MessageTimeline'
import Incidents from './Incidents'
import Definitions from './Definitions'
import ScheduledReports from './ScheduledReports'

/**
 * Measure — the reporting surface.
 *
 * The competitor's own published walkthrough tells operators that the way to
 * read its analytics is to paste the question into a chatbot. This screen is
 * built as the opposite claim: every number states what it counts, what can
 * distort it, what good looks like, whether this one is good, what moved it and
 * what to do — all computed deterministically server-side and rendered here
 * verbatim, all legible with every AI feature switched off.
 *
 * Two structural decisions follow from that:
 *
 * - **One filter row scopes everything it applies to.** The window sits at the
 *   top and the overview, the trend and the deliverability report all re-read
 *   against the same slice. Per-panel date pickers are how two panels on one
 *   screen come to disagree.
 * - **Open rate is separated, not deleted.** It is the metric operators expect
 *   and the metric Apple Mail Privacy Protection and Gmail's image proxy made
 *   uninterpretable, so it appears in its own division, below everything else,
 *   with the inflation stated where it cannot be scrolled past. The API refuses
 *   it as a headline (`headline_allowed = false`) and this screen honours that
 *   rather than re-deciding it.
 */

const VIEWS = [
  { id: 'overview', label: 'Overview' },
  { id: 'deliverability', label: 'Deliverability' },
  { id: 'mailboxes', label: 'Mailbox health' },
  { id: 'message', label: 'One message' },
  { id: 'incidents', label: 'Incidents' },
  { id: 'definitions', label: 'Definitions' },
  { id: 'reports', label: 'Scheduled reports' },
] as const

type ViewId = (typeof VIEWS)[number]['id']

export default function Measure(): ReactNode {
  const [view, setView] = useState<ViewId>('overview')
  const [range, setRange] = useState<Range>()

  useEffect(() => {
    workspaceZone().then(
      (zone) => setRange(lastDays(zone)),
      () => setRange(lastDays('UTC')),
    )
  }, [])

  // Numbered view shortcuts. Inert while typing, and inert with a modifier
  // held, so they never steal a browser or OS binding — the same contract the
  // shell's `g` sequences keep.
  useEffect(() => {
    const onKey = (event: KeyboardEvent): void => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))
      ) {
        return
      }
      const index = Number.parseInt(event.key, 10)
      if (Number.isNaN(index) || index < 1 || index > VIEWS.length) return
      const next = VIEWS[index - 1]
      if (!next) return
      event.preventDefault()
      setView(next.id)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const scoped = view === 'overview' || view === 'deliverability'

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* The view switch, and the one window control that scopes what it can. */}
      <div className="bar">
        <div className="tabs">
          {VIEWS.map((v) => (
            <button
              key={v.id}
              type="button"
              onClick={() => setView(v.id)}
              aria-current={view === v.id ? 'true' : undefined}
            >
              {v.label}
            </button>
          ))}
        </div>
      </div>

      {scoped && range && <Window range={range} onChange={setRange} />}

      <div className="min-h-0 flex-1 overflow-y-auto">
        {scoped && !range && <Loading what="the reports" />}
        {view === 'overview' && range && <OverviewView range={range} />}
        {view === 'deliverability' && range && (
          <Section title="Deliverability" lede="What receiving servers did with your email.">
            <Deliverability range={range} />
          </Section>
        )}
        {view === 'mailboxes' && (
          <Section
            title="Mailbox health"
            lede="Each signal with its period, its limit and its number of emails."
          >
            <MailboxHealth />
          </Section>
        )}
        {view === 'message' && (
          <Section
            title="One message"
            lede="All attempts for one email, with the answer of the receiving server."
          >
            <MessageTimeline />
          </Section>
        )}
        {view === 'incidents' && (
          <Section title="Incidents" lede="What passed a limit, and what Outhey did.">
            <Incidents />
          </Section>
        )}
        {view === 'reports' && (
          <Section
            title="Scheduled reports"
            lede="Sent emails, replies and bounces in your notifications. Only you receive the report."
          >
            <ScheduledReports />
          </Section>
        )}
        {view === 'definitions' && (
          <Section title="Metric definitions" lede="How each number is calculated.">
            <Definitions />
          </Section>
        )}
      </div>

      <p className="record px-5 py-2 text-body-quiet">
        <kbd>1</kbd>–<kbd>6</kbd> switch view · <kbd>g</kbd> then a letter to move · <kbd>?</kbd> all
        shortcuts
      </p>
    </div>
  )
}

/**
 * The window.
 *
 * Defaults to 28 days, not 30, matching the service: 28 contains exactly four
 * of every weekday, and cold-email volume is weekday-shaped, so a 30-day window
 * silently double-counts two weekdays against the two before it.
 */
function Window({ range, onChange }: { range: Range; onChange: (next: Range) => void }): ReactNode {
  return (
    <div className="flex flex-wrap items-end gap-x-6 gap-y-3 bg-stock-sunk px-5 py-2.5">
      <div>
        <label className="record block text-body-quiet" htmlFor="range-from">
          From
        </label>
        <input
          id="range-from"
          type="date"
          value={range.from}
          max={range.to}
          onChange={(event) => onChange({ ...range, from: event.target.value })}
          className="field mt-0.5"
        />
      </div>
      <div>
        <label className="record block text-body-quiet" htmlFor="range-to">
          To
        </label>
        <input
          id="range-to"
          type="date"
          value={range.to}
          min={range.from}
          onChange={(event) => onChange({ ...range, to: event.target.value })}
          className="field mt-0.5"
        />
      </div>
      <p className="record text-body-quiet">
        Days in <span className="text-body">{range.timezone}</span>.
      </p>
    </div>
  )
}

function OverviewView({ range }: { range: Range }): ReactNode {
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [detail, setDetail] = useState('')
  const [overview, setOverview] = useState<Overview | null>(null)

  const load = useCallback(
    (signal?: AbortSignal) => {
      setState('loading')
      getData<Overview>(`/analytics/overview?${rangeQuery(range)}`, signal)
        .then((result) => {
          setOverview(result)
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

  const partition = useMemo(() => {
    const metrics = overview?.metrics ?? []
    return {
      headline: metrics.filter((metric) => metric.headline_allowed),
      demoted: metrics.filter((metric) => !metric.headline_allowed),
    }
  }, [overview])

  if (state === 'loading') {
    return (
      <Section title="Overview">
        <Loading what="the overview" />
      </Section>
    )
  }
  if (state === 'error') {
    return (
      <Section title="Overview">
        <Failed what="The overview" detail={detail} onRetry={() => load()} />
      </Section>
    )
  }
  if (!overview) return null

  const empty = overview.measures.attempted === 0 && overview.measures.leads_contacted === 0

  return (
    <>
      <Section
        title="Overview"
        lede="Open the details to see what a number counts and what can distort it."
        actions={
          <p className="record text-body-quiet">
            {stamp(overview.as_of)} · {lag(overview.rollup_lag_seconds)}
          </p>
        }
      >
        {empty ? (
          <Empty title="No emails in this period">
            <p>
              Delivery, bounces, complaints, unsubscribes and replies appear after a campaign sends email.
            </p>
            <p>Start a campaign to see its results here.</p>
            <p>If you sent email before, choose an earlier period.</p>
          </Empty>
        ) : (
          <div className="grid items-start gap-2 md:grid-cols-2 xl:grid-cols-3">
            {partition.headline.map((metric) => (
              <MetricTile key={metric.key} metric={metric} range={range} />
            ))}
          </div>
        )}
      </Section>

      {/* The demoted division. Open rate is the only member: the API marks it
          `headline_allowed = false` and it is rendered here rather than beside
          numbers that mean what they say. */}
      {!empty && partition.demoted.length > 0 && (
        <Section
          title="Opens"
          lede="Apple and Google load images for their users, so opens are too high. Do not use them to compare campaigns."
        >
          <div className="grid items-start gap-2 md:grid-cols-2 xl:grid-cols-3">
            {partition.demoted.map((metric) => (
              <MetricTile key={metric.key} metric={metric} range={range} demoted />
            ))}
          </div>
        </Section>
      )}

      <Section title="Daily volume" lede="Emails for each day of the period.">
        <Trend range={range} />
      </Section>

      {!empty && (
        <Section title="Totals" lede="The counts behind the numbers above.">
          <div className="overflow-x-auto">
            <table className="record w-full min-w-[36rem] border-collapse text-left">
              <caption className="sr-only">
                Raw measures between {overview.from} and {overview.to}
              </caption>
              <tbody className="tabular-nums">
                {[
                  ['Emails tried', overview.measures.attempted],
                  ['Emails accepted', overview.measures.accepted],
                  ['Deferred', overview.measures.deferred],
                  ['Warmup emails', overview.measures.warmup_attempted],
                  ['Hard bounces', overview.measures.hard_bounce],
                  ['Soft bounces', overview.measures.soft_bounce],
                  ['Blocks', overview.measures.block],
                  ['Rate limits', overview.measures.throttle],
                  ['TLS failures', overview.measures.tls_fail],
                  ['Complaints', overview.measures.complaint],
                  ['Unsubscribes', overview.measures.unsub],
                  ['Leads contacted', overview.measures.leads_contacted],
                  ['Leads that replied', overview.measures.leads_replied],
                  ['Leads that auto-replied', overview.measures.leads_auto_replied],
                  ['Leads that replied positively', overview.measures.leads_positive],
                  ['Opportunities', overview.measures.opportunities],
                ].map(([label, value]) => (
                  <tr key={String(label)} className="border-b border-stock-rule last:border-b-0">
                    <th scope="row" className="py-1 pr-4 font-normal text-body-quiet">
                      {label}
                    </th>
                    <td className="py-1 text-right text-body">{count(Number(value))}</td>
                  </tr>
                ))}
                {/* Opens are separated into what a proxy fetched, what could not
                    be classified, and what a human plausibly did. A single
                    "opens" figure would blend all three. */}
                <tr className="border-t-2 border-stock-rule">
                  <th scope="row" className="py-1 pr-4 font-normal text-body-quiet">
                    Opens by Apple, Google or a proxy
                  </th>
                  <td className="py-1 text-right text-body">{count(overview.measures.opens_proxy)}</td>
                </tr>
                <tr>
                  <th scope="row" className="py-1 pr-4 font-normal text-body-quiet">
                    Opens of unknown origin
                  </th>
                  <td className="py-1 text-right text-body">
                    {count(overview.measures.opens_unclassified)}
                  </td>
                </tr>
                <tr>
                  <th scope="row" className="py-1 pr-4 font-normal text-body-quiet">
                    Opens by a person, probably
                  </th>
                  <td className="py-1 text-right text-body">{count(overview.measures.opens_human)}</td>
                </tr>
              </tbody>
            </table>
          </div>
        </Section>
      )}
    </>
  )
}
