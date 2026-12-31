import CheckAddress from './CheckAddress'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { count, get, messageOf, put } from './api'
import type { LeadList, LeadListsResponse } from './types'
import {
  JOB_LIVE,
  POLICY_LABEL,
  day,
  isZeroDecimal,
  money,
  policyTone,
  runProgress,
  stamp,
} from './quality'
import type {
  ListPage,
  PolicyResponse,
  PricingResponse,
  ProviderPrice,
  ProviderRecord,
  StatsResponse,
  VerificationJob,
} from './quality'
import { Announce, Empty, Failed, Loading, Meter, QualityMotion, QualityNav, Section } from './QualityUi'
import RunPlanner from './RunPlanner'
import RunDetail from './RunDetail'

/**
 * Verification.
 *
 * The operator's real question is never "what colour is this row?" — it is
 * **"what happens at send time?"**. A status column that prints `risky` and
 * leaves the consequence unstated is how a domain gets burned: the word sounds
 * like a warning, the software silently sends anyway, and the bounces arrive a
 * week later. So the first thing on this screen is the send-time policy table,
 * read from `GET /verification/policy` — the same policy the sender enforces,
 * not a transcription that can drift from it.
 *
 * The second thing is money. This product ships no verification provider: the
 * operator brings a key and pays the vendor directly, so every figure here is
 * either a price the operator typed or a total measured from calls this
 * instance actually made. Nothing on this screen is a vendor's published rate,
 * a typical price, or an accuracy percentage from a marketing page.
 *
 * No key, or any part of one, is ever displayed. `has_key` is the most the API
 * will say and the most this screen shows.
 */

const STATS_WINDOWS = [7, 30, 90, 365] as const
const RUN_PAGE = 50
const RUN_POLL_MS = 6_000

/** The verdicts in the order an operator scans them: good news last. */
const STATUS_ORDER = ['invalid', 'risky', 'catch_all', 'unknown', 'verification_failed', 'valid']

function orderedStatuses(counts: Record<string, number>): string[] {
  const known = STATUS_ORDER.filter((status) => status in counts)
  const rest = Object.keys(counts)
    .filter((status) => !STATUS_ORDER.includes(status))
    .sort()
  return [...known, ...rest]
}

export default function Verification() {
  const [policy, setPolicy] = useState<PolicyResponse | null>(null)
  const [policyState, setPolicyState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [policyError, setPolicyError] = useState('')

  const [window_, setWindow] = useState<number>(30)
  const [stats, setStats] = useState<StatsResponse | null>(null)
  const [statsState, setStatsState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [statsError, setStatsError] = useState('')

  const [pricing, setPricing] = useState<PricingResponse | null>(null)
  const [pricingState, setPricingState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [pricingError, setPricingError] = useState('')

  const [lists, setLists] = useState<LeadList[]>([])

  const [runs, setRuns] = useState<VerificationJob[]>([])
  const [runsState, setRunsState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [runsError, setRunsError] = useState('')
  const [runsCursor, setRunsCursor] = useState<string | null>(null)
  const [openRun, setOpenRun] = useState<string | null>(null)

  const [notice, setNotice] = useState('')

  const loadPolicy = useCallback(async () => {
    setPolicyState('loading')
    try {
      setPolicy(await get<PolicyResponse>('/verification/policy'))
      setPolicyState('ready')
    } catch (cause) {
      setPolicyError(messageOf(cause, 'The send-time policy could not be read.'))
      setPolicyState('error')
    }
  }, [])

  const loadStats = useCallback(async (days: number) => {
    setStatsState('loading')
    try {
      setStats(await get<StatsResponse>(`/verification/stats?window_days=${days}`))
      setStatsState('ready')
    } catch (cause) {
      setStatsError(messageOf(cause, 'The verification counts could not be read.'))
      setStatsState('error')
    }
  }, [])

  const loadPricing = useCallback(async () => {
    setPricingState('loading')
    try {
      setPricing(await get<PricingResponse>('/verification/pricing'))
      setPricingState('ready')
    } catch (cause) {
      setPricingError(messageOf(cause, 'The provider cost table could not be read.'))
      setPricingState('error')
    }
  }, [])

  const loadRuns = useCallback(async () => {
    setRunsState('loading')
    try {
      const page = await get<ListPage<VerificationJob>>(`/verification/jobs?limit=${RUN_PAGE}`)
      setRuns(page.data)
      setRunsCursor(page.next_cursor)
      setRunsState('ready')
    } catch (cause) {
      setRunsError(messageOf(cause, 'The runs could not be read.'))
      setRunsState('error')
    }
  }, [])

  const loadMoreRuns = useCallback(async () => {
    if (runsCursor === null) return
    try {
      const page = await get<ListPage<VerificationJob>>(
        `/verification/jobs?limit=${RUN_PAGE}&cursor=${encodeURIComponent(runsCursor)}`,
      )
      setRuns((prev) => [...prev, ...page.data])
      setRunsCursor(page.next_cursor)
    } catch (cause) {
      setRunsError(messageOf(cause, 'The next page of runs did not load.'))
    }
  }, [runsCursor])

  useEffect(() => {
    void loadPolicy()
    void loadPricing()
    void loadRuns()
    get<LeadListsResponse>('/lead_lists?limit=200')
      .then((response) => setLists(response.data))
      .catch(() => {
        // A missing list index costs the planner's list picker, not the screen.
        // Failing everything over it would be the worse trade.
      })
  }, [loadPolicy, loadPricing, loadRuns])

  useEffect(() => {
    void loadStats(window_)
  }, [loadStats, window_])

  // Poll the run list only while something in it can still move.
  const anyLive = useMemo(() => runs.some((run) => JOB_LIVE.has(run.state)), [runs])
  useEffect(() => {
    if (!anyLive) return
    const timer = globalThis.setInterval(() => void loadRuns(), RUN_POLL_MS)
    return () => globalThis.clearInterval(timer)
  }, [anyLive, loadRuns])

  const totalVerdicts = useMemo(
    () =>
      stats === null ? 0 : Object.values(stats.counts_by_status).reduce((total, value) => total + value, 0),
    [stats],
  )

  return (
    <div className="min-h-0 flex-1 overflow-y-auto">
      <QualityMotion />
      <QualityNav current="verification" />
      <Announce message={notice} />
      <div className="px-5 py-3">
        <CheckAddress onComplete={() => void loadStats(window_)} />
      </div>

      {/* ── 1 · At send time ─────────────────────────────────────────────── */}
      <Section index={1} title="At send time">
        {policyState === 'loading' && <Loading what="the send-time policy" />}
        {policyState === 'error' && (
          <Failed
            what="The send-time policy could not be read."
            detail={policyError}
            onRetry={() => void loadPolicy()}
          />
        )}

        {policyState === 'ready' && policy !== null && (
          <>
            <p className="measure text-body-quiet">
              These rules decide when a campaign can send email to a lead.
            </p>
            {!policy.verification_configured && (
              <p className="measure mt-3 text-muted">
                A DNS record shows how to route mail to a domain. The mailbox remains unknown until a
                provider can confirm it.
              </p>
            )}

            <div className="mt-4 overflow-x-auto">
              <table className="w-full min-w-[48rem] border-collapse text-left">
                <thead>
                  <tr className="record text-body-quiet">
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      Status
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      At send time
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      Reported as
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                      Because
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {policy.statuses.map((row) => (
                    <tr key={`${row.status}:${row.sub_status ?? ''}`} className="align-top">
                      <td
                        className={`border-b border-stock-rule py-2 pr-4 whitespace-nowrap ${
                          row.sub_status === null ? '' : 'pl-5'
                        }`}
                      >
                        <span className={`keyword ${policyTone(row.policy)}`}>
                          {row.status}
                          {row.sub_status === null ? '' : ` · ${row.sub_status}`}
                        </span>
                      </td>
                      <td className={`py-2 pr-4 border-b border-stock-rule ${policyTone(row.policy)}`}>
                        {POLICY_LABEL[row.policy] ?? row.policy}
                      </td>
                      <td className="border-b border-stock-rule py-2 pr-4">
                        {row.drop_reason_code === null ? (
                          <span className="record text-body-quiet">—</span>
                        ) : (
                          <span className="keyword text-body-quiet">{row.drop_reason_code}</span>
                        )}
                      </td>
                      <td className="border-b border-stock-rule py-2 text-body-quiet">{row.reason}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <p className="measure mt-4 text-body-quiet">{policy.excluded_means}</p>
          </>
        )}
      </Section>

      {/* ── 2 · Verdicts recorded ────────────────────────────────────────── */}
      <Section
        index={2}
        title="Verdicts recorded"
        action={
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
            <span className="record text-body-quiet">Window</span>
            {STATS_WINDOWS.map((days) => (
              <button
                key={days}
                type="button"
                onClick={() => setWindow(days)}
                aria-current={window_ === days ? 'true' : undefined}
                className={`record transition-colors duration-150 ${
                  window_ === days
                    ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                    : 'text-body-quiet hover:text-body'
                }`}
              >
                {days}d
              </button>
            ))}
          </div>
        }
      >
        {statsState === 'loading' && <Loading what="the counts" />}
        {statsState === 'error' && (
          <Failed
            what="The verification counts could not be read."
            detail={statsError}
            onRetry={() => void loadStats(window_)}
          />
        )}

        {statsState === 'ready' && stats !== null && (
          <>
            {totalVerdicts === 0 ? (
              <Empty headline="Nothing has been verified in this window">
                <p>
                  Counts appear here as checks complete. Widen the window above, or submit a run in section
                  4 — the local tier costs nothing, so a first pass over a list is free.
                </p>
              </Empty>
            ) : (
              <>
                <table className="w-full max-w-3xl border-collapse text-left">
                  <caption className="record pb-2 text-left text-body-quiet">
                    Verification results stored in the last {count(stats.window_days)} days, by verdict.
                    Exact counts, not a sample.
                  </caption>
                  <tbody>
                    {orderedStatuses(stats.counts_by_status).map((status) => {
                      const value = stats.counts_by_status[status] ?? 0
                      return (
                        <tr key={status} className="border-b border-stock-rule">
                          <th
                            scope="row"
                            className="w-56 py-2 pr-4 text-left font-normal whitespace-nowrap"
                          >
                            <span className="keyword">{status}</span>
                          </th>
                          <td className="w-24 py-2 pr-4 text-right">
                            <span className="record tabular-nums text-body">{count(value)}</span>
                          </td>
                          <td className="py-2">
                            {/* A share of a real total, drawn from the two
                                counts beside it. Not a sparkline standing in
                                for content. */}
                            <Meter
                              done={value}
                              total={totalVerdicts}
                              label={`${status}: ${value} of ${totalVerdicts} verdicts`}
                              tone={
                                status === 'valid'
                                  ? 'verified'
                                  : status === 'invalid'
                                    ? 'revision'
                                    : 'conformance'
                              }
                            />
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>

                <p className="record mt-3 text-body-quiet">
                  {count(totalVerdicts)} verdicts in the window. A lead is counted once per check, so a
                  re-verified address appears twice — this is a record of checks, not a census of the list.
                </p>
              </>
            )}

            {/* Spend, split by currency: summing two currencies would be a
                number nobody can spend. */}
            <div className="mt-6">
              <h3 className="font-display text-base font-semibold text-body">Spend in this window</h3>
              {stats.spend.length === 0 ? (
                <p className="record mt-2 text-body-quiet">
                  Nothing has been billed to a provider in this window.
                </p>
              ) : (
                <ul className="record mt-2 text-body">
                  {stats.spend.map((line) => (
                    <li key={line.currency ?? 'none'}>
                      {money(line.amount, line.currency)} over {count(line.calls)} call
                      {line.calls === 1 ? '' : 's'}
                      {line.currency === null && ' (those calls recorded unit counts, not a price)'}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            {/* Accuracy, measured here, guarded by the sample floor. */}
            <div className="mt-6">
              <h3 className="font-display text-base font-semibold text-body">
                Did a provider's <span className="keyword">valid</span> hold up?
              </h3>
              {stats.provider_accuracy.length === 0 ? (
                <p className="measure record mt-2 text-body-quiet">
                  Nothing to measure yet. This compares each provider's{' '}
                  <span className="keyword">valid</span> verdicts against the addresses that later
                  hard-bounced — measured on this instance, from your own sending. No vendor's published
                  accuracy figure appears anywhere in this product.
                </p>
              ) : (
                <table className="mt-2 w-full max-w-3xl border-collapse text-left">
                  <thead>
                    <tr className="record text-body-quiet">
                      <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                        Provider
                      </th>
                      <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                        Said valid
                      </th>
                      <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                        Later bounced
                      </th>
                      <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                        Reportable
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.provider_accuracy.map((row) => {
                      const name =
                        pricing?.providers.find((p) => p.provider_id === row.provider_id)?.display_name ??
                        row.provider_id.slice(0, 8)
                      return (
                        <tr key={row.provider_id} className="align-top">
                          <td className="record border-b border-stock-rule py-2 pr-4 text-body">{name}</td>
                          <td className="record border-b border-stock-rule py-2 pr-4 tabular-nums text-body">
                            {count(row.asserted_valid)}
                          </td>
                          <td
                            className={`record border-b border-stock-rule py-2 pr-4 tabular-nums ${
                              row.falsified > 0 ? 'text-revision' : 'text-body-quiet'
                            }`}
                          >
                            {count(row.falsified)}
                            {row.soonest_falsification_days !== null &&
                              ` · soonest after ${count(row.soonest_falsification_days)}d`}
                          </td>
                          <td className="border-b border-stock-rule py-2 text-body-quiet">
                            {row.above_sample_floor
                              ? 'Yes — the two counts beside this are the whole measurement.'
                              : `Not yet: ${count(row.sample_floor)} assertions are needed before a rate from this sample would mean anything, and a percentage is not shown until then.`}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              )}
            </div>
          </>
        )}
      </Section>

      {/* ── 3 · Providers and what a call costs ──────────────────────────── */}
      <Section index={3} title="Providers, keys and what a call costs">
        {pricingState === 'loading' && <Loading what="the providers" />}
        {pricingState === 'error' && (
          <Failed
            what="The provider cost table could not be read."
            detail={pricingError}
            onRetry={() => void loadPricing()}
          />
        )}

        {pricingState === 'ready' && pricing !== null && (
          <>
            <p className="measure text-body-quiet">{pricing.billing_note}</p>

            {pricing.providers.length === 0 ? (
              <div className="mt-4">
                <Empty headline="Local checks only">
                  <p>Address format, domain and DNS checks use no verification credits.</p>
                </Empty>
              </div>
            ) : (
              <div className="mt-4 grid gap-4">
                {pricing.providers.map((provider) => (
                  <ProviderCost
                    key={provider.provider_id}
                    provider={provider}
                    windowDays={pricing.observed_window_days}
                    onSaved={(message) => {
                      setNotice(message)
                      void loadPricing()
                    }}
                  />
                ))}
              </div>
            )}

            <p className="measure record mt-5 text-body-quiet">
              A key is written once and never read back. This interface shows only whether one is stored,
              which master key version sealed it, and when it was last replaced — no endpoint in this
              product returns key material, so an operator who has lost a key pastes a new one rather than
              recovering the old one.
            </p>
          </>
        )}
      </Section>

      {/* ── 4 · Plan a run ───────────────────────────────────────────────── */}
      <Section index={4} title="Plan a run">
        <RunPlanner
          lists={lists}
          pricing={pricing}
          onSubmitted={(jobId) => {
            setOpenRun(jobId)
            setNotice('Run submitted.')
            void loadRuns()
          }}
        />
      </Section>

      {/* ── 5 · Runs ─────────────────────────────────────────────────────── */}
      <Section index={5} title="Runs">
        {runsState === 'loading' && <Loading what="the runs" />}
        {runsState === 'error' && (
          <Failed what="The runs could not be read." detail={runsError} onRetry={() => void loadRuns()} />
        )}

        {runsState === 'ready' && runs.length === 0 && (
          <Empty headline="No verification run has been submitted here">
            <p>
              Runs appear here the moment one is submitted, with its progress, its measured spend and the
              leads inside it. Submit one in section 4.
            </p>
          </Empty>
        )}

        {runsState === 'ready' && runs.length > 0 && (
          <>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[48rem] border-collapse text-left">
                <thead>
                  <tr className="record text-body-quiet">
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      Submitted
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      Scope
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      State
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      Progress
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      Spent
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                      Leads
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((run) => {
                    const progress = runProgress(run)
                    const isOpen = openRun === run.id
                    return (
                      <tr key={run.id} className={isOpen ? 'bg-stock-sunk align-top' : 'align-top'}>
                        <td className="record border-b border-stock-rule py-2 pr-4 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setOpenRun(isOpen ? null : run.id)}
                            aria-expanded={isOpen}
                            className="text-body transition-colors duration-150 hover:text-conformance"
                          >
                            {stamp(run.created_at)}
                          </button>
                        </td>
                        <td className="record border-b border-stock-rule py-2 pr-4 text-body-quiet">
                          {run.scope_mode.replace(/_/g, ' ')}
                        </td>
                        <td
                          className={`record border-b border-stock-rule py-2 pr-4 whitespace-nowrap ${
                            run.state === 'failed'
                              ? 'text-revision'
                              : run.state === 'completed'
                                ? 'text-verified'
                                : 'text-conformance'
                          }`}
                        >
                          {run.state}
                          {run.budget_cap_reached && ' · cap reached'}
                        </td>
                        <td className="border-b border-stock-rule py-2 pr-4">
                          {progress === null ? (
                            <span className="record text-body-quiet">no units</span>
                          ) : (
                            <>
                              <Meter
                                done={progress.done}
                                total={progress.total}
                                label={`Run submitted ${run.created_at}: ${progress.done} of ${progress.total} resolved`}
                                tone={
                                  run.state === 'failed'
                                    ? 'revision'
                                    : JOB_LIVE.has(run.state)
                                      ? 'conformance'
                                      : 'verified'
                                }
                              />
                              <span className="record text-body-quiet">
                                {count(progress.done)} / {count(progress.total)}
                              </span>
                            </>
                          )}
                        </td>
                        <td className="record border-b border-stock-rule py-2 pr-4 tabular-nums text-body">
                          {isZeroDecimal(run.actual_cost_amount)
                            ? '0'
                            : money(run.actual_cost_amount, run.actual_cost_currency)}
                        </td>
                        <td className="record border-b border-stock-rule py-2 tabular-nums text-body-quiet">
                          {count(run.units_total)}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>

            {runsCursor !== null && (
              <button
                type="button"
                onClick={() => void loadMoreRuns()}
                className="record mt-3 border border-stock-rule px-3 py-1.5 text-body transition-colors duration-150 hover:bg-stock-sunk"
              >
                Load older runs
              </button>
            )}

            {openRun !== null && (
              <div className="mt-5">
                <RunDetail
                  key={openRun}
                  jobId={openRun}
                  onClose={() => setOpenRun(null)}
                  onChanged={() => void loadRuns()}
                />
              </div>
            )}
          </>
        )}
      </Section>
    </div>
  )
}

/**
 * One provider: whether it can be called, and what the operator says it costs.
 *
 * The rate card is editable here because it is the input the cost projection in
 * section 4 is made of, and a projection nobody can turn on is a feature that
 * reads as broken. The key is not editable here, and never displayed: this form
 * sends `rate_card` alone, and omitting `api_key` leaves the stored key exactly
 * as it was.
 */
function ProviderCost({
  provider,
  windowDays,
  onSaved,
}: {
  provider: ProviderPrice
  windowDays: number
  onSaved: (message: string) => void
}) {
  const [price, setPrice] = useState(provider.unit_price ?? '')
  const [currency, setCurrency] = useState(provider.currency ?? '')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  /**
   * Record a price.
   *
   * `PUT /providers/{kind}/{slug}` **replaces** the configuration rather than
   * merging into it, so this reads the current one first and sends all of it
   * back with one field changed. Sending the rate card alone would silently
   * reset this provider's display name, base URL, priority and rate limits —
   * a data-loss bug disguised as a two-line request body.
   *
   * `api_key` is deliberately absent from the body. Omitting it leaves the
   * stored key exactly as it is, and this screen never handles key material.
   */
  const save = useCallback(async () => {
    setBusy(true)
    setError('')
    try {
      const path = `/providers/verification/${encodeURIComponent(provider.slug)}`
      const currentConfig = await get<ProviderRecord>(path)
      const rateCard =
        typeof currentConfig.rate_card === 'object' && currentConfig.rate_card !== null
          ? { ...currentConfig.rate_card }
          : {}
      rateCard['verify.email'] = price.trim()

      await put(path, {
        display_name: currentConfig.display_name,
        enabled: currentConfig.enabled,
        priority: currentConfig.priority,
        base_url: currentConfig.base_url,
        options: currentConfig.options,
        max_rps: currentConfig.max_rps,
        max_concurrency: currentConfig.max_concurrency,
        monthly_spend_cap: currentConfig.monthly_spend_cap,
        rate_card: rateCard,
        rate_card_currency: currency.trim().toLowerCase(),
      })
      onSaved(`Rate card saved for ${provider.display_name}.`)
    } catch (cause) {
      setError(messageOf(cause, 'The rate card was not saved.'))
    } finally {
      setBusy(false)
    }
  }, [currency, onSaved, price, provider.display_name, provider.slug])

  const stale =
    provider.rate_card_set_at !== null &&
    Date.now() - Date.parse(provider.rate_card_set_at) > 180 * 86_400_000

  return (
    <div className="border border-stock-rule px-5 py-4">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <h3 className="font-display text-base font-semibold text-body">
          {provider.display_name}{' '}
          <span className="record font-normal text-body-quiet">{provider.slug}</span>
        </h3>
        <p className="record text-body-quiet">
          {provider.enabled ? `in the waterfall at priority ${provider.priority}` : 'disabled'}
        </p>
      </div>

      <dl className="record mt-3 grid max-w-3xl grid-cols-[12rem_1fr] gap-y-1.5">
        <dt className="text-body-quiet">Key</dt>
        <dd className="text-body">
          {provider.has_key
            ? 'stored and sealed — never readable back through this interface'
            : 'none stored, so this provider is skipped in the waterfall'}
        </dd>

        {provider.has_key && !provider.adapter_available && (
          <>
            <dt className="text-revision">Adapter</dt>
            <dd className="text-revision">
              A key is stored and this build has no adapter that can use it. The key is doing nothing; that
              is a configuration problem, not a silent skip.
            </dd>
          </>
        )}

        <dt className="text-body-quiet">Your price per call</dt>
        <dd className="text-body">
          {provider.unit_price === null
            ? 'not recorded — no cost can be projected for a run until it is'
            : `${money(provider.unit_price, provider.currency)} · ${provider.price_source.replace(/_/g, ' ')} · set ${day(provider.rate_card_set_at)}`}
          {stale && ' · over six months old, check it against your latest invoice'}
        </dd>

        <dt className="text-body-quiet">Measured spend, {count(windowDays)}d</dt>
        <dd className="text-body">
          {provider.observed_spend.length === 0
            ? 'nothing billed in the window'
            : provider.observed_spend
                .map(
                  (line) =>
                    `${money(line.amount, line.currency)} over ${count(line.calls)} calls (${count(line.cached_calls)} free from cache)`,
                )
                .join(' · ')}
        </dd>
      </dl>

      <div className="mt-4 flex flex-wrap items-end gap-3">
        <label className="record grid gap-1 text-body-quiet">
          Price per call
          <input
            inputMode="decimal"
            value={price}
            onChange={(event) => setPrice(event.target.value.replace(/[^0-9.]/g, ''))}
            placeholder="0.004"
            className="record max-w-28 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
          />
        </label>
        <label className="record grid gap-1 text-body-quiet">
          Currency
          <input
            value={currency}
            onChange={(event) => setCurrency(event.target.value.replace(/[^A-Za-z]/g, '').slice(0, 3))}
            placeholder="usd"
            className="record max-w-20 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
          />
        </label>
        <button
          type="button"
          onClick={() => void save()}
          disabled={busy || price.trim() === '' || currency.trim().length !== 3}
          className="record border border-stock-rule px-3 py-1.5 text-body transition-colors duration-150 hover:bg-stock-sunk disabled:opacity-40"
        >
          {busy ? 'Saving…' : 'Record this price'}
        </button>
        <span className="record max-w-md text-body-quiet">
          From your vendor's invoice. It is used for projections only and is never charged by this instance.
        </span>
      </div>

      {error !== '' && <p className="record mt-2 text-revision">{error}</p>}
    </div>
  )
}
