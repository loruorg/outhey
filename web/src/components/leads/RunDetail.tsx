import { useCallback, useEffect, useRef, useState } from 'react'
import { X } from 'lucide-react'
import { count, get, idempotencyKey, messageOf, post } from './api'
import {
  JOB_LIVE,
  UNIT_STATE_ORDER,
  UNIT_TERMINAL,
  isZeroDecimal,
  money,
  runProgress,
  stamp,
} from './quality'
import type { ListPage, VerificationJob, VerificationUnit } from './quality'
import { Announce, Empty, Failed, Loading, Meter } from './QualityUi'
import { useMeasuredHeight, useWindowed } from './windowing'

/**
 * One verification run: where it is, what it has cost, and — the part that
 * makes this more than a status page — **which leads ended where**.
 *
 * The run's counts are the queue's own arithmetic, so the row of numbers along
 * the top is also the filter: clicking `failed 158` pages the 158, by lead,
 * with the reason each one carries. A batch screen that reports 158 failures
 * and cannot name them is a screen that tells an operator to go and read logs.
 *
 * It polls while the run can still move and stops the moment it cannot, so a
 * finished run left open in a tab is not a request every four seconds all
 * afternoon.
 */

const POLL_MS = 4_000
const UNIT_PAGE = 200
const ROW_HEIGHT = 32

interface Props {
  jobId: string
  onClose: () => void
  /** Told when this run's state changes, so the list behind can catch up. */
  onChanged: () => void
}

export default function RunDetail({ jobId, onClose, onChanged }: Props) {
  const [job, setJob] = useState<VerificationJob | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')

  const [unitState, setUnitState] = useState<string | null>(null)
  const [units, setUnits] = useState<VerificationUnit[]>([])
  const [unitCursor, setUnitCursor] = useState<string | null>(null)
  const [unitsState, setUnitsState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [unitsError, setUnitsError] = useState('')
  const [loadingMore, setLoadingMore] = useState(false)

  const [cancelling, setCancelling] = useState(false)
  const [notice, setNotice] = useState('')
  const [flash, setFlash] = useState(0)

  const previousState = useRef<string | null>(null)
  const cursorRef = useRef<string | null>(null)
  const cancelKeyRef = useRef<string | null>(null)

  const load = useCallback(async () => {
    try {
      const next = await get<VerificationJob>(`/verification/jobs/${jobId}`)
      setJob(next)
      setState('ready')
      const before = previousState.current
      if (before !== null && before !== next.state) {
        // A run that moved between queue states is the one thing on this screen
        // an operator will otherwise miss: they looked away, and the number is
        // simply different when they look back.
        setFlash((value) => value + 1)
        setNotice(`Run moved from ${before} to ${next.state}.`)
        onChanged()
      }
      previousState.current = next.state
    } catch (cause) {
      setError(messageOf(cause, 'This run could not be read.'))
      setState('error')
    }
  }, [jobId, onChanged])

  useEffect(() => {
    void load()
  }, [load])

  // Polling stops dead when the run can no longer move.
  useEffect(() => {
    if (job === null || !JOB_LIVE.has(job.state)) return
    const timer = window.setInterval(() => void load(), POLL_MS)
    return () => window.clearInterval(timer)
  }, [job, load])

  const loadUnits = useCallback(
    async (which: string | null) => {
      setUnitsState('loading')
      setUnitsError('')
      try {
        const params = new URLSearchParams({ limit: String(UNIT_PAGE) })
        if (which !== null) params.set('state', which)
        const page = await get<ListPage<VerificationUnit>>(
          `/verification/jobs/${jobId}/units?${params.toString()}`,
        )
        setUnits(page.data)
        cursorRef.current = page.next_cursor
        setUnitCursor(page.next_cursor)
        setUnitsState('ready')
      } catch (cause) {
        setUnitsError(messageOf(cause, 'The leads in this run did not load.'))
        setUnitsState('error')
      }
    },
    [jobId],
  )

  const loadMoreUnits = useCallback(async () => {
    const cursor = cursorRef.current
    if (cursor === null || loadingMore) return
    setLoadingMore(true)
    try {
      const params = new URLSearchParams({ limit: String(UNIT_PAGE), cursor })
      if (unitState !== null) params.set('state', unitState)
      const page = await get<ListPage<VerificationUnit>>(
        `/verification/jobs/${jobId}/units?${params.toString()}`,
      )
      setUnits((prev) => [...prev, ...page.data])
      cursorRef.current = page.next_cursor
      setUnitCursor(page.next_cursor)
    } catch (cause) {
      setUnitsError(messageOf(cause, 'The next page of leads did not load.'))
    } finally {
      setLoadingMore(false)
    }
  }, [jobId, loadingMore, unitState])

  const openUnits = useCallback(
    (which: string | null) => {
      setUnitState(which)
      setUnits([])
      cursorRef.current = null
      void loadUnits(which)
    },
    [loadUnits],
  )

  const cancel = useCallback(async () => {
    setCancelling(true)
    if (cancelKeyRef.current === null) cancelKeyRef.current = idempotencyKey()
    try {
      const cancelled = await post<VerificationJob>(
        `/verification/jobs/${jobId}/cancel`,
        undefined,
        cancelKeyRef.current,
      )
      setJob(cancelled)
      setNotice('Run cancelled. Units that already answered keep their outcome and their cost.')
      onChanged()
    } catch (cause) {
      setNotice(messageOf(cause, 'The run was not cancelled.'))
    } finally {
      setCancelling(false)
    }
  }, [jobId, onChanged])

  const [headRef, headerHeight] = useMeasuredHeight<HTMLTableSectionElement>()
  const windowed = useWindowed({
    rowCount: units.length,
    rowHeight: ROW_HEIGHT,
    offset: headerHeight,
    onNearEnd: unitCursor === null ? undefined : () => void loadMoreUnits(),
  })

  if (state === 'loading') return <Loading what="the run" />
  if (state === 'error' || job === null) {
    return <Failed what="This run could not be read." detail={error} onRetry={() => void load()} />
  }

  const progress = runProgress(job)
  const live = JOB_LIVE.has(job.state)
  const visible = units.slice(windowed.first, windowed.last)

  const projected =
    job.projected_cost_source === 'operator_rate_card' &&
    job.projected_cost_min !== null &&
    job.projected_cost_max !== null

  return (
    <div className="tp-q-settle border border-stock-rule">
      <Announce message={notice} />

      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2 border-b border-stock-rule bg-stock-sunk px-5 py-3">
        <h3 className="font-display text-base font-semibold text-body">
          Run{' '}
          <span className="record" title={job.id}>
            {job.id.slice(0, 8)}
          </span>
        </h3>
        <p className="record text-body-quiet">
          <span key={flash} className={flash > 0 ? 'tp-q-changed text-body' : 'text-body'}>
            {job.state}
          </span>
          {' · '}
          {job.scope_mode.replace(/_/g, ' ')} · submitted {stamp(job.created_at)}
        </p>
        <button
          type="button"
          onClick={onClose}
          className="record inline-flex items-center gap-1.5 text-body-quiet transition-colors duration-150 hover:text-body"
        >
          <X aria-hidden="true" className="h-3.5 w-3.5" />
          Close
        </button>
      </div>

      <div className="px-5 py-4">
        {/* Where it is. */}
        {progress === null ? (
          <p className="record text-body-quiet">
            This run pinned no units, so there is no progress to show.
          </p>
        ) : (
          <>
            <Meter
              done={progress.done}
              total={progress.total}
              label={`Run progress: ${progress.done} of ${progress.total} leads resolved`}
              tone={job.state === 'failed' ? 'revision' : live ? 'conformance' : 'verified'}
            />
            <p className="record mt-2 text-body-quiet">
              {count(progress.done)} of {count(progress.total)} leads resolved
              {job.started_at !== null && ` · started ${stamp(job.started_at)}`}
              {job.finished_at !== null && ` · finished ${stamp(job.finished_at)}`}
            </p>
          </>
        )}

        {job.pause_reason !== null && (
          <p className="revised measure record mt-3 ml-5 text-revision">{job.pause_reason}</p>
        )}

        {/* What it has cost. Measured beside projected, never in place of it. */}
        <dl className="record mt-5 grid max-w-3xl grid-cols-[14rem_1fr] gap-y-1.5">
          <dt className="text-body-quiet">Spent so far, measured</dt>
          <dd className="text-body">
            {money(job.actual_cost_amount, job.actual_cost_currency)}
            {isZeroDecimal(job.actual_cost_amount) &&
              ' — nothing has reached a paid call yet, or every answer came from cache'}
          </dd>

          <dt className="text-body-quiet">Projected when submitted</dt>
          <dd className={projected ? 'text-body' : 'text-body-quiet'}>
            {/* No currency is printed beside a projection: the job carries the
                figures but not their currency, and stamping the budget cap's
                currency onto them would be an assumption, not a reading. */}
            {projected
              ? `${job.projected_cost_min ?? '0'} – ${job.projected_cost_max ?? '0'}, in the currency of the rate card that produced it`
              : 'No projection — no rate card was recorded when this run was submitted. The measured figure above is still exact.'}
          </dd>

          {job.projected_calls_max !== null && (
            <>
              <dt className="text-body-quiet">Calls projected</dt>
              <dd className="text-body">
                {/* The two bounds are stored independently and either may be
                    absent. Printing `0` for an unrecorded floor would invent a
                    measurement — "0 – 4,000" reads as "it might cost nothing",
                    which is a claim the run never made. */}
                {job.projected_calls_min === null
                  ? `up to ${count(job.projected_calls_max)} — no lower bound was recorded for this run`
                  : `${count(job.projected_calls_min)} – ${count(job.projected_calls_max)}`}
              </dd>
            </>
          )}

          <dt className="text-body-quiet">Budget cap</dt>
          <dd className={job.budget_cap_reached ? 'text-revision' : 'text-body'}>
            {job.budget_cap_amount === null
              ? 'None set. Nothing stops this run on spend.'
              : `${money(job.budget_cap_amount, job.budget_cap_currency)} · on reaching it: ${job.on_budget_cap}`}
            {job.budget_cap_reached && ' · reached'}
          </dd>
        </dl>

        {/* The counts, which are also the filter. */}
        <div className="mt-6 flex flex-wrap items-center gap-x-5 gap-y-2">
          <span className="record text-body-quiet">Leads by outcome</span>
          <button
            type="button"
            onClick={() => openUnits(null)}
            aria-current={unitState === null && unitsState !== 'idle' ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              unitState === null && unitsState !== 'idle'
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            all {count(job.units_total)}
          </button>
          {UNIT_STATE_ORDER.filter((key) => (job.counts[key] ?? 0) > 0).map((key) => {
            const value = job.counts[key] ?? 0
            const selected = unitState === key
            return (
              <button
                key={key}
                type="button"
                onClick={() => openUnits(key)}
                aria-current={selected ? 'true' : undefined}
                className={`record transition-colors duration-150 ${
                  selected
                    ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                    : UNIT_TERMINAL.has(key) && key !== 'ok'
                      ? 'text-revision hover:text-body'
                      : 'text-body-quiet hover:text-body'
                }`}
              >
                {key} {count(value)}
              </button>
            )
          })}
        </div>

        {unitsState === 'idle' && (
          <p className="record mt-3 text-body-quiet">
            Pick an outcome above to page the leads behind it, by lead, with the reason each one
            carries.
          </p>
        )}

        {unitsState === 'loading' && (
          <p className="record mt-3 text-body-quiet">Loading the leads…</p>
        )}

        {unitsState === 'error' && <p className="record mt-3 text-revision">{unitsError}</p>}

        {unitsState === 'ready' && units.length === 0 && (
          <div className="mt-4">
            <Empty headline="No leads in that outcome">
              <p>
                The run reports a count for it, but the per-lead rows are no longer stored. They are
                kept until {stamp(job.units_retained_until)}; the counts above are kept forever.
              </p>
            </Empty>
          </div>
        )}

        {unitsState === 'ready' && units.length > 0 && (
          <>
            <div
              ref={windowed.scrollRef}
              onScroll={windowed.onScroll}
              className="mt-4 max-h-96 overflow-y-auto border border-stock-rule"
            >
              <table className="w-full border-collapse text-left">
                <thead ref={headRef} className="sticky top-0 bg-stock">
                  <tr className="record text-body-quiet">
                    <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                      Lead
                    </th>
                    <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                      Outcome
                    </th>
                    <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                      Reason
                    </th>
                    <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                      Tries
                    </th>
                    <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                      Cost
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {windowed.topPad > 0 && (
                    <tr aria-hidden="true" style={{ height: windowed.topPad }} />
                  )}
                  {visible.map((unit) => (
                    <tr key={unit.id} style={{ height: ROW_HEIGHT }}>
                      <td
                        className="record border-b border-stock-rule px-3 whitespace-nowrap text-body"
                        title={unit.lead_id}
                      >
                        {unit.lead_id.slice(0, 8)}
                      </td>
                      <td
                        className={`record border-b border-stock-rule px-3 whitespace-nowrap ${
                          unit.state === 'ok' ? 'text-verified' : 'text-body'
                        }`}
                      >
                        {unit.state}
                      </td>
                      <td className="record border-b border-stock-rule px-3 text-body-quiet">
                        {unit.outcome_reason_code ?? '—'}
                      </td>
                      <td className="record border-b border-stock-rule px-3 tabular-nums text-body-quiet">
                        {unit.attempts}
                      </td>
                      <td className="record border-b border-stock-rule px-3 tabular-nums text-body-quiet">
                        {unit.cache_hit ? 'cached · free' : unit.cost_amount}
                      </td>
                    </tr>
                  ))}
                  {windowed.bottomPad > 0 && (
                    <tr aria-hidden="true" style={{ height: windowed.bottomPad }} />
                  )}
                </tbody>
              </table>
            </div>
            <p className="record mt-2 text-body-quiet">
              {count(units.length)} loaded
              {unitCursor === null ? ' · that is all of them' : ' · more load as you scroll'}
              {loadingMore && ' · loading…'}
            </p>
          </>
        )}

        <div className="mt-6 flex flex-wrap items-center gap-4 border-t border-stock-rule pt-4">
          {live && (
            <button
              type="button"
              onClick={() => void cancel()}
              disabled={cancelling}
              className="record border border-stock-rule px-3 py-1.5 text-body transition-colors duration-150 hover:bg-stock-sunk disabled:opacity-40"
            >
              {cancelling ? 'Cancelling…' : 'Cancel this run'}
            </button>
          )}
          <p className="measure record text-body-quiet">
            {live
              ? 'Cancelling stops the queue. Units that already answered keep their outcome and their cost — the money was spent, and a cancelled run reporting zero spend would be a lie.'
              : 'Per-lead rows are kept until ' +
                stamp(job.units_retained_until) +
                '. The counts and the spend are kept forever.'}
          </p>
        </div>
      </div>
    </div>
  )
}
