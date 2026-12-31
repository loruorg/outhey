import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { apiGet, errorText, isAbort } from './api'
import {
  apiAction,
  duration,
  evidence,
  stamp,
  type CancelResponse,
  type JobStats,
  type JobView,
  type Page,
  type QueueItem,
  type QueueStats,
  type SystemInfo,
} from './opsApi'
import { CopyButton, Empty, Failed, Heading, Loading, NotBuilt, relative, useCopy } from './ui'
import {
  ActionResult,
  Disclosure,
  TableScroll,
  Th,
  Warning,
  stateInk,
  useGoToGuard,
} from './opsUi'
import EventStream from './EventStream'

/**
 * Instance operations — the screen that replaces the `psql` in the runbook.
 *
 * `docs/self-host/runbook.md` is written from real incidents and is this
 * screen's specification. Three of its procedures are questions the product
 * should answer without a database console:
 *
 *   1. *Is the queue moving?* Depth by kind and status, and the age of the
 *      oldest job that is genuinely due.
 *   2. *Did a worker die mid-job?* A row still `running` past its lease, with
 *      the worker id that holds it checked against the fleet that is actually
 *      heartbeating.
 *   3. *Is anything due?* The silent one. A tick postponed for want of a handler
 *      leaves campaigns in `scheduled` forever **while the instance looks
 *      perfectly healthy** — no errors, workers alive, queue empty. That shipped
 *      once, and it is why the scheduler view exists as a first-class warning
 *      rather than two timestamps an operator is expected to compare.
 *
 * Nothing on this screen is computed from anything but what the API returned.
 * Where the API cannot answer — `scheduler_tick` has no endpoint on this build —
 * the screen says so and hands over the exact query, rather than showing a
 * reassuring green tick it did not measure.
 */

type View = 'queue' | 'scheduler' | 'events'

const VIEWS: readonly { id: View; label: string; key: string }[] = [
  { id: 'queue', label: 'Queue', key: '1' },
  { id: 'scheduler', label: 'Scheduler', key: '2' },
  { id: 'events', label: 'Events', key: '3' },
]

/** Worst first: an operator opens this page because something is wrong. */
const STATUS_WEIGHT: Readonly<Record<string, number>> = {
  dead_lettered: 0,
  failed: 1,
  running: 2,
  queued: 3,
  expired: 4,
  cancelled: 5,
  succeeded: 6,
}

const STATE_FILTERS = [
  { id: '', label: 'All states' },
  { id: 'queued', label: 'Queued' },
  { id: 'running', label: 'Running' },
  { id: 'failed', label: 'Failed' },
  { id: 'dead_lettered', label: 'Dead-lettered' },
] as const

/** The runbook's own query, kept verbatim so the two cannot drift. */
const TICK_QUERY = `docker compose exec -T db psql -U outhey -d outhey -c "
  select name, enabled, next_run_at, last_success_at,
         consecutive_failures, last_error
  from scheduler_tick order by name;"`

function isTyping(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null
  if (!el) return false
  return el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName)
}

export default function Operations() {
  const [view, setView] = useState<View>('queue')
  const [info, setInfo] = useState<SystemInfo | null>(null)
  const [jobStats, setJobStats] = useState<JobStats | null>(null)
  const [queueStats, setQueueStats] = useState<QueueStats | null>(null)
  const [running, setRunning] = useState<QueueItem[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [now, setNow] = useState(() => Date.now())
  const [reloads, setReloads] = useState(0)

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30_000)
    return () => window.clearInterval(timer)
  }, [])

  const load = useCallback((signal?: AbortSignal) => {
    setState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
    setError('')
    Promise.all([
      apiGet<JobStats>('/jobs/stats', signal),
      apiGet<QueueStats>('/queue/stats', signal),
      apiGet<Page<QueueItem>>('/queue/items?state=running&limit=200', signal),
    ])
      .then(([jobs, queue, live]) => {
        setJobStats(jobs)
        setQueueStats(queue)
        setRunning(live.data ?? [])
        setState('ready')
        setNow(Date.now())
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setError(errorText(cause, 'The queue could not be read.'))
        setState('error')
      })
    // The build's registered handlers change only on deploy, and a failure to
    // read them must not take the queue view down — it costs one warning, not
    // the screen.
    apiGet<SystemInfo>('/system/info', signal)
      .then(setInfo)
      .catch(() => undefined)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load, reloads])

  const refresh = useCallback(() => setReloads((n) => n + 1), [])

  const guard = useGoToGuard()

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      if (isTyping(event.target)) return
      if (guard(event)) return
      const match = VIEWS.find((entry) => entry.key === event.key)
      if (match) {
        event.preventDefault()
        setView(match.id)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [guard])

  const measured = queueStats?.measured_at ?? jobStats?.measured_at ?? null

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-3">
        {VIEWS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            onClick={() => setView(entry.id)}
            aria-current={view === entry.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              view === entry.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {entry.label} <kbd className="text-[0.625rem]">{entry.key}</kbd>
          </button>
        ))}
        <span className="record ml-auto text-body-quiet">
          {measured ? `measured ${relative(measured, now)}` : ''}
        </span>
        <button
          type="button"
          onClick={refresh}
          className="record text-body-quiet transition-colors duration-150 hover:text-body"
        >
          Refresh
        </button>
      </div>

      {view === 'events' ? (
        <EventStream />
      ) : state === 'loading' ? (
        <Loading what="the queue" />
      ) : state === 'error' ? (
        <Failed what="The queue did not load." detail={error} onRetry={refresh} />
      ) : view === 'queue' ? (
        <QueueView
          info={info}
          jobStats={jobStats}
          queueStats={queueStats}
          running={running}
          now={now}
          onChanged={refresh}
        />
      ) : (
        <SchedulerView info={info} jobStats={jobStats} queueStats={queueStats} now={now} />
      )}
    </div>
  )
}

// ── Queue ───────────────────────────────────────────────────────────────────

function QueueView({
  info,
  jobStats,
  queueStats,
  running,
  now,
  onChanged,
}: {
  info: SystemInfo | null
  jobStats: JobStats | null
  queueStats: QueueStats | null
  running: QueueItem[]
  now: number
  onChanged: () => void
}) {
  const [openWarning, setOpenWarning] = useState<string | null>(null)

  /**
   * The fleet as the API reports it: workers that heartbeated in the last
   * quarter hour. A `locked_by` that is not in this set is a lease held by a
   * process that is no longer reporting.
   */
  const liveWorkers = useMemo(
    () => new Set((queueStats?.workers ?? []).map((worker) => worker.id)),
    [queueStats],
  )

  const stuck = useMemo(
    () =>
      running.filter((item) => {
        const lease = item.lease_expires_at ? Date.parse(item.lease_expires_at) : NaN
        return !Number.isNaN(lease) && lease < now
      }),
    [running, now],
  )

  const orphaned = useMemo(
    () => running.filter((item) => item.locked_by !== null && !liveWorkers.has(item.locked_by)),
    [running, liveWorkers],
  )

  /**
   * Work whose kind no handler in this build can execute.
   *
   * This is the same failure the scheduler view is about, seen from the queue:
   * the rows are there, the workers are alive, and nothing will ever run them.
   * `job_kinds` is the build's own registry, so this is a comparison of two
   * facts the API returned — not a guess about what should exist.
   */
  const unhandled = useMemo(() => {
    if (!info || info.job_kinds.length === 0 || !jobStats) return []
    const registered = new Set(info.job_kinds)
    const counts = new Map<string, number>()
    for (const cell of jobStats.by_kind_and_status) {
      if (cell.status !== 'queued' && cell.status !== 'running') continue
      if (registered.has(cell.kind)) continue
      counts.set(cell.kind, (counts.get(cell.kind) ?? 0) + cell.count)
    }
    return [...counts.entries()].map(([kind, count]) => ({ kind, count }))
  }, [info, jobStats])

  const deferredByKind = useMemo(() => {
    const map = new Map<string, number>()
    for (const row of queueStats?.by_kind ?? []) map.set(row.kind, row.deferred)
    return map
  }, [queueStats])

  const cells = useMemo(() => {
    const rows = [...(jobStats?.by_kind_and_status ?? [])]
    rows.sort((a, b) => {
      const byStatus = (STATUS_WEIGHT[a.status] ?? 9) - (STATUS_WEIGHT[b.status] ?? 9)
      if (byStatus !== 0) return byStatus
      if (b.count !== a.count) return b.count - a.count
      return a.kind.localeCompare(b.kind)
    })
    return rows
  }, [jobStats])

  const toggle = (id: string) => setOpenWarning((prev) => (prev === id ? null : id))

  const noWorkers = (queueStats?.workers ?? []).length === 0
  const draining = (queueStats?.workers ?? []).filter((worker) => worker.shutting_down)

  return (
    <div className="min-h-0 flex-1 overflow-y-auto">
      {/* Warnings first, and only when they are true. An always-on banner is a
          banner nobody reads. */}
      {(noWorkers || stuck.length > 0 || orphaned.length > 0 || unhandled.length > 0) && (
        <div className="space-y-px border-b border-stock-rule">
          {noWorkers && (
            <Warning tone="stopped" headline="No worker has reported">
              <p>
                <code>GET /queue/stats</code> lists no worker that heartbeated in the last quarter
                of an hour. Nothing is claiming jobs, whatever the depth below says.
              </p>
              <p className="text-body-quiet">
                Check the supervisor started:{' '}
                <span className="text-body">
                  docker compose logs app | grep 'worker supervisor started'
                </span>
                . A build that registers no handlers still heartbeats, so an empty fleet is a
                different fault from an idle one.
              </p>
            </Warning>
          )}

          {unhandled.length > 0 && (
            <Warning tone="stopped" headline="Queued work no handler can execute">
              <p>
                {unhandled.length === 1
                  ? 'One job kind has work waiting'
                  : `${unhandled.length} job kinds have work waiting`}{' '}
                that this build did not register a handler for. These rows will not fail — they
                will sit queued, and the queue will look busy while nothing happens.
              </p>
              <button
                type="button"
                onClick={() => toggle('unhandled')}
                aria-expanded={openWarning === 'unhandled'}
                className="text-body underline decoration-conformance underline-offset-4"
              >
                {openWarning === 'unhandled' ? 'Hide the kinds' : 'Show the kinds'}
              </button>
              <Disclosure open={openWarning === 'unhandled'}>
                <ul className="mt-2 border-t border-stock-rule">
                  {unhandled.map((row) => (
                    <li
                      key={row.kind}
                      className="flex justify-between gap-4 border-b border-stock-rule py-1"
                    >
                      <span className="text-body">{row.kind}</span>
                      <span className="text-body-quiet">
                        {row.count} waiting · not in this build's registry
                      </span>
                    </li>
                  ))}
                </ul>
              </Disclosure>
            </Warning>
          )}

          {stuck.length > 0 && (
            <Warning tone="stopped" headline="Jobs running past their lease">
              <p>
                {stuck.length === 1 ? 'One job is' : `${stuck.length} jobs are`} still marked
                <span className="text-body"> running</span> with an expired lease. That is what a
                worker dying mid-job looks like. The reaper reclaims these; if it is not, the
                scheduler is not running.
              </p>
              <button
                type="button"
                onClick={() => toggle('stuck')}
                aria-expanded={openWarning === 'stuck'}
                className="text-body underline decoration-conformance underline-offset-4"
              >
                {openWarning === 'stuck' ? 'Hide the evidence' : 'Show the evidence'}
              </button>
              <Disclosure open={openWarning === 'stuck'}>
                <ul className="mt-2 border-t border-stock-rule">
                  {stuck.map((item) => (
                    <li key={item.id} className="border-b border-stock-rule py-1">
                      <span className="text-body">{item.kind}</span>{' '}
                      <span className="text-body-quiet">
                        lease expired {relative(item.lease_expires_at, now)} · held by{' '}
                        {item.locked_by ?? 'nobody'}
                        {item.locked_by && !liveWorkers.has(item.locked_by)
                          ? ' (not heartbeating)'
                          : ''}
                        {item.lock_key ? ` · ${item.lock_key}` : ''}
                      </span>
                    </li>
                  ))}
                </ul>
              </Disclosure>
            </Warning>
          )}

          {orphaned.length > 0 && stuck.length === 0 && (
            <Warning tone="attention" headline="A lease is held by a worker that is not reporting">
              <p>
                {orphaned.length === 1 ? 'One job is' : `${orphaned.length} jobs are`} claimed by a
                worker id that does not appear in the fleet. The lease has not expired yet, so
                nothing is lost — but if that process is gone, these are the rows that will be
                stuck when it does.
              </p>
            </Warning>
          )}
        </div>
      )}

      <section className="border-b border-stock-rule px-6 py-5">
        <Heading>Depth by kind and status</Heading>
        <p className="measure record mt-1 text-body-quiet">
          {jobStats?.scope_note ??
            'counts the live queue only; finished jobs move to history after a grace period'}
          . <span className="text-body">Oldest due</span> counts only work that is already
          eligible — a thousand sends scheduled for tomorrow are not a backlog.
        </p>

        {cells.length === 0 ? (
          <Empty headline="The queue is empty">
            <p>
              No job is queued, running or failed in this workspace right now. Enqueued work
              appears here within a second of being written.
            </p>
            <p>
              An empty queue is not the same as a working one: if campaigns are sitting in{' '}
              <span className="text-body">scheduled</span>, check the Scheduler view — a tick with
              no handler is postponed silently and leaves exactly this picture.
            </p>
          </Empty>
        ) : (
          <TableScroll>
            <table className="mt-4 w-full border-collapse text-left">
              <caption className="sr-only">
                Live queue depth, one row per job kind and status
              </caption>
              <thead>
                <tr>
                  <Th>Kind</Th>
                  <Th>Status</Th>
                  <Th numeric>Count</Th>
                  <Th numeric>Of which deferred</Th>
                  <Th numeric>Oldest due</Th>
                </tr>
              </thead>
              <tbody>
                {cells.map((cell) => {
                  const deferred = cell.status === 'queued' ? deferredByKind.get(cell.kind) : null
                  return (
                    <tr key={`${cell.kind}:${cell.status}`} className="border-b border-stock-rule">
                      <td className="record py-2 text-body">{cell.kind}</td>
                      <td className={`record py-2 ${stateInk(cell.status)}`}>{cell.status}</td>
                      <td className="record py-2 text-right text-body">{cell.count}</td>
                      <td className="record py-2 text-right text-body-quiet">
                        {deferred === null || deferred === undefined ? '—' : deferred}
                      </td>
                      <td className="record py-2 text-right text-body-quiet">
                        {cell.oldest_due_age_seconds === null
                          ? 'nothing due'
                          : duration(cell.oldest_due_age_seconds)}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </TableScroll>
        )}
      </section>

      <section className="border-b border-stock-rule px-6 py-5">
        <Heading>Workers</Heading>
        {noWorkers ? (
          <Empty headline="No worker has reported in the last quarter of an hour">
            <p>
              The fleet view is built from worker heartbeats. An empty list means no process is
              claiming jobs — not that there is no work.
            </p>
            <p>
              <span className="text-body">
                docker compose logs app | grep 'worker supervisor started'
              </span>{' '}
              prints the boot line, which lists the kinds a process registered.
            </p>
          </Empty>
        ) : (
          <TableScroll>
            <table className="mt-3 w-full border-collapse text-left">
              <caption className="sr-only">Worker processes that reported recently</caption>
              <thead>
                <tr>
                  <Th>Worker</Th>
                  <Th>Host</Th>
                  <Th>Build</Th>
                  <Th>Mode</Th>
                  <Th numeric>Claimed</Th>
                  <Th numeric>Concurrency</Th>
                  <Th>Heartbeat</Th>
                </tr>
              </thead>
              <tbody>
                {(queueStats?.workers ?? []).map((worker) => (
                  <tr key={worker.id} className="border-b border-stock-rule">
                    <td className="record py-2 text-body">{worker.id.slice(0, 8)}</td>
                    <td className="record py-2 text-body-quiet">{worker.hostname}</td>
                    <td className="record py-2 text-body-quiet">{worker.version}</td>
                    <td className="record py-2 text-body-quiet">
                      {worker.mode}
                      {worker.shutting_down ? ' · draining' : ''}
                    </td>
                    <td className="record py-2 text-right text-body-quiet">{worker.claimed}</td>
                    <td className="record py-2 text-right text-body-quiet">
                      {worker.concurrency}
                    </td>
                    <td className="record py-2 text-body-quiet">
                      {relative(worker.last_heartbeat_at, now)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        )}
        {draining.length > 0 && (
          <p className="measure record mt-3 text-body-quiet">
            {draining.length === 1 ? 'One worker is' : `${draining.length} workers are`} draining on
            purpose. A drain is a deploy, not a fault — the process finishes what it holds and
            claims nothing new.
          </p>
        )}
        {queueStats && (
          <p className="measure record mt-3 text-body-quiet">
            {queueStats.db.connections_used} of {queueStats.db.connections_max} database
            connections in use across every client · {queueStats.advisory_locks_held} scheduler
            advisory {queueStats.advisory_locks_held === 1 ? 'lock' : 'locks'} held. The connection
            budget is the first wall a growing install hits.
          </p>
        )}
      </section>

      <JobList now={now} liveWorkers={liveWorkers} onChanged={onChanged} />
    </div>
  )
}

// ── The job list, with retry and cancel ─────────────────────────────────────

function JobList({
  now,
  liveWorkers,
  onChanged,
}: {
  now: number
  liveWorkers: ReadonlySet<string>
  onChanged: () => void
}) {
  const [stateFilter, setStateFilter] = useState<string>('')
  const [items, setItems] = useState<QueueItem[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [row, setRow] = useState(0)
  const [openId, setOpenId] = useState<string | null>(null)
  const [pending, setPending] = useState<string | null>(null)
  const [result, setResult] = useState<{ message: string; tone: 'ok' | 'refused' }>({
    message: '',
    tone: 'ok',
  })
  /** Rows an action just moved, so the change is visible where it happened. */
  const [moved, setMoved] = useState<ReadonlySet<string>>(new Set())
  const rowRefs = useRef<Map<string, HTMLTableRowElement>>(new Map())
  const movedTimer = useRef<number | undefined>(undefined)

  useEffect(() => () => window.clearTimeout(movedTimer.current), [])

  const load = useCallback(
    (which: string, after: string | null, signal?: AbortSignal) => {
      setPhase((prev) => (prev === 'ready' && after ? 'ready' : 'loading'))
      setError('')
      const params = new URLSearchParams({ limit: '50' })
      if (which) params.set('state', which)
      if (after) params.set('cursor', after)
      apiGet<Page<QueueItem>>(`/queue/items?${params.toString()}`, signal)
        .then((page) => {
          setItems((prev) => (after ? [...prev, ...(page.data ?? [])] : (page.data ?? [])))
          setCursor(page.next_cursor)
          setPhase('ready')
          if (!after) {
            setRow(0)
            setOpenId(null)
          }
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setError(errorText(cause, 'The job list could not be read.'))
          setPhase('error')
        })
    },
    [],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(stateFilter, null, controller.signal)
    return () => controller.abort()
  }, [load, stateFilter])

  const current = items[row]

  const flag = useCallback((id: string) => {
    setMoved(new Set([id]))
    window.clearTimeout(movedTimer.current)
    // Long enough to be seen, short enough that a stale wash never reads as
    // current state. The wash is a transition, so reduced-motion drops it.
    movedTimer.current = window.setTimeout(() => setMoved(new Set()), 2400)
  }, [])

  const retry = useCallback(
    async (item: QueueItem) => {
      setPending(item.id)
      try {
        const job = await apiAction<JobView>(`/jobs/${item.id}/retry`)
        setItems((prev) =>
          prev.map((entry) =>
            entry.id === item.id
              ? { ...entry, state: job.status, attempts: job.attempts, run_after: job.run_after }
              : entry,
          ),
        )
        flag(item.id)
        setResult({
          message: `${item.kind} is queued again with its full attempt budget restored (${job.attempts} of ${job.max_attempts} used).`,
          tone: 'ok',
        })
        onChanged()
      } catch (cause) {
        setResult({ message: errorText(cause, 'The retry was refused.'), tone: 'refused' })
      } finally {
        setPending(null)
      }
    },
    [flag, onChanged],
  )

  const cancel = useCallback(
    async (item: QueueItem) => {
      setPending(item.id)
      try {
        const answer = await apiAction<CancelResponse>(`/jobs/${item.id}/cancel`)
        setItems((prev) =>
          prev.map((entry) =>
            entry.id === item.id ? { ...entry, state: answer.job.status } : entry,
          ),
        )
        flag(item.id)
        // The two outcomes are different promises and the response says which
        // one happened, so the operator is told rather than left to assume the
        // job stopped.
        setResult({ message: `${item.kind}: ${answer.outcome} — ${answer.note}.`, tone: 'ok' })
        onChanged()
      } catch (cause) {
        setResult({ message: errorText(cause, 'The cancel was refused.'), tone: 'refused' })
      } finally {
        setPending(null)
      }
    },
    [flag, onChanged],
  )

  const move = useCallback(
    (delta: number) => {
      setRow((prev) => {
        if (items.length === 0) return 0
        const next = Math.min(Math.max(prev + delta, 0), items.length - 1)
        const item = items[next]
        if (item) rowRefs.current.get(item.id)?.scrollIntoView({ block: 'nearest' })
        return next
      })
    },
    [items],
  )

  const guard = useGoToGuard()

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      if (isTyping(event.target)) return
      // `g` then `c` is "go to campaigns" and `g` then `r` is "go to measure".
      // Without this, the second keystroke of a navigation sequence would
      // cancel or retry the job under the cursor.
      if (guard(event)) return
      switch (event.key) {
        case 'j':
          event.preventDefault()
          move(1)
          break
        case 'k':
          event.preventDefault()
          move(-1)
          break
        case 'Enter':
        case 'o':
          if (current) {
            event.preventDefault()
            setOpenId((prev) => (prev === current.id ? null : current.id))
          }
          break
        case 'r':
          if (current) {
            event.preventDefault()
            void retry(current)
          }
          break
        case 'c':
          if (current) {
            event.preventDefault()
            void cancel(current)
          }
          break
        case 'Escape':
          setOpenId(null)
          break
        default:
          break
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [cancel, current, move, retry])

  return (
    <section className="px-6 py-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <Heading>Jobs</Heading>
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          {STATE_FILTERS.map((entry) => (
            <button
              key={entry.id || 'all'}
              type="button"
              onClick={() => setStateFilter(entry.id)}
              aria-current={stateFilter === entry.id ? 'true' : undefined}
              className={`record transition-colors duration-150 ${
                stateFilter === entry.id
                  ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                  : 'text-body-quiet hover:text-body'
              }`}
            >
              {entry.label}
            </button>
          ))}
        </div>
      </div>

      <ActionResult message={result.message} tone={result.tone} />

      {phase === 'loading' && <Loading what="jobs" />}
      {phase === 'error' && (
        <Failed
          what="The job list did not load."
          detail={error}
          onRetry={() => load(stateFilter, null)}
        />
      )}

      {phase === 'ready' && items.length === 0 && (
        <Empty headline="No job matches this filter">
          <p>
            {stateFilter
              ? `Nothing is ${stateFilter.replace('_', '-')} in this workspace right now.`
              : 'The live queue is empty. Finished jobs move to history after a grace period and are not listed here.'}
          </p>
          <p>
            If you are looking for a job that has already finished, it is in history:{' '}
            <span className="text-body">GET /api/v1/jobs?include_archived=true</span>. An archived
            job can be read but not retried — the queue row it would update is gone.
          </p>
        </Empty>
      )}

      {phase === 'ready' && items.length > 0 && (
        <TableScroll>
          <table className="mt-3 w-full border-collapse text-left">
            <caption className="sr-only">
              Live queue rows. Press j and k to move, Enter to open the failure, r to retry, c to
              cancel.
            </caption>
            <thead>
              <tr>
                <Th>Kind</Th>
                <Th>State</Th>
                <Th numeric>Attempts</Th>
                <Th>Runs after</Th>
                <Th>Lock key</Th>
                <Th>Held by</Th>
                <Th>Act</Th>
              </tr>
            </thead>
            <tbody>
              {items.map((item, index) => {
                const expired =
                  item.lease_expires_at !== null && Date.parse(item.lease_expires_at) < now
                const orphan = item.locked_by !== null && !liveWorkers.has(item.locked_by)
                const failure = evidence(item.last_error)
                const isOpen = openId === item.id
                return (
                  <Fragment key={item.id}>
                    <tr
                      ref={(node) => {
                        if (node) rowRefs.current.set(item.id, node)
                        else rowRefs.current.delete(item.id)
                      }}
                      aria-current={index === row ? 'true' : undefined}
                      className={`border-b border-stock-rule transition-colors duration-700 ${
                        moved.has(item.id)
                          ? 'bg-conformance/15'
                          : index === row
                            ? 'bg-stock-sunk'
                            : 'bg-transparent'
                      }`}
                    >
                      <td className="record py-2 text-body">
                        <button
                          type="button"
                          onClick={() => {
                            setRow(index)
                            setOpenId((prev) => (prev === item.id ? null : item.id))
                          }}
                          aria-expanded={isOpen}
                          className="text-left"
                        >
                          {item.kind}
                        </button>
                      </td>
                      <td className={`record py-2 ${stateInk(item.state)}`}>
                        {item.state}
                        {item.state === 'running' && expired ? ' · lease expired' : ''}
                      </td>
                      <td className="record py-2 text-right text-body-quiet">
                        {item.attempts}/{item.max_attempts}
                        {item.snoozes > 0 ? ` · ${item.snoozes} snoozed` : ''}
                      </td>
                      <td className="record py-2 text-body-quiet">
                        {relative(item.run_after, now)}
                      </td>
                      <td className="record max-w-48 truncate py-2 text-body-quiet">
                        {item.lock_key ?? '—'}
                      </td>
                      <td className="record py-2 text-body-quiet">
                        {item.locked_by ? item.locked_by.slice(0, 8) : '—'}
                        {orphan ? ' · gone' : ''}
                      </td>
                      <td className="record py-2">
                        <span className="flex gap-3">
                          <button
                            type="button"
                            disabled={pending === item.id}
                            onClick={() => void retry(item)}
                            className="text-body-quiet transition-colors duration-150 hover:text-body disabled:text-body-quiet/50"
                          >
                            Retry
                          </button>
                          <button
                            type="button"
                            disabled={pending === item.id}
                            onClick={() => void cancel(item)}
                            className="text-body-quiet transition-colors duration-150 hover:text-body disabled:text-body-quiet/50"
                          >
                            Cancel
                          </button>
                        </span>
                      </td>
                    </tr>
                    <tr>
                      <td colSpan={7} className="p-0">
                        <Disclosure open={isOpen}>
                          <div className="border-b border-stock-rule bg-stock-sunk px-4 py-3">
                            <p className="record text-body-quiet">
                              Enqueued {stamp(item.created_at)} · started{' '}
                              {item.started_at ? stamp(item.started_at) : 'never'} · lease{' '}
                              {item.lease_expires_at ? stamp(item.lease_expires_at) : 'none'} ·
                              priority {item.priority}
                            </p>
                            {failure ? (
                              <pre className="record mt-2 overflow-x-auto whitespace-pre text-body">
                                {failure}
                              </pre>
                            ) : (
                              <p className="record mt-2 text-body-quiet">
                                No failure is recorded against this row. The queue keeps one row
                                per job, not one per attempt: {item.attempts} attempts have
                                started and only the most recent failure is stored.
                              </p>
                            )}
                          </div>
                        </Disclosure>
                      </td>
                    </tr>
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </TableScroll>
      )}

      {phase === 'ready' && cursor && (
        <button
          type="button"
          onClick={() => load(stateFilter, cursor)}
          className="record mt-4 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
        >
          Load more
        </button>
      )}

      <p className="record mt-4 border-t border-stock-rule pt-2 text-body-quiet">
        <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>Enter</kbd> failure · <kbd>r</kbd> retry ·{' '}
        <kbd>c</kbd> cancel · <kbd>1</kbd>–<kbd>3</kbd> views · <kbd>?</kbd> all shortcuts
      </p>
      <p className="measure record mt-2 text-body-quiet">
        Retry gives the full attempt budget back, which is what an operator who has fixed the cause
        wants. Cancelling a queued job stops it for good; cancelling a running one asks it to stop
        at its next checkpoint — a send is never interrupted mid-SMTP, because "sent or not sent,
        nobody knows" is the one state the sending design refuses to create.
      </p>
    </section>
  )
}

// ── Scheduler ───────────────────────────────────────────────────────────────

function SchedulerView({
  info,
  jobStats,
  queueStats,
  now,
}: {
  info: SystemInfo | null
  jobStats: JobStats | null
  queueStats: QueueStats | null
  now: number
}) {
  const clipboard = useCopy()

  const observedKinds = useMemo(() => {
    const kinds = new Set<string>()
    for (const cell of jobStats?.by_kind_and_status ?? []) kinds.add(cell.kind)
    return kinds
  }, [jobStats])

  const registered = info?.job_kinds ?? []
  const missing = useMemo(
    () =>
      registered.length === 0
        ? []
        : [...observedKinds].filter((kind) => !registered.includes(kind)).sort(),
    [observedKinds, registered],
  )

  return (
    <div className="min-h-0 flex-1 overflow-y-auto">
      <div className="space-y-px border-b border-stock-rule">
        {info && registered.length === 0 && (
          <Warning tone="stopped" headline="This build registered no job handlers">
            <p>
              <code>GET /system/info</code> reports an empty <span className="text-body">
                job_kinds
              </span>{' '}
              list. The process still heartbeats and the queue still accepts work — that is
              deliberate, so a wedged worker and an idle one do not look identical — but nothing
              will execute.
            </p>
          </Warning>
        )}

        {missing.length > 0 && (
          <Warning tone="stopped" headline="Work is queued for a kind with no handler">
            <p>
              {missing.join(', ')} {missing.length === 1 ? 'appears' : 'appear'} in the queue and
              not in this build's handler registry. This is the shape of the failure that shipped
              once: campaigns sit in <span className="text-body">scheduled</span> forever while the
              instance looks perfectly healthy.
            </p>
          </Warning>
        )}
      </div>

      <section className="border-b border-stock-rule px-6 py-5">
        <Heading>Postponed ticks</Heading>
        <p className="measure record mt-1 text-body">
          A scheduler tick whose <span className="text-body-quiet">next_run_at</span> keeps
          advancing while <span className="text-body-quiet">last_success_at</span> stays null is
          not failing. It is being <span className="text-body">postponed</span> — which is what the
          scheduler does when no handler is registered for it. There are no errors, the workers are
          alive and the queue is empty, so every other signal on this screen reads healthy.
        </p>

        <div className="mt-4">
          <NotBuilt>
            <span className="text-body">scheduler_tick</span> has no endpoint on this build, so this
            screen cannot read <span className="text-body">next_run_at</span> or{' '}
            <span className="text-body">last_success_at</span> and will not pretend to. Until the
            endpoint lands, the two checks above are what the API can answer, and the query below
            is the rest of it.
          </NotBuilt>
        </div>

        <div className="mt-4 flex items-start gap-3">
          <CopyButton
            value={TICK_QUERY}
            copyKey="tick-query"
            label="Copy the scheduler tick query"
            state={clipboard}
            onCopy={clipboard.copy}
          />
          <pre className="record overflow-x-auto whitespace-pre border border-stock-rule bg-stock-sunk px-3 py-2 text-body">
            {TICK_QUERY}
          </pre>
        </div>
        {clipboard.failed && (
          <p className="record mt-2 text-revision">
            The browser refused clipboard access — this usually means the page is served over plain
            HTTP. Select the query and copy it by hand.
          </p>
        )}
        <p className="measure record mt-3 text-body-quiet">
          A tick that never runs is not always a fault:{' '}
          <span className="text-body">requires_flag</span> is the other reason. The Stripe ticks
          carry <span className="text-body">TP_BILLING_ENABLED</span> and are skipped on a
          self-hosted install by design.
        </p>
      </section>

      <section className="border-b border-stock-rule px-6 py-5">
        <Heading>Handlers this build registered</Heading>
        {!info ? (
          <p className="record mt-2 text-body-quiet">
            <span className="text-revision">Unread.</span> <code>GET /system/info</code> did not
            answer, so this build's registry is unknown — not empty.
          </p>
        ) : registered.length === 0 ? (
          <Empty headline="None">
            <p>
              The registry is empty, which is why the warning above is red rather than absent. The
              boot line lists what a process registered:{' '}
              <span className="text-body">
                docker compose logs app | grep 'worker supervisor started'
              </span>
              .
            </p>
          </Empty>
        ) : (
          <TableScroll>
            <table className="mt-3 w-full border-collapse text-left">
              <caption className="sr-only">
                Job kinds this build can execute, and whether the queue currently holds any
              </caption>
              <thead>
                <tr>
                  <Th>Kind</Th>
                  <Th>In the queue now</Th>
                </tr>
              </thead>
              <tbody>
                {[...registered].sort().map((kind) => (
                  <tr key={kind} className="border-b border-stock-rule">
                    <td className="record py-2 text-body">{kind}</td>
                    <td className="record py-2 text-body-quiet">
                      {observedKinds.has(kind) ? 'yes' : 'no rows'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableScroll>
        )}
        <p className="measure record mt-3 text-body-quiet">
          "No rows" is not a fault. It means nothing of that kind is in flight, which is the normal
          state for most kinds most of the time.
        </p>
      </section>

      <section className="px-6 py-5">
        <Heading>Instance</Heading>
        <dl className="record mt-3 grid max-w-2xl grid-cols-[12rem_1fr] gap-y-1">
          <dt className="text-body-quiet">Version</dt>
          <dd className="text-body">
            {info ? `${info.version}${info.git_sha ? ` · ${info.git_sha.slice(0, 8)}` : ''}` : '—'}
          </dd>
          <dt className="text-body-quiet">Mode</dt>
          <dd className="text-body">{info?.mode ?? '—'}</dd>
          <dt className="text-body-quiet">Schema version</dt>
          <dd className="text-body">{info?.schema_version ?? '—'}</dd>
          <dt className="text-body-quiet">Uptime</dt>
          <dd className="text-body">{info ? duration(info.uptime_seconds) : '—'}</dd>
          <dt className="text-body-quiet">Scheduler advisory locks</dt>
          <dd className="text-body">{queueStats?.advisory_locks_held ?? '—'}</dd>
          <dt className="text-body-quiet">Queue measured</dt>
          <dd className="text-body">
            {queueStats ? relative(queueStats.measured_at, now) : '—'}
          </dd>
        </dl>
      </section>
    </div>
  )
}
