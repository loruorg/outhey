import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { errorText, isAbort } from './api'
import type { Mailbox } from './api'
import { WARMUP_STATE } from './catalog'
import { Empty, Failed, Heading, Loading, count, relative } from './ui'
import { patchWarmupBulk, enableWarmup, disableWarmup } from './warmupApi'
import type { BulkWarmupResult, WarmupPool, WarmupSettingsPatch } from './warmupApi'
import WarmupMailbox from './WarmupMailbox'
import WarmupPools from './WarmupPools'

import { listMailboxes } from './MailboxList'
import './MailboxControls.css'

const WARMUP_ORDER = ['degraded', 'ramping', 'active', 'paused', 'disabled'] as const

/** The API refuses more than this in one bulk edit, naming the limit. */
const MAX_BULK = 200

/** One toggleable field of the bulk edit. Unticked means "leave unchanged". */
interface BulkField {
  on: boolean
  value: string
}

const OFF: BulkField = { on: false, value: '' }

export default function Warmup() {
  const [rows, setRows] = useState<Mailbox[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [pools, setPools] = useState<WarmupPool[]>([])
  const [poolRevision, setPoolRevision] = useState(0)
  const [operation, setOperation] = useState('')
  const [revision, setRevision] = useState(0)
  const [selectedPoolId, setSelectedPoolId] = useState<string | null>(null)
  const [now, setNow] = useState(() => Date.now())

  const [marked, setMarked] = useState<ReadonlySet<string>>(new Set())
  const [cursor, setCursor] = useState(0)
  const rowRefs = useRef<Map<string, HTMLButtonElement>>(new Map())

  const [limit, setLimit] = useState<BulkField>(OFF)
  const [step, setStep] = useState<BulkField>(OFF)
  const [reply, setReply] = useState<BulkField>(OFF)
  const [weekdays, setWeekdays] = useState<{ on: boolean; value: boolean }>({
    on: false,
    value: false,
  })
  const [bulkBusy, setBulkBusy] = useState(false)
  const [bulkError, setBulkError] = useState('')
  const [bulkResult, setBulkResult] = useState<BulkWarmupResult | null>(null)

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000)
    return () => window.clearInterval(timer)
  }, [])

  const load = useCallback((signal?: AbortSignal) => {
    setState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
    setError('')
    listMailboxes('', signal)
      .then((page) => {
        const next = page.data ?? []
        setRows(next)
        setSelectedId((prev) => {
          const wanted = prev ?? new URLSearchParams(window.location.search).get('mailbox')
          return next.find((m) => m.id === wanted)?.id ?? next[0]?.id ?? null
        })
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setError(errorText(cause, 'Mailboxes could not be read.'))
        setState('error')
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  const selected = useMemo(() => rows.find((row) => row.id === selectedId), [rows, selectedId])

  const grouped = useMemo(() => {
    const buckets = new Map<string, Mailbox[]>()
    for (const row of rows) {
      const bucket = buckets.get(row.warmup_state)
      if (bucket) bucket.push(row)
      else buckets.set(row.warmup_state, [row])
    }
    const ordered: { state: string; rows: Mailbox[] }[] = []
    for (const key of WARMUP_ORDER) {
      const bucket = buckets.get(key)
      if (bucket && bucket.length > 0) ordered.push({ state: key, rows: bucket })
      buckets.delete(key)
    }
    for (const [key, bucket] of buckets) ordered.push({ state: key, rows: bucket })
    return ordered
  }, [rows])

  /** The list in the order it is drawn, which is the order j/k walks. */
  const flat = useMemo(() => grouped.flatMap((group) => group.rows), [grouped])

  const toggle = useCallback((id: string) => {
    setMarked((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  const move = useCallback(
    (delta: number) => {
      setCursor((prev) => {
        if (flat.length === 0) return 0
        const next = Math.min(Math.max(prev + delta, 0), flat.length - 1)
        const row = flat[next]
        if (row) {
          rowRefs.current.get(row.id)?.scrollIntoView({ block: 'nearest' })
          setSelectedId(row.id)
        }
        return next
      })
    },
    [flat],
  )

  // Inert while typing: a shortcut firing inside the bulk form would edit two
  // hundred mailboxes with somebody's half-typed number.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))
      ) {
        return
      }
      switch (event.key) {
        case 'j':
          event.preventDefault()
          move(1)
          break
        case 'k':
          event.preventDefault()
          move(-1)
          break
        case 'x': {
          const row = flat[cursor]
          if (row) {
            event.preventDefault()
            toggle(row.id)
          }
          break
        }
        case 'Escape':
          setMarked(new Set())
          break
        default:
          break
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [cursor, flat, move, toggle])

  const starting = rows.filter(
    (m) =>
      marked.has(m.id) &&
      m.status === 'active' &&
      !m.retired_at &&
      ['disabled', 'paused'].includes(m.warmup_state),
  )
  const stopping = rows.filter((m) => marked.has(m.id) && ['ramping', 'active'].includes(m.warmup_state))
  async function changeEnrollment(start: boolean) {
    const targets = start ? starting : stopping
    if (!targets.length || bulkBusy) return
    if (targets.length > MAX_BULK) {
      setBulkError('Select up to 200 mailboxes.')
      return
    }
    setBulkBusy(true)
    setBulkError('')
    setBulkResult(null)
    const failed: string[] = []
    // The first enrollment creates the default pool, so it must finish
    // before concurrent requests can use that pool.
    const run = async (m: Mailbox) => {
      try {
        if (start) await enableWarmup(m.id)
        else await disableWarmup(m.id)
      } catch {
        failed.push(m.id)
      }
    }
    let index = 0
    while (index < targets.length) {
      const batch = targets.slice(index, index + (index === 0 ? 1 : 4))
      setOperation(`Updating ${index + batch.length} of ${targets.length}…`)
      await Promise.all(batch.map(run))
      index += batch.length
    }
    setOperation(`${targets.length - failed.length} updated.`)
    if (failed.length) setBulkError(`${failed.length} failed. Check each selected mailbox and try again.`)
    setMarked(new Set(failed))
    setBulkBusy(false)
    setRevision((n) => n + 1)
    load()
  }

  const applyBulk = useCallback(() => {
    const ids = [...marked]
    if (bulkBusy || ids.length === 0) return
    if (ids.length > MAX_BULK) {
      setBulkError('Select up to 200 mailboxes.')
      return
    }
    if ([limit, step, reply].some((field) => field.on && !/^\d+$/.test(field.value))) {
      setBulkError('Enter a whole number in each selected field.')
      return
    }
    const changes: WarmupSettingsPatch = {}
    if (limit.on) changes.daily_limit = Number(limit.value)
    if (step.on) changes.increase_by_day = Number(step.value)
    if (reply.on) changes.reply_rate_pct = Number(reply.value)
    if (weekdays.on) changes.weekdays_only = weekdays.value
    if (Object.keys(changes).length === 0) {
      setBulkError('Tick at least one field to change. An empty edit is not sent.')
      return
    }
    setBulkBusy(true)
    setBulkError('')
    setBulkResult(null)
    patchWarmupBulk(ids, changes)
      .then((result) => {
        setBulkResult(result)
        setRevision((n) => n + 1)
        load()
      })
      .catch((cause: unknown) => {
        setBulkError(errorText(cause, 'The bulk edit was refused.'))
      })
      .finally(() => setBulkBusy(false))
  }, [bulkBusy, limit, load, marked, reply, step, weekdays])

  const bulkField = (label: string, field: BulkField, set: (next: BulkField) => void, hint: string) => (
    <label className="record flex flex-col text-body-quiet">
      <span className="flex items-center gap-2">
        <input
          type="checkbox"
          checked={field.on}
          onChange={(event) => set({ ...field, on: event.target.checked })}
        />
        {label}
      </span>
      <input
        value={field.value}
        onChange={(event) => set({ ...field, value: event.target.value })}
        disabled={!field.on}
        inputMode="numeric"
        className="record mt-1 w-24 border-b border-stock-rule bg-transparent py-1 text-body outline-none focus:border-ink disabled:opacity-40"
      />
      <span className="record text-body-quiet">{hint}</span>
    </label>
  )

  return (
    <div className="warmup-workspace min-h-0 flex-1 overflow-y-auto">
      <section className="mail-controls flex flex-wrap items-center justify-between gap-4 border-b border-stock-rule px-6 py-5">
        <div>
          <h2>Mailbox warmup</h2>
          <p>Use two active mailboxes on different domains. Start warmup for both in the same pool.</p>
          {state === 'ready' && (
            <p className="mail-status" role="status">
              {count(rows.filter((m) => ['ramping', 'active'].includes(m.warmup_state)).length)} of{' '}
              {count(rows.length)} warming
            </p>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          <a className="mail-button" href="/app/placement">
            Test placement
          </a>
          <a className="mail-button mail-submit" href="/app/mailboxes?connect=1">
            Connect a mailbox
          </a>
        </div>
      </section>
      <details className="border-b border-stock-rule">
        <summary className="cursor-pointer px-6 py-3 text-sm font-medium">
          Manage pools ({count(pools.length)})
        </summary>
        <WarmupPools key={revision + poolRevision} selectedPoolId={selectedPoolId} onPools={setPools} />
      </details>
      <div className="flex min-h-0 flex-col xl:flex-row">
        <section className="min-w-0 flex-1 border-b border-stock-rule px-6 py-6 xl:border-r xl:border-b-0">
          <Heading>Mailboxes</Heading>
          {rows.length > 0 && (
            <p className="measure record mt-1 text-body-quiet">
              Use <kbd>J</kbd> and <kbd>K</kbd> to move. Press <kbd>X</kbd> to select a mailbox for a bulk
              edit.
            </p>
          )}
          {state === 'loading' && <Loading what="mailboxes" />}
          {state === 'error' && (
            <Failed what="Mailboxes did not load." detail={error} onRetry={() => load()} />
          )}
          {state === 'ready' && rows.length === 0 && (
            <Empty headline="No mailboxes to warm">
              <p>Connect a mailbox to set its daily limit and schedule.</p>
            </Empty>
          )}

          {operation && (
            <p role="status" className="mt-3 text-sm">
              {operation}
            </p>
          )}
          {marked.size > 0 && (
            <div className="mt-4 rounded-xl border border-stock-rule bg-stock-sunk px-4 py-3">
              <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                <span className="record text-body">{count(marked.size)} mailboxes marked</span>
                <button
                  type="button"
                  onClick={() => setMarked(new Set())}
                  className="record text-body-quiet transition-colors duration-150 hover:text-body"
                >
                  Clear <kbd className="text-[0.625rem]">Esc</kbd>
                </button>
              </div>
              <p className="measure record mt-1 text-body-quiet">
                Change the selected fields for up to {count(MAX_BULK)} mailboxes.
              </p>
              <div className="mt-3 flex flex-wrap gap-x-6 gap-y-3">
                {bulkField('Daily limit', limit, setLimit, '1–200 emails')}
                {bulkField('Increase by day', step, setStep, '0–10')}
                {bulkField('Reply rate', reply, setReply, '0–45%')}
                <label className="record flex flex-col text-body-quiet">
                  <span className="flex items-center gap-2">
                    <input
                      type="checkbox"
                      checked={weekdays.on}
                      onChange={(event) => setWeekdays({ ...weekdays, on: event.target.checked })}
                    />
                    Weekdays only
                  </span>
                  <select
                    value={weekdays.value ? 'yes' : 'no'}
                    onChange={(event) => setWeekdays({ ...weekdays, value: event.target.value === 'yes' })}
                    disabled={!weekdays.on}
                    className="record mt-1 border-b border-stock-rule bg-transparent py-1 text-body outline-none focus:border-ink disabled:opacity-40"
                  >
                    <option value="no">no</option>
                    <option value="yes">yes</option>
                  </select>
                  <span className="record text-body-quiet">still receives at weekends</span>
                </label>
              </div>
              <button
                type="button"
                onClick={applyBulk}
                disabled={bulkBusy}
                className="record mt-3 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-50"
              >
                {bulkBusy ? 'Applying…' : `Apply to ${count(marked.size)} mailboxes`}
              </button>
              <p className="measure record mt-2 text-body-quiet">
                Only active mailboxes with warmup off can join the private pool.
              </p>
              <div className="mail-controls mt-3 flex flex-wrap gap-2">
                {starting.length > 0 && (
                  <button
                    className="mail-button mail-submit"
                    type="button"
                    disabled={bulkBusy}
                    onClick={() => void changeEnrollment(true)}
                  >
                    Start private warmup ({starting.length})
                  </button>
                )}
                {stopping.length > 0 && (
                  <button
                    className="mail-button"
                    type="button"
                    disabled={bulkBusy}
                    onClick={() => void changeEnrollment(false)}
                  >
                    Stop warmup ({stopping.length})
                  </button>
                )}
              </div>
              {bulkError ? <p className="measure record mt-2 text-revision">{bulkError}</p> : null}
              {bulkResult ? (
                <p aria-live="polite" className="measure record mt-2 text-verified">
                  {count(bulkResult.updated)} updated
                  {bulkResult.not_found > 0 ? ` · ${count(bulkResult.not_found)} skipped` : ''}.
                </p>
              ) : null}
            </div>
          )}

          {state === 'ready' &&
            grouped.map((group) => (
              <div key={group.state} className="mt-5">
                <h3 className="record text-body-quiet">
                  {WARMUP_STATE[group.state] ?? group.state} · {group.rows.length}
                </h3>
                <ul className="mt-1 border-t border-stock-rule">
                  {group.rows.map((row) => (
                    <li key={row.id} className="flex items-start gap-2 border-b border-stock-rule">
                      <input
                        type="checkbox"
                        disabled={bulkBusy}
                        checked={marked.has(row.id)}
                        onChange={() => toggle(row.id)}
                        aria-label={`Mark ${row.email} for the bulk edit`}
                        className="mt-3 ml-2 shrink-0"
                      />
                      <button
                        type="button"
                        ref={(node) => {
                          if (node) rowRefs.current.set(row.id, node)
                          else rowRefs.current.delete(row.id)
                        }}
                        onClick={() => {
                          setSelectedId(row.id)
                          setCursor(flat.findIndex((entry) => entry.id === row.id))
                        }}
                        aria-current={row.id === selectedId ? 'true' : undefined}
                        className={`block min-w-0 flex-1 px-2 py-2 text-left transition-colors duration-150 ${
                          row.id === selectedId ? 'bg-stock-sunk' : 'hover:bg-stock-sunk'
                        }`}
                      >
                        <span className="record block truncate text-body">{row.email}</span>
                        <span className="record block truncate text-body-quiet">
                          {row.status.replaceAll('_', ' ')} · Last success{' '}
                          {relative(row.last_success_at, now)}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
        </section>

        {selected ? (
          <WarmupMailbox
            key={selected.id + revision}
            pools={pools}
            mailboxId={selected.id}
            email={selected.email}
            onPoolChange={setSelectedPoolId}
            onChanged={() => {
              load()
              setPoolRevision((n) => n + 1)
            }}
          />
        ) : (
          <section className="min-w-0 px-6 py-6 xl:w-[34rem] xl:shrink-0">
            <Heading>Per mailbox</Heading>
            <p className="record mt-2 text-body-quiet">Choose a mailbox.</p>
          </section>
        )}
      </div>
    </div>
  )
}
