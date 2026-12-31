import { useCallback, useEffect, useRef, useState } from 'react'
import { count, get, messageOf } from './api'
import { outcomeTone } from './quality'
import type { LedgerPage, LedgerRow } from './quality'
import { useMeasuredHeight, useWindowed } from './windowing'

/**
 * The per-row ledger: every row of a file, what happened to it, and why.
 *
 * `GET /imports/{id}/rows` keysets on `row_number` and never uses `OFFSET`, so
 * paging a ten-million-row import costs the same as paging a ten-row one. This
 * component keeps that property on the client: rows accumulate as the operator
 * scrolls, and only the visible slice is in the DOM. A ledger that renders
 * whole is a tab that dies on the file it was most needed for.
 *
 * The identity column is read out of the **raw** row, not the mapped one. When
 * an operator asks which five rows went missing, they are looking for what they
 * typed, in the spelling they typed it — a normalised address they have never
 * seen is a worse answer than none.
 */

const PAGE = 200
const ROW_HEIGHT = 34

const EMAILISH = ['email', 'Email', 'EMAIL', 'email_address', 'Email Address', 'e-mail']

function identify(row: LedgerRow): string {
  const raw = row.raw
  if (raw === null) return '—'
  for (const key of EMAILISH) {
    const value = raw[key]
    if (value !== undefined && value.trim() !== '') return value
  }
  const first = Object.values(raw).find((value) => value.trim() !== '')
  return first ?? '—'
}

interface Props {
  batchId: string
  /** Narrow to one drop bucket. This is what a clickable bucket links to. */
  reasonCode?: string | null
  /** Narrow to one outcome. */
  outcome?: string | null
  /** What the tallies say is in this slice, so a short page is visible. */
  expected?: number | null
}

export default function ImportLedger({
  batchId,
  reasonCode = null,
  outcome = null,
  expected = null,
}: Props) {
  const [rows, setRows] = useState<LedgerRow[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [nextAfter, setNextAfter] = useState<number | null>(null)
  const [loadingMore, setLoadingMore] = useState(false)

  const afterRef = useRef<number | null>(null)
  const requestRef = useRef(0)

  const load = useCallback(
    async (after: number | null) => {
      const ticket = requestRef.current + 1
      requestRef.current = ticket
      if (after === null) setState('loading')
      else setLoadingMore(true)
      try {
        const params = new URLSearchParams({ limit: String(PAGE) })
        if (reasonCode !== null) params.set('reason_code', reasonCode)
        if (outcome !== null) params.set('outcome', outcome)
        if (after !== null) params.set('after', String(after))
        const page = await get<LedgerPage>(`/imports/${batchId}/rows?${params.toString()}`)
        // A filter changed while this was in flight; its answer is stale.
        if (requestRef.current !== ticket) return
        setRows((prev) => (after === null ? page.data : [...prev, ...page.data]))
        afterRef.current = page.next_after
        setNextAfter(page.next_after)
        setState('ready')
      } catch (cause) {
        if (requestRef.current !== ticket) return
        setError(messageOf(cause, 'The rows did not load.'))
        setState('error')
      } finally {
        setLoadingMore(false)
      }
    },
    [batchId, outcome, reasonCode],
  )

  useEffect(() => {
    setRows([])
    afterRef.current = null
    void load(null)
  }, [load])

  const loadMore = useCallback(() => {
    const after = afterRef.current
    if (after === null || loadingMore) return
    void load(after)
  }, [load, loadingMore])

  const [headRef, headerHeight] = useMeasuredHeight<HTMLTableSectionElement>()
  const windowed = useWindowed({
    rowCount: rows.length,
    rowHeight: ROW_HEIGHT,
    offset: headerHeight,
    onNearEnd: nextAfter === null ? undefined : loadMore,
  })

  if (state === 'loading') return <p className="record text-body-quiet">Loading the rows…</p>
  if (state === 'error') {
    return (
      <div>
        <p className="record text-revision">{error}</p>
        <button
          type="button"
          onClick={() => void load(null)}
          className="record mt-2 border border-stock-rule px-3 py-1 text-body transition-colors duration-150 hover:bg-stock-sunk"
        >
          Try again
        </button>
      </div>
    )
  }

  if (rows.length === 0) {
    return (
      <p className="measure record text-body-quiet">
        The ledger holds no rows for this slice. Rejected rows are kept regardless of the retention
        window — a drop that stops being explainable is a drop that stops being recoverable — so an
        empty result here means nothing landed in it, not that it was forgotten.
      </p>
    )
  }

  const visible = rows.slice(windowed.first, windowed.last)

  return (
    <div>
      <div
        ref={windowed.scrollRef}
        onScroll={windowed.onScroll}
        className="max-h-[28rem] overflow-y-auto border border-stock-rule"
      >
        <table className="w-full border-collapse text-left">
          <thead ref={headRef} className="sticky top-0 bg-stock">
            <tr className="record text-body-quiet">
              <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                Row
              </th>
              <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                As you typed it
              </th>
              <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                Outcome
              </th>
              <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                Reason, and what fixes it
              </th>
            </tr>
          </thead>
          <tbody>
            {windowed.topPad > 0 && <tr aria-hidden="true" style={{ height: windowed.topPad }} />}
            {visible.map((row) => (
              <tr key={row.row_number} style={{ height: ROW_HEIGHT }}>
                <td className="record border-b border-stock-rule px-3 whitespace-nowrap text-body-quiet">
                  #{count(row.row_number)}
                </td>
                <td
                  className="record max-w-64 truncate border-b border-stock-rule px-3 text-body"
                  title={identify(row)}
                >
                  {identify(row)}
                </td>
                <td
                  className={`record border-b border-stock-rule px-3 whitespace-nowrap ${outcomeTone(row.outcome)}`}
                >
                  {row.outcome}
                  {row.restored_at !== null && ' · restored'}
                  {row.repaired_at !== null && ' · repaired'}
                </td>
                <td className="border-b border-stock-rule px-3">
                  {row.reason_code !== null && <span className="keyword">{row.reason_code}</span>}
                  {row.reason_detail !== null && (
                    <span className="ml-2 text-body-quiet">{row.reason_detail}</span>
                  )}
                  {row.suggested_fix !== null && (
                    <span className="ml-2 text-body">{row.suggested_fix}</span>
                  )}
                  {row.existing_lead_id !== null && (
                    <span className="record ml-2 text-body-quiet">
                      collides with a lead already here
                    </span>
                  )}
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
        {count(rows.length)}
        {expected === null ? '' : ` of ${count(expected)}`} loaded
        {nextAfter === null ? ' · that is all of them' : ' · more load as you scroll'}
        {loadingMore && ' · loading…'}
      </p>
    </div>
  )
}
