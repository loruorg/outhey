import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { CornerDownRight } from 'lucide-react'
import { count, get, messageOf } from './api'
import type { LeadList, LeadListsResponse } from './types'
import { IMPORT_STATES, importStateTone, stamp } from './quality'
import type { DropReason, DropReasonList, ImportRecord, ListPage } from './quality'
import {
  Announce,
  Empty,
  Failed,
  Loading,
  QualityMotion,
  QualityNav,
  Section,
} from './QualityUi'
import { useMeasuredHeight, useWindowed } from './windowing'
import ImportDetail from './ImportDetail'
import ImportTemplates from './ImportTemplates'
import ExplainPanel from './ExplainPanel'

/**
 * Imports.
 *
 * This screen exists to answer one question for any lead, forever: **why is it
 * not here?** Every other feature on it serves that — the batch history, the
 * per-row ledger, the named drop reasons, the rejects file, the re-import.
 *
 * The competitor's version of this flow imports 25 leads, writes them, and then
 * reports 20. The five that vanished are the difference between two numbers,
 * with no names attached and no way back. Here every one of the five is a row
 * with a reason code from a closed catalogue, a sentence explaining it, whether
 * it can be recovered, and a control that recovers it.
 *
 * The history keysets on `(created_at desc, id desc)` and the ledger keysets on
 * `row_number`, so the cost of paging does not grow with how many years of
 * imports a workspace holds. Both are windowed on the client for the same
 * reason.
 */

const PAGE = 50
const ROW_HEIGHT = 34

const SOURCE_KINDS = [
  'file',
  'url',
  'google_sheets',
  'hubspot',
  'pipedrive',
  'sql',
  'api',
  'webhook',
  'discovery',
] as const

export default function Imports() {
  const [states, setStates] = useState<ReadonlySet<string>>(new Set())
  const [sourceKind, setSourceKind] = useState('')
  const [since, setSince] = useState('')

  const [rows, setRows] = useState<ImportRecord[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [totalEstimate, setTotalEstimate] = useState<number | null>(null)
  const [listState, setListState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [loadingMore, setLoadingMore] = useState(false)

  const [openId, setOpenId] = useState<string | null>(null)
  const [cursorIndex, setCursorIndex] = useState(0)
  const [dropReasons, setDropReasons] = useState<DropReason[]>([])
  const [lists, setLists] = useState<LeadList[]>([])
  const [notice, setNotice] = useState('')
  const [catalogueOpen, setCatalogueOpen] = useState(false)

  const cursorRef = useRef<string | null>(null)
  const requestRef = useRef(0)

  const query = useMemo(() => {
    const params = new URLSearchParams({ limit: String(PAGE) })
    for (const state of states) params.append('state', state)
    if (sourceKind !== '') params.append('source_kind', sourceKind)
    if (since !== '') params.set('created_after', `${since}T00:00:00Z`)
    return params.toString()
  }, [since, sourceKind, states])

  const load = useCallback(async () => {
    const ticket = requestRef.current + 1
    requestRef.current = ticket
    setListState('loading')
    setError('')
    try {
      const page = await get<ListPage<ImportRecord>>(`/imports?${query}`)
      if (requestRef.current !== ticket) return
      setRows(page.data)
      cursorRef.current = page.next_cursor
      setCursor(page.next_cursor)
      setTotalEstimate(page.total_estimate)
      setCursorIndex(0)
      setListState('ready')
    } catch (cause) {
      if (requestRef.current !== ticket) return
      setError(messageOf(cause, 'The import history could not be read.'))
      setListState('error')
    }
  }, [query])

  const loadMore = useCallback(async () => {
    const next = cursorRef.current
    if (next === null || loadingMore) return
    setLoadingMore(true)
    try {
      const page = await get<ListPage<ImportRecord>>(
        `/imports?${query}&cursor=${encodeURIComponent(next)}`,
      )
      setRows((prev) => [...prev, ...page.data])
      cursorRef.current = page.next_cursor
      setCursor(page.next_cursor)
    } catch (cause) {
      setError(messageOf(cause, 'The next page of imports did not load.'))
    } finally {
      setLoadingMore(false)
    }
  }, [loadingMore, query])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    get<DropReasonList>('/imports/drop_reasons')
      .then((response) =>
        setDropReasons([...response.data].sort((a, b) => a.display_order - b.display_order)),
      )
      .catch(() => {
        // Without the catalogue a bucket still renders its code and its count;
        // it loses the sentence. Failing the screen over that would be worse.
      })
    get<LeadListsResponse>('/lead_lists?limit=200')
      .then((response) => setLists(response.data))
      .catch(() => {
        // Costs the recovery form its destination picker, nothing else.
      })
  }, [])

  const [headRef, headerHeight] = useMeasuredHeight<HTMLTableSectionElement>()
  const windowed = useWindowed({
    rowCount: rows.length,
    rowHeight: ROW_HEIGHT,
    offset: headerHeight,
    onNearEnd: cursor === null ? undefined : () => void loadMore(),
  })

  const current = rows[cursorIndex]

  // A filter change is a different list; leaving the viewport half way down it
  // shows the operator rows they did not ask to be looking at.
  const resetScroll = windowed.reset
  useEffect(() => {
    resetScroll()
  }, [query, resetScroll])

  /** Move the keyboard cursor, and keep it on screen. */
  const move = useCallback(
    (delta: number) => {
      if (rows.length === 0) return
      // Computed outside the state updater on purpose: an updater must stay
      // pure, and React calls it twice in development to prove that it is.
      const next = Math.min(Math.max(cursorIndex + delta, 0), rows.length - 1)
      setCursorIndex(next)
      windowed.scrollToRow(next)
    },
    [cursorIndex, rows.length, windowed],
  )

  // The same keyboard contract as the inbox and the grid: j/k walk, Enter
  // opens, Esc closes, and every one of them is inert while typing.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target !== null &&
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
        case 'Enter':
        case 'o':
          if (current !== undefined) {
            event.preventDefault()
            setOpenId(current.id)
          }
          break
        case 'Escape':
          setOpenId(null)
          break
        default:
          break
      }
    }
    globalThis.addEventListener('keydown', onKey)
    return () => globalThis.removeEventListener('keydown', onKey)
  }, [current, move])

  const toggleState = useCallback((value: string) => {
    setStates((prev) => {
      const next = new Set(prev)
      if (next.has(value)) next.delete(value)
      else next.add(value)
      return next
    })
  }, [])

  const visible = rows.slice(windowed.first, windowed.last)

  return (
    <div className="min-h-0 flex-1 overflow-y-auto">
      <QualityMotion />
      <QualityNav current="imports" />
      <Announce message={notice} />

      {/* ── 1 · Every import ─────────────────────────────────────────────── */}
      <Section
        index={1}
        title="Every import"
        action={
          <span className="record text-body-quiet">
            {listState === 'ready' &&
              `${count(rows.length)} loaded${
                totalEstimate === null ? '' : ` · ≈ ${count(totalEstimate)} in this workspace`
              }`}
          </span>
        }
      >
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <span className="record text-body-quiet">State</span>
          {IMPORT_STATES.map((value) => (
            <label key={value} className="record flex items-center gap-1.5 text-body-quiet">
              <input
                type="checkbox"
                checked={states.has(value)}
                onChange={() => toggleState(value)}
                className="accent-[var(--color-conformance)]"
              />
              <span className={states.has(value) ? importStateTone(value) : ''}>{value}</span>
            </label>
          ))}
        </div>

        <div className="mt-3 flex flex-wrap items-end gap-4">
          <label className="record grid gap-1 text-body-quiet">
            Source
            <select
              value={sourceKind}
              onChange={(event) => setSourceKind(event.target.value)}
              className="record border border-stock-rule bg-stock px-2 py-1 text-body"
            >
              <option value="">Any</option>
              {SOURCE_KINDS.map((kind) => (
                <option key={kind} value={kind}>
                  {kind.replace(/_/g, ' ')}
                </option>
              ))}
            </select>
          </label>

          <label className="record grid gap-1 text-body-quiet">
            Started on or after
            <input
              type="date"
              value={since}
              onChange={(event) => setSince(event.target.value)}
              className="record border border-stock-rule bg-stock px-2 py-1 text-body"
            />
          </label>

          {(states.size > 0 || sourceKind !== '' || since !== '') && (
            <button
              type="button"
              onClick={() => {
                setStates(new Set())
                setSourceKind('')
                setSince('')
              }}
              className="record text-body-quiet transition-colors duration-150 hover:text-body"
            >
              Clear filters
            </button>
          )}
        </div>

        <div className="mt-4">
          {listState === 'loading' && <Loading what="the import history" />}
          {listState === 'error' && (
            <Failed
              what="The import history could not be read."
              detail={error}
              onRetry={() => void load()}
            />
          )}

          {listState === 'ready' && rows.length === 0 && (
            <Empty headline="No import matches this filter">
              <p>
                {states.size > 0 || sourceKind !== '' || since !== ''
                  ? 'Clear the filters above to see the whole history.'
                  : 'Nothing has been imported into this workspace yet. Start one from the Grid — the file is staged and its balance sheet is shown before a single lead is written.'}
              </p>
            </Empty>
          )}

          {listState === 'ready' && rows.length > 0 && (
            <>
              <div
                ref={windowed.scrollRef}
                onScroll={windowed.onScroll}
                className="max-h-[26rem] overflow-y-auto border border-stock-rule"
              >
                <table className="w-full border-collapse text-left">
                  <thead ref={headRef} className="sticky top-0 bg-stock">
                    <tr className="record text-body-quiet">
                      <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                        #
                      </th>
                      <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                        Started
                      </th>
                      <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                        File
                      </th>
                      <th scope="col" className="border-b border-stock-rule px-3 py-1.5 font-normal">
                        State
                      </th>
                      <th scope="col" className="border-b border-stock-rule px-3 py-1.5 text-right font-normal">
                        In file
                      </th>
                      <th scope="col" className="border-b border-stock-rule px-3 py-1.5 text-right font-normal">
                        Created
                      </th>
                      <th scope="col" className="border-b border-stock-rule px-3 py-1.5 text-right font-normal">
                        Updated
                      </th>
                      <th scope="col" className="border-b border-stock-rule px-3 py-1.5 text-right font-normal">
                        Dropped
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {windowed.topPad > 0 && (
                      <tr aria-hidden="true" style={{ height: windowed.topPad }} />
                    )}
                    {visible.map((record, offset) => {
                      const index = windowed.first + offset
                      const isCursor = index === cursorIndex
                      const isOpen = record.id === openId
                      const dropped = record.counts.rows_dropped + record.counts.rows_unparseable
                      const unbalanced =
                        !record.counts.parse_balances || !record.counts.apply_balances
                      return (
                        <tr
                          key={record.id}
                          aria-current={isOpen ? 'true' : undefined}
                          style={{ height: ROW_HEIGHT }}
                          className={isCursor || isOpen ? 'bg-stock-sunk' : ''}
                        >
                          <td className="record border-b border-stock-rule px-3 whitespace-nowrap">
                            <button
                              type="button"
                              onClick={() => {
                                setCursorIndex(index)
                                setOpenId(isOpen ? null : record.id)
                              }}
                              aria-expanded={isOpen}
                              className="text-body transition-colors duration-150 hover:text-conformance"
                            >
                              {count(record.sequence_number)}
                            </button>
                            {record.parent_import_batch_id !== null && (
                              <CornerDownRight
                                aria-label="A recovery re-import of an earlier batch"
                                className="ml-1 inline h-3 w-3 text-conformance"
                              />
                            )}
                          </td>
                          <td className="record border-b border-stock-rule px-3 whitespace-nowrap text-body-quiet">
                            {stamp(record.created_at)}
                          </td>
                          <td
                            className="record max-w-56 truncate border-b border-stock-rule px-3 text-body"
                            title={record.file_name ?? record.source_kind}
                          >
                            {record.file_name ?? record.source_kind}
                          </td>
                          <td
                            className={`record border-b border-stock-rule px-3 whitespace-nowrap ${importStateTone(record.state)}`}
                          >
                            {record.state}
                            {unbalanced && (
                              <span className="ml-1 text-revision">· does not balance</span>
                            )}
                          </td>
                          <td className="record border-b border-stock-rule px-3 text-right tabular-nums text-body-quiet">
                            {record.counts.counts_are_estimate ? '≈' : ''}
                            {count(record.counts.rows_in_file)}
                          </td>
                          <td className="record border-b border-stock-rule px-3 text-right tabular-nums text-body">
                            {count(record.counts.rows_created)}
                          </td>
                          <td className="record border-b border-stock-rule px-3 text-right tabular-nums text-body-quiet">
                            {count(record.counts.rows_updated)}
                          </td>
                          <td
                            className={`record border-b border-stock-rule px-3 text-right tabular-nums ${
                              dropped > 0 ? 'text-revision' : 'text-body-quiet'
                            }`}
                          >
                            {count(dropped)}
                          </td>
                        </tr>
                      )
                    })}
                    {windowed.bottomPad > 0 && (
                      <tr aria-hidden="true" style={{ height: windowed.bottomPad }} />
                    )}
                  </tbody>
                </table>
              </div>

              <p className="record mt-2 text-body-quiet">
                <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>Enter</kbd> open · <kbd>Esc</kbd> close
                {cursor === null ? ' · the whole history is loaded' : ' · older imports load as you scroll'}
                {loadingMore && ' · loading…'}
              </p>
            </>
          )}
        </div>

        {openId !== null && (
          <div className="mt-5">
            <ImportDetail
              key={openId}
              batchId={openId}
              dropReasons={dropReasons}
              lists={lists}
              onOpenBatch={(id) => setOpenId(id)}
              onClose={() => setOpenId(null)}
            />
          </div>
        )}
      </Section>

      {/* ── 2 · Why is an address not here? ──────────────────────────────── */}
      <Section index={2} title="Why is an address not here?">
        <ExplainPanel />
      </Section>

      {/* ── 3 · Saved column mappings ────────────────────────────────────── */}
      <Section index={3} title="Saved column mappings">
        <ImportTemplates onChanged={() => setNotice('Saved mappings updated.')} />
      </Section>

      {/* ── 4 · The reason catalogue ─────────────────────────────────────── */}
      <Section
        index={4}
        title="Every reason a row can be dropped"
        action={
          <button
            type="button"
            onClick={() => setCatalogueOpen((open) => !open)}
            aria-expanded={catalogueOpen}
            className="record text-body-quiet transition-colors duration-150 hover:text-body"
          >
            {catalogueOpen ? 'Hide' : 'Show'} the catalogue
          </button>
        }
      >
        <p className="measure text-body-quiet">
          A closed, seeded catalogue: an import cannot invent a reason, because every dropped row's
          reason code is a foreign key into this table. That is what makes "every drop has a name" a
          property of the schema rather than a promise in a changelog.
        </p>

        {catalogueOpen &&
          (dropReasons.length === 0 ? (
            <p className="record mt-4 text-body-quiet">
              The catalogue did not load. Every bucket still shows its code and its count.
            </p>
          ) : (
            <div className="tp-q-settle mt-4 overflow-x-auto">
              <table className="w-full min-w-[48rem] border-collapse text-left">
                <thead>
                  <tr className="record text-body-quiet">
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      Code
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      Stage
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                      What it means
                    </th>
                    <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                      Recoverable
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {dropReasons.map((reason) => (
                    <tr key={reason.code} className="align-top">
                      <td className="border-b border-stock-rule py-2 pr-4 whitespace-nowrap">
                        <span className="keyword">{reason.code}</span>
                      </td>
                      <td className="record border-b border-stock-rule py-2 pr-4 text-body-quiet">
                        {reason.phase}
                      </td>
                      <td className="border-b border-stock-rule py-2 pr-4 text-body-quiet">
                        <span className="text-body">{reason.label}</span> — {reason.explanation}
                        {reason.is_policy_choice && (
                          <span className="text-body"> A policy you chose.</span>
                        )}
                      </td>
                      <td className="record border-b border-stock-rule py-2 whitespace-nowrap">
                        {reason.is_recoverable ? (
                          <span className="text-verified">Yes — re-import the bucket</span>
                        ) : (
                          <span className="text-body-quiet">No — rejects file only</span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
      </Section>
    </div>
  )
}
