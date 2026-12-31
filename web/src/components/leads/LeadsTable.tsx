import { getSession } from '../../lib/session'
import { LeadEditor, ListEditor } from './LeadEditor'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ArrowDown, ArrowUp, Upload } from 'lucide-react'
import { ApiFailure, count, countWithSource, del, get, messageOf, post } from './api'
import type { Lead, LeadList, LeadListsResponse, LeadPage, MembershipChange, RestoreResult } from './types'
import type { GridQuery, Segment, SortColumn } from './query'
import { DEFAULT_QUERY, describeQuery, loadSegments, saveSegments, toSearchParams } from './query'
import { STATUS_ORDER, TONE_CLASS, policyFor } from './verification'
import SegmentBar from './SegmentBar'
import VerificationLegend from './VerificationLegend'
import ExplainPanel from './ExplainPanel'
import EnrichmentPanel from './EnrichmentPanel'
import { ContactTools } from '../connectors/ContactTools'

/**
 * The leads grid.
 *
 * # Paginate *and* window — and why
 *
 * The server pages with an opaque **keyset** cursor (`leads.rs`: "`OFFSET`
 * appears nowhere in this file or below it"), so page N costs the same as page
 * 1 and a row inserted mid-scroll cannot shift a boundary and duplicate or skip
 * a row the way an offset would. Fetched pages accumulate into one array.
 *
 * The DOM is then **windowed**, not virtualised by a library: rows are a fixed
 * 36px, so the visible slice is `scrollTop / 36` — O(1) arithmetic, no
 * measurement pass, no layout shift, and no dependency added to `package.json`
 * (which this surface does not own). At 20,000 accumulated rows the browser
 * holds roughly 40 `<tr>` elements. A plain `.map` over the array would hold
 * 20,000, and the surface the spec describes — 60+ columns after enrichment,
 * hundreds of thousands of rows — dies there.
 *
 * Filtering, searching and sorting are all server-side for the same reason: a
 * client-side filter can only ever narrow the page it happens to have, which
 * looks correct on 25 rows and is wrong on 25,000.
 */

const PAGE_LIMIT = 200
const ROW_HEIGHT = 36
const OVERSCAN = 10
/** Start the next page this many rows before the operator reaches the end. */
const PREFETCH_MARGIN = 40

const COLUMNS = 9

/** The reference band: three answers, each one line until asked for. */
const ASIDES = [
  { id: 'verification', label: 'What each verification status does at send time' },
  { id: 'explain', label: 'Why is an address not here?' },
  { id: 'enrichment', label: 'Enrichment' },
] as const

type AsideId = (typeof ASIDES)[number]['id']

interface Props {
  onImport: () => void
}

interface Outcome {
  text: string
  tone: 'quiet' | 'revision'
  undo?: (() => void) | undefined
}

function fullName(lead: Lead): string {
  const parts = [lead.first_name, lead.last_name].filter(
    (part): part is string => part !== null && part.trim() !== '',
  )
  return parts.length === 0 ? '—' : parts.join(' ')
}

function day(iso: string | null): string {
  return iso ? iso.slice(0, 10) : 'None'
}

/** Run `worker` over `items` with a bounded number in flight. */
async function mapLimit<T, R>(items: T[], limit: number, worker: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array<R>(items.length)
  let next = 0
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    for (;;) {
      const index = next
      next += 1
      const item = items[index]
      if (item === undefined) return
      results[index] = await worker(item)
    }
  })
  await Promise.all(runners)
  return results
}

export default function LeadsTable({ onImport }: Props) {
  const [editor, setEditor] = useState<'lead' | 'list' | Lead | null>(null)
  const [query, setQuery] = useState<GridQuery>(DEFAULT_QUERY)
  const [search, setSearch] = useState('')
  const [segments, setSegments] = useState<Segment[]>([])
  const [activeSegment, setActiveSegment] = useState<string | null>(null)
  const [aside, setAside] = useState<AsideId | null>(null)

  const [rows, setRows] = useState<Lead[]>([])
  const [nextCursor, setNextCursor] = useState<string | null>(null)
  const [total, setTotal] = useState<number | null>(null)
  const [totalSource, setTotalSource] = useState<string | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [loadingMore, setLoadingMore] = useState(false)

  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const [cursorIndex, setCursorIndex] = useState(0)
  const [lists, setLists] = useState<LeadList[]>([])
  const [targetList, setTargetList] = useState('')
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<Outcome | null>(null)

  const [scrollTop, setScrollTop] = useState(0)
  const [viewport, setViewport] = useState(600)
  const [headerHeight, setHeaderHeight] = useState(0)

  const scrollRef = useRef<HTMLDivElement | null>(null)
  const headRef = useRef<HTMLTableSectionElement | null>(null)
  const searchRef = useRef<HTMLInputElement | null>(null)
  const anchorRef = useRef<number | null>(null)
  const requestRef = useRef(0)
  const cursorRef = useRef<string | null>(null)

  const [contactError, setContactError] = useState('')
  const [scope, setScope] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    void getSession()
      .then((session) => {
        if (!controller.signal.aborted && session?.active_workspace_id) {
          const key = session.active_workspace_id + '.' + session.user.id
          setScope(key)
          setSegments(loadSegments(key))
        }
      })
      .catch((e) => setContactError(messageOf(e, 'Reload the page to open saved views.')))
    const id = new URLSearchParams(location.search).get('lead')
    if (id && /^[a-f0-9-]{36}$/i.test(id)) {
      void get<Lead>('/leads/' + id, controller.signal)
        .then((row) => {
          if (!controller.signal.aborted) setEditor(row)
        })
        .catch((e) => {
          if (!controller.signal.aborted) setContactError(messageOf(e, 'Could not open this contact.'))
        })
    }
    return () => controller.abort()
  }, [])
  function closeEditor() {
    setEditor(null)
    const url = new URL(location.href)
    if (url.searchParams.has('lead')) {
      url.searchParams.delete('lead')
      history.replaceState(null, '', url)
    }
  }

  // The lists a bulk action can target. One request, reused by the filter.
  useEffect(() => {
    let live = true
    get<LeadListsResponse>('/lead_lists?limit=200')
      .then((response) => {
        if (live) setLists(response.data)
      })
      .catch(() => {
        // A missing list index costs the filter and the bulk target, not the
        // grid. Failing the whole screen over it would be worse than silence.
      })
    return () => {
      live = false
    }
  }, [])

  // Debounce the search box into the server-side query.
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQuery((prev) => (prev.q === search ? prev : { ...prev, q: search }))
    }, 250)
    return () => window.clearTimeout(timer)
  }, [search])

  const loadFirstPage = useCallback(async (which: GridQuery) => {
    const token = requestRef.current + 1
    requestRef.current = token
    setState('loading')
    setError('')
    try {
      const page = await get<LeadPage>(
        `/leads?${toSearchParams(which, { limit: PAGE_LIMIT, includeTotal: true })}`,
      )
      if (requestRef.current !== token) return
      setRows(page.data)
      cursorRef.current = page.next_cursor
      setNextCursor(page.next_cursor)
      setTotal(page.total)
      setTotalSource(page.total_source)
      setSelected(new Set())
      setCursorIndex(0)
      setState('ready')
      scrollRef.current?.scrollTo({ top: 0 })
    } catch (cause) {
      if (requestRef.current !== token) return
      setError(messageOf(cause, 'The leads did not load.'))
      setState('error')
    }
  }, [])

  useEffect(() => {
    void loadFirstPage(query)
  }, [query, loadFirstPage])

  const loadMore = useCallback(async () => {
    const cursor = cursorRef.current
    if (cursor === null || cursor === '') return
    const token = requestRef.current
    setLoadingMore(true)
    try {
      const page = await get<LeadPage>(
        `/leads?${toSearchParams(query, { cursor, limit: PAGE_LIMIT, includeTotal: false })}`,
      )
      if (requestRef.current !== token) return
      setRows((prev) => [...prev, ...page.data])
      cursorRef.current = page.next_cursor
      setNextCursor(page.next_cursor)
    } catch (cause) {
      // A failed continuation must not blank the rows already on screen.
      setError(messageOf(cause, 'The next page did not load.'))
    } finally {
      setLoadingMore(false)
    }
  }, [query])

  // Windowing measurements.
  useEffect(() => {
    const node = scrollRef.current
    if (node === null) return
    const measure = () => setViewport(node.clientHeight)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(node)
    return () => observer.disconnect()
  }, [])

  useEffect(() => {
    const node = headRef.current
    if (node === null) return
    setHeaderHeight(node.offsetHeight)
  }, [state])

  const firstVisible = Math.max(
    0,
    Math.floor(Math.max(0, scrollTop - headerHeight) / ROW_HEIGHT) - OVERSCAN,
  )
  const lastVisible = Math.min(
    rows.length,
    Math.ceil(Math.max(0, scrollTop - headerHeight + viewport) / ROW_HEIGHT) + OVERSCAN,
  )
  const visible = rows.slice(firstVisible, lastVisible)
  const topPad = firstVisible * ROW_HEIGHT
  const bottomPad = Math.max(0, (rows.length - lastVisible) * ROW_HEIGHT)

  const onScroll = useCallback(() => {
    const node = scrollRef.current
    if (node === null) return
    setScrollTop(node.scrollTop)
    const reached = Math.ceil((node.scrollTop + node.clientHeight) / ROW_HEIGHT)
    if (reached > rows.length - PREFETCH_MARGIN) void loadMore()
  }, [loadMore, rows.length])

  const ensureVisible = useCallback(
    (index: number) => {
      const node = scrollRef.current
      if (node === null) return
      const top = headerHeight + index * ROW_HEIGHT
      if (top < node.scrollTop + headerHeight) node.scrollTop = top - headerHeight
      else if (top + ROW_HEIGHT > node.scrollTop + node.clientHeight) {
        node.scrollTop = top + ROW_HEIGHT - node.clientHeight
      }
    },
    [headerHeight],
  )

  const toggle = useCallback((id: string) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  const selectRange = useCallback(
    (from: number, to: number) => {
      const [low, high] = from <= to ? [from, to] : [to, from]
      setSelected((prev) => {
        const next = new Set(prev)
        for (let index = low; index <= high; index += 1) {
          const lead = rows[index]
          if (lead !== undefined) next.add(lead.id)
        }
        return next
      })
    },
    [rows],
  )

  const move = useCallback(
    (delta: number) => {
      setCursorIndex((prev) => {
        if (rows.length === 0) return 0
        const next = Math.min(Math.max(prev + delta, 0), rows.length - 1)
        ensureVisible(next)
        return next
      })
    },
    [ensureVisible, rows.length],
  )

  const current = rows[cursorIndex]

  // The keyboard model, inert while typing. Same contract as the inbox.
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
        case 'x':
          if (current !== undefined) {
            event.preventDefault()
            anchorRef.current = cursorIndex
            toggle(current.id)
          }
          break
        case 'X':
          if (anchorRef.current !== null) {
            event.preventDefault()
            selectRange(anchorRef.current, cursorIndex)
          }
          break
        case '/':
          event.preventDefault()
          searchRef.current?.focus()
          break
        case 'Escape':
          setSelected(new Set())
          setOutcome(null)
          break
        default:
          break
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [current, cursorIndex, move, selectRange, toggle])

  const allLoadedSelected = rows.length > 0 && selected.size === rows.length
  const listName = useMemo(
    () => lists.find((entry) => entry.id === query.listId)?.name,
    [lists, query.listId],
  )
  const selectedIds = useMemo(() => [...selected], [selected])

  const sortBy = useCallback((column: SortColumn) => {
    setActiveSegment(null)
    setQuery((prev) =>
      prev.sort === column
        ? { ...prev, order: prev.order === 'asc' ? 'desc' : 'asc' }
        : { ...prev, sort: column, order: 'desc' },
    )
  }, [])

  const applySegment = useCallback((segment: Segment | null) => {
    setActiveSegment(segment === null ? null : segment.id)
    setQuery(segment === null ? DEFAULT_QUERY : segment.query)
    setSearch(segment === null ? '' : segment.query.q)
  }, [])

  const persist = useCallback(
    (next: Segment[]) => {
      setSegments(next)
      if (scope && !saveSegments(scope, next))
        setContactError('This browser could not save the view. Allow local storage and try again.')
    },
    [scope],
  )

  // ── Bulk actions ───────────────────────────────────────────────────────────
  //
  // Each one states its blast radius before it runs and reports what it did
  // afterwards in two numbers, never one. `changed: 40` alone leaves an
  // operator who selected 45 with no idea what happened to the other five.

  const addToList = useCallback(async () => {
    const list = lists.find((entry) => entry.id === targetList)
    if (list === undefined || selectedIds.length === 0) return
    setBusy(true)
    try {
      const result = await post<MembershipChange>(`/lead_lists/${list.id}/members`, {
        lead_ids: selectedIds,
      })
      setOutcome({
        tone: 'quiet',
        text: `${count(result.changed)} added to ${list.name}. ${count(result.unchanged)} were already on it.`,
      })
    } catch (cause) {
      setOutcome({ tone: 'revision', text: messageOf(cause, 'The leads were not added.') })
    } finally {
      setBusy(false)
    }
  }, [lists, selectedIds, targetList])

  const removeFromList = useCallback(async () => {
    const list = lists.find((entry) => entry.id === query.listId)
    if (list === undefined || selectedIds.length === 0) return
    setBusy(true)
    try {
      const result = await del<MembershipChange>(`/lead_lists/${list.id}/members`, {
        lead_ids: selectedIds,
      })
      setOutcome({
        tone: 'quiet',
        text: `${count(result.changed)} removed from ${list.name}. ${count(result.unchanged)} were not on it. The leads themselves are untouched.`,
      })
      void loadFirstPage(query)
    } catch (cause) {
      setOutcome({ tone: 'revision', text: messageOf(cause, 'The leads were not removed.') })
    } finally {
      setBusy(false)
    }
  }, [lists, loadFirstPage, query, selectedIds])

  const recycle = useCallback(async () => {
    if (selectedIds.length === 0) return
    setBusy(true)
    // There is no bulk recycle endpoint: `DELETE /leads/{id}` recycles one lead
    // and returns 404 for one it cannot. Six in flight keeps the browser
    // responsive without hammering a self-hosted instance.
    const results = await mapLimit(selectedIds, 6, async (id) => {
      try {
        await del<void>(`/leads/${id}`)
        return { id, reason: null as string | null }
      } catch (cause) {
        const reason = cause instanceof ApiFailure ? cause.message : 'refused'
        return { id, reason }
      }
    })
    const recycled = results.filter((entry) => entry.reason === null).map((entry) => entry.id)
    const refused = results.filter((entry) => entry.reason !== null)
    setBusy(false)
    setSelected(new Set())
    setOutcome({
      tone: refused.length > 0 ? 'revision' : 'quiet',
      text:
        refused.length > 0
          ? `${count(recycled.length)} recycled. ${count(refused.length)} refused: ${refused[0]?.reason ?? 'no reason given'}`
          : `${count(recycled.length)} moved to the recycle bin, recoverable for the recycle window.`,
      undo:
        recycled.length === 0
          ? undefined
          : () => {
              void (async () => {
                try {
                  const result = await post<RestoreResult>('/leads/restore', {
                    lead_ids: recycled,
                  })
                  setOutcome({
                    tone: result.refused.length > 0 ? 'revision' : 'quiet',
                    text: `${count(result.restored.length)} restored. ${count(result.refused.length)} could not be: ${
                      result.refused[0]?.reason ?? 'no reason given'
                    }`,
                  })
                  void loadFirstPage(query)
                } catch (cause) {
                  setOutcome({
                    tone: 'revision',
                    text: messageOf(cause, 'The restore did not run.'),
                  })
                }
              })()
            },
    })
    void loadFirstPage(query)
  }, [loadFirstPage, query, selectedIds])

  const sortMark = (column: SortColumn) =>
    query.sort !== column ? null : query.order === 'asc' ? (
      <ArrowUp aria-hidden="true" className="inline h-3 w-3" />
    ) : (
      <ArrowDown aria-hidden="true" className="inline h-3 w-3" />
    )

  const headerButton = (column: SortColumn, label: string) => (
    <button
      type="button"
      onClick={() => sortBy(column)}
      className="record inline-flex items-center gap-1 text-body-quiet transition-colors duration-150 hover:text-body"
    >
      {label}
      {sortMark(column)}
    </button>
  )

  return (
    <div className="leads-view flex min-h-0 flex-1 flex-col">
      {contactError && (
        <p role="alert" className="work-error">
          {contactError}
        </p>
      )}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-stock-rule px-6 py-3">
        <input
          ref={searchRef}
          value={search}
          onChange={(event) => {
            setActiveSegment(null)
            setSearch(event.target.value)
          }}
          placeholder="Search email, name or company"
          aria-label="Search leads"
          className="record min-w-56 flex-1 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
        />

        <label className="record flex items-center gap-2 text-body-quiet">
          List
          <select
            value={query.listId}
            onChange={(event) => {
              setActiveSegment(null)
              setQuery((prev) => ({ ...prev, listId: event.target.value }))
            }}
            className="record border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">Any</option>
            {lists.map((entry) => (
              <option key={entry.id} value={entry.id}>
                {entry.name}
              </option>
            ))}
          </select>
        </label>

        <label className="record flex items-center gap-2 text-body-quiet">
          Suppressed
          <select
            value={query.suppressed}
            onChange={(event) => {
              setActiveSegment(null)
              const value = event.target.value
              setQuery((prev) => ({
                ...prev,
                suppressed: value === 'true' || value === 'false' ? value : '',
              }))
            }}
            className="record border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">Any</option>
            <option value="false">Not suppressed</option>
            <option value="true">Suppressed only</option>
          </select>
        </label>

        {editor === 'list' ? (
          <ListEditor
            onClose={closeEditor}
            onCreate={(list) => {
              setLists((prev) => [list, ...prev])
              setActiveSegment(null)
              setSearch('')
              setQuery({ ...DEFAULT_QUERY, listId: list.id })
            }}
          />
        ) : (
          editor && (
            <LeadEditor
              lead={editor === 'lead' ? undefined : editor}
              lists={lists}
              listId={query.listId}
              onSave={() => void loadFirstPage(query)}
              onClose={closeEditor}
            />
          )
        )}
        <button className="work-button primary" type="button" onClick={() => setEditor('lead')}>
          New lead
        </button>
        <button className="work-button" type="button" onClick={() => setEditor('list')}>
          New list
        </button>
        <button
          type="button"
          onClick={onImport}
          className="record ml-auto inline-flex items-center gap-2 bg-ink px-4 py-1.5 text-reverse transition-colors duration-150 hover:bg-ink-raised"
        >
          <Upload aria-hidden="true" className="h-3.5 w-3.5" />
          Import a file
        </button>
      </div>

      {/* Verification filter. Checkboxes rather than a multi-select, because
          the set is six long and an operator picks two of them constantly. */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-stock-rule px-6 py-2">
        <span className="record text-body-quiet">Verification</span>
        {STATUS_ORDER.map((id) => {
          const policy = policyFor(id, null)
          const checked = query.statuses.includes(id)
          return (
            <label key={id} className="record flex items-center gap-1.5 text-body-quiet">
              <input
                type="checkbox"
                checked={checked}
                onChange={() => {
                  setActiveSegment(null)
                  setQuery((prev) => ({
                    ...prev,
                    statuses: checked
                      ? prev.statuses.filter((entry) => entry !== id)
                      : [...prev.statuses, id],
                  }))
                }}
                className="accent-[var(--color-conformance)]"
              />
              <span className={TONE_CLASS[policy.tone]}>{policy.label}</span>
            </label>
          )
        })}
        {query.statuses.length > 0 && (
          <button
            type="button"
            onClick={() => setQuery((prev) => ({ ...prev, statuses: [] }))}
            className="record text-body-quiet hover:text-body"
          >
            Clear
          </button>
        )}
      </div>

      <SegmentBar
        segments={segments}
        query={query}
        activeId={activeSegment}
        onApply={applySegment}
        onSave={(name) => {
          const segment: Segment = {
            id: `${Date.now().toString(36)}-${name.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`,
            name,
            query,
          }
          persist([...segments, segment])
          setActiveSegment(segment.id)
        }}
        onDelete={(id) => {
          persist(segments.filter((entry) => entry.id !== id))
          setActiveSegment(null)
        }}
      />

      {/* Reference band. Three answers an operator needs at the grid and
          nowhere else, each one line until asked for. */}
      <div className="border-b border-stock-rule px-6 py-2">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          {ASIDES.map((entry) => (
            <button
              key={entry.id}
              type="button"
              onClick={() => setAside((prev) => (prev === entry.id ? null : entry.id))}
              aria-expanded={aside === entry.id}
              className={`record transition-colors duration-150 ${
                aside === entry.id
                  ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                  : 'text-body-quiet hover:text-body'
              }`}
            >
              {entry.label}
            </button>
          ))}
        </div>
        {aside === 'verification' && <VerificationLegend />}
        {aside === 'explain' && <ExplainPanel />}
        {aside === 'enrichment' && (
          <EnrichmentPanel
            selectedEmails={rows
              .filter((row) => selected.has(row.id) && row.email)
              .map((row) => row.email ?? '')}
          />
        )}
      </div>

      {/* Bulk bar. Costs no vertical space until something is selected. */}
      {selected.size > 0 && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-stock-rule bg-stock-sunk px-6 py-2">
          <span className="record text-body">{count(selected.size)} selected</span>
          <ContactTools ids={selectedIds} disabled={busy} onSaved={() => void loadFirstPage(query)} />

          <span className="record flex items-center gap-2 text-body-quiet">
            <select
              value={targetList}
              onChange={(event) => setTargetList(event.target.value)}
              aria-label="List to add the selection to"
              className="record border border-stock-rule bg-stock px-2 py-1 text-body"
            >
              <option value="">Choose a list…</option>
              {lists.map((entry) => (
                <option key={entry.id} value={entry.id}>
                  {entry.name}
                </option>
              ))}
            </select>
            <button
              type="button"
              disabled={busy || targetList === ''}
              onClick={() => void addToList()}
              className="record text-body-quiet transition-colors duration-150 hover:text-body disabled:opacity-40"
            >
              Add {count(selected.size)}
            </button>
          </span>

          {query.listId !== '' && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void removeFromList()}
              className="record text-body-quiet transition-colors duration-150 hover:text-body disabled:opacity-40"
            >
              Remove {count(selected.size)} from {listName ?? 'this list'}
            </button>
          )}

          <button
            type="button"
            disabled={busy}
            onClick={() => void recycle()}
            className="record text-body-quiet transition-colors duration-150 hover:text-revision disabled:opacity-40"
          >
            Recycle {count(selected.size)}
          </button>

          <button
            type="button"
            onClick={() => setSelected(new Set())}
            className="record ml-auto text-body-quiet hover:text-body"
          >
            Clear <kbd className="text-[0.625rem]">Esc</kbd>
          </button>
        </div>
      )}

      {outcome !== null && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-stock-rule px-6 py-2">
          <span className={`record ${outcome.tone === 'revision' ? 'text-revision' : 'text-body'}`}>
            {outcome.text}
          </span>
          {outcome.undo !== undefined && (
            <button
              type="button"
              onClick={outcome.undo}
              className="record text-conformance transition-colors duration-150 hover:text-body"
            >
              Undo
            </button>
          )}
          <button
            type="button"
            onClick={() => setOutcome(null)}
            className="record ml-auto text-body-quiet hover:text-body"
          >
            Dismiss
          </button>
        </div>
      )}

      {state === 'loading' && <p className="record px-6 py-10 text-body-quiet">Loading leads…</p>}

      {state === 'error' && (
        <div className="px-6 py-10">
          <p className="record text-revision">The leads did not load.</p>
          <p className="measure record mt-2 text-body-quiet">{error}</p>
          <button
            type="button"
            onClick={() => void loadFirstPage(query)}
            className="record mt-4 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
          >
            Try again
          </button>
        </div>
      )}

      {state === 'ready' && rows.length === 0 && (
        <div className="px-6 py-10">
          <p className="font-display text-xl font-semibold">
            {describeQuery(query, listName) === 'all leads'
              ? 'No leads yet'
              : 'Nothing matches this filter'}
          </p>
          <p className="measure record mt-2 text-body-quiet">
            {describeQuery(query, listName) === 'all leads'
              ? 'Add one lead or import a CSV file. Review skipped rows before you finish the import.'
              : `No lead in this workspace is ${describeQuery(query, listName)}. Widen the filter, or import a file.`}
          </p>
          <button
            type="button"
            onClick={onImport}
            className="record mt-4 inline-flex items-center gap-2 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
          >
            <Upload aria-hidden="true" className="h-3.5 w-3.5" />
            Import a file
          </button>
        </div>
      )}

      {state === 'ready' && rows.length > 0 && (
        <div
          ref={scrollRef}
          onScroll={onScroll}
          className="min-h-0 flex-1 overflow-auto"
          style={{ maxHeight: 'calc(100vh - 20rem)' }}
        >
          <table className="w-full min-w-[68rem] border-collapse text-left">
            <thead ref={headRef} className="sticky top-0 z-20 bg-stock">
              <tr className="border-b border-stock-rule">
                <th scope="col" className="sticky left-0 z-10 w-10 bg-stock px-6 py-1.5">
                  <input
                    type="checkbox"
                    checked={allLoadedSelected}
                    onChange={() =>
                      setSelected(allLoadedSelected ? new Set() : new Set(rows.map((lead) => lead.id)))
                    }
                    aria-label="Select every loaded row"
                    className="accent-[var(--color-conformance)]"
                  />
                </th>
                <th scope="col" className="record py-1.5 pr-4 font-normal text-body-quiet">
                  Name
                </th>
                <th scope="col" className="py-1.5 pr-4 font-normal">
                  {headerButton('email', 'Email')}
                </th>
                <th scope="col" className="record py-1.5 pr-4 font-normal text-body-quiet">
                  Verification
                </th>
                <th scope="col" className="py-1.5 pr-4 font-normal">
                  {headerButton('company_name', 'Company')}
                </th>
                <th scope="col" className="record py-1.5 pr-3 text-right font-normal text-body-quiet">
                  Sent
                </th>
                <th scope="col" className="record py-1.5 pr-3 text-right font-normal text-body-quiet">
                  Replied
                </th>
                <th scope="col" className="record py-1.5 pr-4 text-right font-normal text-body-quiet">
                  Bounced
                </th>
                <th scope="col" className="py-1.5 pr-6 font-normal">
                  {headerButton('last_contacted_at', 'Last contacted')}
                </th>
              </tr>
            </thead>
            <tbody>
              {topPad > 0 && (
                <tr aria-hidden="true" style={{ height: topPad }}>
                  <td colSpan={COLUMNS} />
                </tr>
              )}

              {visible.map((lead, offset) => {
                const index = firstVisible + offset
                const isCursor = index === cursorIndex
                const isSelected = selected.has(lead.id)
                const policy = policyFor(lead.email_status, lead.email_status_sub)
                const rowBg = isCursor ? 'bg-stock-sunk' : 'bg-stock'
                return (
                  <tr
                    key={lead.id}
                    style={{ height: ROW_HEIGHT }}
                    onClick={() => setCursorIndex(index)}
                    className={`border-b border-stock-rule ${rowBg} ${
                      isSelected ? 'shadow-[inset_2px_0_0_var(--color-conformance)]' : ''
                    }`}
                  >
                    <td className={`sticky left-0 z-10 px-6 ${rowBg}`}>
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={(event) => {
                          const native = event.nativeEvent as unknown as { shiftKey?: boolean }
                          if (native.shiftKey === true && anchorRef.current !== null) {
                            selectRange(anchorRef.current, index)
                          } else {
                            anchorRef.current = index
                            toggle(lead.id)
                          }
                        }}
                        aria-label={`Select ${lead.email ?? fullName(lead)}`}
                        className="accent-[var(--color-conformance)]"
                      />
                    </td>
                    <td className="max-w-56 truncate pr-4 text-body">{fullName(lead)}</td>
                    <td className="record max-w-72 truncate pr-4 text-body">
                      <button
                        type="button"
                        className="cursor-pointer text-accent hover:underline"
                        onClick={(event) => {
                          event.stopPropagation()
                          setEditor(lead)
                        }}
                      >
                        {lead.email || 'Edit contact'}
                      </button>
                      {lead.suppressed && <span className="keyword ml-2 text-revision">Suppressed</span>}
                    </td>
                    <td className="pr-4 whitespace-nowrap">
                      <span className={`keyword ${TONE_CLASS[policy.tone]}`} title={policy.atSendTime}>
                        {policy.label}
                      </span>
                    </td>
                    <td className="max-w-56 truncate pr-4 text-body-quiet">{lead.company_name ?? '—'}</td>
                    <td className="record pr-3 text-right text-body-quiet">
                      {count(lead.engagement.sent)}
                    </td>
                    <td className="record pr-3 text-right text-body">{count(lead.engagement.replied)}</td>
                    <td
                      className={`record pr-4 text-right ${
                        lead.engagement.bounced > 0 ? 'text-revision' : 'text-body-quiet'
                      }`}
                    >
                      {count(lead.engagement.bounced)}
                    </td>
                    <td className="record pr-6 whitespace-nowrap text-body-quiet">
                      {day(lead.engagement.last_contacted_at)}
                    </td>
                  </tr>
                )
              })}

              {bottomPad > 0 && (
                <tr aria-hidden="true" style={{ height: bottomPad }}>
                  <td colSpan={COLUMNS} />
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Footer: what is loaded, what matches, and how the count was reached. */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 border-t border-stock-rule px-6 py-2">
        <span className="record text-body-quiet">
          {count(rows.length)} loaded
          {total !== null && ` of ${countWithSource(total, totalSource)} matching`}
          {totalSource === 'planner_estimate' && <span className="text-conformance"> · estimated</span>}
        </span>
        {nextCursor !== null && nextCursor !== '' && (
          <button
            type="button"
            disabled={loadingMore}
            onClick={() => void loadMore()}
            className="record text-conformance transition-colors duration-150 hover:text-body disabled:opacity-40"
          >
            {loadingMore ? 'Loading…' : 'Load the next page'}
          </button>
        )}
        <span className="record ml-auto text-body-quiet">
          <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>x</kbd> select · <kbd>X</kbd> extend · <kbd>/</kbd> search
          · <kbd>Esc</kbd> clear
        </span>
      </div>
    </div>
  )
}
