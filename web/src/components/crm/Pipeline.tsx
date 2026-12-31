import { DealEditor, PipelineEditor } from './PipelineEditors'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import DealDetail from './DealDetail'
import { ActionResult, Th, TableScroll, useGoToGuard } from '../infra/opsUi'
import { Empty, Failed, Loading, count, relative } from '../infra/ui'
import {
  dealValue,
  errorText,
  fetchBoard,
  fetchCampaignNames,
  fetchDeals,
  fetchMemberNames,
  fetchPipelines,
  isAbort,
  money,
  moveDealsBulk,
  shortId,
  statusInk,
  type Board,
  type Deal,
  type Pipeline as PipelineRecord,
} from './api'

/**
 * The pipeline.
 *
 * **A pipeline for outbound conversations, not a CRM.** There are no companies,
 * no products, no quotes and no forecast, because the backend computes none of
 * them: a stage probability is the operator's own estimate, and multiplying it
 * by their estimate of a deal's value would produce a figure that looks measured
 * and is not. What this screen does is take the one thing the inbox produces — a
 * reply from a named person, attributable to a campaign, a step and a variant —
 * and show where it sits, why it sits there, and the thread it came from.
 *
 * Two views, and the list is not a lesser one. A board is pleasant at forty
 * cards and unusable at four hundred, and PRODUCT.md's rule is to design for the
 * hundredth row, so the list pages through every deal with the filters that make
 * a large pipeline workable while the board stays a picture of the open work.
 *
 * The board's counts and totals come from `GET /crm/pipelines/{id}/board`, which
 * counts **open** deals only. Cards are therefore requested with `status=open`
 * too — a column whose header disagreed with the cards under it is a board
 * nobody would trust twice.
 */

/** How many cards a column draws before deferring to the list. */
const CARD_CAP = 25

const STATUS_FILTERS = [
  { id: 'open', label: 'Open' },
  { id: 'won', label: 'Won' },
  { id: 'lost', label: 'Lost' },
  { id: '', label: 'Every status' },
] as const

function isTyping(target: EventTarget | null): boolean {
  const el = target as HTMLElement | null
  if (!el) return false
  return el.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName)
}

export default function Pipeline() {
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [editor, setEditor] = useState<'deal' | 'pipeline' | null>(null)
  const [leadId, setLeadId] = useState('')
  useEffect(() => {
    const linked = new URLSearchParams(location.search).get('lead')
    if (linked && /^[a-f0-9-]{36}$/i.test(linked)) {
      setLeadId(linked)
      setEditor('deal')
    }
  }, [])
  const [pipelines, setPipelines] = useState<PipelineRecord[]>([])
  const [pipelineId, setPipelineId] = useState<string | null>(null)
  const [memberNames, setMemberNames] = useState<ReadonlyMap<string, string>>(new Map())
  const [campaignNames, setCampaignNames] = useState<ReadonlyMap<string, string>>(new Map())

  const [board, setBoard] = useState<Board | null>(null)
  const [boardError, setBoardError] = useState('')

  const [view, setView] = useState<'board' | 'list'>('board')
  const [status, setStatus] = useState<string>('open')
  const [query, setQuery] = useState('')
  const [draft, setDraft] = useState('')

  const [deals, setDeals] = useState<Deal[]>([])
  const [dealsPhase, setDealsPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [dealsError, setDealsError] = useState('')
  const [cursor, setCursor] = useState<string | null>(null)
  const [hasMore, setHasMore] = useState(false)

  const [row, setRow] = useState(0)
  const [openDeal, setOpenDeal] = useState<Deal | null>(null)
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const [bulkPending, setBulkPending] = useState(false)
  const [result, setResult] = useState<{ message: string; tone: 'ok' | 'refused' }>({
    message: '',
    tone: 'ok',
  })
  /** Deals an action just moved, so the change is visible where it happened. */
  const [moved, setMoved] = useState<ReadonlySet<string>>(new Set())
  const [now, setNow] = useState(() => Date.now())
  const rowRefs = useRef<Map<string, HTMLElement>>(new Map())
  const movedTimer = useRef<number | undefined>(undefined)

  useEffect(() => () => window.clearTimeout(movedTimer.current), [])

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000)
    return () => window.clearInterval(timer)
  }, [])

  // ── loading ───────────────────────────────────────────────────────────────

  const loadPipelines = useCallback((signal?: AbortSignal) => {
    setPhase('loading')
    setError('')
    fetchPipelines(signal)
      .then((rows) => {
        setPipelines(rows)
        // The workspace default is where automation puts deals, so it is what an
        // operator expects to be looking at when they arrive.
        const preferred = rows.find((entry) => entry.is_default) ?? rows[0]
        setPipelineId(preferred?.id ?? null)
        setPhase('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setError(errorText(cause, 'The pipelines could not be read.'))
        setPhase('error')
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    loadPipelines(controller.signal)
    // Names are a nicety, not a dependency: a reader without member:read or
    // campaign:read still gets a working board, with ids where names would be.
    void fetchMemberNames(controller.signal).then(setMemberNames)
    void fetchCampaignNames(controller.signal).then(setCampaignNames)
    return () => controller.abort()
  }, [loadPipelines])

  const loadBoard = useCallback((id: string, signal?: AbortSignal) => {
    setBoardError('')
    fetchBoard(id, signal)
      .then(setBoard)
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setBoard(null)
        setBoardError(errorText(cause, 'The board totals could not be read.'))
      })
  }, [])

  useEffect(() => {
    if (!pipelineId) return undefined
    const controller = new AbortController()
    loadBoard(pipelineId, controller.signal)
    return () => controller.abort()
  }, [loadBoard, pipelineId])

  /** The board draws open deals only, because its header counts open deals only. */
  const effectiveStatus = view === 'board' ? 'open' : status
  const pageSize = view === 'board' ? 200 : 100

  const loadDeals = useCallback(
    (id: string, after: string | null, signal?: AbortSignal) => {
      setDealsPhase((prev) => (prev === 'ready' && after ? 'ready' : 'loading'))
      setDealsError('')
      fetchDeals(
        {
          pipelineId: id,
          ...(effectiveStatus ? { status: effectiveStatus } : {}),
          ...(query ? { q: query } : {}),
          limit: pageSize,
          cursor: after,
        },
        signal,
      )
        .then((page) => {
          setDeals((prev) => (after ? [...prev, ...(page.data ?? [])] : (page.data ?? [])))
          setHasMore(page.has_more)
          setCursor(page.next_cursor)
          setDealsPhase('ready')
          if (!after) {
            setRow(0)
            setSelected(new Set())
          }
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setDealsError(errorText(cause, 'The deals could not be read.'))
          setDealsPhase('error')
        })
    },
    [effectiveStatus, pageSize, query],
  )

  useEffect(() => {
    if (!pipelineId) return undefined
    const controller = new AbortController()
    loadDeals(pipelineId, null, controller.signal)
    return () => controller.abort()
  }, [loadDeals, pipelineId])

  // ── derived ───────────────────────────────────────────────────────────────

  const pipeline = useMemo(
    () => pipelines.find((entry) => entry.id === pipelineId) ?? null,
    [pipelineId, pipelines],
  )

  const stageById = useMemo(
    () => new Map((pipeline?.stages ?? []).map((stage) => [stage.id, stage])),
    [pipeline],
  )

  const columns = useMemo(() => {
    if (board) return board.columns
    // Without the rollup there is still a pipeline shape to draw. The columns
    // render without counts rather than with invented ones.
    return (pipeline?.stages ?? []).map((stage) => ({
      stage_id: stage.id,
      name: stage.name,
      position: stage.position,
      probability_pct: stage.probability_pct,
      is_won: stage.is_won,
      is_lost: stage.is_lost,
      entry_stage: stage.entry_stage,
      deal_count: -1,
      value_total: 0,
    }))
  }, [board, pipeline])

  const byStage = useMemo(() => {
    const map = new Map<string, Deal[]>()
    for (const deal of deals) {
      const bucket = map.get(deal.stage_id)
      if (bucket) bucket.push(deal)
      else map.set(deal.stage_id, [deal])
    }
    return map
  }, [deals])

  /** Cursor order: the order the eye reads, so `j` never jumps around. */
  const ordered = useMemo(() => {
    if (view === 'list') return deals
    return columns.flatMap((column) => (byStage.get(column.stage_id) ?? []).slice(0, CARD_CAP))
  }, [byStage, columns, deals, view])

  /** Where each rendered deal sits in cursor order, so a card need not scan. */
  const orderIndex = useMemo(() => new Map(ordered.map((deal, index) => [deal.id, index])), [ordered])

  const current = ordered[row]

  /**
   * Whether the loaded deals are all in the currency the board's totals are
   * labelled with. When they are not, the totals are a sum across currencies and
   * this screen refuses to print them as an amount — a mixed sum rendered to the
   * cent is exactly the kind of measured-looking number this product does not
   * publish.
   */
  const mixedCurrency = useMemo(() => {
    if (!board) return false
    return deals.some((deal) => deal.value_currency !== board.currency)
  }, [board, deals])

  const memberName = useCallback((id: string) => memberNames.get(id), [memberNames])
  const campaignName = useCallback((id: string) => campaignNames.get(id), [campaignNames])

  // ── acting ────────────────────────────────────────────────────────────────

  const flag = useCallback((ids: string[]) => {
    setMoved(new Set(ids))
    window.clearTimeout(movedTimer.current)
    // Long enough to be seen, short enough that a stale wash never reads as
    // current state. It is a transition, so reduced-motion drops it.
    movedTimer.current = window.setTimeout(() => setMoved(new Set()), 2400)
  }, [])

  const applyMove = useCallback(
    (deal: Deal) => {
      setDeals((prev) => prev.map((entry) => (entry.id === deal.id ? deal : entry)))
      setOpenDeal((prev) => (prev && prev.id === deal.id ? deal : prev))
      flag([deal.id])
      if (pipelineId) loadBoard(pipelineId)
    },
    [flag, loadBoard, pipelineId],
  )

  const toggle = useCallback((id: string) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  const moveSelected = useCallback(
    async (stageId: string) => {
      const ids = [...selected]
      const target = stageById.get(stageId)
      setBulkPending(true)
      try {
        const outcome = await moveDealsBulk(ids, stageId)
        // `affected` can be lower than `requested` when an id has since been
        // deleted. Reported rather than rounded up to what was asked for.
        setResult({
          message:
            outcome.affected === outcome.requested
              ? `Moved ${count(outcome.affected)} to ${target?.name ?? 'the stage'}.`
              : `Moved ${count(outcome.affected)} of ${count(outcome.requested)} to ${
                  target?.name ?? 'the stage'
                }. The rest no longer exist in this workspace.`,
          tone: 'ok',
        })
        flag(ids)
        setSelected(new Set())
        if (pipelineId) {
          loadBoard(pipelineId)
          loadDeals(pipelineId, null)
        }
      } catch (cause) {
        setResult({ message: errorText(cause, 'The move was refused.'), tone: 'refused' })
      } finally {
        setBulkPending(false)
      }
    },
    [flag, loadBoard, loadDeals, pipelineId, selected, stageById],
  )

  // ── keyboard ──────────────────────────────────────────────────────────────

  const move = useCallback(
    (delta: number) => {
      setRow((prev) => {
        if (ordered.length === 0) return 0
        const next = Math.min(Math.max(prev + delta, 0), ordered.length - 1)
        const deal = ordered[next]
        if (deal) rowRefs.current.get(deal.id)?.scrollIntoView({ block: 'nearest' })
        return next
      })
    },
    [ordered],
  )

  const guard = useGoToGuard()

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      if (isTyping(event.target)) return
      // `g` then `l` is "go to leads". Without this, the second keystroke of a
      // navigation sequence would toggle the view under the operator.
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
        case 'x':
          if (current) {
            event.preventDefault()
            toggle(current.id)
          }
          break
        case 'Enter':
        case 'o':
          if (current) {
            event.preventDefault()
            setOpenDeal(current)
          }
          break
        case 'v':
          event.preventDefault()
          setView((prev) => (prev === 'board' ? 'list' : 'board'))
          break
        case 'Escape':
          // Closing the deal is the nearer thing to undo. Only once the pane is
          // shut does Esc reach the selection.
          if (openDeal) setOpenDeal(null)
          else setSelected(new Set())
          break
        default:
          break
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [current, guard, move, openDeal, toggle])

  // ── render ────────────────────────────────────────────────────────────────

  if (phase === 'loading') return <Loading what="pipelines" />
  if (phase === 'error') {
    return <Failed what="The pipelines did not load." detail={error} onRetry={() => loadPipelines()} />
  }

  const create = (
    <PipelineEditor
      first={!pipelines.length}
      onClose={() => setEditor(null)}
      onCreate={(created) => {
        setPipelines((items) => [...items, created])
        setPipelineId(created.id)
      }}
    />
  )
  if (pipelines.length === 0 || !pipeline || !pipelineId) {
    return (
      <Empty headline="Track your first deal">
        <p>Set the stages a conversation goes through from first reply to close.</p>
        <button className="work-button primary mt-4" onClick={() => setEditor('pipeline')}>
          New pipeline
        </button>
        {editor === 'pipeline' && create}
      </Empty>
    )
  }

  /**
   * A column's stated total, or nothing.
   *
   * There is no fallback currency here on purpose: without the rollup there is
   * no currency to write the number in, and a total labelled with a guessed one
   * is worse than no total.
   */
  const totalFor = (dealCount: number, valueTotal: number): string | null => {
    if (!board || dealCount <= 0) return null
    if (mixedCurrency) return 'mixed currencies'
    if (valueTotal === 0) return 'no value set'
    return money(valueTotal, board.currency)
  }

  return (
    <div className="flex min-h-0 flex-1">
      <div className={`min-h-0 min-w-0 flex-1 flex-col ${openDeal === null ? 'flex' : 'hidden xl:flex'}`}>
        {/* Which pipeline. Named rather than numbered, and the workspace default
            is marked because it is where automation puts new deals. */}
        <div className="work-line border-b border-stock-rule px-6 py-3">
          <strong className="mr-auto">{pipeline.name}</strong>
          <button className="work-button" onClick={() => setEditor('pipeline')}>
            New pipeline
          </button>
          <button className="work-button primary" onClick={() => setEditor('deal')}>
            New deal
          </button>
          {editor === 'pipeline' && create}
          {editor === 'deal' && (
            <DealEditor
              pipeline={pipeline}
              leadId={leadId}
              onClose={() => {
                setEditor(null)
                if (leadId) {
                  setLeadId('')
                  history.replaceState(null, '', location.pathname)
                }
              }}
              onSave={() => {
                loadDeals(pipelineId, null)
                loadBoard(pipelineId)
              }}
            />
          )}
        </div>
        {pipelines.length > 1 && (
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-2">
            {pipelines.map((entry) => (
              <button
                key={entry.id}
                type="button"
                onClick={() => setPipelineId(entry.id)}
                aria-current={entry.id === pipelineId ? 'true' : undefined}
                className={`record transition-colors duration-150 ${
                  entry.id === pipelineId
                    ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                    : 'text-body-quiet hover:text-body'
                }`}
              >
                {entry.name}
                {entry.is_default ? ' · default' : ''}
              </button>
            ))}
          </div>
        )}

        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-3">
          <div className="flex items-center gap-x-5">
            {(['board', 'list'] as const).map((option) => (
              <button
                key={option}
                type="button"
                onClick={() => setView(option)}
                aria-current={view === option ? 'true' : undefined}
                className={`record transition-colors duration-150 ${
                  view === option
                    ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                    : 'text-body-quiet hover:text-body'
                }`}
              >
                {option === 'board' ? 'Board' : 'List'}
              </button>
            ))}
          </div>

          {view === 'list' && (
            <>
              <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
                {STATUS_FILTERS.map((entry) => (
                  <button
                    key={entry.id || 'any'}
                    type="button"
                    onClick={() => setStatus(entry.id)}
                    aria-current={status === entry.id ? 'true' : undefined}
                    className={`record transition-colors duration-150 ${
                      status === entry.id
                        ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                        : 'text-body-quiet hover:text-body'
                    }`}
                  >
                    {entry.label}
                  </button>
                ))}
              </div>
              <form
                onSubmit={(event) => {
                  event.preventDefault()
                  setQuery(draft.trim())
                }}
                className="flex items-center gap-2"
              >
                <label className="sr-only" htmlFor="deal-search">
                  Search deal titles
                </label>
                <input
                  id="deal-search"
                  type="search"
                  value={draft}
                  onChange={(event) => setDraft(event.target.value)}
                  placeholder="Title contains…"
                  className="record w-44 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
                />
                <button type="submit" className="record text-body-quiet hover:text-body">
                  Search
                </button>
              </form>
            </>
          )}

          <span className="record ml-auto text-body-quiet">
            {board
              ? `${count(board.open_deals)} open${
                  mixedCurrency
                    ? ''
                    : board.open_value_total === 0
                      ? ''
                      : ` · ${money(board.open_value_total, board.currency)} stated`
                }`
              : boardError
                ? 'totals unavailable'
                : ''}
          </span>
        </div>

        {boardError && (
          <p className="record border-b border-stock-rule px-6 py-2 text-revision">{boardError}</p>
        )}

        {mixedCurrency && (
          <p className="measure record border-b border-stock-rule px-6 py-2 text-body-quiet">
            This pipeline holds deals in more than one currency. Amounts are shown per deal and the column
            totals are withheld: a single sum across currencies is not an amount, and printing one to the
            cent would make it look measured.
          </p>
        )}

        {selected.size > 0 && (
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-stock-rule bg-stock-sunk px-6 py-2">
            <span className="record text-body">{selected.size} selected</span>
            <span className="record text-body-quiet">Move to</span>
            {pipeline.stages.map((stage) => (
              <button
                key={stage.id}
                type="button"
                disabled={bulkPending}
                onClick={() => void moveSelected(stage.id)}
                className="record text-body-quiet transition-colors duration-150 hover:text-body disabled:opacity-60"
              >
                {stage.name}
              </button>
            ))}
            <button
              type="button"
              onClick={() => setSelected(new Set())}
              className="record ml-auto text-body-quiet hover:text-body"
            >
              Clear <kbd className="text-[0.625rem]">Esc</kbd>
            </button>
          </div>
        )}

        <ActionResult message={result.message} tone={result.tone} />

        {dealsPhase === 'loading' && <Loading what="deals" />}
        {dealsPhase === 'error' && (
          <Failed
            what="The deals did not load."
            detail={dealsError}
            onRetry={() => loadDeals(pipelineId, null)}
          />
        )}

        {dealsPhase === 'ready' && deals.length === 0 && (
          <Empty headline={query || status !== 'open' ? 'Nothing matches' : 'No deals yet'}>
            {query || status !== 'open' ? (
              <p>No deal in {pipeline.name} matches this filter.</p>
            ) : (
              <p>
                {pipeline.auto_create_deals
                  ? 'Replies that show clear interest create deals here.'
                  : 'Select New deal to add a contact to this pipeline.'}
              </p>
            )}
          </Empty>
        )}

        {dealsPhase === 'ready' && deals.length > 0 && view === 'board' && (
          <div className="min-h-0 flex-1 overflow-auto px-6 py-4">
            <div className="flex items-start gap-5">
              {columns.map((column) => {
                const cards = byStage.get(column.stage_id) ?? []
                const shown = cards.slice(0, CARD_CAP)
                const total = totalFor(column.deal_count, column.value_total)
                return (
                  <section key={column.stage_id} className="w-72 shrink-0">
                    <div className="border-b border-stock-rule pb-2">
                      <h2 className="font-display text-base font-semibold text-body">{column.name}</h2>
                      <p className="record text-body-quiet">
                        {column.deal_count < 0 ? 'count unavailable' : `${count(column.deal_count)} open`}
                        {total ? ` · ${total}` : ''}
                      </p>
                      <p className="record text-body-quiet">
                        <span title="The operator's own estimate. Never multiplied by a value.">
                          {column.probability_pct}% estimate
                        </span>
                        {column.entry_stage ? ' · entry' : ''}
                        {column.is_won ? ' · won' : ''}
                        {column.is_lost ? ' · lost' : ''}
                      </p>
                    </div>

                    {(column.is_won || column.is_lost) && (
                      <p className="record mt-2 text-body-quiet">
                        The board counts open deals. Deals that closed here are in the list, filtered to{' '}
                        {column.is_won ? 'won' : 'lost'}.
                      </p>
                    )}

                    {!(column.is_won || column.is_lost) && cards.length === 0 && (
                      <p className="record mt-2 text-body-quiet">Nothing in this column.</p>
                    )}

                    <ul className="mt-2 space-y-2">
                      {shown.map((deal) => {
                        const index = orderIndex.get(deal.id) ?? row
                        const isCursor = index === row
                        const value = dealValue(deal.value_amount, deal.value_currency)
                        return (
                          <li
                            key={deal.id}
                            ref={(node) => {
                              if (node) rowRefs.current.set(deal.id, node)
                              else rowRefs.current.delete(deal.id)
                            }}
                            aria-current={openDeal?.id === deal.id ? 'true' : undefined}
                            // The wash marks the card an action just moved, then
                            // decays. It is a transition, so reduced-motion drops
                            // it to nothing and the card simply is where it is.
                            className={`border border-stock-rule px-3 py-2 transition-colors duration-700 ${
                              moved.has(deal.id)
                                ? 'bg-conformance/15'
                                : isCursor || openDeal?.id === deal.id
                                  ? 'bg-stock-sunk'
                                  : 'bg-stock'
                            } ${selected.has(deal.id) ? 'shadow-[inset_2px_0_0_var(--color-conformance)]' : ''}`}
                          >
                            <div className="flex items-start gap-2">
                              <input
                                type="checkbox"
                                checked={selected.has(deal.id)}
                                onChange={() => toggle(deal.id)}
                                aria-label={`Select ${deal.title}`}
                                className="mt-1 shrink-0 accent-[var(--color-conformance)]"
                              />
                              <div className="min-w-0 flex-1">
                                <button
                                  type="button"
                                  onClick={() => {
                                    setRow(index < 0 ? row : index)
                                    setOpenDeal(deal)
                                  }}
                                  className="block w-full truncate text-left text-body"
                                >
                                  {deal.title}
                                </button>
                                <p className="record truncate text-body-quiet">
                                  {value ?? 'no value set'} ·{' '}
                                  {deal.owner_user_id
                                    ? (memberName(deal.owner_user_id) ?? shortId(deal.owner_user_id))
                                    : 'unassigned'}
                                </p>
                                <p className="record truncate text-body-quiet">
                                  {deal.source_campaign_id
                                    ? (campaignName(deal.source_campaign_id) ??
                                      shortId(deal.source_campaign_id))
                                    : 'no campaign'}{' '}
                                  · {relative(deal.updated_at, now)}
                                </p>
                              </div>
                            </div>
                          </li>
                        )
                      })}
                    </ul>

                    {column.deal_count > shown.length && (
                      <p className="record mt-2 text-body-quiet">
                        Showing {count(shown.length)} of {count(column.deal_count)}. The list pages through
                        the rest.
                      </p>
                    )}
                  </section>
                )
              })}
            </div>
          </div>
        )}

        {dealsPhase === 'ready' && deals.length > 0 && view === 'list' && (
          <div className="min-h-0 flex-1 overflow-y-auto">
            <TableScroll>
              <div className="px-6">
                <table className="w-full min-w-[48rem] border-collapse">
                  <caption className="sr-only">
                    Deals in {pipeline.name}, newest first. Use j and k to move, Enter to open.
                  </caption>
                  <thead>
                    <tr>
                      <Th>
                        <span className="sr-only">Selected</span>
                      </Th>
                      <Th>Deal</Th>
                      <Th>Stage</Th>
                      <Th>Status</Th>
                      <Th numeric>Value</Th>
                      <Th>Owner</Th>
                      <Th>Campaign</Th>
                      <Th>Last change</Th>
                    </tr>
                  </thead>
                  <tbody>
                    {deals.map((deal, index) => {
                      const stage = stageById.get(deal.stage_id)
                      const value = dealValue(deal.value_amount, deal.value_currency)
                      return (
                        <tr
                          key={deal.id}
                          ref={(node) => {
                            if (node) rowRefs.current.set(deal.id, node)
                            else rowRefs.current.delete(deal.id)
                          }}
                          aria-current={openDeal?.id === deal.id ? 'true' : undefined}
                          className={`border-b border-stock-rule transition-colors duration-700 ${
                            moved.has(deal.id)
                              ? 'bg-conformance/15'
                              : index === row || openDeal?.id === deal.id
                                ? 'bg-stock-sunk'
                                : 'bg-transparent'
                          } ${selected.has(deal.id) ? 'shadow-[inset_2px_0_0_var(--color-conformance)]' : ''}`}
                        >
                          <td className="py-2 pr-2">
                            <input
                              type="checkbox"
                              checked={selected.has(deal.id)}
                              onChange={() => toggle(deal.id)}
                              aria-label={`Select ${deal.title}`}
                              className="accent-[var(--color-conformance)]"
                            />
                          </td>
                          <td className="max-w-[18rem] py-2 pr-4">
                            <button
                              type="button"
                              onClick={() => {
                                setRow(index)
                                setOpenDeal(deal)
                              }}
                              className="block w-full truncate text-left text-body"
                            >
                              {deal.title}
                            </button>
                          </td>
                          <td className="record py-2 pr-4 text-body-quiet">
                            {stage?.name ?? shortId(deal.stage_id)}
                          </td>
                          <td className={`record py-2 pr-4 ${statusInk(deal.status)}`}>{deal.status}</td>
                          <td className="record py-2 pr-4 text-right text-body">
                            {value ?? <span className="text-body-quiet">no value set</span>}
                          </td>
                          <td className="record py-2 pr-4 text-body-quiet">
                            {deal.owner_user_id ? (
                              (memberName(deal.owner_user_id) ?? (
                                <span title={deal.owner_user_id}>{shortId(deal.owner_user_id)}</span>
                              ))
                            ) : (
                              <span>unassigned</span>
                            )}
                          </td>
                          <td className="record max-w-[12rem] truncate py-2 pr-4 text-body-quiet">
                            {deal.source_campaign_id ? (
                              (campaignName(deal.source_campaign_id) ?? (
                                <span title={deal.source_campaign_id}>
                                  {shortId(deal.source_campaign_id)}
                                </span>
                              ))
                            ) : (
                              <span>none</span>
                            )}
                          </td>
                          <td className="record py-2 text-body-quiet">{relative(deal.updated_at, now)}</td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </TableScroll>

            {hasMore && (
              <div className="px-6 py-3">
                <button
                  type="button"
                  onClick={() => loadDeals(pipelineId, cursor)}
                  className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
                >
                  Load the next {count(pageSize)}
                </button>
              </div>
            )}
          </div>
        )}

        {view === 'board' && hasMore && dealsPhase === 'ready' && (
          <p className="measure record border-t border-stock-rule px-6 py-2 text-body-quiet">
            The board drew the first {count(pageSize)} open deals. Past a few hundred a board stops being
            readable — switch to the list, which pages through all of them.
          </p>
        )}

        <p className="record border-t border-stock-rule px-6 py-2 text-body-quiet">
          <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>Enter</kbd> open · <kbd>x</kbd> select · <kbd>v</kbd>{' '}
          board or list · <kbd>Esc</kbd> close · <kbd>?</kbd> all shortcuts
        </p>
      </div>

      {openDeal && (
        <div className="flex min-h-0 w-full min-w-0 flex-col border-stock-rule xl:w-[42rem] xl:shrink-0 xl:border-l">
          <DealDetail
            key={openDeal.id}
            deal={openDeal}
            pipeline={pipeline}
            memberName={memberName}
            campaignName={campaignName}
            onMoved={applyMove}
            onClose={() => setOpenDeal(null)}
          />
        </div>
      )}
    </div>
  )
}
