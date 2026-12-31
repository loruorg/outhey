import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { get, isAbort, messageOf, post } from './api'
import type { Generation, ListEnvelope, PreviewLead, Prompt } from './types'
import {
  Empty,
  Failed,
  Loading,
  Primary,
  ReviewMark,
  Secondary,
  StatusMark,
  costText,
  count,
  stamp,
} from './ui'

/**
 * The review queue: produced lines no human has read yet.
 *
 * **Review is the default path, not an option to discover.** A new prompt is
 * created with `require_review` on, every line it produces lands here in
 * `pending`, and the unreviewed count is a number a campaign preflight blocks
 * on. This screen is where that debt is paid down.
 *
 * # The rule this screen enforces
 *
 * A verdict is an **operator-only** act. The Inbox has the same idea for
 * classification — there is a set of states a model may never assert on the
 * operator's behalf — and here the set is every verdict there is. Nothing in
 * this UI sets a review state automatically, nothing marks a line approved as a
 * side effect of scrolling past it, and `bulk_approved` is stored and rendered
 * as a different fact from `approved` because it is one: somebody waved the
 * batch through without opening this line.
 *
 * The read-before-approve gate is structural: the verdict controls exist only
 * inside an opened row. Approving a line you have not displayed is not
 * something this screen is able to do.
 */

/** Verdicts. A model may assert none of them; only a person may. */
const OPERATOR_ONLY_VERDICTS = ['approved', 'bulk_approved', 'edited', 'rejected'] as const

const FILTERS = [
  { id: 'pending', label: 'Awaiting review' },
  { id: 'held_validator', label: 'Held by a validator' },
  { id: 'all', label: 'Everything reviewable' },
] as const

type FilterId = (typeof FILTERS)[number]['id']

function queryFor(filter: FilterId): string {
  const params = new URLSearchParams({ limit: '100' })
  if (filter === 'pending') params.set('review_state', 'pending')
  if (filter === 'held_validator') params.set('status', 'held_validator')
  return params.toString()
}

export default function Review({ prompts }: { prompts: Prompt[] }): ReactNode {
  const [filter, setFilter] = useState<FilterId>('pending')
  const [rows, setRows] = useState<Generation[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [cursor, setCursor] = useState(0)
  const [openId, setOpenId] = useState<string | null>(null)
  const [leads, setLeads] = useState<Map<string, PreviewLead | null>>(new Map())
  const [draft, setDraft] = useState('')
  const [busy, setBusy] = useState(false)
  const [verdictError, setVerdictError] = useState('')
  const [confirmBulk, setConfirmBulk] = useState(false)
  const rowRefs = useRef<Map<string, HTMLLIElement>>(new Map())

  const promptName = useMemo(() => {
    const index = new Map(prompts.map((prompt) => [prompt.id, prompt.name]))
    return (id: string): string => index.get(id) ?? id
  }, [prompts])

  const load = useCallback(async (which: FilterId) => {
    setState('loading')
    setError('')
    try {
      const page = await get<ListEnvelope<Generation>>(`/ai/generations?${queryFor(which)}`)
      setRows(page.data ?? [])
      setState('ready')
      setCursor(0)
      setOpenId(null)
      setConfirmBulk(false)
    } catch (cause) {
      if (isAbort(cause)) return
      setError(messageOf(cause, 'The review queue did not load.'))
      setState('error')
    }
  }, [])

  useEffect(() => {
    void load(filter)
  }, [filter, load])

  const current = rows[cursor]
  const open = useMemo(
    () => (openId === null ? null : (rows.find((row) => row.id === openId) ?? null)),
    [openId, rows],
  )

  // The lead a line is about, fetched only for the row being read. There is no
  // bulk lookup by id, and speculatively fetching a hundred leads to label a
  // list nobody has opened is a worse trade than a short wait on open.
  useEffect(() => {
    if (open === null) return
    if (leads.has(open.lead_id)) return
    let cancelled = false
    void (async () => {
      try {
        const lead = await get<PreviewLead>(`/leads/${open.lead_id}`)
        if (!cancelled) setLeads((prev) => new Map(prev).set(open.lead_id, lead))
      } catch {
        // Not knowing who this is about is a fact worth showing, not hiding.
        if (!cancelled) setLeads((prev) => new Map(prev).set(open.lead_id, null))
      }
    })()
    return () => {
      cancelled = true
    }
  }, [open, leads])

  useEffect(() => {
    setDraft(open === null ? '' : (open.edited_output ?? open.output ?? ''))
    setVerdictError('')
  }, [open])

  const move = useCallback(
    (delta: number) => {
      setCursor((prev) => {
        if (rows.length === 0) return 0
        const next = Math.min(Math.max(prev + delta, 0), rows.length - 1)
        const row = rows[next]
        if (row) {
          rowRefs.current.get(row.id)?.scrollIntoView({ block: 'nearest' })
          setOpenId((currentOpen) => (currentOpen === null ? null : row.id))
        }
        return next
      })
    },
    [rows],
  )

  // The shell's keyboard contract: inert while typing, inert with a modifier
  // held. A shortcut firing inside the edit box would rewrite somebody's copy.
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
            setOpenId(current.id)
          }
          break
        case 'Escape':
          setOpenId(null)
          setConfirmBulk(false)
          break
        default:
          break
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [current, move])

  const verdict = useCallback(
    async (row: Generation, reviewState: (typeof OPERATOR_ONLY_VERDICTS)[number]) => {
      setBusy(true)
      setVerdictError('')
      try {
        const updated = await post<Generation>(`/ai/generations/${row.id}/review`, {
          review_state: reviewState,
          ...(reviewState === 'edited' ? { edited_output: draft } : {}),
        })
        setRows((prev) => prev.map((entry) => (entry.id === updated.id ? updated : entry)))
        // The queue is what is still owed; a ruled-on line leaves it, and the
        // count going down is the whole reward for doing the work.
        if (filter === 'pending') {
          setRows((prev) => prev.filter((entry) => entry.id !== updated.id))
          setOpenId(null)
        }
      } catch (cause) {
        if (!isAbort(cause)) setVerdictError(messageOf(cause, 'The verdict was not recorded.'))
      } finally {
        setBusy(false)
      }
    },
    [draft, filter],
  )

  const bulkApprove = useCallback(async () => {
    setBusy(true)
    setVerdictError('')
    const targets = rows.filter((row) => row.review_state === 'pending')
    try {
      for (const row of targets) {
        await post<Generation>(`/ai/generations/${row.id}/review`, {
          review_state: 'bulk_approved',
        })
      }
      setConfirmBulk(false)
      await load(filter)
    } catch (cause) {
      if (!isAbort(cause)) setVerdictError(messageOf(cause, 'The batch did not finish.'))
      await load(filter)
    } finally {
      setBusy(false)
    }
  }, [filter, load, rows])

  const pending = rows.filter((row) => row.review_state === 'pending').length

  return (
    <div>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-3">
        {FILTERS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            onClick={() => setFilter(entry.id)}
            aria-current={filter === entry.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              filter === entry.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {entry.label}
          </button>
        ))}
        <span className="record ml-auto text-body-quiet" aria-live="polite">
          {state === 'ready' ? `${count(rows.length)} shown` : ''}
        </span>
      </div>

      <div className="px-6 py-8">
        {state === 'loading' && <Loading what="the review queue" />}
        {state === 'error' && (
          <Failed what="The review queue" detail={error} onRetry={() => void load(filter)} />
        )}

        {state === 'ready' && rows.length === 0 && (
          <Empty
            title={filter === 'pending' ? 'Nothing is waiting on you' : 'Nothing here'}
          >
            {filter === 'pending' ? (
              <>
                <p>
                  Every produced line has been ruled on. New lines arrive here the moment a prompt
                  with review switched on commits a run.
                </p>
                <p>
                  If a prompt has review switched off, its output never appears here — it goes
                  straight to being usable. That is worth checking on the Prompts tab.
                </p>
              </>
            ) : (
              <p>No generation matches this filter.</p>
            )}
          </Empty>
        )}

        {state === 'ready' && rows.length > 0 && (
          <>
            {verdictError !== '' && (
              <p className="record mb-4 border-l-2 border-revision pl-3 text-revision">
                {verdictError}
              </p>
            )}

            <ul className="border-t border-stock-rule">
              {rows.map((row, index) => {
                const isOpen = row.id === openId
                const isCursor = index === cursor
                const lead = leads.get(row.lead_id)
                return (
                  <li
                    key={row.id}
                    ref={(node) => {
                      if (node) rowRefs.current.set(row.id, node)
                      else rowRefs.current.delete(row.id)
                    }}
                    aria-current={isOpen ? 'true' : undefined}
                    className={`border-b border-stock-rule px-2 py-3 transition-colors duration-100 ${
                      isCursor || isOpen ? 'bg-stock-sunk' : ''
                    }`}
                  >
                    <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
                      <StatusMark status={row.status} />
                      <ReviewMark state={row.review_state} />
                      <span className="record text-body-quiet">{promptName(row.ai_prompt_id)}</span>
                      <span className="record ml-auto text-body-quiet">
                        {count(row.tokens_in)} in · {count(row.tokens_out)} out ·{' '}
                        {costText(row.cost_amount, row.cost_currency, row.cost_source)}
                      </span>
                      <button
                        type="button"
                        onClick={() => setOpenId(isOpen ? null : row.id)}
                        aria-expanded={isOpen}
                        className="record text-body transition-colors duration-150 hover:text-conformance"
                      >
                        {isOpen ? 'Close' : 'Read it'}
                      </button>
                    </div>

                    {isOpen && (
                      <div className="tp-reveal mt-3">
                        <div>
                          <p className="record text-body-quiet">
                            About{' '}
                            {lead === undefined
                              ? 'loading the lead…'
                              : lead === null
                                ? `lead ${row.lead_id} — the lead record could not be read, so who this is addressed to is unknown`
                                : [
                                    [lead.first_name, lead.last_name].filter(Boolean).join(' '),
                                    lead.company_name,
                                    lead.email,
                                  ]
                                    .filter((part) => part !== null && part !== '')
                                    .join(' · ')}
                          </p>

                          {row.output === null ? (
                            <p className="measure record mt-2 text-body-quiet">
                              This row produced no text, so there is nothing to approve. Its status
                              above says why.
                            </p>
                          ) : (
                            <>
                              <p className="record mt-3 text-body-quiet">What the model wrote</p>
                              <p className="measure mt-1 border-l-2 border-stock-rule pl-3 text-body">
                                {row.output}
                              </p>
                            </>
                          )}

                          {row.edited_output !== null && (
                            <>
                              <p className="record mt-3 text-body-quiet">
                                Your replacement, kept beside the original rather than over it
                              </p>
                              <p className="measure mt-1 border-l-2 border-verified pl-3 text-body">
                                {row.edited_output}
                              </p>
                            </>
                          )}

                          {row.validator_failures.length > 0 && (
                            <p className="measure record mt-3 text-conformance">
                              Failed your validators: {row.validator_failures.join(', ')}.
                            </p>
                          )}
                          {row.advisory_flags.length > 0 && (
                            <p className="measure record mt-2 text-body-quiet">
                              Advisories: {row.advisory_flags.join(', ')}.
                            </p>
                          )}
                          {row.model_id_returned !== null && (
                            <p className="record mt-2 text-body-quiet">
                              Answered by {row.model_id_returned}
                              {row.generated_at !== null && ` at ${stamp(row.generated_at)}`}
                            </p>
                          )}

                          {row.output !== null && (
                            <div className="mt-4">
                              <label
                                htmlFor={`tp-edit-${row.id}`}
                                className="record block text-body-quiet"
                              >
                                Rewrite it, if it needs rewriting
                              </label>
                              <textarea
                                id={`tp-edit-${row.id}`}
                                value={draft}
                                rows={4}
                                onChange={(event) => setDraft(event.target.value)}
                                className="record mt-1 w-full max-w-2xl border border-stock-rule bg-stock px-3 py-1.5 text-body"
                              />
                              <div className="mt-3 flex flex-wrap gap-2">
                                <Primary
                                  disabled={busy}
                                  onClick={() => void verdict(row, 'approved')}
                                >
                                  Approve as written
                                </Primary>
                                <Secondary
                                  disabled={busy || draft === (row.output ?? '')}
                                  onClick={() => void verdict(row, 'edited')}
                                  title={
                                    draft === (row.output ?? '')
                                      ? 'Change the text first — “edited” records that you rewrote it.'
                                      : undefined
                                  }
                                >
                                  Save my rewrite
                                </Secondary>
                                <Secondary
                                  disabled={busy}
                                  onClick={() => void verdict(row, 'rejected')}
                                >
                                  Reject
                                </Secondary>
                              </div>
                            </div>
                          )}
                        </div>
                      </div>
                    )}
                  </li>
                )
              })}
            </ul>

            <p className="record mt-4 text-body-quiet">
              <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>Enter</kbd> read · <kbd>Esc</kbd> close ·{' '}
              <kbd>?</kbd> all shortcuts
            </p>

            {/* Bulk approval, offered honestly or not at all. */}
            {pending > 0 && (
              <div className="mt-8 border-t border-stock-rule pt-6">
                {confirmBulk ? (
                  <div className="tp-settle">
                    <p className="measure record text-revision">
                      This marks {count(pending)} line{pending === 1 ? '' : 's'} as approved without
                      you having opened {pending === 1 ? 'it' : 'them'}. It is recorded as{' '}
                      <span className="keyword">BULK_APPROVED</span>, which stays distinguishable
                      from a line somebody read, so nobody later mistakes one for the other.
                    </p>
                    <div className="mt-3 flex flex-wrap gap-2">
                      <Primary disabled={busy} onClick={() => void bulkApprove()}>
                        {busy ? 'Recording…' : `Yes, approve ${count(pending)} unread`}
                      </Primary>
                      <Secondary disabled={busy} onClick={() => setConfirmBulk(false)}>
                        Cancel
                      </Secondary>
                    </div>
                  </div>
                ) : (
                  <Secondary onClick={() => setConfirmBulk(true)}>
                    Approve all {count(pending)} without reading them
                  </Secondary>
                )}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  )
}
