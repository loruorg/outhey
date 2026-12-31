import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { get, isAbort, messageOf } from './api'
import type { Generation, ListEnvelope, Prompt } from './types'
import {
  Empty,
  Failed,
  Loading,
  ReviewMark,
  Secondary,
  StatusMark,
  costText,
  count,
  stamp,
} from './ui'

/**
 * Every generation this workspace has committed, with what it cost and whether
 * anybody has read it.
 *
 * A run's cost has to be visible after the fact, not only while it is running —
 * "what did last week's personalisation pass cost, and how much of it went out
 * unread" is the question this table exists to answer. Token counts come from
 * the endpoint; money appears only where somebody priced it. A row whose
 * `cost_source` is `none` reads **not priced**, never `0.00`, because those are
 * different claims and only one of them is true.
 */

const STATUSES = [
  'queued',
  'running',
  'ok',
  'skipped_no_input',
  'held_validator',
  'failed',
  'cancelled',
] as const

const REVIEW_STATES = [
  'not_required',
  'pending',
  'approved',
  'bulk_approved',
  'edited',
  'rejected',
] as const

export default function Generations({ prompts }: { prompts: Prompt[] }): ReactNode {
  const [promptId, setPromptId] = useState('')
  const [status, setStatus] = useState('')
  const [reviewState, setReviewState] = useState('')
  const [rows, setRows] = useState<Generation[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [hasMore, setHasMore] = useState(false)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [paging, setPaging] = useState(false)

  const promptName = useMemo(() => {
    const index = new Map(prompts.map((prompt) => [prompt.id, prompt.name]))
    return (id: string): string => index.get(id) ?? id
  }, [prompts])

  const query = useCallback(
    (next: string | null): string => {
      const params = new URLSearchParams({ limit: '50' })
      if (promptId !== '') params.set('prompt_id', promptId)
      if (status !== '') params.set('status', status)
      if (reviewState !== '') params.set('review_state', reviewState)
      if (next !== null) params.set('cursor', next)
      return params.toString()
    },
    [promptId, reviewState, status],
  )

  const load = useCallback(async () => {
    setState('loading')
    setError('')
    try {
      const page = await get<ListEnvelope<Generation>>(`/ai/generations?${query(null)}`)
      setRows(page.data ?? [])
      setCursor(page.next_cursor)
      setHasMore(page.has_more)
      setState('ready')
    } catch (cause) {
      if (isAbort(cause)) return
      setError(messageOf(cause, 'The generation history did not load.'))
      setState('error')
    }
  }, [query])

  useEffect(() => {
    void load()
  }, [load])

  const more = useCallback(async () => {
    if (cursor === null) return
    setPaging(true)
    try {
      const page = await get<ListEnvelope<Generation>>(`/ai/generations?${query(cursor)}`)
      setRows((prev) => [...prev, ...(page.data ?? [])])
      setCursor(page.next_cursor)
      setHasMore(page.has_more)
    } catch (cause) {
      if (!isAbort(cause)) setError(messageOf(cause, 'The next page did not load.'))
    } finally {
      setPaging(false)
    }
  }, [cursor, query])

  const unpriced = rows.filter((row) => row.cost_source === 'none').length

  return (
    <div className="px-6 py-8">
      <div className="flex flex-wrap items-end gap-x-6 gap-y-3">
        <div>
          <label htmlFor="tp-gen-prompt" className="record block text-body-quiet">
            Prompt
          </label>
          <select
            id="tp-gen-prompt"
            value={promptId}
            onChange={(event) => setPromptId(event.target.value)}
            className="record mt-1 border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">all prompts</option>
            {prompts.map((prompt) => (
              <option key={prompt.id} value={prompt.id}>
                {prompt.name}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="tp-gen-status" className="record block text-body-quiet">
            Status
          </label>
          <select
            id="tp-gen-status"
            value={status}
            onChange={(event) => setStatus(event.target.value)}
            className="record mt-1 border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">any</option>
            {STATUSES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="tp-gen-review" className="record block text-body-quiet">
            Review state
          </label>
          <select
            id="tp-gen-review"
            value={reviewState}
            onChange={(event) => setReviewState(event.target.value)}
            className="record mt-1 border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">any</option>
            {REVIEW_STATES.map((value) => (
              <option key={value} value={value}>
                {value}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="mt-6">
        {state === 'loading' && <Loading what="generation history" />}
        {state === 'error' && (
          <Failed what="The generation history" detail={error} onRetry={() => void load()} />
        )}

        {state === 'ready' && rows.length === 0 && (
          <Empty title="No generations recorded">
            <p>
              Committed runs appear here with the model that answered, the tokens it reported and
              whether a person has read the line. Previews are deliberately absent: they write
              nothing, so there is nothing to list.
            </p>
          </Empty>
        )}

        {state === 'ready' && rows.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <caption className="record pb-2 text-left text-body-quiet">
                Committed generations, newest first
              </caption>
              <thead>
                <tr className="border-b border-stock-rule">
                  <th scope="col" className="record py-1 font-normal text-body-quiet">When</th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">Prompt</th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">Status</th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">Model answered</th>
                  <th scope="col" className="record py-1 text-right font-normal text-body-quiet">Tokens</th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">Cost</th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">Review</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.id} className="border-b border-stock-rule align-top">
                    <td className="record py-1.5 text-body-quiet">
                      {stamp(row.generated_at ?? row.created_at)}
                    </td>
                    <td className="record py-1.5 text-body">{promptName(row.ai_prompt_id)}</td>
                    <td className="py-1.5">
                      <StatusMark status={row.status} />
                    </td>
                    <td className="record py-1.5 text-body">
                      {row.model_id_returned ?? (
                        <span className="text-body-quiet">not reported</span>
                      )}
                    </td>
                    <td className="record py-1.5 text-right tabular-nums text-body">
                      {count(row.tokens_in + row.tokens_out)}
                      <span className="block text-body-quiet">
                        {count(row.tokens_in)} in · {count(row.tokens_out)} out
                      </span>
                    </td>
                    <td className="record py-1.5 text-body">
                      {costText(row.cost_amount, row.cost_currency, row.cost_source)}
                    </td>
                    <td className="py-1.5">
                      <ReviewMark state={row.review_state} />
                      {row.reviewed_at !== null && (
                        <span className="record block text-body-quiet">
                          {stamp(row.reviewed_at)}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            <div className="mt-4 flex flex-wrap items-center gap-4">
              <p className="record text-body-quiet">
                {count(rows.length)} shown
                {hasMore && ' · more available'}
                {unpriced > 0 &&
                  ` · ${count(unpriced)} of them carry no price, which is unknown cost rather than zero`}
              </p>
              {hasMore && (
                <Secondary disabled={paging} onClick={() => void more()}>
                  {paging ? 'Loading…' : 'Load more'}
                </Secondary>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
