import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { X } from 'lucide-react'
import ThreadDetail from '../inbox/ThreadDetail'
import { relative } from '../infra/ui'
import {
  createdByLabel,
  dealValue,
  errorText,
  fetchHistory,
  fetchLead,
  isAbort,
  moveDeal,
  sourceLabel,
  span,
  stamp,
  statusInk,
  shortId,
  type Deal,
  type Lead,
  type Pipeline,
  type StageInterval,
} from './api'

/**
 * One deal, opened.
 *
 * The panel exists for two questions a board that cannot answer them stops
 * being trusted:
 *
 * 1. **Why is this here?** The stage history, oldest first, with where it came
 *    from, when it arrived, how long it has sat there, and what kind of actor
 *    moved it. The API answers "who" as a class — `human`, `api`, `automation`,
 *    `classification` — and not as a person, so this says which class and says
 *    that it is a class. It does not name somebody it was never told about.
 * 2. **Where did it come from?** The campaign, the step, the variant and the
 *    conversation — the chain a general-purpose CRM cannot reconstruct after
 *    the fact, and the same block every `deal_*` webhook carries. The reply
 *    itself opens in place, because "go read the thread" is the one navigation
 *    an operator working today's replies actually needs.
 *
 * Nothing here is computed from a probability. `probability_pct` is the
 * operator's own estimate; multiplying it by their estimate of the value would
 * produce a figure that looks measured and is not, so this screen never does.
 */

interface Props {
  deal: Deal
  pipeline: Pipeline
  /** Resolved workspace member names, when the reader may read them. */
  memberName: (id: string) => string | undefined
  campaignName: (id: string) => string | undefined
  /** The move landed; the board and the row it came from have to catch up. */
  onMoved: (deal: Deal) => void
  onClose: () => void
}

/** A labelled fact. `children` carries its own "not recorded" wording. */
function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="record text-body-quiet">{label}</dt>
      <dd className="record text-body">{children}</dd>
    </>
  )
}

/** Something the API did not record. Never a zero, never a dash on its own. */
function Unrecorded({ children }: { children: ReactNode }) {
  return <span className="text-body-quiet">{children}</span>
}

export default function DealDetail({
  deal,
  pipeline,
  memberName,
  campaignName,
  onMoved,
  onClose,
}: Props) {
  const [history, setHistory] = useState<StageInterval[]>([])
  const [historyPhase, setHistoryPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [historyError, setHistoryError] = useState('')

  const [lead, setLead] = useState<Lead | null>(null)
  const [leadProblem, setLeadProblem] = useState<string | null>(null)

  const [note, setNote] = useState('')
  const [movingTo, setMovingTo] = useState<string | null>(null)
  const [moveResult, setMoveResult] = useState<{ message: string; tone: 'ok' | 'refused' }>({
    message: '',
    tone: 'ok',
  })
  const [threadOpen, setThreadOpen] = useState(false)
  const [now, setNow] = useState(() => Date.now())
  const headingRef = useRef<HTMLHeadingElement>(null)

  // "3 days in this stage" is the number an operator reads to decide whether to
  // chase it, and it goes stale in a tab left open all day — which is how this
  // surface is used.
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000)
    return () => window.clearInterval(timer)
  }, [])

  const loadHistory = useCallback((dealId: string, signal?: AbortSignal) => {
    setHistoryPhase('loading')
    setHistoryError('')
    fetchHistory(dealId, signal)
      .then((rows) => {
        setHistory(rows)
        setHistoryPhase('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setHistoryError(errorText(cause, 'The stage history could not be read.'))
        setHistoryPhase('error')
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    loadHistory(deal.id, controller.signal)
    return () => controller.abort()
  }, [deal.id, loadHistory])

  useEffect(() => {
    setLead(null)
    setLeadProblem(null)
    if (!deal.lead_id) return undefined
    const controller = new AbortController()
    fetchLead(deal.lead_id, controller.signal)
      .then(setLead)
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setLeadProblem(errorText(cause, 'This lead could not be read.'))
      })
    return () => controller.abort()
  }, [deal.lead_id])

  // Opening a deal moves focus to its heading: an operator who pressed Enter on
  // a row is now reading this pane, and their next Tab should start here.
  useEffect(() => {
    headingRef.current?.focus()
  }, [deal.id])

  const stageById = useMemo(
    () => new Map(pipeline.stages.map((stage) => [stage.id, stage])),
    [pipeline.stages],
  )
  const stage = stageById.get(deal.stage_id)
  const elsewhere = pipeline.stages.filter((candidate) => candidate.id !== deal.stage_id)

  const move = useCallback(
    async (stageId: string) => {
      const target = stageById.get(stageId)
      setMovingTo(stageId)
      try {
        const moved = await moveDeal(deal.id, stageId, note.trim() || undefined)
        onMoved(moved)
        setNote('')
        loadHistory(deal.id)
        setMoveResult({
          message: `Moved to ${target?.name ?? 'the stage'}${
            target?.is_won ? ', which closes it won' : target?.is_lost ? ', which closes it lost' : ''
          }. Recorded as a human move and sent to any deal_stage_changed subscriber.`,
          tone: 'ok',
        })
      } catch (cause) {
        setMoveResult({ message: errorText(cause, 'The move was refused.'), tone: 'refused' })
      } finally {
        setMovingTo(null)
      }
    },
    [deal.id, loadHistory, note, onMoved, stageById],
  )

  const leadName =
    lead && (lead.first_name || lead.last_name)
      ? [lead.first_name, lead.last_name].filter(Boolean).join(' ')
      : null

  if (threadOpen && deal.source_thread_id) {
    return (
      <ThreadDetail
        key={deal.source_thread_id}
        threadId={deal.source_thread_id}
        fallbackSubject={deal.title}
        {...(lead?.email ? { fallbackLead: lead.email } : {})}
        onClose={() => setThreadOpen(false)}
      />
    )
  }

  return (
    <section aria-label={`Deal: ${deal.title}`} className="flex min-h-0 flex-col">
      <div className="flex items-start justify-between gap-4 border-b border-stock-rule px-6 py-4">
        <div className="min-w-0">
          <h2
            ref={headingRef}
            tabIndex={-1}
            className="font-display text-lg font-semibold text-body outline-offset-4"
          >
            {deal.title}
          </h2>
          <p className="record mt-1 text-body-quiet">
            {pipeline.name} ·{' '}
            <span className={statusInk(deal.status)}>
              {stage?.name ?? 'a stage this pipeline no longer lists'}
            </span>
            {stage?.entry_stage ? ' · entry stage' : ''}
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close this deal"
          title="Close this deal"
          className="shrink-0 text-body-quiet transition-colors duration-150 hover:text-body"
        >
          <X aria-hidden="true" className="size-4" />
        </button>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto">
        {/* ── what it is ─────────────────────────────────────────────── */}
        <div className="border-b border-stock-rule px-6 py-4">
          <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1">
            <Fact label="Status">
              <span className={statusInk(deal.status)}>{deal.status}</span>
              {deal.closed_at ? ` · closed ${relative(deal.closed_at, now)}` : ''}
            </Fact>
            <Fact label="Value">
              {dealValue(deal.value_amount, deal.value_currency) ?? (
                <Unrecorded>No value set on this deal</Unrecorded>
              )}
            </Fact>
            <Fact label="Owner">
              {deal.owner_user_id ? (
                (memberName(deal.owner_user_id) ?? (
                  <span title={deal.owner_user_id}>{shortId(deal.owner_user_id)}</span>
                ))
              ) : (
                <Unrecorded>Nobody owns this yet</Unrecorded>
              )}
            </Fact>
            <Fact label="Person">
              {deal.lead_id ? (
                <>
                  {leadName ?? lead?.email ?? (
                    <span title={deal.lead_id}>{shortId(deal.lead_id)}</span>
                  )}
                  {lead?.company_name ? ` · ${lead.company_name}` : ''}
                  {leadProblem ? <Unrecorded> · {leadProblem}</Unrecorded> : ''}
                </>
              ) : (
                <Unrecorded>No lead linked to this deal</Unrecorded>
              )}
            </Fact>
            <Fact label="Opened">
              {createdByLabel(deal.created_by)} · {stamp(deal.created_at)}
            </Fact>
            <Fact label="Last change">{stamp(deal.updated_at)}</Fact>
          </dl>
        </div>

        {/* ── moving it ──────────────────────────────────────────────── */}
        <div className="border-b border-stock-rule px-6 py-4">
          <h3 className="font-display text-base font-semibold text-body">Move it</h3>
          <p className="measure record mt-1 text-body-quiet">
            A stage change is a human action and the API records it as one. Automation may open a
            deal in the entry stage and nothing else, so a classifier that thinks a meeting was
            booked reaches you as a suggestion — this is where a person confirms it.
          </p>

          <label className="record mt-3 block text-body-quiet" htmlFor="move-note">
            Note for the history row (optional)
          </label>
          <input
            id="move-note"
            type="text"
            value={note}
            maxLength={2000}
            onChange={(event) => setNote(event.target.value)}
            placeholder="Why it moved"
            className="record mt-1 w-full border border-stock-rule bg-stock px-3 py-1.5 text-body placeholder:text-body-quiet"
          />

          <div className="mt-3 flex flex-wrap gap-2">
            {elsewhere.map((target) => (
              <button
                key={target.id}
                type="button"
                disabled={movingTo !== null}
                onClick={() => void move(target.id)}
                className="record border border-stock-rule px-3 py-1.5 text-body transition-colors duration-150 hover:bg-stock-sunk disabled:opacity-60"
              >
                {movingTo === target.id ? 'Moving…' : target.name}
                {target.is_won ? ' · won' : target.is_lost ? ' · lost' : ''}
              </button>
            ))}
          </div>

          <p
            role="status"
            aria-live="polite"
            className={`measure record mt-2 ${
              moveResult.tone === 'refused' ? 'text-revision' : 'text-body'
            }`}
          >
            {moveResult.message || ' '}
          </p>
        </div>

        {/* ── why it is here ─────────────────────────────────────────── */}
        <div className="border-b border-stock-rule px-6 py-4">
          <h3 className="font-display text-base font-semibold text-body">Why it is here</h3>

          {historyPhase === 'loading' && (
            <p className="record mt-2 text-body-quiet">Reading the stage history…</p>
          )}

          {historyPhase === 'error' && (
            <div className="mt-2">
              <p className="measure record text-revision">{historyError}</p>
              <button
                type="button"
                onClick={() => loadHistory(deal.id)}
                className="record mt-2 bg-ink px-3 py-1.5 text-reverse transition-colors duration-150 hover:bg-ink-raised"
              >
                Try again
              </button>
            </div>
          )}

          {historyPhase === 'ready' && history.length === 0 && (
            <p className="measure record mt-2 text-body-quiet">
              No stage intervals were recorded for this deal. Every move made through the API writes
              one, so an empty history means this deal has not moved since it was opened.
            </p>
          )}

          {historyPhase === 'ready' && history.length > 0 && (
            <>
              <ol className="mt-3">
                {history.map((interval, index) => {
                  const to = stageById.get(interval.stage_id)
                  const from = interval.from_stage_id
                    ? stageById.get(interval.from_stage_id)
                    : undefined
                  const held = span(interval.entered_at, interval.left_at, now)
                  return (
                    <li
                      key={`${interval.stage_id}-${interval.entered_at}-${index}`}
                      className="border-l-2 border-stock-rule py-1 pl-4"
                    >
                      <p className="record text-body">
                        {from ? `${from.name} → ` : 'Opened in '}
                        <span className="text-body">{to?.name ?? shortId(interval.stage_id)}</span>
                      </p>
                      <p className="record text-body-quiet">
                        {sourceLabel(interval.source)} · {stamp(interval.entered_at)} ·{' '}
                        {interval.left_at
                          ? `held ${held ?? 'an unrecorded time'}`
                          : `here ${held ?? 'since then'}`}
                      </p>
                    </li>
                  )
                })}
              </ol>
              <p className="measure record mt-3 text-body-quiet">
                The history records the kind of actor, not which person: the API returns a source
                and not a user, so this pane will not name one. An automation or a classifier can
                only ever appear against the entry stage — the server refuses any non-human source
                for every other column, which is what makes "who decided this was won" answerable
                rather than a matter of trust.
              </p>
            </>
          )}
        </div>

        {/* ── where it came from ─────────────────────────────────────── */}
        <div className="px-6 py-4">
          <h3 className="font-display text-base font-semibold text-body">Where it came from</h3>
          <dl className="mt-2 grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1">
            <Fact label="Campaign">
              {deal.source_campaign_id ? (
                (campaignName(deal.source_campaign_id) ?? (
                  <span title={deal.source_campaign_id}>{shortId(deal.source_campaign_id)}</span>
                ))
              ) : (
                <Unrecorded>No campaign attribution on this deal</Unrecorded>
              )}
            </Fact>
            <Fact label="Step">
              {deal.source_step_index === null ? (
                <Unrecorded>Not recorded</Unrecorded>
              ) : (
                // Step indices are zero-based on the wire; the sequence editor
                // counts from one, so this is written the way an operator reads
                // their own sequence.
                `Step ${deal.source_step_index + 1} of the sequence`
              )}
            </Fact>
            <Fact label="Variant">
              {deal.source_variant_id ? (
                <span title={deal.source_variant_id}>{shortId(deal.source_variant_id)}</span>
              ) : (
                <Unrecorded>Not recorded</Unrecorded>
              )}
            </Fact>
          </dl>

          {deal.source_thread_id ? (
            <button
              type="button"
              onClick={() => setThreadOpen(true)}
              className="record mt-3 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
            >
              Open the conversation
            </button>
          ) : (
            <p className="measure record mt-3 text-body-quiet">
              This deal is not linked to a conversation. Deals opened by hand carry no thread unless
              one was named when they were created.
            </p>
          )}

          <p className="measure record mt-3 text-body-quiet">
            These fields are what the <span className="keyword">deal_*</span> webhooks carry, flat
            and unchanged. This is a pipeline for outbound conversations, not a CRM: when the revenue
            org lives in Salesforce or HubSpot, subscribe there and let this stay the place replies
            get worked.
          </p>
        </div>
      </div>
    </section>
  )
}
