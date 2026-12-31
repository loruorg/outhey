import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { ChevronRight } from 'lucide-react'
import { get, isAbort, messageOf, post, runKey } from './api'
import LeadPicker from './LeadPicker'
import type {
  Brief,
  Generation,
  GenerationRun,
  ModelStatus,
  PreviewLead,
  PreviewRun,
  PreviewUnit,
  Prompt,
  PromptVersion,
} from './types'
import { leadLabel } from './types'
import {
  Empty,
  Failed,
  Primary,
  Secondary,
  StatusMark,
  costText,
  count,
  statusLabel,
  statusNote,
} from './ui'

/**
 * The preview loop: write a prompt, run it against a handful of real rows, read
 * every output, and only then commit it to the list.
 *
 * This is the one idea worth copying from the parity target, and copying it
 * badly is worse than not having it. Three properties make it real rather than
 * decorative:
 *
 * 1. **The preview writes nothing.** `POST …/preview` returns `committed:
 *    false` and creates no cells, no cost rows and no review-queue entries. It
 *    does spend tokens, because a preview that did not call the model would be
 *    a preview of nothing — so the token cost is shown, not hidden.
 * 2. **Commit is gated on having read this exact version.** The gate closes
 *    again the moment the version being run changes, because a preview of v2 is
 *    not evidence about v3. That is enforced here, not left to the operator's
 *    memory.
 * 3. **The row count is reconciled.** Ten rows in, seven produced output — the
 *    ledger says which three did not and why, and the reason is the server's
 *    (`missing_inputs`, `validator_failures`, `error`), never a summary this
 *    screen invented.
 *
 * Nothing on this panel renders sample output. Before a run there is an empty
 * state that says what to do; there is no illustrative generation, because a
 * fabricated one would teach exactly the habit this loop exists to break.
 */

/** `MAX_PREVIEW_ROWS` in the backend. */
const PREVIEW_CEILING = 10
/** `MAX_GENERATE_ROWS` in the backend — the ceiling for one commit call. */
const GENERATE_CEILING = 200
/**
 * How many rows this screen will pull into one commit pass.
 *
 * The commit runs in the browser, in batches of `GENERATE_CEILING`, because
 * there is no server-side bulk generation job today. Saying so, and capping the
 * pass at a number a tab can finish, is more honest than starting a run that
 * silently dies when someone closes the window.
 */
const COMMIT_CEILING = 1000

type Stage = 'choose' | 'read' | 'commit'

interface LeadListRow {
  id: string
  name: string
  lead_count: number
  count_is_estimate: boolean
}

/** What the run answered, tied to the version it answered about. */
interface PreviewState {
  run: PreviewRun
  /** The version the preview was actually run against. */
  version: number
  /** The lead ids that went in, so a shrunken result can be reconciled. */
  requested: string[]
  ranAt: number
}

interface CommitProgress {
  done: number
  total: number
  batches: number
  batch: number
}

function sum(values: number[]): number {
  return values.reduce((total, value) => total + value, 0)
}

export default function Preview({
  prompt,
  versions,
  briefs,
  model,
  onCommitted,
}: {
  prompt: Prompt
  versions: PromptVersion[]
  briefs: Brief[]
  model: ModelStatus
  /** Fired after a commit writes rows, so the surrounding screen can re-read. */
  onCommitted: () => void
}): ReactNode {
  const active = useMemo(
    () => versions.find((version) => version.id === prompt.current_version_id) ?? versions[0],
    [versions, prompt.current_version_id],
  )
  const defaultBrief = useMemo(() => briefs.find((brief) => brief.is_default) ?? null, [briefs])

  const [runVersion, setRunVersion] = useState<number | null>(null)
  const [briefId, setBriefId] = useState<string>('')
  const [leadIds, setLeadIds] = useState<string[]>([])
  const [leadIndex, setLeadIndex] = useState<Map<string, PreviewLead>>(new Map())

  const [preview, setPreview] = useState<PreviewState | null>(null)
  const [running, setRunning] = useState(false)
  const [runError, setRunError] = useState('')
  const [openRow, setOpenRow] = useState<string | null>(null)

  const [scope, setScope] = useState<'previewed' | 'list'>('previewed')
  const [lists, setLists] = useState<LeadListRow[]>([])
  const [listId, setListId] = useState('')
  const [committing, setCommitting] = useState(false)
  const [progress, setProgress] = useState<CommitProgress | null>(null)
  const [committed, setCommitted] = useState<Generation[] | null>(null)
  const [commitError, setCommitError] = useState('')
  const stopRef = useRef(false)

  const effectiveVersion = runVersion ?? active?.version ?? null

  // The gate. A preview is evidence about exactly one version; changing the
  // version being run invalidates it, and the commit control closes with it.
  const previewIsCurrent =
    preview !== null && effectiveVersion !== null && preview.version === effectiveVersion

  const stage: Stage = preview === null ? 'choose' : previewIsCurrent ? 'commit' : 'read'

  useEffect(() => {
    if (briefId === '' && defaultBrief !== null) setBriefId(defaultBrief.id)
  }, [briefId, defaultBrief])

  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const response = await get<{ data: LeadListRow[] }>('/lead_lists')
        if (!cancelled) setLists(response.data ?? [])
      } catch {
        // A missing list index only removes one commit scope; it is not worth
        // an error banner over the loop itself.
      }
    })()
    return () => {
      cancelled = true
    }
  }, [])

  const runPreview = useCallback(async () => {
    if (effectiveVersion === null) return
    setRunning(true)
    setRunError('')
    setCommitted(null)
    setCommitError('')
    try {
      const body = {
        lead_ids: leadIds,
        version: effectiveVersion,
        ...(briefId === '' ? {} : { brief_id: briefId }),
      }
      const run = await post<PreviewRun>(`/ai/prompts/${prompt.id}/preview`, body, runKey())
      setPreview({ run, version: run.version, requested: [...leadIds], ranAt: Date.now() })
      setOpenRow(null)
    } catch (cause) {
      if (isAbort(cause)) return
      setRunError(messageOf(cause, 'The preview did not run.'))
    } finally {
      setRunning(false)
    }
  }, [briefId, effectiveVersion, leadIds, prompt.id])

  /** Gather the ids this commit will write, honestly bounded. */
  const gatherCommitIds = useCallback(async (): Promise<string[]> => {
    if (scope === 'previewed') return [...leadIds]
    if (listId === '') return []
    const collected: string[] = []
    let cursor: string | null = null
    while (collected.length < COMMIT_CEILING) {
      const params = new URLSearchParams({ list_id: listId, limit: '200' })
      if (cursor !== null) params.set('cursor', cursor)
      const page: { data: PreviewLead[]; next_cursor: string | null } = await get(
        `/leads?${params.toString()}`,
      )
      for (const lead of page.data ?? []) collected.push(lead.id)
      cursor = page.next_cursor
      if (cursor === null) break
    }
    return collected.slice(0, COMMIT_CEILING)
  }, [leadIds, listId, scope])

  const commit = useCallback(async () => {
    if (effectiveVersion === null) return
    stopRef.current = false
    setCommitting(true)
    setCommitError('')
    setCommitted(null)
    setProgress(null)
    try {
      const ids = await gatherCommitIds()
      if (ids.length === 0) {
        setCommitError('No rows were selected, so nothing was run.')
        return
      }
      const batches = Math.ceil(ids.length / GENERATE_CEILING)
      const rows: Generation[] = []
      for (let index = 0; index < batches; index += 1) {
        if (stopRef.current) break
        const slice = ids.slice(index * GENERATE_CEILING, (index + 1) * GENERATE_CEILING)
        setProgress({ done: index * GENERATE_CEILING, total: ids.length, batch: index + 1, batches })
        const run = await post<GenerationRun>(
          `/ai/prompts/${prompt.id}/generate`,
          {
            lead_ids: slice,
            version: effectiveVersion,
            ...(briefId === '' ? {} : { brief_id: briefId }),
          },
          runKey(),
        )
        rows.push(...(run.data ?? []))
        setProgress({
          done: Math.min((index + 1) * GENERATE_CEILING, ids.length),
          total: ids.length,
          batch: index + 1,
          batches,
        })
      }
      setCommitted(rows)
      onCommitted()
    } catch (cause) {
      if (!isAbort(cause)) setCommitError(messageOf(cause, 'The run did not finish.'))
    } finally {
      setCommitting(false)
    }
  }, [briefId, effectiveVersion, gatherCommitIds, onCommitted, prompt.id])

  const units = preview?.run.data ?? []
  const ledger = useMemo(() => {
    const byStatus = new Map<string, PreviewUnit[]>()
    for (const unit of units) {
      const bucket = byStatus.get(unit.status) ?? []
      bucket.push(unit)
      byStatus.set(unit.status, bucket)
    }
    return byStatus
  }, [units])

  const tokensIn = sum(units.map((unit) => unit.tokens_in))
  const tokensOut = sum(units.map((unit) => unit.tokens_out))
  const priced = units.filter((unit) => unit.cost_source !== 'none')
  const unpriced = units.length - priced.length
  const missingFromResponse = (preview?.requested.length ?? 0) - units.length

  const chosenListRow = lists.find((row) => row.id === listId) ?? null

  const canRun =
    model.configured &&
    !model.limit_resets_at &&
    !running &&
    leadIds.length > 0 &&
    effectiveVersion !== null

  const runBlockedBecause = model.limit_resets_at
    ? 'The server reached its monthly model request limit. Try again next month.'
    : !model.configured
      ? 'Configure a model to run this prompt.'
      : effectiveVersion === null
        ? 'This prompt has no version to run.'
        : leadIds.length === 0
          ? 'Choose at least one real lead first.'
          : undefined

  return (
    <div>
      {/* The loop, as three stages. The indicator moves because the state
          moved — it is the only thing on this panel that animates. */}
      <ol className="flex flex-wrap items-center gap-x-2 gap-y-1" aria-label="The preview loop">
        {(
          [
            ['choose', 'Choose rows'],
            ['read', 'Read the output'],
            ['commit', 'Commit'],
          ] as const
        ).map(([id, label], index) => {
          const reached =
            id === 'choose' ||
            (id === 'read' && preview !== null) ||
            (id === 'commit' && stage === 'commit')
          const isCurrent = stage === id
          return (
            <li key={id} className="flex items-center gap-2">
              {index > 0 && <ChevronRight aria-hidden="true" className="size-3.5 text-body-quiet" />}
              <span
                aria-current={isCurrent ? 'step' : undefined}
                className={`record inline-flex items-center gap-1.5 tracking-[0.06em] uppercase ${
                  isCurrent ? 'text-body' : reached ? 'text-body-quiet' : 'text-body-quiet/60'
                }`}
              >
                <span
                  aria-hidden="true"
                  className={`tp-step inline-block h-1.5 w-6 ${
                    isCurrent ? 'bg-conformance' : reached ? 'bg-body-quiet/50' : 'bg-stock-rule'
                  }`}
                  data-current={isCurrent ? 'true' : 'false'}
                />
                {index + 1}. {label}
              </span>
            </li>
          )
        })}
      </ol>

      {/* Stage 1 — what is being run, and against whom. */}
      <div className="mt-6 flex flex-wrap items-end gap-x-6 gap-y-3">
        <div>
          <label htmlFor="tp-run-version" className="record block text-body-quiet">
            Version to run
          </label>
          <select
            id="tp-run-version"
            value={effectiveVersion ?? ''}
            onChange={(event) => setRunVersion(Number(event.target.value))}
            className="record mt-1 border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            {versions.map((version) => (
              <option key={version.id} value={version.version}>
                v{version.version}
                {version.id === prompt.current_version_id ? ' (active)' : ''}
                {version.retired_at !== null ? ' (retired)' : ''} · {version.model_id}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="tp-run-brief" className="record block text-body-quiet">
            Brief grounding it
          </label>
          <select
            id="tp-run-brief"
            value={briefId}
            onChange={(event) => setBriefId(event.target.value)}
            className="record mt-1 border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">none — the model gets no business context</option>
            {briefs.map((brief) => (
              <option key={brief.id} value={brief.id}>
                {brief.name}
                {brief.is_default ? ' (default)' : ''}
              </option>
            ))}
          </select>
        </div>
      </div>

      {briefId === '' && (
        <p className="measure record mt-2 text-body-quiet">
          With no brief, the model is told nothing about your offer, your audience or what disqualifies a
          prospect. Output will still arrive; it will just be grounded on the template alone, and the run
          records that it was.
        </p>
      )}

      <div className="mt-6">
        <h3 className="record text-body-quiet">
          Rows to preview against — real leads, up to {PREVIEW_CEILING}
        </h3>
        <div className="mt-2">
          <LeadPicker
            selected={leadIds}
            onChange={(next, known) => {
              setLeadIds(next)
              // Keep every lead we have ever seen: the picker's page changes
              // under a search, and a result row still has to be nameable.
              setLeadIndex((prev) => {
                const merged = new Map(prev)
                for (const lead of known) merged.set(lead.id, lead)
                return merged
              })
            }}
            limit={PREVIEW_CEILING}
          />
        </div>
      </div>

      <div className="mt-6 flex flex-wrap items-center gap-3">
        <Primary onClick={() => void runPreview()} disabled={!canRun} title={runBlockedBecause}>
          {running ? 'Running…' : 'Run preview'}
        </Primary>
        <span className="record text-body-quiet">
          Calls the model and writes nothing — no cells, no cost rows, no review queue entries. Tokens are
          spent, and shown below.
        </span>
      </div>

      {runBlockedBecause !== undefined && (
        <p className="measure record mt-2 text-body-quiet">{runBlockedBecause}</p>
      )}

      {/* Stage 2 — the output, read row by row. */}
      <div className="mt-8" aria-live="polite">
        {runError !== '' && (
          <Failed what="The preview" detail={runError} onRetry={() => void runPreview()} />
        )}

        {runError === '' && preview === null && !running && (
          <Empty title="Nothing has been run yet">
            <p>
              Choose rows above and run a preview. Output appears here only after the model has actually
              produced it — this screen never shows an example generation, because an example is the one
              thing that would teach you to trust text you have not read.
            </p>
          </Empty>
        )}

        {preview !== null && (
          <div className="tp-settle">
            {!previewIsCurrent && (
              <p className="record border-l-2 border-revision pl-3 text-revision">
                This preview was run against v{preview.version}; you are now set to run v{effectiveVersion}.
                It is no longer evidence about what would be committed, so committing is closed until you
                preview v{effectiveVersion}.
              </p>
            )}

            {/* The ledger. No number shrinks without a reason. */}
            <table className="mt-4 w-full border-collapse text-left">
              <caption className="record pb-2 text-left text-body-quiet">
                v{preview.version} against {count(preview.requested.length)}{' '}
                {preview.requested.length === 1 ? 'row' : 'rows'} · nothing was written
              </caption>
              <tbody>
                <tr className="border-b border-stock-rule">
                  <th scope="row" className="record py-1.5 pr-4 text-left font-normal text-body">
                    Rows sent
                  </th>
                  <td className="record py-1.5 text-right tabular-nums text-body">
                    {count(preview.requested.length)}
                  </td>
                  <td className="record py-1.5 pl-4 text-body-quiet" />
                </tr>
                {missingFromResponse > 0 && (
                  <tr className="border-b border-stock-rule">
                    <th scope="row" className="record py-1.5 pr-4 pl-6 text-left font-normal text-body">
                      Not returned
                      <span className="keyword ml-2 text-revision">UNACCOUNTED</span>
                    </th>
                    <td className="record py-1.5 text-right tabular-nums text-body">
                      {count(missingFromResponse)}
                    </td>
                    <td className="measure record py-1.5 pl-4 text-body-quiet">
                      The server returned fewer rows than were sent. That is not expected; do not treat the
                      rows below as covering the whole selection.
                    </td>
                  </tr>
                )}
                {[...ledger.entries()].map(([status, rows]) => (
                  <tr key={status} className="border-b border-stock-rule">
                    <th scope="row" className="record py-1.5 pr-4 pl-6 text-left font-normal">
                      <StatusMark status={status} />
                    </th>
                    <td className="record py-1.5 text-right tabular-nums text-body">
                      {count(rows.length)}
                    </td>
                    <td className="measure record py-1.5 pl-4 text-body-quiet">{statusNote(status)}</td>
                  </tr>
                ))}
                <tr className="border-b border-stock-rule">
                  <th scope="row" className="record py-1.5 pr-4 text-left font-normal text-body">
                    Tokens
                  </th>
                  <td className="record py-1.5 text-right tabular-nums text-body">
                    {count(tokensIn + tokensOut)}
                  </td>
                  <td className="record py-1.5 pl-4 text-body-quiet">
                    {count(tokensIn)} in · {count(tokensOut)} out, as the endpoint reported them
                  </td>
                </tr>
                <tr className="border-b border-stock-rule">
                  <th scope="row" className="record py-1.5 pr-4 text-left font-normal text-body">
                    Cost of this sample
                  </th>
                  <td className="record py-1.5 text-right tabular-nums text-body">
                    {priced.length === 0 ? '—' : count(priced.length)}
                  </td>
                  <td className="measure record py-1.5 pl-4 text-body-quiet">
                    {priced.length === 0
                      ? 'No row was priced, so this sample has no cost figure. That is “nobody priced it”, not “it was free”.'
                      : `${count(priced.length)} of ${count(units.length)} rows priced${
                          unpriced > 0
                            ? `; the cost of the other ${count(unpriced)} is unknown and is not counted as zero`
                            : ''
                        }.`}
                  </td>
                </tr>
              </tbody>
            </table>

            {/* Per-row output. This is the part the operator is here to read. */}
            <ul className="mt-6 border-t border-stock-rule">
              {units.map((unit) => {
                const isOpen = openRow === unit.lead_id
                return (
                  <li key={unit.lead_id} className="border-b border-stock-rule py-3">
                    <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
                      <StatusMark status={unit.status} />
                      <span className="record text-body">
                        {leadLabel(leadIndex.get(unit.lead_id), unit.lead_id)}
                      </span>
                      <span className="record ml-auto text-body-quiet">
                        {count(unit.tokens_in)} in · {count(unit.tokens_out)} out ·{' '}
                        {costText(unit.cost_amount, unit.cost_currency, unit.cost_source)}
                      </span>
                      <button
                        type="button"
                        onClick={() => setOpenRow(isOpen ? null : unit.lead_id)}
                        aria-expanded={isOpen}
                        className="record text-body-quiet transition-colors duration-150 hover:text-body"
                      >
                        {isOpen ? 'Hide the prompt sent' : 'Show the prompt sent'}
                      </button>
                    </div>

                    {unit.output !== null && unit.output !== '' && (
                      <p className="measure mt-2 border-l-2 border-stock-rule pl-3 text-body">
                        {unit.output}
                      </p>
                    )}

                    {unit.missing_inputs.length > 0 && (
                      <p className="measure record mt-2 text-body-quiet">
                        Skipped before any token was spent: this lead has no{' '}
                        {unit.missing_inputs.join(', ')}. Nothing was charged for it.
                      </p>
                    )}

                    {unit.validator_failures.length > 0 && (
                      <p className="measure record mt-2 text-conformance">
                        Held by your validators: {unit.validator_failures.join(', ')}.
                      </p>
                    )}

                    {unit.advisory_flags.length > 0 && (
                      <p className="measure record mt-2 text-body-quiet">
                        Advisories: {unit.advisory_flags.join(', ')}. These do not block the row.
                      </p>
                    )}

                    {unit.error !== null && (
                      <p className="measure record mt-2 text-revision">{unit.error}</p>
                    )}

                    {isOpen && (
                      <div className="tp-reveal mt-2">
                        <div>
                          <p className="record text-body-quiet">
                            The prompt exactly as it was sent, so a bad answer is reproducible without
                            guessing what the template rendered to:
                          </p>
                          <pre className="record mt-1 overflow-x-auto border border-stock-rule bg-stock-sunk px-3 py-2 whitespace-pre-wrap text-body">
                            {unit.rendered_prompt}
                          </pre>
                        </div>
                      </div>
                    )}
                  </li>
                )
              })}
            </ul>
          </div>
        )}
      </div>

      {/* Stage 3 — commit, only once this version has been read. */}
      {preview !== null && (
        <div className="mt-8 border-t border-stock-rule pt-6">
          <h3 className="font-display text-base font-semibold text-body">Commit</h3>
          <p className="measure record mt-1 text-body-quiet">
            Writes a cell per lead, records the cost, and{' '}
            {prompt.require_review
              ? 'puts every produced line into the review queue, because this prompt requires review.'
              : 'marks every produced line as not requiring review — this prompt has review switched off, so nothing will be read before a campaign can use it.'}
          </p>

          {!prompt.require_review && (
            <p className="measure record mt-2 border-l-2 border-revision pl-3 text-revision">
              Generated text reaching a campaign unreviewed is a reputation risk you cannot recall. Switch
              review back on in this prompt's settings unless you have a specific reason not to.
            </p>
          )}

          <fieldset className="mt-4">
            <legend className="record text-body-quiet">Rows to write</legend>
            <label className="record mt-1 flex items-baseline gap-2 text-body">
              <input
                type="radio"
                name="tp-commit-scope"
                checked={scope === 'previewed'}
                onChange={() => setScope('previewed')}
                className="accent-[var(--color-conformance)]"
              />
              The {count(preview.requested.length)} rows you just read
            </label>
            <label className="record mt-1 flex items-baseline gap-2 text-body">
              <input
                type="radio"
                name="tp-commit-scope"
                checked={scope === 'list'}
                onChange={() => setScope('list')}
                disabled={lists.length === 0}
                className="accent-[var(--color-conformance)]"
              />
              A whole lead list
              {lists.length === 0 && (
                <span className="text-body-quiet">— no lists in this workspace yet</span>
              )}
            </label>
            {scope === 'list' && (
              <div className="mt-2 pl-6">
                <label htmlFor="tp-commit-list" className="sr-only">
                  Lead list
                </label>
                <select
                  id="tp-commit-list"
                  value={listId}
                  onChange={(event) => setListId(event.target.value)}
                  className="record border border-stock-rule bg-stock px-2 py-1 text-body"
                >
                  <option value="">choose a list</option>
                  {lists.map((row) => (
                    <option key={row.id} value={row.id}>
                      {row.name} · {count(row.lead_count)}
                      {row.count_is_estimate ? ' (estimated)' : ''}
                    </option>
                  ))}
                </select>
                <p className="measure record mt-2 text-body-quiet">
                  There is no server-side bulk generation job today, so this runs from your browser in
                  batches of {count(GENERATE_CEILING)} and stops at {count(COMMIT_CEILING)} rows in one
                  pass. Keep the tab open; closing it stops the run where it got to, and the rows already
                  written stay written.
                  {chosenListRow?.count_is_estimate === true &&
                    ' That list’s size is a planner estimate, so the number of rows written may differ from it.'}
                </p>
              </div>
            )}
          </fieldset>

          <div className="mt-4 flex flex-wrap items-center gap-3">
            <Primary
              onClick={() => void commit()}
              disabled={
                !previewIsCurrent ||
                committing ||
                !model.configured ||
                !!model.limit_resets_at ||
                (scope === 'list' && listId === '')
              }
              title={
                previewIsCurrent
                  ? undefined
                  : `Preview v${effectiveVersion} first — a preview of v${preview.version} is not evidence about it.`
              }
            >
              {committing ? 'Writing…' : `Generate and record${prompt.require_review ? ' for review' : ''}`}
            </Primary>
            {committing && (
              <Secondary onClick={() => (stopRef.current = true)}>Stop after this batch</Secondary>
            )}
            {!previewIsCurrent && (
              <span className="record text-body-quiet">
                Closed until v{effectiveVersion} has been previewed.
              </span>
            )}
          </div>

          {progress !== null && (
            <p className="record mt-3 text-body-quiet" aria-live="polite">
              Batch {count(progress.batch)} of {count(progress.batches)} · {count(progress.done)} of{' '}
              {count(progress.total)} rows
              <span
                role="progressbar"
                aria-valuenow={progress.done}
                aria-valuemin={0}
                aria-valuemax={progress.total}
                aria-label="Rows written"
                className="mt-1 block h-1 w-full max-w-md bg-stock-rule"
              >
                <span
                  className="tp-progress block h-1 bg-conformance"
                  style={{
                    width: `${progress.total === 0 ? 0 : Math.round((progress.done / progress.total) * 100)}%`,
                  }}
                />
              </span>
            </p>
          )}

          {commitError !== '' && (
            <div className="mt-3">
              <Failed what="The run" detail={commitError} />
            </div>
          )}

          {committed !== null && (
            <div className="tp-settle mt-4" aria-live="polite">
              <p className="record text-body">
                {count(committed.length)} {committed.length === 1 ? 'row' : 'rows'} written.
              </p>
              <ul className="measure record mt-1 text-body-quiet">
                {[...new Set(committed.map((row) => row.status))].map((status) => (
                  <li key={status}>
                    {count(committed.filter((row) => row.status === status).length)}{' '}
                    {statusLabel(status).toLowerCase()} — {statusNote(status)}
                  </li>
                ))}
              </ul>
              {committed.some((row) => row.status === 'ok') && prompt.require_review && (
                <p className="measure record mt-2 text-body-quiet">
                  Every produced line is now in the review queue. Nothing there is usable by a campaign
                  until a person has read it.
                </p>
              )}
            </div>
          )}
        </div>
      )}

      <style>{`
        @media (prefers-reduced-motion: no-preference) {
          /* The stage marker widens as the loop advances: the movement is the
             state change, not decoration. */
          .tp-step { transition: background-color 200ms var(--ease-settle), transform 200ms var(--ease-settle); transform-origin: left center; }
          .tp-step[data-current='true'] { transform: scaleX(1.35); }
          /* Progress is a real fraction of a real total, so it may move. */
          .tp-progress { transition: width 240ms var(--ease-settle); }
        }
      `}</style>
    </div>
  )
}
