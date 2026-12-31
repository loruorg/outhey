import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ChevronDown, ChevronRight, Download, RotateCcw } from 'lucide-react'
import { count, get, idempotencyKey, messageOf, post } from './api'
import type { BucketFlip, ImportBatch, LeadList, ReconciliationResponse } from './types'
import { bytes, day, importStateTone, stamp } from './quality'
import type { DropReason, ImportRecord, Tallies } from './quality'
import { Announce, Empty, Failed, Figure, Loading } from './QualityUi'
import ImportLedger from './ImportLedger'
import Reconciliation from './Reconciliation'

/**
 * One import, in full: the batch, the per-row outcome, and every rejected row
 * with its named reason and a way back.
 *
 * The binding rule this screen exists to keep is that **no number shrinks
 * without a reason**. Three separate mechanisms serve it here, and each of them
 * is a place the rule could otherwise be broken quietly:
 *
 * 1. The arithmetic is shown, not asserted. `parse_balances` and
 *    `apply_balances` are recomputed server-side from the stored counts; when
 *    either is false this says so in revision red instead of rendering a set of
 *    plausible numbers that happen not to add up.
 * 2. The batch header and the row ledger are counted **separately** and
 *    compared. The header is what the balance sheet projected; the tallies are
 *    what the rows actually say. A shortfall that landed after confirmation
 *    shows up as a disagreement between the two rather than as a number nobody
 *    can source.
 * 3. Every drop bucket is named, clickable down to its rows, and carries
 *    whether it can be recovered — from a closed catalogue the import cannot
 *    add to, because `import_row.reason_code` is a foreign key into it.
 */

interface Props {
  batchId: string
  dropReasons: DropReason[]
  lists: LeadList[]
  /** Open another batch — a parent, or a freshly staged recovery. */
  onOpenBatch: (id: string) => void
  onClose: () => void
}

export default function ImportDetail({
  batchId,
  dropReasons,
  lists,
  onOpenBatch,
  onClose,
}: Props) {
  const [batch, setBatch] = useState<ImportRecord | null>(null)
  const [tallies, setTallies] = useState<Tallies | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [openBucket, setOpenBucket] = useState<string | null>(null)
  const [recovering, setRecovering] = useState<string | null>(null)
  const [child, setChild] = useState<ImportRecord | null>(null)
  const [notice, setNotice] = useState('')
  const [ledgerOutcome, setLedgerOutcome] = useState<string | null>(null)

  const load = useCallback(async () => {
    setState('loading')
    try {
      const [record, counted] = await Promise.all([
        get<ImportRecord>(`/imports/${batchId}`),
        get<Tallies>(`/imports/${batchId}/tallies`),
      ])
      setBatch(record)
      setTallies(counted)
      setState('ready')
    } catch (cause) {
      setError(messageOf(cause, 'This import could not be read.'))
      setState('error')
    }
  }, [batchId])

  useEffect(() => {
    setChild(null)
    setOpenBucket(null)
    void load()
  }, [load])

  const byReason = useMemo(() => {
    const catalogue = new Map(dropReasons.map((reason) => [reason.code, reason]))
    return (tallies?.by_reason ?? [])
      .map((line) => ({ line, reason: catalogue.get(line.key) ?? null }))
      .sort(
        (a, b) =>
          (a.reason?.display_order ?? 9_999) - (b.reason?.display_order ?? 9_999) ||
          b.line.count - a.line.count,
      )
  }, [dropReasons, tallies])

  const observed = useMemo(() => {
    const map = new Map<string, number>()
    for (const line of tallies?.by_outcome ?? []) map.set(line.key, line.count)
    return map
  }, [tallies])

  if (state === 'loading') return <Loading what="the import" />
  if (state === 'error' || batch === null) {
    return <Failed what="This import could not be read." detail={error} onRetry={() => void load()} />
  }

  const counts = batch.counts
  const droppedTotal = counts.rows_dropped + counts.rows_unparseable

  /** Where the header and the ledger disagree. Each one is a real discrepancy. */
  const disagreements = (
    [
      ['created', counts.rows_created],
      ['updated', counts.rows_updated],
      ['dropped', counts.rows_dropped],
    ] as const
  )
    .map(([key, headerValue]) => ({ key, headerValue, ledgerValue: observed.get(key) ?? 0 }))
    .filter((row) => row.headerValue !== row.ledgerValue)

  return (
    <div className="tp-q-settle border border-stock-rule">
      <Announce message={notice} />

      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2 border-b border-stock-rule bg-stock-sunk px-5 py-3">
        <h3 className="font-display text-base font-semibold text-body">
          Import #{count(batch.sequence_number)}
          {batch.file_name !== null && (
            <span className="record ml-2 font-normal text-body-quiet">{batch.file_name}</span>
          )}
        </h3>
        <p className={`record ${importStateTone(batch.state)}`}>
          {batch.state}
          {!batch.has_written_leads && ' · nothing written'}
        </p>
        <button
          type="button"
          onClick={onClose}
          className="record text-body-quiet transition-colors duration-150 hover:text-body"
        >
          Close
        </button>
      </div>

      <div className="px-5 py-4">
        {/* Provenance. */}
        <dl className="record grid max-w-4xl grid-cols-[14rem_1fr] gap-y-1.5">
          <dt className="text-body-quiet">Started</dt>
          <dd className="text-body">{stamp(batch.created_at)}</dd>

          <dt className="text-body-quiet">Source</dt>
          <dd className="text-body">
            {batch.source_kind}
            {batch.file_bytes !== null && ` · ${bytes(batch.file_bytes)}`}
            {batch.detected_delimiter !== null &&
              ` · delimiter ${batch.detected_delimiter === '\t' ? 'tab' : batch.detected_delimiter}`}
            {batch.detected_encoding !== null && ` · ${batch.detected_encoding}`}
            {batch.detection_overridden && ' · detection overridden by hand'}
          </dd>

          <dt className="text-body-quiet">Rules recorded</dt>
          <dd className="text-body">
            duplicates: {batch.dedupe_mode.replace(/_/g, ' ')} · matched against{' '}
            {batch.dedupe_scope.replace(/_/g, ' ')} · lawful basis{' '}
            {batch.lawful_basis.replace(/_/g, ' ')}
          </dd>

          {batch.parent_import_batch_id !== null && (
            <>
              <dt className="text-body-quiet">Recovered from</dt>
              <dd>
                <button
                  type="button"
                  onClick={() => onOpenBatch(batch.parent_import_batch_id ?? '')}
                  className="text-body underline decoration-conformance decoration-2 underline-offset-4 transition-colors duration-150 hover:text-conformance"
                >
                  the import this one re-imports
                </button>
                <span className="ml-2 text-body-quiet">
                  {count(counts.rows_recovered_from_parent)} rows came across
                </span>
              </dd>
            </>
          )}

          <dt className="text-body-quiet">Rejected rows kept</dt>
          <dd className="text-body">
            forever. Successfully imported rows keep their raw payload for{' '}
            {count(batch.raw_retention_days)} days.
          </dd>

          {batch.revertible_until !== null && (
            <>
              <dt className="text-body-quiet">Revertible until</dt>
              <dd className="text-body">{day(batch.revertible_until)}</dd>
            </>
          )}

          {batch.reverted_at !== null && (
            <>
              <dt className="text-body-quiet">Reverted</dt>
              <dd className="text-revision">{stamp(batch.reverted_at)}</dd>
            </>
          )}

          {batch.failure_reason !== null && (
            <>
              <dt className="text-revision">Failed</dt>
              <dd className="text-revision">{batch.failure_reason}</dd>
            </>
          )}
        </dl>

        {/* The arithmetic. */}
        <table className="mt-6 w-full max-w-2xl border-collapse text-left">
          <caption className="record pb-2 text-left text-body-quiet">
            What became of every row. The two sums below are recomputed from the stored counts, not
            asserted.
          </caption>
          <tbody>
            <tr className="border-b border-stock-rule">
              <th scope="row" className="py-2 pr-4 text-left font-normal text-body">
                Rows in file
              </th>
              <td className="py-2 text-right text-body">
                <Figure>{count(counts.rows_in_file)}</Figure>
              </td>
            </tr>
            <tr className="border-b border-stock-rule">
              <th scope="row" className="py-1.5 pr-4 pl-6 text-left font-normal text-body-quiet">
                Parsed
              </th>
              <td className="py-1.5 text-right text-body-quiet">
                <Figure>{count(counts.rows_parsed)}</Figure>
              </td>
            </tr>
            <tr className="border-b border-stock-rule">
              <th scope="row" className="py-1.5 pr-4 pl-6 text-left font-normal">
                <span className={counts.rows_unparseable > 0 ? 'text-revision' : 'text-body-quiet'}>
                  Unparseable
                </span>
              </th>
              <td className="py-1.5 text-right text-body-quiet">
                <Figure>{count(counts.rows_unparseable)}</Figure>
              </td>
            </tr>
            <tr className="border-b border-stock-rule">
              <th scope="row" className="pt-4 pr-4 pb-2 text-left font-normal text-body">
                Created
              </th>
              <td className="pt-4 pb-2 text-right text-body">
                <Figure>{count(counts.rows_created)}</Figure>
              </td>
            </tr>
            <tr className="border-b border-stock-rule">
              <th scope="row" className="py-1.5 pr-4 text-left font-normal text-body">
                Updated
              </th>
              <td className="py-1.5 text-right text-body">
                <Figure>{count(counts.rows_updated)}</Figure>
              </td>
            </tr>
            <tr className="border-b-2 border-ink">
              <th scope="row" className="py-1.5 pr-4 text-left font-normal">
                <span className={counts.rows_dropped > 0 ? 'text-revision' : 'text-body'}>
                  Dropped, every one with a reason
                </span>
              </th>
              <td className="py-1.5 text-right text-body">
                <Figure>{count(counts.rows_dropped)}</Figure>
              </td>
            </tr>
          </tbody>
        </table>

        <p className="measure mt-4 text-body">
          {count(counts.rows_in_file)} rows in the file.{' '}
          {count(counts.rows_created + counts.rows_updated)}{' '}
          {batch.has_written_leads ? 'became leads' : 'would become leads'}.{' '}
          {droppedTotal === 0
            ? 'Nothing was dropped.'
            : `The other ${count(droppedTotal)} did not, and every one of them is named below with its reason.`}
        </p>

        {(!counts.parse_balances || !counts.apply_balances) && (
          <p className="revised measure record mt-4 ml-5 text-revision">
            This import does not balance:{' '}
            {!counts.parse_balances && 'parsed plus unparseable does not equal the rows in the file'}
            {!counts.parse_balances && !counts.apply_balances && '; '}
            {!counts.apply_balances &&
              'created plus updated plus dropped does not equal the rows parsed'}
            . That is a fault, not a rounding difference. Download the rejects file and report
            import #{count(batch.sequence_number)}.
          </p>
        )}

        {counts.counts_are_estimate && (
          <p className="measure record mt-3 text-body">
            These counts are sampled, not a full pass — {count(counts.scanned_rows)} rows scanned so
            far. They are exact before anything is written.
          </p>
        )}

        {disagreements.length > 0 && (
          <div className="revised measure ml-5 mt-4">
            <p className="record text-revision">
              The batch header and the row ledger disagree.
            </p>
            <ul className="record mt-1 text-body-quiet">
              {disagreements.map((row) => (
                <li key={row.key}>
                  {row.key}: the header says {count(row.headerValue)}, the rows count{' '}
                  {count(row.ledgerValue)}
                </li>
              ))}
            </ul>
            <p className="record mt-1 text-body-quiet">
              The header is what the balance sheet projected; the ledger is what happened. A
              difference here is a shortfall that landed after confirmation, and the rows below are
              where it is.
            </p>
          </div>
        )}

        {batch.custom_fields_created.length > 0 && (
          <p className="measure record mt-3 text-body-quiet">
            This import created {count(batch.custom_fields_created.length)} custom field
            {batch.custom_fields_created.length === 1 ? '' : 's'}:{' '}
            {batch.custom_fields_created.join(', ')}.
          </p>
        )}

        {/* Drop buckets. */}
        <div className="mt-8">
          <h4 className="font-display text-base font-semibold text-body">
            Why rows did not make it
          </h4>

          {byReason.length === 0 ? (
            <div className="mt-3">
              <Empty headline="No row was dropped">
                <p>
                  Every parsed row of this file became a lead or updated one. Nothing is missing and
                  there is nothing to recover.
                </p>
              </Empty>
            </div>
          ) : (
            <table className="mt-3 w-full border-collapse text-left">
              <thead>
                <tr className="record text-body-quiet">
                  <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                    Reason
                  </th>
                  <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                    Rows
                  </th>
                  <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                    Recoverable
                  </th>
                </tr>
              </thead>
              <tbody>
                {byReason.map(({ line, reason }) => {
                  const isOpen = openBucket === line.key
                  return (
                    <tr key={line.key} className="align-top">
                      <th scope="row" className="border-b border-stock-rule py-2 pr-4 text-left font-normal">
                        <button
                          type="button"
                          onClick={() => setOpenBucket(isOpen ? null : line.key)}
                          aria-expanded={isOpen}
                          className="inline-flex items-center gap-1.5 text-body transition-colors duration-150 hover:text-conformance"
                        >
                          {isOpen ? (
                            <ChevronDown aria-hidden="true" className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronRight aria-hidden="true" className="h-3.5 w-3.5" />
                          )}
                          {reason?.label ?? line.key}
                        </button>
                        <span className="keyword ml-2">{line.key}</span>
                        {reason !== null && (
                          <p className="measure record mt-1 text-body-quiet">
                            {reason.explanation}
                            {reason.is_policy_choice &&
                              ' This one is a policy you chose, not a fact about the data.'}
                          </p>
                        )}
                        {isOpen && (
                          <div className="mt-3 mb-2">
                            <ImportLedger
                              batchId={batch.id}
                              reasonCode={line.key}
                              expected={line.count}
                            />
                          </div>
                        )}
                      </th>
                      <td className="border-b border-stock-rule py-2 pr-4 text-right">
                        <Figure>{count(line.count)}</Figure>
                      </td>
                      <td className="border-b border-stock-rule py-2">
                        {reason === null ? (
                          <span className="record text-body-quiet">
                            unknown to this build — download the rejects file
                          </span>
                        ) : reason.is_recoverable ? (
                          <button
                            type="button"
                            onClick={() => setRecovering(recovering === line.key ? null : line.key)}
                            className="record text-body underline decoration-conformance decoration-2 underline-offset-4 transition-colors duration-150 hover:text-conformance"
                          >
                            Re-import these {count(line.count)}
                          </button>
                        ) : (
                          <span className="record text-body-quiet">
                            No — but the rows are in the rejects file
                          </span>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}

          {recovering !== null && child === null && (
            <RecoveryForm
              batchId={batch.id}
              reasonCode={recovering}
              lists={lists}
              onCancel={() => setRecovering(null)}
              onStaged={(staged) => {
                setChild(staged)
                setNotice(
                  `Recovery staged as import #${staged.sequence_number}. Nothing has been written.`,
                )
              }}
            />
          )}

          {child !== null && (
            <StagedRecovery
              child={child}
              onOpen={() => onOpenBatch(child.id)}
              onDismiss={() => {
                setChild(null)
                setRecovering(null)
                void load()
              }}
            />
          )}

          <p className="mt-5">
            <a
              href={`/api/v1/leads/imports/${batch.id}/rejects.csv`}
              className="record inline-flex items-center gap-2 border border-stock-rule px-3 py-1.5 text-body transition-colors duration-150 hover:bg-stock-sunk"
            >
              <Download aria-hidden="true" className="h-3.5 w-3.5" />
              Download the rejects file
            </a>
            <span className="record ml-3 text-body-quiet">
              Every original column byte-for-byte, plus `_row_number`, `_reason_code`, `_reason`,
              `_suggested_fix`, `_existing_lead_id`, `_batch_id`. The underscore columns auto-ignore
              on re-import, so a fixed file goes straight back in.
            </span>
          </p>
        </div>

        {/* The whole ledger. */}
        <div className="mt-8 border-t border-stock-rule pt-5">
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
            <h4 className="font-display text-base font-semibold text-body">Every row</h4>
            <button
              type="button"
              onClick={() => setLedgerOutcome(null)}
              aria-current={ledgerOutcome === null ? 'true' : undefined}
              className={`record transition-colors duration-150 ${
                ledgerOutcome === null
                  ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                  : 'text-body-quiet hover:text-body'
              }`}
            >
              all
            </button>
            {(tallies?.by_outcome ?? []).map((line) => (
              <button
                key={line.key}
                type="button"
                onClick={() => setLedgerOutcome(line.key)}
                aria-current={ledgerOutcome === line.key ? 'true' : undefined}
                className={`record transition-colors duration-150 ${
                  ledgerOutcome === line.key
                    ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                    : 'text-body-quiet hover:text-body'
                }`}
              >
                {line.key} {count(line.count)}
              </button>
            ))}
          </div>
          <p className="record mt-2 text-body-quiet">{tallies?.note ?? ''}</p>
          <div className="mt-3">
            <ImportLedger
              key={ledgerOutcome ?? 'all'}
              batchId={batch.id}
              outcome={ledgerOutcome}
              expected={ledgerOutcome === null ? counts.rows_in_file : (observed.get(ledgerOutcome) ?? null)}
            />
          </div>
        </div>
      </div>
    </div>
  )
}

/**
 * The overrides a recovery run may carry.
 *
 * "Allow role addresses this once" is the whole reason this exists: without it,
 * recovering a bucket means changing a workspace policy, running the import,
 * and remembering to change it back. The rules here apply to the recovery batch
 * and to nothing else.
 */
function RecoveryForm({
  batchId,
  reasonCode,
  lists,
  onCancel,
  onStaged,
}: {
  batchId: string
  reasonCode: string
  lists: LeadList[]
  onCancel: () => void
  onStaged: (child: ImportRecord) => void
}) {
  const [allowRole, setAllowRole] = useState(false)
  const [allowDisposable, setAllowDisposable] = useState(false)
  const [dedupeMode, setDedupeMode] = useState('fill_empty')
  const [listId, setListId] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const keyRef = useRef<string | null>(null)

  useEffect(() => {
    keyRef.current = null
  }, [allowRole, allowDisposable, dedupeMode, listId, reasonCode])

  const stage = useCallback(async () => {
    setBusy(true)
    setError('')
    if (keyRef.current === null) keyRef.current = idempotencyKey()
    try {
      const body: Record<string, unknown> = {
        reason_code: reasonCode,
        dedupe_mode: dedupeMode,
        rules: {
          exclude_role_addresses: !allowRole,
          exclude_disposable: !allowDisposable,
        },
      }
      if (listId !== '') body.list_id = listId
      const child = await post<ImportRecord>(
        `/imports/${batchId}/reimport`,
        body,
        keyRef.current,
      )
      onStaged(child)
    } catch (cause) {
      setError(messageOf(cause, 'The recovery was not staged. Nothing was written.'))
    } finally {
      setBusy(false)
    }
  }, [allowDisposable, allowRole, batchId, dedupeMode, listId, onStaged, reasonCode])

  return (
    <div className="tp-q-settle mt-4 border border-stock-rule bg-stock-sunk px-5 py-4">
      <h5 className="font-display text-base font-semibold text-body">
        Re-import <span className="keyword">{reasonCode}</span>
      </h5>
      <p className="measure record mt-2 text-body-quiet">
        This rebuilds a file from the stored source rows and stages it as a new import linked to
        this one. It writes nothing: the recovery lands with its own balance sheet, and confirming
        that sheet is still the only path to a write.
      </p>

      <div className="mt-4 grid max-w-3xl gap-3">
        <label className="record flex items-baseline gap-2 text-body">
          <input
            type="checkbox"
            checked={allowRole}
            onChange={(event) => setAllowRole(event.target.checked)}
            className="accent-[var(--color-conformance)]"
          />
          Allow role addresses in this recovery
          <span className="text-body-quiet">info@, sales@ — for this batch only</span>
        </label>

        <label className="record flex items-baseline gap-2 text-body">
          <input
            type="checkbox"
            checked={allowDisposable}
            onChange={(event) => setAllowDisposable(event.target.checked)}
            className="accent-[var(--color-conformance)]"
          />
          Allow disposable domains in this recovery
        </label>

        <label className="record grid gap-1 text-body-quiet">
          When a lead already exists
          <select
            value={dedupeMode}
            onChange={(event) => setDedupeMode(event.target.value)}
            className="record max-w-sm border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="fill_empty">Fill empty fields only</option>
            <option value="skip">Skip duplicates</option>
            <option value="overwrite_mapped">Overwrite mapped fields</option>
            <option value="allow_duplicate">Create anyway</option>
          </select>
        </label>

        <label className="record grid gap-1 text-body-quiet">
          Send the recovered rows to
          <select
            value={listId}
            onChange={(event) => setListId(event.target.value)}
            className="record max-w-sm border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">wherever the original import sent them</option>
            {lists.map((entry) => (
              <option key={entry.id} value={entry.id}>
                {entry.name}
              </option>
            ))}
          </select>
        </label>
      </div>

      <p className="measure record mt-4 text-body-quiet">
        Suppression is not overridable here. Blocklist entries, unsubscribes, prior hard bounces and
        complaints are enforced on every import, including this one.
      </p>

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <button
          type="button"
          onClick={() => void stage()}
          disabled={busy}
          className="record bg-ink px-4 py-1.5 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-40"
        >
          {busy ? 'Staging…' : 'Stage the recovery'}
        </button>
        <button
          type="button"
          onClick={onCancel}
          className="record text-body-quiet transition-colors duration-150 hover:text-body"
        >
          Cancel
        </button>
      </div>

      {error !== '' && <p className="record mt-3 text-revision">{error}</p>}
    </div>
  )
}

/**
 * The staged recovery, with the balance sheet it has to be read against.
 *
 * The same rule as the first import: the operator reads which rows will land
 * and which will not **before** the write, not after. So the sheet is fetched
 * and rendered here rather than the recovery being confirmed on trust.
 */
function StagedRecovery({
  child,
  onOpen,
  onDismiss,
}: {
  child: ImportRecord
  onOpen: () => void
  onDismiss: () => void
}) {
  const [flat, setFlat] = useState<ImportBatch | null>(null)
  const [recon, setRecon] = useState<ReconciliationResponse | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [flipping, setFlipping] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [written, setWritten] = useState(false)
  const confirmKeyRef = useRef<string | null>(null)

  const load = useCallback(async () => {
    setState('loading')
    try {
      const [batch, sheet] = await Promise.all([
        get<ImportBatch>(`/leads/imports/${child.id}`),
        get<ReconciliationResponse>(`/leads/imports/${child.id}/reconciliation`),
      ])
      setFlat(batch)
      setRecon(sheet)
      setState('ready')
    } catch (cause) {
      setError(messageOf(cause, 'The recovery’s balance sheet did not load.'))
      setState('error')
    }
  }, [child.id])

  useEffect(() => {
    void load()
  }, [load])

  const flip = useCallback(
    (reasonCode: string, included: boolean) => {
      setFlipping(reasonCode)
      void (async () => {
        try {
          await post<BucketFlip>(
            `/leads/imports/${child.id}/buckets/${encodeURIComponent(reasonCode)}`,
            { included },
          )
          await load()
        } catch (cause) {
          setError(messageOf(cause, 'That bucket could not be flipped.'))
        } finally {
          setFlipping(null)
        }
      })()
    },
    [child.id, load],
  )

  const confirm = useCallback(async () => {
    setBusy(true)
    if (confirmKeyRef.current === null) confirmKeyRef.current = idempotencyKey()
    try {
      const applied = await post<ImportBatch>(
        `/leads/imports/${child.id}/confirm`,
        undefined,
        confirmKeyRef.current,
      )
      setFlat(applied)
      setWritten(true)
      await load()
    } catch (cause) {
      setError(messageOf(cause, 'The recovery was not confirmed. Nothing was written.'))
    } finally {
      setBusy(false)
    }
  }, [child.id, load])

  return (
    <div className="tp-q-settle mt-4 border border-stock-rule px-5 py-4">
      <h5 className="font-display text-base font-semibold text-body">
        Recovery staged as import #{count(child.sequence_number)}
      </h5>
      <p className="measure record mt-2 text-body-quiet">
        {count(child.counts.rows_recovered_from_parent)} rows came across from the batch above.
        Nothing has been written yet.
      </p>

      {state === 'loading' && <p className="record mt-3 text-body-quiet">Loading the sheet…</p>}
      {state === 'error' && (
        <div className="mt-3">
          <p className="record text-revision">{error}</p>
          <button
            type="button"
            onClick={onOpen}
            className="record mt-2 border border-stock-rule px-3 py-1 text-body transition-colors duration-150 hover:bg-stock-sunk"
          >
            Open the recovery batch instead
          </button>
        </div>
      )}

      {state === 'ready' && flat !== null && recon !== null && (
        <>
          <div className="mt-4">
            <Reconciliation
              batch={flat}
              lines={recon.data}
              balances={recon.balances}
              onFlip={flip}
              flipping={flipping}
            />
          </div>

          <div className="mt-5 flex flex-wrap items-center gap-3 border-t border-stock-rule pt-4">
            {!flat.has_written_leads && !written ? (
              <button
                type="button"
                onClick={() => void confirm()}
                disabled={busy || !recon.balances}
                className="record bg-conformance px-4 py-1.5 text-ink-deep transition-opacity duration-150 hover:opacity-90 disabled:opacity-40"
              >
                {busy ? 'Writing…' : 'Confirm the recovery'}
              </button>
            ) : (
              <p className="record inline-flex items-center gap-2 text-body">
                <RotateCcw aria-hidden="true" className="h-3.5 w-3.5" />
                Written. {count(flat.rows_created)} created, {count(flat.rows_updated)} updated.
              </p>
            )}
            <button
              type="button"
              onClick={onDismiss}
              className="record text-body-quiet transition-colors duration-150 hover:text-body"
            >
              Done
            </button>
          </div>
        </>
      )}
    </div>
  )
}
