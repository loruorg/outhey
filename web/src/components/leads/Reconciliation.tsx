import { useMemo, useState } from 'react'
import { ChevronDown, ChevronRight, Download } from 'lucide-react'
import { count } from './api'
import type { ImportBatch, ReconciliationLine } from './types'
import BucketRows from './BucketRows'

/**
 * The balance sheet.
 *
 * The binding product rule: **no number shrinks without a named, clickable,
 * recoverable reason.** This component is where that rule is either kept or
 * broken, so it is written to make breaking it hard:
 *
 * - Every drop bucket renders its reason code, its label, its count, and a
 *   control that opens the individual rows. There is no "other" row and no
 *   rounding.
 * - `balances` comes from the server, recomputed there from the stored lines.
 *   When it is false this component says so in revision red instead of
 *   rendering a set of plausible numbers.
 * - Counts that are sampled say they are sampled, with the scanned denominator.
 * - The whole sheet is `projected` until a write happens. Verification resolves
 *   *after* the write, which is stated rather than left to be discovered.
 */

interface Props {
  batch: ImportBatch
  lines: ReconciliationLine[]
  balances: boolean
  onFlip: (reasonCode: string, included: boolean) => void
  flipping: string | null
}

function sum(lines: ReconciliationLine[], section: string): number {
  return lines
    .filter((line) => line.section === section)
    .reduce((total, line) => total + line.row_count, 0)
}

export default function Reconciliation({ batch, lines, balances, onFlip, flipping }: Props) {
  const [openBucket, setOpenBucket] = useState<string | null>(null)

  // `resolved` lines only exist after the write. Showing the newest phase the
  // server has, and naming it, beats guessing which one the operator meant.
  const phase = lines.some((line) => line.phase === 'resolved') ? 'resolved' : 'projected'
  const shown = useMemo(
    () => lines.filter((line) => line.phase === phase).sort((a, b) => a.display_order - b.display_order),
    [lines, phase],
  )

  const rowsInFile = sum(shown, 'rows_in_file')
  const candidates = sum(shown, 'candidates')
  const created = sum(shown, 'created')
  const updated = sum(shown, 'updated')
  const dropped = shown.filter((line) => line.section === 'dropped')
  const droppedTotal = dropped.reduce((total, line) => total + line.row_count, 0)
  const willImport = created + updated
  const unparseable = Math.max(0, rowsInFile - candidates)
  const sampled = shown.some((line) => line.count_is_estimate)
  const scanned = shown.find((line) => line.scanned_rows !== null)

  const figure = (value: number) => (
    <span className="record tabular-nums">{count(value)}</span>
  )

  return (
    <div className="tp-settle">
      <style>{`
        /* The single authored moment on this surface: the sheet settles, the
           way a printed page does. Content is visible by default, so a failed
           animation costs the reader nothing. */
        @media (prefers-reduced-motion: no-preference) {
          .tp-settle { animation: tp-settle 380ms cubic-bezier(0.16, 1, 0.3, 1) both; }
          @keyframes tp-settle {
            from { opacity: 0; transform: translateY(0.6rem); filter: blur(6px); }
            to   { opacity: 1; transform: none; filter: none; }
          }
        }
      `}</style>

      <table className="w-full border-collapse text-left">
        <caption className="record pb-3 text-left text-body-quiet">
          Import #{count(batch.sequence_number)} · {phase === 'projected' ? 'projected' : 'resolved'}{' '}
          balance sheet
          {phase === 'projected' && ' · nothing has been written to the workspace yet'}
        </caption>
        <tbody>
          <tr className="border-b border-stock-rule">
            <th scope="row" className="py-2 pr-4 text-left font-normal text-body">
              Rows in file
            </th>
            <td className="py-2 text-right text-body">{figure(rowsInFile)}</td>
            <td className="w-8" />
          </tr>

          <tr className="border-b border-stock-rule">
            <th scope="row" className="py-1.5 pr-4 pl-6 text-left font-normal text-body-quiet">
              Parsed
            </th>
            <td className="py-1.5 text-right text-body-quiet">{figure(candidates)}</td>
            <td />
          </tr>

          {unparseable > 0 && (
            <tr className="border-b border-stock-rule">
              <th scope="row" className="py-1.5 pr-4 pl-6 text-left font-normal">
                <span className="text-body">Unparseable</span>
                <span className="keyword ml-2 text-revision">PARSE_ERROR</span>
                <p className="measure record mt-1 text-body-quiet">
                  A row whose field count does not match the header. Padding it would invent values;
                  these are kept in the ledger and carried in the rejects file with the reason.
                </p>
              </th>
              <td className="py-1.5 text-right align-top text-body">{figure(unparseable)}</td>
              <td />
            </tr>
          )}

          <tr className="border-b border-stock-rule">
            <th scope="row" className="pt-5 pr-4 pb-2 text-left font-normal text-body">
              Candidates
            </th>
            <td className="pt-5 pb-2 text-right text-body">{figure(candidates)}</td>
            <td />
          </tr>

          <tr className="border-b border-stock-rule">
            <th scope="row" className="py-1.5 pr-4 pl-6 text-left font-normal text-body-quiet">
              New leads
            </th>
            <td className="py-1.5 text-right text-body-quiet">{figure(created)}</td>
            <td />
          </tr>
          <tr className="border-b border-stock-rule">
            <th scope="row" className="py-1.5 pr-4 pl-6 text-left font-normal text-body-quiet">
              Existing leads updated
            </th>
            <td className="py-1.5 text-right text-body-quiet">{figure(updated)}</td>
            <td />
          </tr>

          {dropped.map((line) => {
            const code = line.reason_code ?? line.label
            const isOpen = openBucket === code
            return (
              <tr key={code} className="border-b border-stock-rule align-top">
                <th scope="row" className="py-1.5 pr-4 pl-6 text-left font-normal">
                  <button
                    type="button"
                    onClick={() => setOpenBucket(isOpen ? null : code)}
                    aria-expanded={isOpen}
                    className="inline-flex items-center gap-1.5 text-body transition-colors duration-150 hover:text-conformance"
                  >
                    {isOpen ? (
                      <ChevronDown aria-hidden="true" className="h-3.5 w-3.5" />
                    ) : (
                      <ChevronRight aria-hidden="true" className="h-3.5 w-3.5" />
                    )}
                    {line.label}
                  </button>
                  {line.reason_code !== null && (
                    <span className="keyword ml-2">{line.reason_code}</span>
                  )}
                  {line.is_policy_choice && (
                    <button
                      type="button"
                      disabled={flipping !== null}
                      onClick={() => onFlip(code, !line.is_included)}
                      className="record ml-3 border border-stock-rule px-2 py-0.5 text-conformance transition-colors duration-150 hover:bg-stock-sunk disabled:opacity-40"
                    >
                      {flipping === code
                        ? 'recomputing…'
                        : line.is_included
                          ? 'exclude again'
                          : 'include these after all'}
                    </button>
                  )}
                  {isOpen && (
                    <div className="mt-2 mb-1">
                      <BucketRows
                        batchId={batch.id}
                        reasonCode={code}
                        expected={line.row_count}
                      />
                    </div>
                  )}
                </th>
                <td className="py-1.5 text-right text-body">{figure(line.row_count)}</td>
                <td />
              </tr>
            )
          })}

          <tr className="border-b-2 border-ink">
            <th scope="row" className="pt-5 pr-4 pb-2 text-left font-display text-lg font-semibold">
              {phase === 'projected' ? 'Will import' : 'Imported'}
            </th>
            <td className="pt-5 pb-2 text-right font-display text-lg font-semibold">
              {figure(willImport)}
            </td>
            <td />
          </tr>
        </tbody>
      </table>

      {/* The sentence. Assembled from the numbers above, never rounded. */}
      <p className="measure mt-5 text-body">
        {count(rowsInFile)} rows in the file. {count(willImport)}{' '}
        {phase === 'projected' ? 'will become leads' : 'became leads'}.{' '}
        {droppedTotal + unparseable === 0
          ? 'Nothing was dropped.'
          : `The other ${count(droppedTotal + unparseable)} ${
              phase === 'projected' ? 'will not' : 'did not'
            }, and every one of them is named above with its reason. Open a reason to read the rows.`}
      </p>

      {!balances && (
        <p className="revised measure record mt-4 ml-5 text-revision">
          This sheet does not balance: the sections do not add up to the candidate count. That is a
          planner fault, not a rounding difference. Do not confirm this batch — download the rejects
          file and report the batch number.
        </p>
      )}

      {sampled && (
        <p className="measure record mt-4 text-conformance">
          These counts are sampled, not a full pass.
          {scanned?.scanned_rows !== undefined &&
            scanned.scanned_rows !== null &&
            scanned.denominator_rows !== null &&
            ` ${count(scanned.scanned_rows)} of ${count(scanned.denominator_rows)} rows scanned so far.`}{' '}
          They will be exact before anything is written.
        </p>
      )}

      <p className="measure record mt-4 text-body-quiet">
        Verification is not in this sheet. It resolves after the write, so the batch carries a
        post-verification delta rather than this page showing a balanced total and a slice
        disappearing afterwards.
      </p>

      {batch.custom_fields_created.length > 0 && (
        <p className="measure record mt-3 text-body-quiet">
          This import creates {count(batch.custom_fields_created.length)} custom field
          {batch.custom_fields_created.length === 1 ? '' : 's'}:{' '}
          {batch.custom_fields_created.join(', ')}.
        </p>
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
          `_suggested_fix`, `_existing_lead_id`, `_batch_id`. The underscore columns auto-ignore on
          re-import, so a fixed file goes straight back in.
        </span>
      </p>
    </div>
  )
}
