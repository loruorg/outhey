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
  return lines.filter((line) => line.section === section).reduce((total, line) => total + line.row_count, 0)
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

  const figure = (value: number) => <span className="record tabular-nums">{count(value)}</span>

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
          Import #{count(batch.sequence_number)}
        </caption>
        <tbody>
          <tr className="border-b border-stock-rule">
            <th scope="row" className="py-2 pr-4 text-left font-normal text-body">
              Rows in file
            </th>
            <td className="py-2 text-right text-body">{figure(rowsInFile)}</td>
            <td className="w-8" />
          </tr>

          {unparseable > 0 && (
            <tr className="border-b border-stock-rule">
              <th scope="row" className="py-1.5 pr-4 pl-6 text-left font-normal">
                <span className="text-body">Not readable</span>
                <p className="measure record mt-1 text-body-quiet">
                  These rows have a different number of columns. They are in the rejects file.
                </p>
              </th>
              <td className="py-1.5 text-right align-top text-body">{figure(unparseable)}</td>
              <td />
            </tr>
          )}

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
                  {line.is_policy_choice && (
                    <button
                      type="button"
                      disabled={flipping !== null}
                      onClick={() => onFlip(code, !line.is_included)}
                      className="plain ml-1"
                    >
                      {flipping === code ? 'Counting…' : line.is_included ? 'Skip again' : 'Include'}
                    </button>
                  )}
                  {isOpen && (
                    <div className="mt-2 mb-1">
                      <BucketRows batchId={batch.id} reasonCode={code} expected={line.row_count} />
                    </div>
                  )}
                </th>
                <td className="py-1.5 text-right text-body">{figure(line.row_count)}</td>
                <td />
              </tr>
            )
          })}

          <tr className="border-b-2 border-ink">
            <th scope="row" className="pt-5 pr-4 pb-2 text-left heading">
              {phase === 'projected' ? 'Will import' : 'Imported'}
            </th>
            <td className="pt-5 pb-2 text-right heading">{figure(willImport)}</td>
            <td />
          </tr>
        </tbody>
      </table>

      {/* The sentence. Assembled from the numbers above, never rounded. */}
      <p className="measure mt-5 text-body">
        {count(rowsInFile)} rows in the file. {count(willImport)}{' '}
        {phase === 'projected' ? 'will become leads' : 'became leads'}.{' '}
        {droppedTotal + unparseable === 0
          ? 'No rows are skipped.'
          : `The other ${count(droppedTotal + unparseable)} ${phase === 'projected' ? 'will be skipped' : 'were skipped'}. Open a reason to see the rows.`}
      </p>

      {!balances && (
        <p className="revised measure record mt-4 ml-5 text-revision">
          The counts do not match. Do not confirm this import. Download the rejects file and report the
          import number.
        </p>
      )}

      {sampled && (
        <p className="measure record mt-4 text-conformance">
          Counting.
          {scanned?.scanned_rows !== undefined &&
            scanned.scanned_rows !== null &&
            scanned.denominator_rows !== null &&
            ` ${count(scanned.scanned_rows)} of ${count(scanned.denominator_rows)} rows so far.`}
        </p>
      )}

      <p className="measure record mt-4 text-body-quiet">Outhey verifies the addresses after the import.</p>

      {batch.custom_fields_created.length > 0 && (
        <p className="measure record mt-3 text-body-quiet">
          This import creates {count(batch.custom_fields_created.length)} custom field
          {batch.custom_fields_created.length === 1 ? '' : 's'}: {batch.custom_fields_created.join(', ')}.
        </p>
      )}

      <p className="mt-5">
        <a href={`/api/v1/leads/imports/${batch.id}/rejects.csv`} className="secondary">
          <Download aria-hidden="true" className="h-3.5 w-3.5" />
          Download the rejects file
        </a>
        <span className="record ml-3 text-body-quiet">
          The rejects file has your original columns and the reason for each row. Correct the rows and
          import the file again. Outhey ignores the added columns.
        </span>
      </p>
    </div>
  )
}
