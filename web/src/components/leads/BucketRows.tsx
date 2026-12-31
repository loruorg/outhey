import { useCallback, useEffect, useState } from 'react'
import { count, get, messageOf } from './api'
import type { ImportRow } from './types'

const PAGE = 50

interface Props {
  batchId: string
  reasonCode: string
  /** How many rows the balance sheet says are in this bucket. */
  expected: number
}

/**
 * The rows behind one drop bucket, by name.
 *
 * This component is the whole argument of the import screen in miniature. A
 * bucket that says "41 suppressed" is a number; a bucket that lists row 118,
 * `dana@acme.example`, "on the blocklist since 4 Mar", is an answer. The
 * competitor reports the shortfall as a smaller total after the write; here the
 * five rows that will not make it are readable before it.
 */
export default function BucketRows({ batchId, reasonCode, expected }: Props) {
  const [rows, setRows] = useState<ImportRow[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [more, setMore] = useState(false)

  const load = useCallback(
    async (after: number | null) => {
      try {
        const params = new URLSearchParams({
          reason_code: reasonCode,
          limit: String(PAGE),
        })
        if (after !== null) params.set('after', String(after))
        const page = await get<ImportRow[]>(
          `/leads/imports/${batchId}/rows?${params.toString()}`,
        )
        setRows((prev) => (after === null ? page : [...prev, ...page]))
        setMore(page.length === PAGE)
        setState('ready')
      } catch (cause) {
        setError(messageOf(cause, 'The rows in this bucket did not load.'))
        setState('error')
      }
    },
    [batchId, reasonCode],
  )

  useEffect(() => {
    void load(null)
  }, [load])

  const identify = (row: ImportRow): string => {
    const raw = row.raw
    if (raw === null) return '—'
    for (const key of ['email', 'Email', 'email_address', 'Email Address']) {
      const value = raw[key]
      if (value !== undefined && value.trim() !== '') return value
    }
    const first = Object.values(raw).find((value) => value.trim() !== '')
    return first ?? '—'
  }

  return (
    <div className="border-l-2 border-stock-rule bg-stock-sunk px-5 py-3">
      {state === 'loading' && <p className="record text-body-quiet">Loading the rows…</p>}
      {state === 'error' && <p className="record text-revision">{error}</p>}

      {state === 'ready' && rows.length === 0 && (
        <p className="record text-body-quiet">
          The ledger has no stored rows for this bucket. The rejects file carries them.
        </p>
      )}

      {state === 'ready' && rows.length > 0 && (
        <>
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="record text-body-quiet">
                <th scope="col" className="py-1 pr-4 font-normal">
                  Row
                </th>
                <th scope="col" className="py-1 pr-4 font-normal">
                  Value
                </th>
                <th scope="col" className="py-1 font-normal">
                  What happened, and what fixes it
                </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row) => (
                <tr key={row.row_number} className="align-top">
                  <td className="record border-t border-stock-rule py-1.5 pr-4 whitespace-nowrap text-body-quiet">
                    #{count(row.row_number)}
                  </td>
                  <td className="record border-t border-stock-rule py-1.5 pr-4 text-body">
                    {identify(row)}
                  </td>
                  <td className="border-t border-stock-rule py-1.5">
                    <span className="text-body-quiet">{row.reason_detail ?? row.outcome}</span>
                    {row.suggested_fix !== null && (
                      <span className="ml-2 text-conformance">{row.suggested_fix}</span>
                    )}
                    {row.existing_lead_id !== null && (
                      <span className="record ml-2 text-body-quiet">
                        collides with an existing lead
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <p className="record mt-2 text-body-quiet">
            {count(rows.length)} of {count(expected)} shown.
            {more && ' '}
            {more && (
              <button
                type="button"
                onClick={() => {
                  const last = rows[rows.length - 1]
                  if (last !== undefined) void load(last.row_number)
                }}
                className="text-conformance transition-colors duration-150 hover:text-body"
              >
                Show more
              </button>
            )}
          </p>
        </>
      )}
    </div>
  )
}
