import { useCallback, useState } from 'react'
import { get, messageOf } from './api'
import type { Explanation } from './types'

/**
 * "Why is this lead not here?"
 *
 * `GET /leads/explain` answers for **any** address, whether or not a lead
 * exists: every import row that ever carried it, the reason each was dropped,
 * whether that reason is recoverable, and the suppression entry if one applies.
 *
 * It lives on the grid rather than on the import screen because that is when
 * the question gets asked — days later, by someone who did not run the import
 * and is looking at a list that is one person short.
 */
export default function ExplainPanel() {
  const [address, setAddress] = useState('')
  const [answer, setAnswer] = useState<Explanation | null>(null)
  const [state, setState] = useState<'idle' | 'asking' | 'answered' | 'error'>('idle')
  const [error, setError] = useState('')

  const ask = useCallback(async () => {
    const email = address.trim()
    if (email === '') return
    setState('asking')
    setError('')
    try {
      const explanation = await get<Explanation>(`/leads/explain?email=${encodeURIComponent(email)}`)
      setAnswer(explanation)
      setState('answered')
    } catch (cause) {
      setError(messageOf(cause, 'That address could not be looked up.'))
      setState('error')
    }
  }, [address])

  return (
    <div className="pt-4">
      <p className="measure text-body-quiet">
        Type any address. The answer covers every import row that ever carried it, the reason each
        was dropped, and whether it can be recovered — including for an address that has no lead at
        all.
      </p>

      <div className="mt-3 flex flex-wrap items-center gap-3">
        <input
          value={address}
          onChange={(event) => setAddress(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter') void ask()
          }}
          placeholder="name@example.com"
          aria-label="Address to explain"
          className="record min-w-64 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
        />
        <button
          type="button"
          onClick={() => void ask()}
          disabled={state === 'asking' || address.trim() === ''}
          className="record bg-ink px-4 py-1.5 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-40"
        >
          {state === 'asking' ? 'Looking…' : 'Explain'}
        </button>
      </div>

      {state === 'error' && <p className="record mt-3 text-revision">{error}</p>}

      {state === 'answered' && answer !== null && (
        <div className="mt-5">
          <p className="text-body">{answer.headline}</p>
          <p className="record mt-1 text-body-quiet">{answer.email}</p>

          {answer.suppression !== null && (
            <p className="measure record mt-3 text-revision">
              Suppressed at the {answer.suppression.entry_type} level
              {answer.suppression.instance_level
                ? ', instance-wide — no workspace can override it'
                : ''}
              {`: ${answer.suppression.reason}`}
            </p>
          )}

          {answer.events.length === 0 ? (
            <p className="measure record mt-3 text-body-quiet">
              No import in this workspace has ever carried this address. That is the whole answer —
              it was never dropped, it was never uploaded.
            </p>
          ) : (
            <table className="mt-4 w-full border-collapse text-left">
              <thead>
                <tr className="record text-body-quiet">
                  <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                    Row
                  </th>
                  <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                    Outcome
                  </th>
                  <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                    Reason
                  </th>
                  <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                    Recoverable
                  </th>
                </tr>
              </thead>
              <tbody>
                {answer.events.map((event) => (
                  <tr key={`${event.import_batch_id}-${event.row_number}`} className="align-top">
                    <td className="record border-b border-stock-rule py-2 pr-4 whitespace-nowrap text-body-quiet">
                      #{event.row_number}
                    </td>
                    <td className="record border-b border-stock-rule py-2 pr-4 text-body">
                      {event.outcome}
                    </td>
                    <td className="border-b border-stock-rule py-2 pr-4">
                      {event.reason_code !== null && (
                        <span className="keyword">{event.reason_code}</span>
                      )}
                      <span className="ml-2 text-body">{event.reason_label ?? '—'}</span>
                      {event.explanation !== null && (
                        <p className="measure mt-1 text-body-quiet">{event.explanation}</p>
                      )}
                      {event.detail !== null && (
                        <p className="record mt-1 text-body-quiet">{event.detail}</p>
                      )}
                      {event.suggested_fix !== null && (
                        <p className="mt-1 text-conformance">{event.suggested_fix}</p>
                      )}
                    </td>
                    <td className="record border-b border-stock-rule py-2 whitespace-nowrap">
                      {event.is_recoverable ? (
                        <a
                          href={`/api/v1/leads/imports/${event.import_batch_id}/rejects.csv`}
                          className="text-conformance underline underline-offset-4 hover:text-body"
                        >
                          Yes — rejects file
                        </a>
                      ) : (
                        <span className="text-body-quiet">No</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  )
}
