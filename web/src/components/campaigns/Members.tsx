import { useEffect, useState } from 'react'
import { api } from '../../lib/session'
import { absoluteShort, humanize, type LeadRow } from './types'
import { errorText } from './compose'

interface Member extends LeadRow {
  enrollment_id: string
  state: string
  current_step_index: number
  next_send_at?: string | null
}
interface Page {
  data: Member[]
  has_more: boolean
}

export default function Members({
  campaignId,
  chosen,
  onChange,
}: {
  campaignId: string
  chosen: LeadRow[]
  onChange: (next: LeadRow[]) => void
}) {
  const [q, setQ] = useState('')
  const [page, setPage] = useState<Page>()
  const [after, setAfter] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    setLoading(true)
    setError('')
    const timer = window.setTimeout(
      () => {
        const params = new URLSearchParams({ q: q.trim() })
        if (after) params.set('before', after)
        api<Page>(
          '/campaigns/' + encodeURIComponent(campaignId) + '/audience/members?' + params.toString(),
          { signal },
        )
          .then((result) => {
            if (!signal.aborted)
              setPage((prev) =>
                after && prev ? { ...result, data: [...prev.data, ...result.data] } : result,
              )
          })
          .catch((cause) => {
            if (!signal.aborted) setError(errorText(cause))
          })
          .finally(() => {
            if (!signal.aborted) setLoading(false)
          })
      },
      q ? 180 : 0,
    )
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [campaignId, after, q])

  return (
    <>
      <label className="cp-search">
        <input
          type="search"
          aria-label="Search campaign leads"
          placeholder="Name, email or company"
          value={q}
          onChange={(e) => {
            setQ(e.target.value)
            setPage(undefined)
            setAfter('')
          }}
        />
      </label>
      {error && <p role="alert">{error}</p>}
      {loading && <p>Loading campaign leads…</p>}
      {!loading && !page?.data.length && !error && (
        <p>{q ? 'No leads match this search.' : 'No leads enrolled yet.'}</p>
      )}
      {page && page.data.length > 0 && (
        <div>
          {page.data.map((row) => {
            const checked = chosen.some((lead) => lead.id === row.id)
            return (
              <label className="cp-table" key={row.enrollment_id}>
                <input
                  type="checkbox"
                  checked={checked}
                  disabled={!['pending', 'in_sequence', 'paused'].includes(row.state)}
                  onChange={(e) =>
                    onChange(e.target.checked ? [...chosen, row] : chosen.filter((v) => v.id !== row.id))
                  }
                />
                <span>
                  {row.email}
                  <small>
                    {[row.first_name, row.last_name, row.company_name].filter(Boolean).join(' ')}
                  </small>
                </span>
                <span>
                  {humanize(row.state)}
                  {row.suppressed ? ' · suppressed' : ''}
                  <small>{row.current_step_index > 0 && 'Step ' + row.current_step_index}</small>
                </span>
                {row.next_send_at && (
                  <span className="cp-muted">Next {absoluteShort(row.next_send_at)}</span>
                )}
              </label>
            )
          })}
          {page.has_more && (
            <button
              className="cp-btn"
              disabled={loading}
              onClick={() => setAfter(page.data.at(-1)?.enrollment_id ?? '')}
            >
              Show more leads
            </button>
          )}
        </div>
      )}
    </>
  )
}
