import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { get, isAbort, messageOf } from './api'
import type { LeadPage, PreviewLead } from './types'
import { Empty, Failed, Loading, Secondary } from './ui'

/**
 * Pick the real rows a preview runs against.
 *
 * The rows are **real leads out of this workspace**, never a synthetic example.
 * A sample row invented by the UI would produce a sample output, and the whole
 * point of the preview loop is that the operator reads output produced from the
 * data the campaign will actually see — including the lead whose `company_name`
 * is blank and the one whose title is `CEO & Founder, ex-Google`.
 *
 * Ten is the server's ceiling for a preview (`MAX_PREVIEW_ROWS`), stated here so
 * the operator meets the limit before the request does.
 */

const MAX_PREVIEW_ROWS = 10

export default function LeadPicker({
  selected,
  onChange,
  limit = MAX_PREVIEW_ROWS,
}: {
  selected: readonly string[]
  /**
   * The chosen ids, plus the lead records currently loaded. The caller needs
   * the records so a result row can be labelled with the person it is about
   * rather than a uuid — the API's run response carries only `lead_id`.
   */
  onChange: (next: string[], known: PreviewLead[]) => void
  limit?: number
}): ReactNode {
  const [query, setQuery] = useState('')
  const [applied, setApplied] = useState('')
  const [leads, setLeads] = useState<PreviewLead[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const abortRef = useRef<AbortController | null>(null)

  const load = useCallback(async (q: string) => {
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller
    setState('loading')
    setError('')
    try {
      const params = new URLSearchParams({ limit: '25' })
      if (q !== '') params.set('q', q)
      const page = await get<LeadPage>(`/leads?${params.toString()}`, controller.signal)
      setLeads(page.data ?? [])
      setState('ready')
    } catch (cause) {
      if (isAbort(cause)) return
      setError(messageOf(cause, 'The lead list did not load.'))
      setState('error')
    }
  }, [])

  useEffect(() => {
    void load(applied)
    return () => abortRef.current?.abort()
  }, [applied, load])

  const atCeiling = selected.length >= limit

  const toggle = (id: string): void => {
    if (selected.includes(id)) {
      onChange(
        selected.filter((value) => value !== id),
        leads,
      )
      return
    }
    if (atCeiling) return
    onChange([...selected, id], leads)
  }

  return (
    <div>
      <form
        onSubmit={(event) => {
          event.preventDefault()
          setApplied(query.trim())
        }}
        className="flex flex-wrap items-center gap-2"
      >
        <label htmlFor="tp-lead-q" className="sr-only">
          Search leads
        </label>
        <input
          id="tp-lead-q"
          type="search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="name, email or company"
          className="record w-64 border border-stock-rule bg-stock px-3 py-1.5 text-body"
        />
        <Secondary onClick={() => setApplied(query.trim())}>Search</Secondary>
        <span className="record ml-auto text-body-quiet" aria-live="polite">
          {selected.length} of {limit} chosen
          {atCeiling && ' · the server runs at most this many in one preview'}
        </span>
      </form>

      <div className="mt-4">
        {state === 'loading' && <Loading what="leads" />}
        {state === 'error' && (
          <Failed what="The lead list" detail={error} onRetry={() => void load(applied)} />
        )}
        {state === 'ready' && leads.length === 0 && (
          <Empty title={applied === '' ? 'No leads yet' : 'Nothing matched'}>
            {applied === '' ? (
              <p>
                A preview runs against real rows, so there is nothing to preview against until this
                workspace has leads. Import a list on the Leads screen first.
              </p>
            ) : (
              <p>
                No lead matched “{applied}”. Clear the search to see the most recent rows.
              </p>
            )}
          </Empty>
        )}

        {state === 'ready' && leads.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <caption className="sr-only">
                Leads available to preview against. Choose up to {limit}.
              </caption>
              <thead>
                <tr className="border-b border-stock-rule">
                  <th scope="col" className="record w-8 py-1 font-normal text-body-quiet">
                    <span className="sr-only">Chosen</span>
                  </th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">
                    Name
                  </th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">
                    Email
                  </th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">
                    Company
                  </th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">
                    Title
                  </th>
                </tr>
              </thead>
              <tbody>
                {leads.map((lead) => {
                  const chosen = selected.includes(lead.id)
                  return (
                    <tr key={lead.id} className="border-b border-stock-rule">
                      <td className="py-1.5">
                        <input
                          type="checkbox"
                          checked={chosen}
                          disabled={!chosen && atCeiling}
                          onChange={() => toggle(lead.id)}
                          aria-label={`Preview against ${lead.email ?? lead.id}`}
                          className="accent-[var(--color-conformance)]"
                        />
                      </td>
                      <td className="record py-1.5 text-body">
                        {[lead.first_name, lead.last_name].filter(Boolean).join(' ') || (
                          <span className="text-body-quiet">not known</span>
                        )}
                      </td>
                      <td className="record py-1.5 text-body">
                        {lead.email ?? <span className="text-body-quiet">none</span>}
                      </td>
                      <td className="record py-1.5 text-body">
                        {lead.company_name ?? <span className="text-body-quiet">not known</span>}
                      </td>
                      <td className="record py-1.5 text-body">
                        {lead.title ?? <span className="text-body-quiet">not known</span>}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
            <p className="measure record mt-2 text-body-quiet">
              Blank cells are shown as “not known” rather than hidden. A lead missing an input the
              version declares is skipped by the run before any token is spent, and choosing one on
              purpose is the fastest way to see that happen.
            </p>
          </div>
        )}
      </div>
    </div>
  )
}
