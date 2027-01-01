import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { Ban, Search } from 'lucide-react'
import { api } from '../../lib/session'
import { errorText } from '../connectors/model'
import { QualityNav } from './QualityUi'
import { parseBlocked } from './blockList'

interface Entry {
  id: string
  value: string | null
  entry_type: 'email' | 'domain' | 'company' | 'hash'
  include_subdomains: boolean
  reason: string
  unsuppressible: boolean
  created_at: string
}
interface Result {
  accepted: number
  refused: { index: number; value: string | null; reason: string }[]
}

const reasons: Record<string, string> = {
  hard_bounce: 'Bounced',
  complaint: 'Reported as spam',
  unsubscribe: 'Asked to stop',
  manual: 'Added by your team',
  role_address: 'Shared address',
  invalid_syntax: 'Not an address',
  domain_suppressed: 'Blocked domain',
  global_do_not_contact: 'Do not contact',
  hostile_reply: 'Angry reply',
}
const batch = 500
const shown = 200

export default function Blocked() {
  const [rows, setRows] = useState<Entry[]>()
  const [total, setTotal] = useState(0)
  const [query, setQuery] = useState('')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [refused, setRefused] = useState<string[]>([])
  const [removing, setRemoving] = useState('')

  const load = useCallback(
    async (signal?: AbortSignal) => {
      const params = new URLSearchParams({ limit: String(shown) })
      if (query.trim()) params.set('q', query.trim().toLowerCase())
      if (reason) params.set('reason', reason)
      try {
        const [list, summary] = await Promise.all([
          api<{ data: Entry[] }>('suppressions?' + params, { signal }),
          api<{ total: number }>('suppressions/summary', { signal }),
        ])
        if (signal?.aborted) return
        setRows(list.data)
        setTotal(summary.total)
        setError('')
      } catch (cause) {
        if (!signal?.aborted) setError(errorText(cause))
      }
    },
    [query, reason],
  )
  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(() => void load(controller.signal), query ? 250 : 0)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [load, query])

  async function add(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    const entries = parseBlocked(String(data.get('addresses') ?? ''), String(data.get('why')))
    if (!entries.length) {
      setError('Enter at least one address or domain.')
      return
    }
    setBusy(true)
    setError('')
    setNotice('')
    setRefused([])
    let accepted = 0
    const failed: string[] = []
    try {
      for (let start = 0; start < entries.length; start += batch) {
        const part = entries.slice(start, start + batch)
        const result = await api<Result>('suppressions/bulk', {
          method: 'POST',
          body: JSON.stringify({ entries: part }),
        })
        accepted += result.accepted
        failed.push(...result.refused.map((row) => row.value ?? part[row.index]?.value ?? ''))
      }
      form.reset()
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setNotice(accepted.toLocaleString() + ' blocked.')
      setRefused(failed)
      setBusy(false)
      await load()
    }
  }

  async function remove(row: Entry) {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await api<void>('suppressions/' + row.id + '?reason=' + encodeURIComponent('Removed in Outhey'), {
        method: 'DELETE',
      })
      setNotice((row.value ?? 'The address') + ' can receive email again.')
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setRemoving('')
      setBusy(false)
      await load()
    }
  }

  return (
    <div className="leads-view">
      <QualityNav current="blocked" />
      <div className="grid items-start gap-4 px-5 pb-5 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
        <form className="grid gap-3 rounded-2xl bg-stock-sunk p-4" onSubmit={(event) => void add(event)}>
          <label className="grid gap-1.5 text-sm font-medium">
            Block addresses or domains
            <textarea
              name="addresses"
              className="field font-normal"
              rows={7}
              required
              disabled={busy}
              placeholder={'name@example.com\nexample.org'}
            />
          </label>
          <fieldset className="grid gap-1.5 text-sm" disabled={busy}>
            <label className="flex items-center gap-2">
              <input type="radio" name="why" value="unsubscribe" defaultChecked />
              They asked to stop. Nobody can unblock them.
            </label>
            <label className="flex items-center gap-2">
              <input type="radio" name="why" value="manual" />
              Do not contact for now. You can unblock them.
            </label>
          </fieldset>
          <button className="action justify-self-start" disabled={busy}>
            <Ban size={15} />
            {busy ? 'Blocking…' : 'Block'}
          </button>
          {error && (
            <p role="alert" className="text-sm text-revision">
              {error}
            </p>
          )}
          {notice && (
            <p role="status" className="text-sm text-verified">
              {notice}
            </p>
          )}
          {refused.length > 0 && (
            <div className="text-sm">
              <p className="text-conformance">{refused.length.toLocaleString()} not valid:</p>
              <p className="break-words text-muted">{refused.slice(0, 20).join(', ')}</p>
            </div>
          )}
        </form>
        <section className="min-w-0" aria-label="Blocked addresses">
          <div className="flex flex-wrap items-center gap-2">
            <label className="field flex flex-1 basis-48 items-center gap-2">
              <Search size={15} className="text-muted" />
              <input
                type="search"
                className="min-w-0 flex-1 outline-none"
                aria-label="Search blocked addresses"
                placeholder="Find an address or domain"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
              />
            </label>
            <select
              className="field"
              aria-label="Reason"
              value={reason}
              onChange={(event) => setReason(event.target.value)}
            >
              <option value="">All reasons</option>
              {Object.entries(reasons).map(([key, label]) => (
                <option key={key} value={key}>
                  {label}
                </option>
              ))}
            </select>
          </div>
          <p className="mt-2 text-sm text-muted">
            {total.toLocaleString()} blocked. Outhey checks this list before each email.
          </p>
          <ul className="mt-2">
            {rows?.map((row) => (
              <li key={row.id} className="flex min-h-11 flex-wrap items-center gap-x-3 text-sm">
                <span className="min-w-0 flex-1 basis-52 break-words">
                  {row.value ?? 'Hidden address'}
                  {row.entry_type === 'domain' && <span className="text-muted"> (whole domain)</span>}
                </span>
                <span className="text-muted">{reasons[row.reason] ?? row.reason}</span>
                {!row.unsuppressible &&
                  (removing === row.id ? (
                    <button
                      type="button"
                      className="secondary"
                      disabled={busy}
                      onClick={() => void remove(row)}
                    >
                      Confirm
                    </button>
                  ) : (
                    <button
                      type="button"
                      className="plain"
                      disabled={busy}
                      onClick={() => setRemoving(row.id)}
                    >
                      Unblock
                    </button>
                  ))}
              </li>
            ))}
          </ul>
          {rows?.length === 0 && (
            <p className="py-6 text-sm text-muted">
              {query || reason ? 'No match.' : 'Nobody is blocked yet.'}
            </p>
          )}
          {rows?.length === shown && (
            <p className="py-2 text-sm text-muted">The newest {shown}. Search to find others.</p>
          )}
        </section>
      </div>
    </div>
  )
}
