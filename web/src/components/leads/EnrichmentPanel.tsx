import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { RefreshCw, ArrowRight, Link2 } from 'lucide-react'
import { api } from '../../lib/session'
import { errorText, pretty, time } from '../connectors/model'

type Provider = { slug: string; has_key: boolean; enabled: boolean; quarantined_until: string | null }
type Submission = { queued: number; pending: number; skipped: number }
type Activity = { email: string; outcome: string; cache_hit: boolean; fields: string[]; created_at: string }
const providerPath = 'providers/enrichment/hubspot'

function describe(row: Activity) {
  if (row.outcome === 'success')
    return row.fields.length ? row.fields.map(pretty).join(', ') : 'No empty fields to fill'
  if (row.outcome === 'auth_failed') return 'Check the token and contact read permission.'
  if (row.outcome === 'not_found') return 'No matching contact'
  if (row.outcome === 'rate_limited') return 'HubSpot rate limit reached'
  return pretty(row.outcome)
}

export default function EnrichmentPanel({ selectedEmails = [] }: { selectedEmails?: string[] }) {
  const [provider, setProvider] = useState<Provider | null>()
  const [history, setHistory] = useState<Activity[]>()
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [removing, setRemoving] = useState(false)
  const [input, setInput] = useState<string>()
  const [version, refresh] = useState(0)
  const enabled =
    provider?.has_key &&
    provider.enabled &&
    (!provider.quarantined_until || Date.parse(provider.quarantined_until) < Date.now())
  const addresses = input ?? selectedEmails.join('\n')
  const emails = [...new Set(addresses.split(/[\s,;]+/).filter(Boolean))]
  const reload = useCallback(() => refresh((old) => old + 1), [])
  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    setError('')
    void Promise.all([
      api<{ data: Provider[] }>('providers?kind=enrichment&limit=100', { signal }),
      api<Activity[]>('enrichment', { signal }),
    ])
      .then(([providers, rows]) => {
        if (signal.aborted) return
        setProvider(providers.data.find((candidate) => candidate.slug === 'hubspot') ?? null)
        setHistory(rows)
      })
      .catch((cause: unknown) => {
        if (!signal.aborted) setError(errorText(cause))
      })
    return () => controller.abort()
  }, [version])
  async function change(operation: () => Promise<string>) {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      setNotice(await operation())
      reload()
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const token = String(new FormData(form).get('token') ?? '').trim()
    if (!token) return setError('Enter a HubSpot private app token.')
    void change(async () => {
      await api(providerPath, {
        method: 'PUT',
        body: JSON.stringify({ api_key: token, display_name: 'HubSpot', enabled: true }),
      })
      form.reset()
      return 'Token saved. Run a lookup to check contact access.'
    })
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    void change(async () => {
      const result = await api<Submission>('enrichment', {
        method: 'POST',
        body: JSON.stringify({ emails }),
      })
      return (
        result.queued +
        ' queued, ' +
        result.pending +
        ' already pending, ' +
        result.skipped +
        ' skipped. Refresh to see the results.'
      )
    })
  }
  return (
    <div className="grid gap-5 py-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">Fill missing details from HubSpot</h3>
        <button className="secondary" onClick={reload} disabled={busy}>
          <RefreshCw size={15} />
          Refresh
        </button>
      </div>
      <p className="max-w-2xl text-muted">
        Outhey looks up existing leads by email. It fills blank name, title, company, phone and location
        fields. Suppressed leads stay out of the lookup.
      </p>
      {error && (
        <p className="text-revision" role="alert">
          {error}
        </p>
      )}
      {notice && <p role="status">{notice}</p>}
      {provider === undefined && !error && <p role="status">Loading connections…</p>}
      {provider !== undefined && (
        <div className="grid gap-4 lg:grid-cols-2">
          <details className="min-w-0 rounded-xl bg-paper p-4" open={!enabled}>
            <summary className="font-medium">
              {enabled ? 'Manage HubSpot access' : 'Connect HubSpot'}
            </summary>
            <form className="mt-3 grid gap-3" onSubmit={connect}>
              <label className="grid gap-1">
                Private app token with contact read access
                <input
                  type="password"
                  name="token"
                  autoComplete="new-password"
                  className="w-full rounded-lg bg-stock px-3 py-2"
                  required
                  maxLength={8192}
                />
              </label>
              <div className="flex flex-wrap gap-2">
                <button className="action" disabled={busy}>
                  <Link2 size={14} />
                  {provider ? 'Replace token' : 'Save token'}
                </button>
                {provider && !removing && (
                  <button
                    className="secondary"
                    disabled={busy}
                    type="button"
                    onClick={() => setRemoving(true)}
                  >
                    Disconnect
                  </button>
                )}
              </div>
            </form>
            {provider && removing && (
              <div className="mt-3 grid gap-2">
                <p>
                  Disconnecting stops new lookups for this workspace. Existing lead details stay in place.
                </p>
                <div className="flex flex-wrap gap-2">
                  <button className="secondary" disabled={busy} onClick={() => setRemoving(false)}>
                    Cancel
                  </button>
                  <button
                    className="action"
                    disabled={busy}
                    onClick={() =>
                      void change(async () => {
                        await api(providerPath, { method: 'DELETE' })
                        setRemoving(false)
                        return 'HubSpot lookups disconnected.'
                      })
                    }
                  >
                    Disconnect HubSpot
                  </button>
                </div>
              </div>
            )}
          </details>
          <form className="grid gap-3" onSubmit={submit}>
            <label className="grid gap-1">
              Lead email addresses
              <textarea
                className="w-full rounded-lg bg-paper px-3 py-2"
                rows={4}
                placeholder="One address per line, up to 500"
                required
                value={addresses}
                onChange={(event) => setInput(event.target.value)}
              />
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <button
                className="action"
                disabled={busy || !enabled || !emails.length || emails.length > 500}
              >
                Look up {emails.length || ''} {emails.length === 1 ? 'lead' : 'leads'}
                <ArrowRight size={15} />
              </button>
              {selectedEmails.length > 0 && input !== undefined && (
                <button type="button" className="secondary" onClick={() => setInput(undefined)}>
                  Use selected leads
                </button>
              )}
            </div>
            {emails.length > 500 && <p role="alert">Enter up to 500 addresses.</p>}
          </form>
        </div>
      )}
      {history && history.length > 0 && (
        <section>
          <h3 className="mb-2 font-semibold">Recent lookups</h3>
          <div className="max-h-72 overflow-y-auto">
            {history.map((row, index) => (
              <div
                key={row.created_at + index}
                className="grid gap-1 border-t border-rule py-2 break-words md:grid-cols-3"
              >
                <span>{row.email}</span>
                <span>
                  {describe(row)} {row.cache_hit && ' · Cached'}
                </span>
                <span className="text-muted">{time(row.created_at)}</span>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  )
}
