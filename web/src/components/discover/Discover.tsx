import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ArrowUpRight, KeyRound, Search, Users } from 'lucide-react'
import { api, RequestError } from '../../lib/session'
import { selectedLeads, type Contact } from './contacts'
import Results, { type SearchPage, type List, type ResultsProps } from './Results'
import './discover.css'

interface Status {
  connected: boolean
  can_manage: boolean
  can_reveal: boolean
}

interface Filters {
  title: string
  location: string
  domain: string
  verified: boolean
  page: number
}

const provider = 'providers/search/apollo'
const failure = (error: unknown) =>
  error instanceof RequestError
    ? error.message
    : 'Check your connection. If you tried to reveal an email, check Apollo usage before you retry.'

function Connect({
  connected,
  change,
  busy,
}: {
  connected: boolean
  change: (key: string | null) => void
  busy: boolean
}) {
  const [confirm, setConfirm] = useState(false)
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const key = String(new FormData(form).get('key') ?? '').trim()
    if (!key) return
    form.reset()
    change(key)
  }
  return (
    <section className="ds-connect">
      <h3>{connected ? 'Manage Apollo' : 'Connect Apollo'}</h3>
      <p>
        Use a key with People Search access. To reveal work emails, also allow People Enrichment.{' '}
        <a href="/docs/discover" className="ds-link">
          Setup guide
        </a>
      </p>
      <form className="ds-actions" onSubmit={submit}>
        <label className="ds-field">
          Apollo API key
          <input
            type="password"
            autoComplete="off"
            name="key"
            maxLength={8192}
            disabled={busy}
            required
            pattern=".*\S.*"
          />
        </label>
        <button className="ds-btn ds-primary" disabled={busy} type="submit">
          <KeyRound />
          {connected ? 'Replace key' : 'Save key'}
        </button>
        {connected && !confirm && (
          <button type="button" className="ds-btn" disabled={busy} onClick={() => setConfirm(true)}>
            Disconnect
          </button>
        )}
      </form>
      {confirm && (
        <div className="ds-actions">
          <p>Disconnect Apollo for everyone in this workspace?</p>
          <button type="button" disabled={busy} className="ds-btn" onClick={() => setConfirm(false)}>
            Cancel
          </button>
          <button type="button" disabled={busy} className="ds-btn" onClick={() => change(null)}>
            Disconnect Apollo
          </button>
        </div>
      )}
    </section>
  )
}

function FiltersForm({ search, busy }: { search: (filters: Filters) => void; busy: boolean }) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    const value = (field: string) => String(form.get(field) ?? '').trim()
    search({
      title: value('title'),
      location: value('location'),
      domain: value('domain'),
      verified: form.has('verified'),
      page: 1,
    })
  }
  return (
    <form onSubmit={submit} className="ds-search">
      <label className="ds-field">
        Job title
        <input name="title" maxLength={120} placeholder="Head of growth" />
      </label>
      <label className="ds-field">
        Location
        <input name="location" maxLength={120} placeholder="Austin, Texas" />
      </label>
      <label className="ds-field">
        Company domain
        <input
          name="domain"
          maxLength={180}
          placeholder="example.com"
          autoCapitalize="none"
          spellCheck={false}
        />
      </label>
      <button type="submit" className="ds-btn ds-primary" disabled={busy}>
        <Search />
        Search Apollo
      </button>
      <label className="ds-actions">
        <input type="checkbox" name="verified" defaultChecked />
        Only emails Apollo marks as verified
      </label>
    </form>
  )
}

export default function Discover() {
  const [status, setStatus] = useState<Status>()
  const [busy, setBusy] = useState(false)
  const [manage, setManage] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [filters, setFilters] = useState<Filters>()
  const [results, setResults] = useState<SearchPage>()
  const [contacts, setContacts] = useState(new Map<string, Contact | null>())
  const [outcomes, setOutcomes] = useState<ResultsProps['outcomes']>(new Map())
  const [selected, setSelected] = useState(new Set<string>())
  const [confirm, setConfirm] = useState('')
  const [showRevealed, setShowRevealed] = useState(false)
  const [lists, setLists] = useState<List[]>([])
  const [list, setList] = useState('')
  const revealKeys = useRef(new Map<string, string>())

  useEffect(() => {
    const controller = new AbortController()
    const signal = controller.signal
    api<Status>('discover', { signal })
      .then(setStatus)
      .catch((cause: unknown) => {
        if (!signal.aborted) setError(failure(cause))
      })
    api<{ data: List[] }>('lead_lists?limit=200', { signal })
      .then((page) => setLists(page.data))
      .catch(() => {
        if (!signal.aborted) setNotice('Could not load lead lists. You can still import without a list.')
      })
    return () => controller.abort()
  }, [])

  async function run(operation: () => Promise<void>) {
    if (busy) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      await operation()
    } catch (cause) {
      setError(failure(cause))
    } finally {
      setBusy(false)
    }
  }
  function change(key: string | null) {
    if (!status) return
    void run(async () => {
      await api(
        provider,
        key
          ? { method: 'PUT', body: JSON.stringify({ api_key: key, display_name: 'Apollo', enabled: true }) }
          : { method: 'DELETE' },
      )
      setStatus({ ...status, connected: !!key })
      setManage(false)
      setResults(undefined)
      setContacts(new Map())
      setOutcomes(new Map())
      setSelected(new Set())
      setConfirm('')
      setShowRevealed(false)
      revealKeys.current.clear()
      setNotice(
        key
          ? 'Key saved. Run a search to check access.'
          : 'Apollo disconnected. Imported leads stay in this workspace.',
      )
    })
  }
  function search(input: Filters) {
    if (!input.location && !input.domain && !input.title) {
      setError('Enter a job title, location or company domain.')
      return
    }
    void run(async () => {
      setConfirm('')
      const page = await api<SearchPage>('discover/search', { method: 'POST', body: JSON.stringify(input) })
      setResults(page)
      setFilters(input)
      setShowRevealed(false)
    })
  }
  function reveal(id: string) {
    if (confirm !== id || contacts.has(id)) return
    void run(async () => {
      const key =
        revealKeys.current.get(id) ??
        Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
          byte.toString(16).padStart(2, '0'),
        ).join('')
      revealKeys.current.set(id, key)
      try {
        const { person } = await api<{ person: Contact | null }>('discover/reveal', {
          method: 'POST',
          headers: { 'Idempotency-Key': key },
          body: JSON.stringify({ id, allow_credit_use: true }),
        })
        setContacts((previous) => new Map(previous).set(id, person))
        setNotice(
          person
            ? 'Email revealed. Select the contact to import it.'
            : 'Apollo returned no work email for this person.',
        )
      } finally {
        setConfirm('')
      }
    })
  }
  function save() {
    void run(async () => {
      const pending = new Set(selected)
      const saved = new Map(outcomes)
      let added = 0
      let existing = 0
      let suppressed = 0
      setConfirm('')
      try {
        for (const lead of selectedLeads(contacts, selected, list)) {
          try {
            await api('leads', { method: 'POST', body: JSON.stringify(lead) })
            saved.set(lead.email, 'Added')
            added++
          } catch (cause) {
            if (
              cause instanceof RequestError &&
              cause.code === 'invalid_state_transition' &&
              cause.status === 409
            ) {
              saved.set(lead.email, 'Already in Leads')
              existing++
            } else if (cause instanceof RequestError && cause.code === 'email_suppressed') {
              saved.set(lead.email, 'Suppressed')
              suppressed++
            } else throw cause
          }
          pending.delete(lead.email)
        }
      } finally {
        setOutcomes(saved)
        setSelected(pending)
        setNotice(
          `${added} added · ${existing} already in Leads · ${suppressed} suppressed${pending.size ? ' · ' + pending.size + ' still selected' : ''}`,
        )
      }
    })
  }

  return (
    <div className="ds" aria-busy={busy}>
      <div className="ds-between">
        <div>
          <h2>Find contacts</h2>
          <p>Search Apollo for people by role, location or company.</p>
        </div>
        <div className="ds-actions">
          <a className="ds-link ds-actions" href="/app/leads">
            Leads
            <ArrowUpRight />
          </a>
          {status?.connected && status.can_manage && (
            <button
              className="ds-btn"
              type="button"
              disabled={busy}
              aria-expanded={manage}
              onClick={() => setManage(!manage)}
            >
              <KeyRound />
              Apollo settings
            </button>
          )}
        </div>
      </div>
      {!status && !error && <p role="status">Checking access…</p>}
      {status &&
        (!status.connected || manage) &&
        (status.can_manage ? (
          <Connect
            key={String(status.connected)}
            connected={status.connected}
            busy={busy}
            change={change}
          />
        ) : (
          <p>Ask a workspace administrator to connect Apollo.</p>
        ))}
      {status?.connected && <FiltersForm search={search} busy={busy} />}
      {busy && <div className="ds-progress" role="progressbar" aria-label="Working" />}
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}
      {status?.connected && !results && (
        <div className="ds-empty">
          <Users />
          <h3>Search before you spend credits</h3>
          <p>Search shows job titles and partial names. You choose which work emails to reveal.</p>
        </div>
      )}
      {status?.connected && filters && results && (
        <Results
          {...{
            results,
            busy,
            contacts,
            confirm,
            setConfirm,
            reveal,
            selected,
            list,
            lists,
            setList,
            save,
            outcomes,
            showRevealed,
          }}
          setShowRevealed={(value) => {
            setConfirm('')
            setShowRevealed(value)
          }}
          canReveal={status.can_reveal}
          page={filters.page}
          next={(page) => search({ ...filters, page })}
          select={setSelected}
        />
      )}
    </div>
  )
}
