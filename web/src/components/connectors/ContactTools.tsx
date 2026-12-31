import { useEffect, useState, type FormEvent } from 'react'
import { createPortal } from 'react-dom'
import { Building2, Layers3, Link2, Plus } from 'lucide-react'
import { api } from '../../lib/session'
import { Panel } from './Controls'
import { errorText, pretty, type Page } from './model'
import './integrations.css'

const tools = {
  clay: { name: 'Clay', Icon: Layers3, note: 'Send selected leads to a table.' },
  companyenrich: { name: 'CompanyEnrich', Icon: Building2, note: 'Look up a company by domain.' },
}
type Tool = keyof typeof tools
type Provider = { slug: string; has_key: boolean; enabled: boolean }
type Selection = { provider: Tool; lead_id: string }
type Fields = Record<string, string | null>
type Review = { fields: Fields; revision: string; selection: Selection; key: string }
type Lookup = { object: 'company_lookup'; changes: Fields }
type Receipt = { object: 'clay_accepted' | 'company_updated' } | Lookup

function freshKey() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('')
}

export function ContactConnections() {
  const [providers, setProviders] = useState<Provider[]>()
  const [tool, select] = useState<Tool>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [remove, setRemove] = useState(false)
  const [version, reload] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    void api<Page<Provider>>('providers?kind=crm', { signal: controller.signal })
      .then((page) => {
        if (!controller.signal.aborted) setProviders(page.data)
      })
      .catch((cause: unknown) => {
        if (!controller.signal.aborted) setError(errorText(cause))
      })
    return () => controller.abort()
  }, [version])
  const connected = (key: Tool) => providers?.some((p) => p.slug === key && p.has_key && p.enabled)
  const close = () => {
    select(undefined)
    setRemove(false)
    if (providers) setError('')
  }
  async function save(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!tool || busy) return
    const data = new FormData(event.currentTarget)
    const value = (name: string) => String(data.get(name) ?? '').trim()
    const key =
      tool === 'clay' ? JSON.stringify({ url: value('url'), auth: value('auth') || null }) : value('auth')
    setBusy(true)
    setError('')
    try {
      await api(
        'providers/crm/' + tool,
        remove
          ? { method: 'DELETE' }
          : {
              method: 'PUT',
              body: JSON.stringify({ enabled: true, display_name: tools[tool].name, api_key: key }),
            },
      )
      close()
      setProviders(undefined)
      reload((n) => n + 1)
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <>
      {(Object.keys(tools) as Tool[]).map((key) => {
        const { Icon, name, note } = tools[key]
        return (
          <button key={key} type="button" className="connect-link" onClick={() => select(key)}>
            <Icon size={21} />
            <span>
              {name}
              <small>{note}</small>
            </span>
            {connected(key) ? <Link2 size={16} /> : <Plus size={16} />}
          </button>
        )
      })}
      {tool && (
        <Panel title={tools[tool].name} busy={busy} close={close} error={error}>
          {!providers ? (
            error ? (
              <button
                className="secondary"
                onClick={() => {
                  setError('')
                  reload((n) => n + 1)
                }}
              >
                Retry
              </button>
            ) : (
              <p role="status">Loading connection…</p>
            )
          ) : (
            <form className="connect-form" onSubmit={(event) => void save(event)}>
              {remove ? (
                <p>Disconnect {tools[tool].name} for everyone in this workspace?</p>
              ) : (
                <>
                  {connected(tool) && (
                    <p>
                      Connected.{' '}
                      <a className="underline" href="/app/leads">
                        Select leads
                      </a>{' '}
                      to use {tools[tool].name}. Save here only to replace the connection.
                    </p>
                  )}
                  {tool === 'clay' ? (
                    <>
                      <p>
                        In your Clay table, add a webhook source and copy its URL. Outhey sends one row per
                        lead after you confirm.
                      </p>
                      <label>
                        Webhook URL
                        <input
                          type="password"
                          autoComplete="new-password"
                          name="url"
                          maxLength={2048}
                          required
                        />
                      </label>
                      <label>
                        Webhook token (optional)
                        <input type="password" autoComplete="new-password" name="auth" maxLength={4096} />
                      </label>
                    </>
                  ) : (
                    <>
                      <p>
                        Use a CompanyEnrich API token. Each lookup sends one company domain and can use one
                        credit.
                      </p>
                      <label>
                        API token
                        <input
                          type="password"
                          autoComplete="new-password"
                          name="auth"
                          maxLength={8192}
                          required
                        />
                      </label>
                    </>
                  )}
                </>
              )}
              <div className="connect-actions">
                {connected(tool) && (
                  <button
                    type="button"
                    className="secondary"
                    disabled={busy}
                    onClick={() => setRemove(!remove)}
                  >
                    {remove ? 'Cancel' : 'Disconnect'}
                  </button>
                )}
                <button type="submit" className="action" disabled={busy}>
                  {busy
                    ? 'Saving…'
                    : remove
                      ? 'Disconnect account'
                      : connected(tool)
                        ? 'Replace connection'
                        : 'Save connection'}
                </button>
              </div>
            </form>
          )}
        </Panel>
      )}
    </>
  )
}

function FieldsList({ fields }: { fields: Fields }) {
  return (
    <div className="connect-detail">
      {Object.entries(fields).map(([key, value]) => (
        <p key={key}>
          {pretty(key)} · {value || 'Empty'}
        </p>
      ))}
    </div>
  )
}

function post<T>(path: string, body: object, key?: string) {
  return api<T>(path, {
    method: 'POST',
    headers: key ? { 'idempotency-key': key } : undefined,
    body: JSON.stringify(body),
  })
}

function Transfer({
  tool,
  ids,
  close,
  onSaved,
}: {
  tool: Tool
  ids: readonly string[]
  close: () => void
  onSaved: () => void
}) {
  const [reviews, setReviews] = useState<Review[]>()
  const [lookup, setLookup] = useState<Lookup>()
  const [accepted, setAccepted] = useState(0)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const clay = tool === 'clay'
  useEffect(() => {
    let active = true
    async function load() {
      const result: Review[] = []
      for (const lead_id of ids) {
        if (!active) return
        const selection = { provider: tool, lead_id }
        const item = await post<Pick<Review, 'revision' | 'fields'>>('contact_tools/preview', selection)
        result.push({ ...item, selection, key: freshKey() })
      }
      if (active) setReviews(result)
    }
    void load().catch((cause: unknown) => {
      if (active) setError(errorText(cause))
    })
    return () => {
      active = false
    }
  }, [tool, ids])
  async function confirm() {
    if (busy || error || !reviews) return
    setBusy(true)
    try {
      for (const review of reviews) {
        const response = await post<Receipt>(
          'contact_tools',
          {
            selection: review.selection,
            confirm_revision: review.revision,
            operation: lookup
              ? { kind: 'apply', lookup_key: review.key }
              : { kind: clay ? 'send' : 'lookup' },
          },
          lookup ? freshKey() : review.key,
        )
        if (response.object === 'company_lookup') {
          setLookup(response)
          if (!Object.keys(response.changes).length)
            setNotice('The lookup found no new fields for this lead.')
        } else if (response.object === 'company_updated') {
          setNotice('Company details saved.')
        } else if (response.object === 'clay_accepted') {
          setAccepted((n) => n + 1)
        } else throw new Error('Unknown response')
      }
      if (clay) setNotice('Clay accepted the selected contacts.')
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  const dismiss = () => {
    if (lookup && Object.keys(lookup.changes).length && notice) onSaved()
    close()
  }
  return (
    <Panel title={tools[tool].name} close={dismiss} busy={busy} error={error}>
      {notice ? (
        <p role="status">{notice}</p>
      ) : !reviews ? (
        !error && <p role="status">Checking selection…</p>
      ) : (
        <>
          <p>
            {clay
              ? 'Check the fields below. Each lead adds a row to Clay and can start a workflow.'
              : lookup
                ? 'Apply these changes to the selected lead? Existing fields stay in place.'
                : 'CompanyEnrich receives only this domain. A match costs one credit. You can review the result before saving.'}
          </p>
          <div className="connect-choices">
            {lookup ? (
              <FieldsList fields={lookup.changes} />
            ) : (
              reviews.map((row) => <FieldsList key={row.key} fields={row.fields} />)
            )}
          </div>
        </>
      )}
      {clay && accepted > 0 && (
        <p role="status">
          Clay accepted {accepted} of {ids.length}.
        </p>
      )}
      {error && (
        <p>
          Check the result before trying again.{' '}
          <a className="underline" href="/app/integrations">
            Manage connections
          </a>
        </p>
      )}
      <div className="connect-actions">
        <button type="button" className="secondary" onClick={dismiss} disabled={busy}>
          {notice || error ? 'Done' : 'Cancel'}
        </button>
        {reviews && !notice && !error && (
          <button type="button" className="action" onClick={() => void confirm()} disabled={busy}>
            {busy ? 'Working…' : clay ? 'Send to Clay' : lookup ? 'Apply changes' : 'Look up company'}
          </button>
        )}
      </div>
    </Panel>
  )
}

export function ContactTools({
  ids,
  disabled,
  onSaved,
}: {
  ids: readonly string[]
  disabled: boolean
  onSaved: () => void
}) {
  const [batch, setBatch] = useState<{ tool: Tool; ids: readonly string[] }>()
  return (
    <>
      <button
        type="button"
        className="record text-body-quiet hover:text-body disabled:opacity-40"
        disabled={disabled || ids.length > 10}
        title="Select up to 10 leads"
        onClick={() => setBatch({ tool: 'clay', ids })}
      >
        Clay
      </button>
      <button
        type="button"
        className="record text-body-quiet hover:text-body disabled:opacity-40"
        disabled={disabled || ids.length !== 1}
        title="Select one lead with a company domain"
        onClick={() => setBatch({ tool: 'companyenrich', ids })}
      >
        CompanyEnrich
      </button>
      {batch &&
        createPortal(
          <div className="connect-page contents">
            <Transfer {...batch} close={() => setBatch(undefined)} onSaved={onSaved} />
          </div>,
          document.body,
        )}
    </>
  )
}
