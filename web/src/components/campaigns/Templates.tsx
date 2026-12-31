import { useEffect, useState } from 'react'
import { api } from '../../lib/session'
import type { LeadRow, LeadsPage } from './types'
import { errorText, type Copy } from './compose'

type Message = Pick<Copy, 'subject' | 'body_text'>
interface Template extends Message {
  id: string
  name: string
}

export function Templates({ copy, onUse }: { copy: Copy; onUse: (message: Message) => void }) {
  const [items, setItems] = useState<Template[]>([])
  const [selected, setSelected] = useState('')
  const [name, setName] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const [loaded, setLoaded] = useState(false)
  const item = items.find((t) => t.id === selected)
  const complete = Boolean(name.trim() && copy.subject.trim() && copy.body_text.trim())
  useEffect(() => {
    const controller = new AbortController()
    api<Template[]>('/templates', { signal: controller.signal })
      .then((templates) => {
        setItems(templates)
        setLoaded(true)
      })
      .catch((cause: unknown) => {
        if (!controller.signal.aborted) setError(errorText(cause))
      })
    return () => controller.abort()
  }, [])
  async function mutate(method: 'POST' | 'PUT' | 'DELETE') {
    setBusy(true)
    setError('')
    try {
      const url = '/templates' + (method === 'POST' ? '' : '/' + selected)
      if (method === 'DELETE') {
        await api<void>(url, { method })
        setItems((list) => list.filter((t) => t.id !== selected))
        setSelected('')
        setName('')
      } else {
        const saved = await api<Template>(url, {
          method,
          body: JSON.stringify({ name, subject: copy.subject, body_text: copy.body_text }),
        })
        setItems((list) => [saved, ...list.filter((t) => t.id !== saved.id)])
        setSelected(saved.id)
      }
      setConfirm(false)
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="cp-editor">
      <label className="cp-field">
        Saved templates
        <select
          disabled={busy}
          value={selected}
          onChange={(event) => {
            setSelected(event.target.value)
            setName(items.find((t) => t.id === event.target.value)?.name ?? '')
            setConfirm(false)
          }}
        >
          <option value="">New template</option>
          {items.map((template) => (
            <option key={template.id} value={template.id}>
              {template.name}
            </option>
          ))}
        </select>
      </label>
      {item && (
        <div>
          <strong>{item.subject}</strong>
          <p className="cp-preview">{item.body_text}</p>
          <button type="button" className="cp-btn" onClick={() => onUse(item)}>
            Replace editor text
          </button>
        </div>
      )}
      <label className="cp-field">
        Template name
        <input maxLength={120} value={name} onChange={(event) => setName(event.target.value)} />
      </label>
      <div className="cp-inline">
        <button
          type="button"
          className="cp-btn"
          disabled={!loaded || busy || !complete}
          onClick={() => void mutate(item ? 'PUT' : 'POST')}
        >
          {item ? 'Update from editor' : 'Save editor text'}
        </button>
        {item && (
          <button
            type="button"
            className="cp-btn cp-danger"
            disabled={busy}
            onClick={() => (confirm ? void mutate('DELETE') : setConfirm(true))}
          >
            {confirm ? 'Confirm deletion' : 'Delete template'}
          </button>
        )}
      </div>
      {error && <p role="alert">{error}</p>}
    </section>
  )
}

export function Preview({ copy }: { copy: Copy }) {
  const [search, setSearch] = useState('')
  const [leads, setLeads] = useState<LeadRow[]>([])
  const [lead, setLead] = useState('')
  const [message, setMessage] = useState<Message>()
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  useEffect(() => {
    const controller = new AbortController()
    const signal = controller.signal
    setLoading(true)
    setError('')
    const timer = window.setTimeout(() => {
      api<LeadsPage>('/leads?limit=25&q=' + encodeURIComponent(search), { signal })
        .then((page) => {
          setLeads(page.data)
          setLead(page.data[0]?.id ?? '')
        })
        .catch((cause: unknown) => {
          if (!signal.aborted) setError(errorText(cause))
        })
        .finally(() => {
          if (!signal.aborted) setLoading(false)
        })
    }, 180)
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [search])
  useEffect(() => {
    setMessage(undefined)
    if (!lead || loading) return
    const controller = new AbortController()
    const signal = controller.signal
    setError('')
    const timer = window.setTimeout(() => {
      api<Message>('/templates/preview', {
        signal,
        method: 'POST',
        body: JSON.stringify({ lead_id: lead, subject: copy.subject, body_text: copy.body_text }),
      })
        .then(setMessage)
        .catch((cause: unknown) => {
          if (!signal.aborted) setError(errorText(cause))
        })
    }, 180)
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [copy.subject, copy.body_text, lead, loading])
  return (
    <section className="cp-editor">
      <div className="cp-grid">
        <label className="cp-field">
          Find a lead
          <input type="search" value={search} onChange={(event) => setSearch(event.target.value)} />
        </label>
        <label className="cp-field">
          Preview for
          <select
            value={lead}
            disabled={loading || !leads.length}
            onChange={(event) => setLead(event.target.value)}
          >
            {leads.map((row) => (
              <option key={row.id} value={row.id}>
                {row.email ?? row.first_name ?? row.id}
              </option>
            ))}
          </select>
        </label>
      </div>
      {!loading && !error && !lead && (
        <p>
          No matching leads.{' '}
          <a className="underline" href="/app/leads">
            Open leads
          </a>
        </p>
      )}
      {message && (
        <div role="status">
          <strong>{message.subject}</strong>
          <div className="cp-preview">{message.body_text}</div>
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      <small>This preview sends nothing. Tracking links and footers are added at delivery.</small>
    </section>
  )
}
