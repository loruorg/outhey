import { useEffect, useState } from 'react'
import { api } from '../../lib/session'
import type { LeadRow, LeadsPage } from './types'
import { errorText, type BodyField, type Copy } from './compose'
import { safeHtmlPreview } from './htmlPreview'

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
      {copy.body_html.trim() && (
        <p>Templates save the subject and plain text. Applying one keeps your HTML.</p>
      )}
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

export function Preview({ copy, format }: { copy: Copy; format: BodyField }) {
  const source = copy[format]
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
    if (!lead || loading || !source.trim() || !copy.subject.trim()) return
    const controller = new AbortController()
    const signal = controller.signal
    setError('')
    const timer = window.setTimeout(() => {
      api<Message>('/templates/preview', {
        signal,
        method: 'POST',
        body: JSON.stringify({ lead_id: lead, subject: copy.subject, body_text: source }),
      })
        .then((next) => {
          if (!signal.aborted) setMessage(next)
        })
        .catch((cause: unknown) => {
          if (!signal.aborted) setError(errorText(cause))
        })
    }, 180)
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [copy.subject, source, lead, loading])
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
      {(message || (!lead && !loading && !error)) && (
        <div className="cp-stack" role="status">
          <strong>{message?.subject ?? copy.subject}</strong>
          {format === 'body_html' ? (
            <>
              <iframe
                className="cp-html-preview"
                title="HTML email preview"
                sandbox=""
                referrerPolicy="no-referrer"
                srcDoc={safeHtmlPreview(message?.body_text ?? source)}
              />
              <small>Preview hides images and scripts. Links are inactive.</small>
            </>
          ) : (
            <div className="cp-preview">{message?.body_text ?? source}</div>
          )}
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      <small>This preview sends nothing. Tracking links and footers are added at delivery.</small>
    </section>
  )
}
