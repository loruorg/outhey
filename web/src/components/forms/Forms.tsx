import { useEffect, useState } from 'react'
import {
  ArrowLeft,
  ArrowUpRight,
  Check,
  Clipboard,
  ExternalLink,
  FilePenLine,
  Link2,
  ListChecks,
  Pause,
  Plus,
  RefreshCw,
  Trash2,
} from 'lucide-react'
import { api } from '../../lib/session'
import FormCard from './FormCard'
import { blank, choose, fieldNames, labels } from './public'
import type { Content, PublicForm } from './public'

type Saved = PublicForm & {
  id: string
  public_id: string
  published: boolean
  lead_count: number
  last_lead_at: string | null
}
type Collection = { can_edit: boolean; forms: Saved[] }
type Editing = { base?: Saved; content: Content }
function message(cause: unknown) {
  return cause instanceof Error ? cause.message : 'Check your connection and try again.'
}
function link(form: Saved) {
  return '/forms?id=' + encodeURIComponent(form.public_id)
}

function Share({ form }: { form: Saved }) {
  const [copied, setCopied] = useState(false)
  const [address, setAddress] = useState('')
  async function copy() {
    const value = new URL(link(form), location.origin).href
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setAddress(value)
    }
  }
  return (
    <div className="capture-actions">
      <a href={link(form)} rel="noreferrer" target="_blank" className="capture-link">
        <ExternalLink size={15} />
        Open form
      </a>
      <button className="secondary" onClick={() => void copy()}>
        {copied ? <Check size={15} /> : <Clipboard size={15} />}
        {copied ? 'Copied' : 'Copy link'}
      </button>
      {address && (
        <input
          aria-label="Form link"
          value={address}
          readOnly
          onFocus={(event) => event.currentTarget.select()}
        />
      )}
    </div>
  )
}

interface EditorProps {
  editing: Editing
  change: (value: Editing | null) => void
  save: (published: boolean) => Promise<void>
  busy: boolean
  error: string
}

function Editor({ editing, change, save, busy, error }: EditorProps) {
  const { base, content } = editing
  const [success, setSuccess] = useState(false)
  const published = !!base?.published
  function set(patch: Partial<Content>) {
    change({ ...editing, content: { ...content, ...patch } })
  }
  return (
    <div className="capture-build">
      <form
        onSubmit={(event) => {
          event.preventDefault()
          const publish = (event.nativeEvent as SubmitEvent).submitter?.getAttribute('value') === 'publish'
          void save(publish || published)
        }}
      >
        <fieldset className="capture-editor" disabled={busy}>
          <div className="capture-row">
            <button type="button" className="capture-link" onClick={() => change(null)}>
              <ArrowLeft size={16} />
              All forms
            </button>
            <span className={'capture-badge' + (published ? ' live' : '')}>
              {published ? 'Published' : 'Draft'}
            </span>
          </div>
          <label>
            Form title
            <input
              required
              value={content.title}
              maxLength={100}
              onChange={(e) => set({ title: e.target.value })}
            />
          </label>
          <label>
            Introduction <span>Optional</span>
            <textarea
              rows={2}
              maxLength={500}
              value={content.description}
              onChange={(e) => set({ description: e.target.value })}
            />
          </label>
          <div className="capture-field-group">
            <h2>
              <ListChecks size={17} />
              Contact fields
            </h2>
            <p>Email address and consent are required.</p>
            {fieldNames.map((field) => (
              <label key={field} className="capture-row">
                {labels[field]}
                <select
                  value={
                    content.required.includes(field)
                      ? 'required'
                      : content.fields.includes(field)
                        ? 'optional'
                        : 'hidden'
                  }
                  onChange={(e) => set(choose(content, field, e.target.value))}
                >
                  <option value="hidden">Hidden</option>
                  <option value="optional">Optional</option>
                  <option value="required">Required</option>
                </select>
              </label>
            ))}
          </div>
          <label>
            Consent statement
            <textarea
              rows={2}
              required
              value={content.consent}
              maxLength={400}
              onChange={(e) => set({ consent: e.target.value })}
            />
          </label>
          <label>
            Button text
            <input
              required
              value={content.button}
              maxLength={42}
              onChange={(e) => set({ button: e.target.value })}
            />
          </label>
          <label>
            Confirmation message
            <textarea
              rows={2}
              required
              value={content.confirmation}
              maxLength={300}
              onChange={(e) => set({ confirmation: e.target.value })}
              onFocus={() => setSuccess(true)}
              onBlur={() => setSuccess(false)}
            />
          </label>
          {error && <p role="alert">{error}</p>}
          <div className="capture-actions">
            {published ? (
              <button type="button" className="secondary" onClick={() => change(null)}>
                Cancel
              </button>
            ) : (
              <button className="secondary" value="draft">
                Save draft
              </button>
            )}
            <button className="action" value="publish">
              {published ? 'Save changes' : 'Publish form'}
              <ArrowUpRight size={16} />
            </button>
          </div>
        </fieldset>
      </form>
      <section className="capture-preview">
        <div className="capture-row">
          <h2>Preview</h2>
          <div className="capture-tabs">
            <button type="button" aria-pressed={!success} onClick={() => setSuccess(false)}>
              Form
            </button>
            <button type="button" aria-pressed={success} onClick={() => setSuccess(true)}>
              Confirmation
            </button>
          </div>
        </div>
        <FormCard content={content} done={success} />
        <p>
          New contacts go to <a href="/app/leads">Leads</a>. The form sends no email.
        </p>
      </section>
    </div>
  )
}

export default function Forms() {
  const [data, setData] = useState<Collection>()
  const [editing, setEditing] = useState<Editing | null>(null)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [deleting, setDeleting] = useState<string>()

  async function load() {
    setError('')
    setBusy(true)
    try {
      setData(await api<Collection>('forms'))
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    void load()
  }, [])

  function change(value: Editing | null) {
    setError('')
    setNotice('')
    setDeleting(undefined)
    setEditing(value)
  }

  async function save({ base, content }: Editing, published: boolean) {
    if (busy || !data?.can_edit) return
    setBusy(true)
    setError('')
    try {
      const form = await api<Saved>(base ? 'forms/' + base.id : 'forms', {
        method: base ? 'PUT' : 'POST',
        body: JSON.stringify({ revision: base?.revision, published, content }),
      })
      setData({ ...data, forms: [form, ...data.forms.filter((item) => item.id !== form.id)] })
      change(null)
      setNotice(
        published
          ? base?.published
            ? 'Changes saved.'
            : 'Form published. Copy the link to share it.'
          : base?.published
            ? 'Form paused. Your leads are unchanged.'
            : 'Draft saved.',
      )
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  async function remove(id: string) {
    if (busy || !data?.can_edit) return
    setBusy(true)
    setError('')
    try {
      await api<void>('forms/' + id, { method: 'DELETE' })
      setData({ ...data, forms: data.forms.filter((item) => item.id !== id) })
      setDeleting(undefined)
      setNotice('Form deleted. Your leads are unchanged.')
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="capture-app">
      {editing ? (
        <Editor
          editing={editing}
          change={change}
          save={(published) => save(editing, published)}
          busy={busy}
          error={error}
        />
      ) : (
        <>
          <div className="capture-row capture-header">
            <div>
              <h2>Lead capture</h2>
              <p>Collect contact details and consent with a link.</p>
            </div>
            <div className="capture-actions">
              <button
                className="icon-action"
                aria-label="Refresh forms"
                disabled={busy}
                onClick={() => void load()}
              >
                <RefreshCw size={16} className={busy ? 'capture-spin' : ''} />
              </button>
              {data?.can_edit && (
                <button className="action" disabled={busy} onClick={() => change({ content: blank() })}>
                  <Plus size={17} />
                  New form
                </button>
              )}
            </div>
          </div>
          {error && <p role="alert">{error}</p>}
          {notice && !error && (
            <p className="capture-notice" role="status">
              <Check size={17} />
              {notice}
            </p>
          )}
          {!data && !error && <p role="status">Loading forms…</p>}
          {data && data.forms.length === 0 && (
            <div className="capture-empty">
              <Link2 size={38} strokeWidth={1.6} />
              <h2>Share a form with your visitors</h2>
              <p>
                {data.can_edit
                  ? 'Choose the fields and write a consent statement. Each new contact appears in Leads. The form sends no email.'
                  : 'Ask a workspace editor to create a form.'}
              </p>
              <a href="/docs/forms" className="capture-link">
                Read the form guide
                <ArrowUpRight size={15} />
              </a>
            </div>
          )}
          {data?.forms.map((form) => (
            <article className="capture-entry" key={form.id}>
              <div className="capture-details">
                <span className={'capture-badge' + (form.published ? ' live' : '')}>
                  {form.published ? 'Published' : form.lead_count ? 'Paused' : 'Draft'}
                </span>
                <h3>{form.content.title}</h3>
                <p>
                  <strong>{form.lead_count.toLocaleString()}</strong>{' '}
                  {form.lead_count === 1 ? 'new lead' : 'new leads'}
                  {form.last_lead_at && (
                    <>
                      {' '}
                      · Last received{' '}
                      {new Date(form.last_lead_at).toLocaleString(undefined, {
                        dateStyle: 'medium',
                        timeStyle: 'short',
                      })}
                    </>
                  )}
                </p>
              </div>
              <div className="capture-actions">
                {form.published && <Share form={form} />}
                {data.can_edit &&
                  (deleting === form.id ? (
                    <div className="capture-actions">
                      <span>Delete this form and keep its leads?</span>
                      <button disabled={busy} className="secondary" onClick={() => setDeleting(undefined)}>
                        Cancel
                      </button>
                      <button
                        disabled={busy}
                        className="capture-danger"
                        onClick={() => void remove(form.id)}
                      >
                        Delete form
                      </button>
                    </div>
                  ) : (
                    <>
                      <button
                        disabled={busy}
                        className="secondary"
                        onClick={() => change({ base: form, content: form.content })}
                      >
                        <FilePenLine size={15} />
                        Edit
                      </button>
                      {form.published ? (
                        <button
                          disabled={busy}
                          className="capture-link"
                          onClick={() => void save({ base: form, content: form.content }, false)}
                        >
                          <Pause size={15} />
                          Pause
                        </button>
                      ) : (
                        <>
                          <button
                            disabled={busy}
                            className="action"
                            onClick={() => void save({ base: form, content: form.content }, true)}
                          >
                            Publish
                          </button>
                          <button
                            disabled={busy}
                            className="icon-action"
                            aria-label={'Delete ' + form.content.title}
                            onClick={() => setDeleting(form.id)}
                          >
                            <Trash2 size={16} />
                          </button>
                        </>
                      )}
                    </>
                  ))}
              </div>
            </article>
          ))}
        </>
      )}
    </section>
  )
}
