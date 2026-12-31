import { useCallback, useEffect, useRef, useState } from 'react'
import { Clock, MailPlus, RefreshCw } from 'lucide-react'
import { api } from '../../lib/session'
import { Editor, read, failure } from '../crm/Forms'
import { localValue } from '../crm/agenda'
import { listMailboxes } from '../infra/MailboxList'
import type { Mailbox } from '../infra/api'
import { replyText, requestKey } from './message'

export type Outgoing = {
  id: string
  delivery_status:
    | 'planned'
    | 'claimed'
    | 'sending'
    | 'deferred'
    | 'failed'
    | 'indeterminate'
    | 'skipped'
    | 'sent'
    | 'cancelled'
  send_at: string
  to: string[]
  body_text: string | null
  subject: string | null
  dispatch: string
  thread_id: string | null
}
export function processing(row: Outgoing) {
  return ['planned', 'claimed', 'sending', 'deferred'].includes(row.delivery_status)
}

type Page = { data: Outgoing[]; next_cursor: string | null }
type Forward = { threadId: string; from: string; text: string }
export function WriteMessage({
  forward,
  onClose,
  onQueue,
}: {
  forward?: Forward
  onClose: () => void
  onQueue: (row: Outgoing) => void
}) {
  const [mailboxes, setMailboxes] = useState<Mailbox[]>()
  const [error, setError] = useState('')
  const [later, setLater] = useState(false)
  const attempt = useRef<{ body: string; key: string } | null>(null)
  useEffect(() => {
    if (forward) return
    const controller = new AbortController()
    void listMailboxes('', controller.signal)
      .then((result) => setMailboxes(result.data))
      .catch((e) => {
        if (!controller.signal.aborted) setError(failure(e))
      })
    return () => controller.abort()
  }, [forward])
  return (
    <Editor
      title={forward ? 'Forward message' : 'New email'}
      onClose={onClose}
      submit={later ? 'Schedule email' : forward ? 'Queue forward' : 'Queue email'}
      onSave={async (data) => {
        const to = read(data, 'to')
          ?.split(',')
          .map((email) => email.trim())
        const cc = read(data, 'cc')
          ?.split(',')
          .map((email) => email.trim())
        const message = read(data, 'body')
        if (!message) throw new Error('Enter the message text.')
        const sendAt = read(data, 'send_at')
        const body = JSON.stringify(
          forward
            ? { to, cc, body_html: replyText(message).body_html }
            : {
                to,
                cc,
                subject: read(data, 'subject'),
                mailbox_id: read(data, 'mailbox'),
                ...replyText(message),
                send_at: sendAt ? new Date(sendAt).toISOString() : undefined,
              },
        )
        if (attempt.current?.body !== body) attempt.current = { body, key: requestKey() }
        const row = await api<Outgoing>(forward ? 'threads/' + forward.threadId + '/forward' : 'messages', {
          method: 'POST',
          headers: { 'idempotency-key': attempt.current.key },
          body,
        })
        onQueue(row)
      }}
    >
      {error && (
        <p className="work-error" role="alert">
          {error}
        </p>
      )}
      {forward ? (
        <p>From {forward.from}. The forward includes only the text shown below.</p>
      ) : (
        <label>
          From
          <select required name="mailbox" defaultValue="">
            <option value="">{!mailboxes ? 'Loading mailboxes…' : 'Choose a mailbox'}</option>
            {mailboxes?.map((box) => (
              <option key={box.id} value={box.id} disabled={Boolean(box.sending_blockers?.length)}>
                {box.email}
                {box.sending_blockers?.length ? ' (paused)' : ''}
              </option>
            ))}
          </select>
          {mailboxes && !mailboxes.some((box) => !box.sending_blockers.length) && (
            <a href="/app/mailboxes" className="text-accent">
              Connect or resume a mailbox
            </a>
          )}
        </label>
      )}
      <label>
        To
        <input required multiple type="email" name="to" />
      </label>
      <label>
        Cc
        <input multiple type="email" name="cc" />
      </label>
      {!forward && (
        <label>
          Subject
          <input name="subject" maxLength={255} required />
        </label>
      )}
      <label>
        Message
        <textarea name="body" required rows={7} defaultValue={forward?.text} />
      </label>
      {!forward && (
        <label className="work-tick">
          <input type="checkbox" checked={later} onChange={(event) => setLater(event.target.checked)} />
          Send later
        </label>
      )}
      {later ? (
        <label>
          Send at (local time)
          <input
            type="datetime-local"
            name="send_at"
            required
            min={localValue(new Date(Date.now() + 120000))}
            max={localValue(new Date(Date.now() + 60 * 86400000))}
          />
        </label>
      ) : (
        <p>You have 10 seconds to cancel after you queue the email.</p>
      )}
    </Editor>
  )
}

export function Outbox() {
  const [page, setPage] = useState<Page>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<Outgoing>()
  const request = useRef<AbortController | null>(null)
  const load = useCallback(async (previous?: Page) => {
    request.current?.abort()
    const controller = new AbortController()
    request.current = controller
    setBusy(true)
    setError('')
    const params = new URLSearchParams({ status: 'outbox', limit: '100' })
    if (previous?.next_cursor) params.set('cursor', previous.next_cursor)
    try {
      const next = await api<Page>('scheduled_messages?' + params.toString(), { signal: controller.signal })
      if (!controller.signal.aborted)
        setPage(previous ? { ...next, data: [...previous.data, ...next.data] } : next)
    } catch (e) {
      if (!controller.signal.aborted) setError(failure(e))
    } finally {
      if (!controller.signal.aborted) setBusy(false)
    }
  }, [])
  useEffect(() => {
    void load()
    return () => request.current?.abort()
  }, [load])
  async function cancel(id: string) {
    setBusy(true)
    setError('')
    try {
      await api('scheduled_messages/' + id, { method: 'DELETE' })
      setPage((prev) => prev && { ...prev, data: prev.data.filter((item) => item.id !== id) })
    } catch (e) {
      setError(failure(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="p-4 overflow-auto" aria-label="Outbox">
      <header className="work-line mb-4">
        <h2 className="mr-auto text-lg font-semibold">Outbox</h2>
        <button
          aria-label="Refresh outbox"
          disabled={busy}
          className="work-button"
          onClick={() => void load()}
        >
          <RefreshCw size={15} />
        </button>
      </header>
      {error && (
        <p className="work-error" role="alert">
          {error}
        </p>
      )}
      {busy && (
        <p className="record" role="status">
          Updating outbox…
        </p>
      )}
      {!busy && !page?.data.length && !error && (
        <div className="inbox-blank">
          <MailPlus size={28} />
          <h2>Outbox is empty</h2>
          <p>Scheduled emails and delivery issues appear here.</p>
        </div>
      )}
      {page?.data.map((row) => (
        <article key={row.id} className="border-t border-stock-rule py-4 work-appear">
          <div className="work-line">
            <strong>{row.subject || '(No subject)'}</strong>
            <span className={processing(row) ? 'text-accent' : 'text-revision'}>{row.delivery_status}</span>
            <span className="ml-auto">
              <Clock size={13} className="inline" /> {new Date(row.send_at).toLocaleString()}
            </span>
          </div>
          <p className="my-1 text-sm break-all">To {row.to.join(', ')}</p>
          <p className="text-sm text-muted">{row.dispatch}</p>
          <details className="my-2 text-sm">
            <summary>Message text</summary>
            <p className="whitespace-pre-wrap">{row.body_text}</p>
          </details>
          <div className="work-line">
            {row.thread_id && (
              <a className="work-button" href={'/app/inbox?thread=' + row.thread_id}>
                Conversation
              </a>
            )}
            {row.delivery_status === 'planned' && (
              <>
                <button className="work-button" onClick={() => setSelected(row)}>
                  Edit
                </button>
                <button className="work-button" disabled={busy} onClick={() => void cancel(row.id)}>
                  Cancel send
                </button>
              </>
            )}
          </div>
        </article>
      ))}
      {page?.next_cursor && (
        <button disabled={busy} className="work-button" onClick={() => void load(page)}>
          Load more
        </button>
      )}
      {selected && (
        <Editor
          title="Edit scheduled email"
          submit="Save changes"
          onClose={() => setSelected(undefined)}
          onSave={async (form) => {
            const body = read(form, 'body')
            const time = read(form, 'time')
            if (!body) throw new Error('Enter the message text.')
            const changed = await api<Outgoing>('scheduled_messages/' + selected.id, {
              method: 'PATCH',
              body: JSON.stringify({
                ...replyText(body),
                send_at: time ? new Date(time).toISOString() : undefined,
              }),
            })
            setPage(
              (prev) =>
                prev && { ...prev, data: prev.data.map((row) => (row.id === selected.id ? changed : row)) },
            )
          }}
        >
          <p>
            To {selected.to.join(', ')} · {new Date(selected.send_at).toLocaleString()}
          </p>
          <label>
            Message
            <textarea required rows={8} name="body" defaultValue={selected.body_text ?? ''} />
          </label>
          <label>
            New time (optional)
            <input type="datetime-local" name="time" min={localValue(new Date(Date.now() + 120000))} />
          </label>
        </Editor>
      )}
    </section>
  )
}
