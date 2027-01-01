import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ArrowRight, Check, CircleAlert, Clock3, RefreshCw, Send } from 'lucide-react'
import { api } from '../../lib/session'
import type { Mailbox } from './api'
import { listMailboxes } from './MailboxList'
import './MailboxControls.css'

import { pending, result, type PlacementTest as Test } from './PlacementStatus'
export default function Placement() {
  const [mailboxes, setMailboxes] = useState<Mailbox[]>([])
  const [tests, setTests] = useState<Test[]>([])
  const [sender, setSender] = useState('')
  const [receiver, setReceiver] = useState('')
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const [loaded, setLoaded] = useState(false)
  const [notice, setNotice] = useState('')
  const active = mailboxes.filter((m) => m.status === 'active' && !m.retired_at)
  const names = new Map(mailboxes.map((m) => [m.id, m.email]))
  const refresh = useCallback(async (signal?: AbortSignal) => {
    try {
      const [boxes, rows] = await Promise.all([
        listMailboxes('', signal),
        api<Test[]>('/api/v1/placement/tests', { signal }),
      ])
      if (signal?.aborted) return
      setMailboxes(boxes.data)
      setTests(rows)
      setFailure('')
      setLoaded(true)
    } catch (error) {
      if (!signal?.aborted)
        setFailure(error instanceof Error ? error.message : 'Tests did not load. Try again.')
    }
  }, [])
  useEffect(() => {
    const controller = new AbortController()
    void refresh(controller.signal)
    return () => controller.abort()
  }, [refresh])
  useEffect(() => {
    if (!tests.some(pending)) return
    const controller = new AbortController()
    const timer = window.setInterval(() => {
      if (!document.hidden) void refresh(controller.signal)
    }, 20000)
    return () => {
      controller.abort()
      window.clearInterval(timer)
    }
  }, [tests, refresh])
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || !sender || !receiver || sender === receiver) return
    setBusy(true)
    setFailure('')
    setNotice('')
    try {
      await api('/api/v1/placement/tests', {
        method: 'POST',
        body: JSON.stringify({ sender_id: sender, recipient_id: receiver }),
      })
      setNotice('Test queued. Outhey checks the receiving mailbox three minutes after sending.')
      await refresh()
    } catch (error) {
      setFailure(error instanceof Error ? error.message : 'The test did not start. Check both mailboxes.')
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="mail-controls min-h-0 flex-1 overflow-y-auto px-5 py-6">
      <div className="max-w-4xl">
        <h2>Test a delivery</h2>
        <p>
          Send one email to another mailbox you control. Outhey checks the inbox, spam and archive folders
          without moving the message.
        </p>
        {failure && <p role="alert">{failure}</p>}
        {loaded && active.length < 2 && (
          <p className="mt-5">
            You need two active mailboxes. <a href="/app/mailboxes?connect=1">Connect a mailbox</a>
          </p>
        )}
        {active.length >= 2 && (
          <form className="mail-inline" onSubmit={submit}>
            <label>
              From
              <select
                required
                value={sender}
                onChange={(event) => {
                  setSender(event.target.value)
                  if (receiver === event.target.value) setReceiver('')
                }}
              >
                <option value="">Select a sender</option>
                {active.map((m) => (
                  <option key={m.id} value={m.id}>
                    {m.email}
                  </option>
                ))}
              </select>
            </label>
            <label>
              To
              <select required value={receiver} onChange={(event) => setReceiver(event.target.value)}>
                <option value="">Select a mailbox</option>
                {active
                  .filter((m) => m.id !== sender)
                  .map((m) => (
                    <option key={m.id} value={m.id}>
                      {m.email}
                    </option>
                  ))}
              </select>
            </label>
            <button
              className="mail-button mail-submit"
              disabled={
                busy ||
                !sender ||
                !receiver ||
                tests.some((t) => pending(t) && t.sender_id === sender && t.recipient_id === receiver)
              }
            >
              <Send size={16} aria-hidden="true" />
              {busy ? 'Starting…' : 'Send test'}
            </button>
          </form>
        )}
        {notice && (
          <p role="status" className="mail-status">
            {notice}
          </p>
        )}
        <div className="mt-10 flex items-center justify-between gap-2">
          <h2>Recent tests</h2>
          <button type="button" className="mail-button" onClick={() => void refresh()} disabled={busy}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
        </div>
        {loaded && !tests.length && <p>No tests yet.</p>}
        {!loaded && !failure && <p>Loading tests…</p>}
        <ol>
          {tests.map((t) => {
            const Icon = pending(t) ? Clock3 : t.placement === 'inbox' ? Check : CircleAlert
            return (
              <li
                key={t.id}
                className="mt-3 flex flex-wrap items-center justify-between gap-2 rounded-xl rounded-2xl bg-stock-sunk bg-[var(--surface)] p-4"
              >
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2 font-medium">
                    {names.get(t.sender_id) ?? 'Removed mailbox'}
                    <ArrowRight size={15} aria-label="to" />
                    {names.get(t.recipient_id) ?? 'Removed mailbox'}
                  </div>
                  <p>
                    {new Date(t.created_at).toLocaleString()} · {t.attempts} folder{' '}
                    {t.attempts === 1 ? 'check' : 'checks'}
                  </p>
                </div>
                <span className="inline-flex items-center gap-2">
                  <Icon
                    size={16}
                    className={
                      pending(t)
                        ? 'mail-spin'
                        : t.placement === 'inbox'
                          ? 'text-[var(--good)]'
                          : 'text-[var(--warn)]'
                    }
                    aria-hidden="true"
                  />
                  {result(t)}
                </span>
              </li>
            )
          })}
        </ol>
      </div>
    </div>
  )
}
