import { useEffect, useState } from 'react'
import { ArrowUpRight, ChevronDown, Inbox, Mail, Search, Unlink } from 'lucide-react'
import type { Mailbox, MailboxHealth } from '../infra/api'
import { SIGNALS } from '../infra/catalog'
import { activity, health, message, openClient, recent, type Activity } from './api'
import { mailboxStatus, owns, type Client, type Directory, type Editor } from './model'

type Open = (to: 'inbox' | 'mailboxes' | 'overview', thread?: string) => void

function MailboxRow({ client, row }: { client: Client; row: Mailbox }) {
  const [result, setResult] = useState<MailboxHealth | null>()
  useEffect(() => {
    const controller = new AbortController()
    health(client, row.id, controller.signal)
      .then((data) => {
        if (!controller.signal.aborted) setResult(data)
      })
      .catch(() => {
        if (!controller.signal.aborted) setResult(null)
      })
    return () => controller.abort()
  }, [client, row.id])
  const measured = result?.signals.some((signal) => signal.state === 'measured')
  const note = !mailboxStatus(row)
    ? (row.sending_blockers[0] ?? row.status).replaceAll('_', ' ')
    : result === undefined
      ? 'Checking…'
      : !result
        ? 'Health unavailable'
        : result.attention
          ? (SIGNALS[result.attention]?.label ?? result.attention.replaceAll('_', ' '))
          : measured
            ? 'No alerts'
            : 'No measurements'
  return (
    <li>
      <span>{row.email}</span>
      <small className={!mailboxStatus(row) || result?.attention ? 'ag-warn' : measured ? 'ag-good' : ''}>
        {note}
      </small>
    </li>
  )
}

function Detail({ client, data, open }: { client: Client; data: Activity; open: Open }) {
  const [threads, setThreads] = useState<Awaited<ReturnType<typeof recent>> | null>()
  useEffect(() => {
    const controller = new AbortController()
    recent(client, controller.signal)
      .then((value) => {
        if (!controller.signal.aborted) setThreads(value)
      })
      .catch(() => {
        if (!controller.signal.aborted) setThreads(null)
      })
    return () => controller.abort()
  }, [client])
  return (
    <div className="ag-detail">
      <section>
        <button type="button" className="ag-title" onClick={() => open('inbox')}>
          <Inbox size={16} />
          Recent threads
          <ArrowUpRight size={14} />
        </button>
        {threads?.length ? (
          <ul>
            {threads.map((thread) => (
              <li key={thread.id}>
                <button type="button" onClick={() => open('inbox', thread.id)}>
                  {thread.subject || 'No subject'}
                </button>
                <small className={thread.needs_you ? 'ag-warn' : ''}>
                  {thread.needs_you
                    ? 'Needs you'
                    : thread.unread_count
                      ? thread.unread_count + ' unread'
                      : thread.message_count + (thread.message_count === 1 ? ' message' : ' messages')}
                </small>
              </li>
            ))}
          </ul>
        ) : (
          <p>
            {threads === undefined
              ? 'Loading threads…'
              : threads === null
                ? 'Threads unavailable. Open the inbox to try again.'
                : 'No conversations yet.'}
          </p>
        )}
      </section>
      <section>
        <button type="button" className="ag-title" onClick={() => open('mailboxes')}>
          <Mail size={16} />
          Mailbox health
          <ArrowUpRight size={14} />
        </button>
        {data.mailboxes?.length ? (
          <>
            <ul>
              {data.mailboxes.slice(0, 5).map((row) => (
                <MailboxRow key={row.id} client={client} row={row} />
              ))}
            </ul>
            {data.mailboxes.length > 5 && (
              <button className="ag-link" onClick={() => open('mailboxes')}>
                See all {data.mailboxes.length} mailboxes
              </button>
            )}
          </>
        ) : (
          <p>{data.mailboxes ? 'No mailboxes connected.' : 'Mailbox data unavailable.'}</p>
        )}
      </section>
    </div>
  )
}

function ClientRow({
  client,
  days,
  expanded,
  toggle,
  detach,
}: {
  client: Client
  days: number
  expanded: boolean
  toggle: () => void
  detach?: () => void
}) {
  const [data, setData] = useState<Activity>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    const controller = new AbortController()
    setData(undefined)
    setError('')
    activity(client, days, controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) setData(result)
      })
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) setError(message(reason))
      })
    return () => controller.abort()
  }, [client, days])
  const open: Open = (to, thread) => {
    setBusy(true)
    openClient(client, to, thread).catch((reason: unknown) => {
      setError(message(reason))
      setBusy(false)
    })
  }
  const count = (value?: number) => value?.toLocaleString() ?? (data || error ? 'N/A' : '…')
  const boxes = data?.mailboxes
  const ready = boxes?.filter(mailboxStatus).length ?? 0
  const share = boxes?.length ? ready / boxes.length : 0
  return (
    <article className={'ag-client' + (expanded ? ' ag-expanded' : '')}>
      <div className="ag-grid">
        <button type="button" className="ag-client-name" onClick={toggle} aria-expanded={expanded}>
          <ChevronDown size={15} />
          <span>
            {client.name}
            <small>{client.role}</small>
          </span>
        </button>
        <span className="ag-number">
          <small>Accepted</small>
          {count(data?.measures?.accepted)}
        </span>
        <span className="ag-number">
          <small>Replied</small>
          {count(data?.measures?.leads_replied)}
        </span>
        <span className={'ag-number' + (data?.inbox?.needs_you ? ' ag-warn' : '')}>
          <small>Needs you</small>
          {count(data?.inbox?.needs_you)}
        </span>
        <span className="ag-number ag-mail">
          <small>Ready</small>
          {boxes ? (
            <>
              {ready} / {boxes.length}
              <span className="ag-meter" aria-hidden="true">
                <i style={{ transform: 'scaleX(' + share + ')' }} />
              </span>
            </>
          ) : (
            count()
          )}
        </span>
        <div className="ag-actions">
          <button
            type="button"
            className="ag-link"
            disabled={busy}
            onClick={() => open('overview')}
            aria-label={'Open ' + client.name}
          >
            Open
            <ArrowUpRight size={15} />
          </button>
          {detach && (
            <button
              className="ag-icon"
              aria-label={'Unlink ' + client.name}
              title="Unlink workspace"
              onClick={detach}
            >
              <Unlink size={15} />
            </button>
          )}
        </div>
      </div>
      {error && <p role="alert">{error}</p>}
      {expanded && (
        <fieldset disabled={busy}>
          {data ? <Detail client={client} data={data} open={open} /> : !error && <p>Loading activity…</p>}
        </fieldset>
      )}
    </article>
  )
}

export default function Clients({
  directory,
  edit,
}: {
  directory: Directory
  edit: (editor: Editor) => void
}) {
  const [query, setQuery] = useState('')
  const [days, setDays] = useState(28)
  const [expanded, setExpanded] = useState('')
  const [page, setPage] = useState(0)
  const rows = directory.clients.filter((client) =>
    client.name.toLowerCase().includes(query.trim().toLowerCase()),
  )
  const offset = page * 8
  if (!directory.clients.length)
    return (
      <section className="ag-empty">
        <h3>
          {directory.group?.workspaces.length ? 'No client workspaces available' : 'Link your first client'}
        </h3>
        <p>
          {directory.owner
            ? 'Link a workspace you own to see its email activity here.'
            : 'Ask the group owner to link a client workspace or check your access.'}
        </p>
        {directory.owner && (
          <a className="ag-link" href="/app/team#workspace">
            Create a workspace <ArrowUpRight size={15} />
          </a>
        )}
      </section>
    )
  return (
    <>
      <div className="ag-tools">
        <label className="ag-search">
          <Search size={16} />
          <input
            type="search"
            aria-label="Search workspaces"
            placeholder="Search workspaces"
            value={query}
            onChange={(event) => {
              setPage(0)
              setQuery(event.target.value)
            }}
          />
        </label>
        <select
          aria-label="Send activity period"
          value={days}
          onChange={(event) => setDays(Number(event.target.value))}
        >
          {[7, 28, 90].map((value) => (
            <option key={value} value={value}>
              Last {value} days
            </option>
          ))}
        </select>
      </div>
      <div className="ag-rows">
        <div className="ag-grid ag-labels" aria-hidden="true">
          <span>Workspace</span>
          <span>Emails accepted</span>
          <span>Leads who replied</span>
          <span>Needs you</span>
          <span>Ready mailboxes</span>
        </div>
        {rows.slice(offset, offset + 8).map((client) => (
          <ClientRow
            key={client.id}
            client={client}
            days={days}
            expanded={expanded === client.id}
            toggle={() => setExpanded(expanded === client.id ? '' : client.id)}
            detach={
              directory.group && directory.owner && owns(client, directory.session)
                ? () => edit({ kind: 'unlink', client })
                : undefined
            }
          />
        ))}
        {!rows.length && <p className="ag-empty">No workspace matches your search.</p>}
      </div>
      <div className="ag-foot">
        <p>Inbox and mailbox counts are current. The date range applies to accepted emails and replies.</p>
        {rows.length > 8 && (
          <div className="ag-actions">
            <button type="button" className="ag-link" disabled={!page} onClick={() => setPage(page - 1)}>
              Previous
            </button>
            <span>
              {offset + 1}–{Math.min(rows.length, offset + 8)} of {rows.length}
            </span>
            <button
              type="button"
              className="ag-link"
              disabled={offset + 8 >= rows.length}
              onClick={() => setPage(page + 1)}
            >
              Next
            </button>
          </div>
        )}
      </div>
    </>
  )
}
