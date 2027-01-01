import { Outbox, WriteMessage } from './Outbox'
import { useCallback, useEffect, useRef, useState } from 'react'
import { Inbox as InboxIcon, Paperclip, RefreshCw, Reply, Search } from 'lucide-react'
import { api } from '../../lib/session'
import { play } from '../../lib/sound'
import { failure } from '../crm/Forms'
import { fetchMemberNames } from '../crm/api'
import ThreadDetail from './ThreadDetail'
import './inbox.css'
import { useInboxChanges } from './useInboxChanges'

interface Thread {
  id: string
  subject: string | null
  participants: { email: string; name: string | null; role: string }[]
  message_count: number
  unread_count: number
  label_id: string | null
  last_message_at: string | null
  assignee_user_id: string | null
  has_attachments: boolean
  needs_you: boolean
}
interface Page {
  data: Thread[]
  next_cursor_id: string | null
  next_cursor_at: string | null
}
const views = {
  needs_you: 'Needs reply',
  all: 'All mail',
  mine: 'Mine',
  unassigned: 'Unassigned',
  unmatched: 'Unmatched',
  snoozed: 'Snoozed',
  handled: 'Handled',
  archived: 'Archived',
}
function person(row: Thread) {
  return (
    row.participants.find((p) => p.role === 'lead') ?? row.participants.find((p) => p.role !== 'mailbox')
  )
}

export default function Inbox() {
  const [compose, setCompose] = useState(false)
  const [outbox, setOutbox] = useState(false)
  const [view, setView] = useState('needs_you')
  const [query, setQuery] = useState('')
  const [lead, setLead] = useState('')
  const [label, setLabel] = useState('')
  const [labels, setLabels] = useState(new Map<string, string>())
  const [members, setMembers] = useState(new Map<string, string>())
  const [page, setPage] = useState<Page>()
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(true)
  const [selection, setSelection] = useState<string[]>([])
  const [index, setIndex] = useState(0)
  const [open, setOpen] = useState('')
  const [refresh, setRefresh] = useState(0)
  const list = useRef<HTMLDivElement>(null)
  const inflight = useRef<AbortController | null>(null)
  const revision = useInboxChanges(!outbox && !compose)
  const [lastSeen, setLastSeen] = useState(0)
  const [arrived, setArrived] = useState(new Set<string>())
  // Unread messages of each conversation in the list on screen, by the filters that made it.
  const unread = useRef<{ filters: string; counts: Map<string, number> }>(null)
  const rows = page?.data ?? []
  const current = rows.find((row) => row.id === open)

  useEffect(() => {
    const controller = new AbortController()
    const options = { signal: controller.signal }
    const contact = new URLSearchParams(location.search).get('lead')
    if (contact && /^[a-f0-9-]{36}$/i.test(contact)) {
      setLead(contact)
      setView('all')
    }
    const selected = new URLSearchParams(location.search).get('thread')
    if (selected && /^[a-f0-9-]{36}$/i.test(selected)) setOpen(selected)
    void fetchMemberNames(options.signal).then(setMembers)
    void api<{ data: { id: string; name: string }[] }>('lead_labels', options)
      .then((result) => setLabels(new Map(result.data.map((item) => [item.id, item.name]))))
      .catch((e) => {
        if (!controller.signal.aborted) setError(failure(e))
      })
    return () => controller.abort()
  }, [])

  const load = useCallback(
    async (previous?: Page) => {
      inflight.current?.abort()
      const controller = new AbortController()
      inflight.current = controller
      setLoading(true)
      setError('')
      const params = new URLSearchParams({ view: view === 'archived' ? 'all' : view, limit: '100' })
      if (view === 'archived') params.set('archived', 'true')
      if (query.trim()) params.set('q', query.trim())
      if (label) params.set('label_id', label)
      if (lead) params.set('lead_id', lead)
      if (previous?.next_cursor_id && previous.next_cursor_at) {
        params.set('cursor_id', previous.next_cursor_id)
        params.set('cursor_at', previous.next_cursor_at)
      }
      try {
        const next = await api<Page>('threads?' + params.toString(), { signal: controller.signal })
        if (controller.signal.aborted) return
        setPage(previous ? { ...next, data: [...previous.data, ...next.data] } : next)
        if (!previous) {
          const filters = params.toString()
          const known = unread.current?.filters === filters ? unread.current.counts : undefined
          const replies = known
            ? next.data.filter((row) => row.unread_count > (known.get(row.id) ?? 0)).map((row) => row.id)
            : []
          if (replies.length) play('reply')
          setArrived(new Set(replies))
          unread.current = { filters, counts: new Map(next.data.map((row) => [row.id, row.unread_count])) }
          setSelection([])
          setIndex(0)
        }
      } catch (e) {
        if (!controller.signal.aborted) setError(failure(e))
      } finally {
        if (!controller.signal.aborted) setLoading(false)
      }
    },
    [view, label, query, lead],
  )
  useEffect(() => {
    const timer = window.setTimeout(() => void load(), query ? 250 : 0)
    return () => {
      window.clearTimeout(timer)
      inflight.current?.abort()
    }
  }, [load, query, refresh])

  useEffect(() => {
    if (!revision || revision === lastSeen || selection.length || loading || busy || rows.length > 100)
      return
    setLastSeen(revision)
    void load()
  }, [revision, lastSeen, selection.length, loading, busy, rows.length, load])

  const markRead = useCallback(
    (id: string) =>
      setPage(
        (p) =>
          p && { ...p, data: p.data.map((row) => (row.id === id ? { ...row, unread_count: 0 } : row)) },
      ),
    [],
  )
  function toggle(id: string) {
    setSelection((ids) => (ids.includes(id) ? ids.filter((item) => item !== id) : [...ids, id]))
  }
  function show(id: string) {
    const url = new URL(location.href)
    if (id) url.searchParams.set('thread', id)
    else url.searchParams.delete('thread')
    history.replaceState(null, '', url)
    setOpen(id)
  }
  function close() {
    show('')
    setRefresh((n) => n + 1)
  }
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if (
        outbox ||
        compose ||
        e.defaultPrevented ||
        e.metaKey ||
        e.ctrlKey ||
        e.altKey ||
        (e.target instanceof HTMLElement &&
          e.target.closest('input,textarea,select,[contenteditable],dialog'))
      )
        return
      if (e.key === 'Escape' && open) {
        close()
        return
      }
      if (e.key === 'Enter' && e.target instanceof HTMLElement && e.target.closest('a,button,summary'))
        return
      if (e.key === 'j' || e.key === 'k') {
        const next = Math.max(0, Math.min(rows.length - 1, index + (e.key === 'j' ? 1 : -1)))
        const row = rows[next]
        if (!row) return
        e.preventDefault()
        setIndex(next)
        list.current?.querySelector('[data-row="' + row.id + '"]')?.scrollIntoView({ block: 'nearest' })
        if (open) show(row.id)
      } else if (!open && rows[index]) {
        if (e.key === 'x') toggle(rows[index].id)
        if (e.key === 'Enter') show(rows[index].id)
      }
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  })
  async function bulk(action: string, user?: string) {
    if (!selection.length || busy) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const result = await api<{ affected: number }>('threads/bulk', {
        method: 'POST',
        body: JSON.stringify({
          thread_ids: selection,
          action,
          user_id: user || undefined,
          until: action === 'snooze' ? new Date(Date.now() + 86400000).toISOString() : undefined,
        }),
      })
      setNotice('Updated ' + result.affected + (result.affected === 1 ? ' conversation' : ' conversations'))
      if (selection.includes(open)) show('')
      await load()
    } catch (e) {
      setError(failure(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className={'inbox-layout' + (open ? ' reading' : '')}>
      <section aria-label="Inbox" className="conversation-list">
        <div className="work-line px-4 pt-4">
          <button className="work-button primary" onClick={() => setCompose(true)}>
            New email
          </button>
          <button
            className="work-button"
            aria-pressed={outbox}
            onClick={() => {
              setOutbox(!outbox)
              if (outbox) close()
              else show('')
            }}
          >
            {outbox ? 'Back to inbox' : 'Outbox'}
          </button>
        </div>
        {compose && (
          <WriteMessage
            onClose={() => setCompose(false)}
            onQueue={() => {
              setOutbox(true)
              show('')
            }}
          />
        )}
        {outbox ? (
          <Outbox />
        ) : (
          <>
            <div className="work-line inbox-tools">
              {lead && (
                <button
                  className="work-button"
                  onClick={() => {
                    setLead('')
                    history.replaceState(null, '', location.pathname)
                  }}
                >
                  Show all contacts
                </button>
              )}
              <select
                aria-label="View"
                value={view}
                onChange={(e) => {
                  setView(e.target.value)
                  setNotice('')
                }}
              >
                {Object.entries(views).map(([id, name]) => (
                  <option key={id} value={id}>
                    {name}
                  </option>
                ))}
              </select>
              <select aria-label="Label" value={label} onChange={(e) => setLabel(e.target.value)}>
                <option value="">All labels</option>
                {[...labels].map(([id, name]) => (
                  <option value={id} key={id}>
                    {name}
                  </option>
                ))}
              </select>
              <button
                className="work-button"
                aria-label="Refresh inbox"
                onClick={() => void load()}
                disabled={loading}
              >
                <RefreshCw size={15} className={loading ? 'motion-safe:animate-spin' : ''} />
              </button>
              <div className="work-line inbox-search">
                <input
                  aria-label="Select all visible conversations"
                  type="checkbox"
                  checked={rows.length > 0 && rows.every((row) => selection.includes(row.id))}
                  disabled={!rows.length}
                  onChange={(e) => setSelection(e.target.checked ? rows.map((row) => row.id) : [])}
                />
                <Search size={15} />
                <input
                  type="search"
                  aria-label="Search messages"
                  placeholder="Search messages"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
              </div>
            </div>
            {selection.length > 0 && (
              <fieldset className="work-line inbox-tools" disabled={busy || loading}>
                <span>{selection.length} selected</span>
                <select aria-label="Apply action" value="" onChange={(e) => void bulk(e.target.value)}>
                  <option disabled value="">
                    Actions
                  </option>
                  {Object.entries({
                    read: 'Mark read',
                    unread: 'Mark unread',
                    handle: 'Mark handled',
                    snooze: 'Snooze for 24 hours',
                    unsnooze: 'End snooze',
                    archive: 'Archive',
                    unarchive: 'Restore',
                    mute: 'Mute',
                  }).map(([id, name]) => (
                    <option key={id} value={id}>
                      {name}
                    </option>
                  ))}
                </select>
                <select
                  aria-label="Assign conversations"
                  value=""
                  onChange={(e) =>
                    void bulk('assign', e.target.value === 'clear' ? undefined : e.target.value)
                  }
                >
                  <option disabled value="">
                    Assign
                  </option>
                  <option value="clear">Remove owner</option>
                  {[...members].map(([id, name]) => (
                    <option key={id} value={id}>
                      {name}
                    </option>
                  ))}
                </select>
              </fieldset>
            )}
            {error && (
              <p className="work-error" role="alert">
                {error}
              </p>
            )}
            {notice && (
              <p className="record px-4 py-2" role="status">
                {notice}
              </p>
            )}
            <div ref={list} className="min-h-0 flex-1 overflow-auto" aria-busy={loading}>
              {rows.map((row, i) => {
                const contact = person(row)
                const subject = row.subject || '(No subject)'
                return (
                  <div
                    key={row.id}
                    data-row={row.id}
                    data-arrived={arrived.has(row.id) || undefined}
                    className={
                      'conversation' + (row.id === open ? ' selected' : i === index ? ' current' : '')
                    }
                  >
                    <input
                      type="checkbox"
                      aria-label={'Select ' + subject}
                      checked={selection.includes(row.id)}
                      onChange={() => toggle(row.id)}
                    />
                    <button
                      onClick={() => {
                        setIndex(i)
                        show(row.id)
                      }}
                      aria-current={row.id === open ? 'true' : undefined}
                    >
                      <span>
                        <strong>{contact?.name || contact?.email || 'Unknown sender'}</strong>
                        {row.last_message_at && (
                          <time dateTime={row.last_message_at}>
                            {new Date(row.last_message_at).toLocaleDateString(undefined, {
                              month: 'short',
                              day: 'numeric',
                            })}
                          </time>
                        )}
                      </span>
                      <span>
                        <span className="truncate">{subject}</span>
                        {row.has_attachments && <Paperclip size={13} aria-label="Has attachments" />}
                      </span>
                      <span>
                        {row.needs_you && <Reply aria-label="Needs reply" size={13} />}
                        {row.unread_count > 0 && <b>{row.unread_count} unread</b>}
                        {row.label_id && labels.get(row.label_id)}
                        {row.assignee_user_id && <small>{members.get(row.assignee_user_id)}</small>}
                        <small>
                          {row.message_count} {row.message_count === 1 ? 'message' : 'messages'}
                        </small>
                      </span>
                    </button>
                  </div>
                )
              })}
              {!error && !rows.length && (
                <div className="inbox-blank work-appear">
                  <InboxIcon size={28} />
                  <h2>
                    {loading
                      ? 'Loading conversations…'
                      : query || label
                        ? 'No matches'
                        : view === 'needs_you'
                          ? 'No replies due'
                          : 'No conversations'}
                  </h2>
                  {!loading && (
                    <p>
                      {query || label
                        ? 'Try a different search or label.'
                        : 'Replies appear here when a connected mailbox receives mail.'}
                    </p>
                  )}
                </div>
              )}
              {page?.next_cursor_id && page.next_cursor_at && (
                <button
                  className="work-button mx-auto my-3"
                  disabled={loading}
                  onClick={() => void load(page)}
                >
                  Load more
                </button>
              )}
            </div>
          </>
        )}
      </section>
      {open && (
        <ThreadDetail
          key={open}
          threadId={open}
          revision={revision}
          fallbackSubject={current?.subject ?? undefined}
          fallbackLead={current ? person(current)?.email : undefined}
          onClose={close}
          onRead={markRead}
        />
      )}
    </div>
  )
}
