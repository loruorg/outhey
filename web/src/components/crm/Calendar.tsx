import { useEffect, useState } from 'react'
import {
  CalendarDays,
  CalendarPlus,
  Check,
  ChevronLeft,
  ChevronRight,
  Clock,
  Download,
  Video,
} from 'lucide-react'
import { api } from '../../lib/session'
import { fetchMemberNames } from './api'
import { ContactPicker, Editor, OwnerPicker, failure, read } from './Forms'
import { calendarFile, calendarDays, dayOf, kinds, localValue, type Activity } from './agenda'
import './calendar.css'

const endpoint = 'crm/activities'
type WindowName = 'Open' | 'Overdue' | 'Meetings' | 'History'
type Page = { data: Activity[]; next_cursor: string | null }
type Edit = 'meeting' | 'manual' | { action: 'remove' | 'move'; item: Activity }

function nextSlot(day: string) {
  const next = new Date(Math.ceil((Date.now() + 5 * 60000) / 1800000) * 1800000)
  return day && day !== localValue(next).slice(0, 10) ? day + 'T10:00' : localValue(next)
}
function AgendaEditor({
  editor,
  day,
  lead,
  onClose,
  onSave,
}: {
  editor: Edit
  day: string
  lead: string
  onClose: () => void
  onSave: () => void
}) {
  const [kind, setKind] = useState(typeof editor === 'string' ? editor : editor.item.kind)
  if (typeof editor === 'object' && editor.action === 'remove') {
    return (
      <Editor
        title="Delete activity?"
        submit="Delete"
        onClose={onClose}
        onSave={async () => {
          await api(endpoint + '/' + editor.item.id, { method: 'DELETE' })
          onSave()
        }}
      >
        <p>This removes “{editor.item.title}” from the workspace calendar.</p>
      </Editor>
    )
  }
  const existing = typeof editor === 'object' ? editor.item : null
  const meeting = kind === 'meeting'
  const time = existing?.due_at ? localValue(new Date(existing.due_at)) : nextSlot(day)
  return (
    <Editor
      title={existing ? 'Reschedule' : meeting ? 'New meeting' : 'New task'}
      submit={existing ? 'Save time' : meeting ? 'Save meeting' : 'Add task'}
      onClose={onClose}
      onSave={async (data) => {
        const due = new Date(String(data.get('due')))
        if (localValue(due) !== data.get('due'))
          throw new Error('Choose a time that exists in your time zone.')
        const body = existing
          ? { due_at: due.toISOString(), status: 'open' }
          : {
              title: read(data, 'title'),
              kind,
              body: read(data, 'body'),
              due_at: due.toISOString(),
              lead_id: read(data, 'lead_id'),
              assignee_user_id: read(data, 'owner'),
              ...(meeting && {
                duration_minutes: Number(data.get('duration')),
                location: read(data, 'location'),
                meeting_url: read(data, 'meeting_url'),
              }),
            }
        await api(existing ? endpoint + '/' + existing.id : endpoint, {
          method: existing ? 'PATCH' : 'POST',
          body: JSON.stringify(body),
        })
        onSave()
      }}
    >
      {existing ? (
        <strong>{existing.title}</strong>
      ) : (
        <>
          <label>
            Title
            <input name="title" maxLength={200} required />
          </label>
          <div className="work-split">
            <label>
              Type
              <select value={kind} onChange={(e) => setKind(e.target.value as keyof typeof kinds)}>
                {(['manual', 'follow_up', 'call', 'meeting'] as const).map((k) => (
                  <option value={k} key={k}>
                    {kinds[k]}
                  </option>
                ))}
              </select>
            </label>
            <OwnerPicker />
          </div>
          <ContactPicker leadId={lead} />
        </>
      )}
      <div className="work-split">
        <label>
          {meeting ? 'Start' : 'Due'}
          <input name="due" type="datetime-local" required defaultValue={time} />
        </label>
        {meeting && !existing && (
          <label>
            Minutes
            <input name="duration" type="number" required defaultValue={30} min={5} max={480} />
          </label>
        )}
      </div>
      {meeting && !existing && (
        <>
          <label>
            Meeting link
            <input type="url" placeholder="https://" name="meeting_url" maxLength={2048} />
          </label>
          <label>
            Location
            <input name="location" maxLength={512} />
          </label>
        </>
      )}
      {!existing && (
        <label>
          Notes
          <textarea name="body" rows={2} maxLength={20000} />
        </label>
      )}
      <p>
        Times use {Intl.DateTimeFormat().resolvedOptions().timeZone}.{' '}
        {meeting && 'Saving a meeting does not send invitations.'}
      </p>
    </Editor>
  )
}

function exportEvent(item: Activity) {
  const url = URL.createObjectURL(new Blob([calendarFile(item)], { type: 'text/calendar;charset=utf-8' }))
  const anchor = document.createElement('a')
  anchor.href = url
  anchor.download = 'outhey-' + item.id + '.ics'
  anchor.click()
  window.setTimeout(() => URL.revokeObjectURL(url), 1000)
}
const dateTitle = (day: string) =>
  day
    ? new Date(day + 'T12:00').toLocaleDateString(undefined, {
        weekday: 'short',
        month: 'short',
        day: 'numeric',
        year: 'numeric',
      })
    : 'No due date'
const shortTime = (date: Date) => date.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })
const overdue = (item: Activity, now: Date) =>
  item.status === 'open' &&
  Boolean(
    item.due_at
      ? Date.parse(item.due_at) < now.getTime()
      : item.due_on && item.due_on < localValue(now).slice(0, 10),
  )
export default function Calendar() {
  const [today, setToday] = useState(() => new Date())
  const [month, setMonth] = useState(today)
  const [day, setDay] = useState('')
  const [lead, setLead] = useState('')
  const [windowName, setWindowName] = useState<WindowName>('Open')
  const [filter, setFilter] = useState('')
  const [editor, setEditor] = useState<Edit | null>(null)
  const [owner, setOwner] = useState('')
  const [owners, setOwners] = useState(new Map<string, string>())
  const [activities, setActivities] = useState<Activity[]>([])
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [revision, setRevision] = useState(0)
  const [changing, setChanging] = useState('')
  const [notice, setNotice] = useState('')
  useEffect(() => {
    const linked = new URLSearchParams(location.search).get('lead')
    if (linked && /^[a-f0-9-]{36}$/i.test(linked)) {
      setLead(linked)
      setEditor('manual')
    }
    const controller = new AbortController()
    void fetchMemberNames(controller.signal).then(setOwners)
    const timer = window.setInterval(() => setToday(new Date()), 60000)
    return () => {
      controller.abort()
      window.clearInterval(timer)
    }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    async function load() {
      setLoading(true)
      setError('')
      try {
        const rows: Activity[] = []
        const params = new URLSearchParams()
        if (lead) params.set('lead_id', lead)
        for (;;) {
          const result: Page = await api<Page>(endpoint + '?' + params.toString(), {
            signal: controller.signal,
          })
          if (controller.signal.aborted) return
          rows.push(...result.data)
          if (!result.next_cursor) break
          params.set('before', result.next_cursor)
        }
        setActivities(rows)
      } catch (e) {
        if (!controller.signal.aborted) setError(failure(e))
      } finally {
        if (!controller.signal.aborted) setLoading(false)
      }
    }
    void load()
    return () => controller.abort()
  }, [lead, revision])

  function reload() {
    setRevision((n) => n + 1)
  }
  async function change(item: Activity, status: Activity['status']) {
    setChanging(item.id)
    setError('')
    try {
      await api(endpoint + '/' + item.id, { method: 'PATCH', body: JSON.stringify({ status }) })
      setActivities((items) => items.map((row) => (row.id === item.id ? { ...row, status } : row)))
      setNotice(
        item.title +
          (status === 'open'
            ? ' reopened'
            : status === 'done'
              ? ' completed'
              : status === 'skipped'
                ? ' skipped'
                : ' canceled'),
      )
    } catch (e) {
      setError(failure(e))
    } finally {
      setChanging('')
    }
  }
  const items = activities.filter((item) => {
    if (owner && owner !== item.assignee_user_id) return false
    if (
      filter &&
      ![item.title, item.contact, item.body].some((value) =>
        value?.toLowerCase().includes(filter.trim().toLowerCase()),
      )
    )
      return false
    return true
  })
  const visible = items
    .filter((item) => {
      if (windowName === 'History') return item.status !== 'open'
      if (windowName === 'Overdue') return overdue(item, today)
      return item.status === 'open' && (windowName !== 'Meetings' || item.kind === 'meeting')
    })
    .sort(
      (a, b) =>
        (a.due_at || a.due_on || '9999').localeCompare(b.due_at || b.due_on || '9999') *
        (windowName === 'History' ? -1 : 1),
    )
  const byDate = new Map<string, Activity[]>()
  for (const item of visible) {
    const day = dayOf(item)
    const existing = byDate.get(day)
    if (existing) existing.push(item)
    else byDate.set(day, [item])
  }
  const grouped = day ? Array.from(byDate).filter(([key]) => day === key) : Array.from(byDate)
  const week = calendarDays(month)
  const todayKey = localValue(today).slice(0, 10)
  const late = items.filter((item) => overdue(item, today)).length
  return (
    <div className="agenda">
      <header className="work-line">
        <div className="mr-auto">
          <h2>Agenda</h2>
          <p>{Intl.DateTimeFormat().resolvedOptions().timeZone}</p>
        </div>
        <button className="work-button" onClick={() => setEditor('manual')}>
          New task
        </button>
        <button className="work-button primary" onClick={() => setEditor('meeting')}>
          <CalendarPlus size={16} />
          New meeting
        </button>
      </header>
      <div className="agenda-layout">
        <aside>
          <div className="work-line">
            <strong className="mr-auto">
              {month.toLocaleDateString(undefined, { month: 'long', year: 'numeric' })}
            </strong>
            {([-1, 1] as const).map((delta) => (
              <button
                key={delta}
                aria-label={delta < 0 ? 'Previous month' : 'Next month'}
                className="agenda-arrow"
                onClick={() => {
                  setMonth(new Date(month.getFullYear(), month.getMonth() + delta, 1, 12))
                  setDay('')
                }}
              >
                {delta < 0 ? <ChevronLeft size={16} /> : <ChevronRight size={16} />}
              </button>
            ))}
          </div>
          <div className="agenda-month work-appear" key={month.toISOString()}>
            {week.slice(0, 7).map((date) => (
              <span key={date.getDay()}>{date.toLocaleDateString(undefined, { weekday: 'short' })}</span>
            ))}
            {week.map((date) => {
              const key = localValue(date).slice(0, 10)
              const count = byDate.get(key)?.length ?? 0
              return (
                <button
                  key={key}
                  aria-label={dateTitle(key) + ', ' + count + ' activities'}
                  aria-pressed={day === key}
                  aria-current={key === todayKey ? 'date' : undefined}
                  className={date.getMonth() === month.getMonth() ? '' : 'dimmed'}
                  onClick={() => setDay((old) => (old === key ? '' : key))}
                >
                  {date.getDate()}
                  {count > 0 && <i style={{ width: Math.min(22, 4 + count * 3) }} />}
                </button>
              )
            })}
          </div>
          <div className="work-line mt-3">
            <button
              className="work-button"
              onClick={() => {
                setMonth(today)
                setDay(todayKey)
              }}
            >
              Today
            </button>
            <button className="work-button" onClick={() => setDay('')}>
              All dates
            </button>
          </div>
        </aside>
        <section>
          <div className="work-line mb-4">
            <input
              className="flex-1"
              value={filter}
              type="search"
              aria-label="Search calendar"
              placeholder="Search tasks and meetings"
              onChange={(e) => setFilter(e.target.value)}
            />
            <select aria-label="Filter by owner" value={owner} onChange={(e) => setOwner(e.target.value)}>
              <option value="">All owners</option>
              {[...owners].map(([id, name]) => (
                <option value={id} key={id}>
                  {name}
                </option>
              ))}
            </select>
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
          </div>
          <nav className="work-line agenda-tabs" aria-label="Activities">
            {(['Open', 'Overdue', 'Meetings', 'History'] as const).map((label) => (
              <button key={label} aria-pressed={windowName === label} onClick={() => setWindowName(label)}>
                {label}
                {label === 'Overdue' && late > 0 && <span>{late}</span>}
              </button>
            ))}
          </nav>
          {notice && (
            <p role="status" className="my-3">
              {notice}
            </p>
          )}
          {error && (
            <div className="work-error" role="alert">
              {error}{' '}
              <button className="work-button" onClick={reload}>
                Retry
              </button>
            </div>
          )}
          {loading && (
            <p role="status" className="py-6">
              Loading calendar…
            </p>
          )}
          {!error && !loading && !grouped.length && (
            <div className="agenda-blank work-appear">
              <CalendarDays size={30} />
              <h3>{day ? dateTitle(day) : 'No activities'}</h3>
              <p>
                {filter || owner
                  ? 'Try a different name or owner.'
                  : windowName === 'Open'
                    ? 'Add a task or meeting to reserve time.'
                    : 'No activities match this view.'}
              </p>
            </div>
          )}
          <div key={windowName + day} className="work-appear">
            {grouped.map(([key, rows]) => (
              <div key={key}>
                <h3 className="agenda-date">
                  {key === todayKey ? 'Today · ' : ''}
                  {dateTitle(key)}
                </h3>
                {rows.map((item) => (
                  <article className="agenda-item" key={item.id}>
                    <button
                      disabled={!!changing}
                      className="agenda-check"
                      aria-label={(item.status === 'open' ? 'Complete ' : 'Reopen ') + item.title}
                      aria-pressed={item.status !== 'open'}
                      onClick={() => void change(item, item.status === 'open' ? 'done' : 'open')}
                    >
                      <Check size={14} />
                    </button>
                    <div>
                      <div className="work-line">
                        <time className={overdue(item, today) ? 'late' : ''}>
                          {item.due_at ? shortTime(new Date(item.due_at)) : 'All day'}
                        </time>
                        <strong>{item.title}</strong>
                        {item.duration_minutes && <span>{item.duration_minutes} min</span>}
                        {item.status !== 'open' && <span>{item.status}</span>}
                      </div>
                      <p>
                        {[
                          kinds[item.kind],
                          item.contact,
                          item.location,
                          owners.get(item.assignee_user_id || ''),
                        ]
                          .filter(Boolean)
                          .join(' · ')}
                      </p>
                      {item.body && <p className="whitespace-pre-wrap">{item.body}</p>}
                      <div className="work-line agenda-actions">
                        {item.meeting_url?.startsWith('https://') && item.status === 'open' && (
                          <a href={item.meeting_url} target="_blank" rel="noreferrer">
                            <Video size={14} />
                            Join
                          </a>
                        )}
                        {item.due_at && (
                          <button onClick={() => exportEvent(item)}>
                            <Download size={13} />
                            Save .ics
                          </button>
                        )}
                        <button onClick={() => setEditor({ action: 'move', item })}>
                          <Clock size={13} />
                          Reschedule
                        </button>
                        {item.lead_id && <a href={'/app/inbox?lead=' + item.lead_id}>Conversations</a>}
                        {item.status === 'open' && (
                          <button
                            disabled={!!changing}
                            onClick={() =>
                              void change(item, item.kind === 'meeting' ? 'cancelled' : 'skipped')
                            }
                          >
                            {item.kind === 'meeting' ? 'Cancel meeting' : 'Skip'}
                          </button>
                        )}
                        {item.kind !== 'sequence_step' && (
                          <button onClick={() => setEditor({ action: 'remove', item })}>Delete</button>
                        )}
                      </div>
                    </div>
                  </article>
                ))}
              </div>
            ))}
          </div>
        </section>
      </div>
      {editor && (
        <AgendaEditor
          editor={editor}
          day={day}
          lead={lead}
          onClose={() => setEditor(null)}
          onSave={() => {
            setNotice(
              typeof editor === 'object' && editor.action === 'remove'
                ? 'Activity deleted.'
                : 'Activity saved.',
            )
            setDay('')
            setWindowName('Open')
            setOwner('')
            setFilter('')
            reload()
          }}
        />
      )}
    </div>
  )
}
