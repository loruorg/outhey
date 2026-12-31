import { useRef, useState } from 'react'
import { CalendarClock, ChevronDown, Clock3, ImagePlus, Send } from 'lucide-react'
import { message, name, network, social, toggle } from './api'
import type { Account, Link, Media } from './api'

function Library({ selected, change }: { selected: string[]; change: (ids: string[]) => void }) {
  const [open, setOpen] = useState(false)
  const [items, setItems] = useState<Media[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function more() {
    setError('')
    setLoading(true)
    try {
      const page = await social.media(cursor)
      setItems((current) => [...current, ...page.items])
      setCursor(page.next_cursor)
    } catch (cause) {
      setError(message(cause))
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="social-stack">
      <button
        type="button"
        className="social-text"
        aria-expanded={open}
        onClick={() => {
          if (!open && !items.length && !loading) void more()
          setOpen(!open)
        }}
      >
        <ImagePlus size={16} /> {selected.length ? 'Media selected (' + selected.length + ')' : 'Add media'}{' '}
        <ChevronDown size={14} />
      </button>
      {open && (
        <div className="social-stack">
          <div className="social-options">
            {items.map((asset) => (
              <label key={asset.id}>
                <input
                  type="checkbox"
                  checked={selected.includes(asset.id)}
                  onChange={() => change(toggle(selected, asset.id))}
                />
                <span>
                  {asset.display_name} <small>{asset.media_type}</small>
                </span>
              </label>
            ))}
          </div>
          {loading && <p role="status">Opening the media library</p>}
          {!loading && !error && !items.length && (
            <p>Add images or videos to the ViceVox media library, then open this list again.</p>
          )}
          {error && <p role="alert">{error}</p>}
          {(cursor || error) && (
            <button className="social-text" type="button" disabled={loading} onClick={() => void more()}>
              {error ? 'Retry' : 'More files'}
            </button>
          )}
        </div>
      )}
    </div>
  )
}

function localTime(text: string) {
  const date = new Date(text)
  if (!text || !Number.isFinite(date.getTime())) return null
  const [day, time] = text.split('T')
  const local = [date.getHours(), date.getMinutes()].map((n) => n.toString().padStart(2, '0')).join(':')
  return day && time === local ? date : null
}

function Timing({ value, change }: { value: string; change: (text: string) => void }) {
  const date = localTime(value)
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone
  return (
    <div className="social-time">
      <label>
        Publish at
        <input
          required
          type="datetime-local"
          value={value}
          onChange={(event) => change(event.target.value)}
        />
      </label>
      <small>{zone} · 1 minute to 30 days from now</small>
      {date && (
        <div className="social-row" aria-live="polite">
          <svg
            className="social-dial"
            aria-hidden="true"
            width="36"
            height="36"
            viewBox="0 0 36 36"
            stroke="currentColor"
            fill="none"
            strokeLinecap="round"
          >
            <circle cx="18" cy="18" r="16" strokeWidth="1.5" />
            <path
              d="M18 18V9"
              strokeWidth="2.5"
              style={{
                transform: 'rotate(' + ((date.getHours() % 12) * 30 + date.getMinutes() / 2) + 'deg)',
              }}
            />
            <path
              d="M18 18V5"
              strokeWidth="1.5"
              style={{ transform: 'rotate(' + date.getMinutes() * 6 + 'deg)' }}
            />
          </svg>
          {date.toLocaleString(undefined, {
            weekday: 'short',
            month: 'short',
            day: 'numeric',
            hour: 'numeric',
            minute: '2-digit',
            timeZoneName: 'short',
          })}
        </div>
      )}
    </div>
  )
}

export default function Compose({
  accounts,
  link,
  onPublished,
}: {
  accounts: Account[]
  link: Link
  onPublished: () => void
}) {
  const available = accounts.filter((item) => item.status === 'active')
  const [ids, setIds] = useState<string[]>(() =>
    available.length === 1 ? available.map((item) => item.id) : [],
  )
  const [text, setText] = useState('')
  const [title, setTitle] = useState('')
  const [destination, setDestination] = useState('')
  const [media, setMedia] = useState<string[]>([])
  const [later, setLater] = useState(false)
  const [when, setWhen] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [info, setInfo] = useState('')
  const last = useRef<{ body: string; key: string } | null>(null)
  const needsDestination = accounts.some(
    (item) => ids.includes(item.id) && ['reddit', 'discord', 'slack'].includes(item.platform),
  )

  async function submit() {
    if (busy) return
    setInfo('')
    setError('')
    const at = later ? localTime(when) : null
    if (
      later &&
      (!at || at.getTime() - Date.now() < 60_000 || at.getTime() - Date.now() > 30 * 86_400_000)
    ) {
      setError('Choose a valid local time between one minute and 30 days from now.')
      return
    }
    const body = JSON.stringify({
      connection_id: link.id,
      account_ids: ids,
      text,
      media,
      run_at: at?.toISOString(),
      title: title.trim() || undefined,
      destination: destination.trim() || undefined,
    })
    // Keep the request key if the reply was lost after ViceVox accepted the post.
    if (last.current?.body !== body) {
      const bytes = crypto.getRandomValues(new Uint8Array(16))
      last.current = { body, key: Array.from(bytes, (n) => n.toString(16).padStart(2, '0')).join('') }
    }
    setBusy(true)
    try {
      const result = await social.publish(body, last.current.key)
      last.current = null
      setInfo(
        result.actions.some((post) => post.status === 'needs_approval')
          ? 'Review the post in ViceVox before it can go out.'
          : later
            ? 'ViceVox scheduled the post.'
            : 'ViceVox accepted the post. Check its status in the list.',
      )
      setText('')
      setMedia([])
      setDestination('')
      setTitle('')
      setWhen('')
      onPublished()
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="social-panel">
      <h2>New post</h2>
      <form
        onSubmit={(event) => {
          event.preventDefault()
          void submit()
        }}
        onChange={() => {
          setError('')
          setInfo('')
        }}
      >
        <fieldset className="social-stack" disabled={busy}>
          <fieldset className="social-options">
            <legend>Post to</legend>
            {accounts.map((item) => (
              <label key={item.id}>
                <input
                  type="checkbox"
                  checked={ids.includes(item.id)}
                  disabled={item.status !== 'active'}
                  onChange={() => setIds(toggle(ids, item.id))}
                />
                <span>
                  {network(item)} <small>{name(item)}</small>
                </span>
                {item.status !== 'active' && <small>{item.status.replaceAll('_', ' ')}</small>}
              </label>
            ))}
            {!available.length && <p>Sign in to an account in ViceVox to publish.</p>}
          </fieldset>
          <label>
            <span className="social-spread">
              Post text <small className="social-count">{Array.from(text).length} characters</small>
            </span>
            <textarea
              rows={5}
              placeholder="Write a post"
              value={text}
              onChange={(event) => setText(event.target.value)}
            />
          </label>
          <Library selected={media} change={setMedia} />
          <details className="social-extra" open={needsDestination || undefined}>
            <summary>Title and destination</summary>
            <div className="social-stack">
              <label>
                Title
                <input value={title} onChange={(event) => setTitle(event.target.value)} />
              </label>
              <label>
                Destination
                <input
                  value={destination}
                  placeholder="Channel, community or page"
                  required={needsDestination}
                  onChange={(event) => setDestination(event.target.value)}
                />
              </label>
            </div>
          </details>
          <div role="group" aria-label="When to post" className="social-mode">
            <button type="button" aria-pressed={!later} onClick={() => setLater(false)}>
              <Send size={15} /> Now
            </button>
            <button type="button" aria-pressed={later} onClick={() => setLater(true)}>
              <Clock3 size={15} /> Later
            </button>
          </div>
          {later && <Timing value={when} change={setWhen} />}
          <button
            className="action"
            disabled={!ids.length || (!text.trim() && !media.length) || (later && !when)}
          >
            {later ? <CalendarClock size={16} /> : <Send size={16} />}
            {busy ? 'Sending to ViceVox' : later ? 'Schedule post' : 'Post now'}
          </button>
        </fieldset>
        {error && <p role="alert">{error}</p>}
        {info && <p role="status">{info}</p>}
      </form>
    </section>
  )
}
