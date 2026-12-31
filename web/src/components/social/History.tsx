import { useCallback, useEffect, useRef, useState } from 'react'
import { ArrowUpRight, CalendarDays, RefreshCw } from 'lucide-react'
import { message, name, network, social } from './api'
import type { Account, Post } from './api'

const labels: Record<Post['status'], string> = {
  scheduled: 'Scheduled',
  queued: 'Queued',
  running: 'Publishing',
  needs_input: 'Check the account in ViceVox',
  needs_approval: 'Approve in ViceVox',
  succeeded: 'Published',
  failed: 'Failed',
  canceled: 'Canceled',
}

function resultLink(post: Post) {
  const url = post.result?.url
  if (!url || !URL.canParse(url) || new URL(url).protocol !== 'https:') return null
  return (
    <a href={url} className="social-text" target="_blank" rel="noreferrer">
      View post <ArrowUpRight size={14} />
    </a>
  )
}

export default function History({
  accounts,
  revision,
  canPublish,
}: {
  accounts: Account[]
  revision: number
  canPublish: boolean
}) {
  const [posts, setPosts] = useState<Post[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [pending, setPending] = useState<string | null>(null)
  const [canceling, setCanceling] = useState(false)
  const [error, setError] = useState('')
  const [upcoming, setUpcoming] = useState(false)
  const version = useRef(0)
  const load = useCallback(
    async (after?: string | null) => {
      const query = ++version.current
      setLoading(true)
      setError('')
      try {
        const page = await social.posts(upcoming, after)
        if (version.current !== query) return
        setPosts((current) => (after ? [...current, ...page.actions] : page.actions))
        setCursor(page.next_cursor)
      } catch (cause) {
        if (version.current === query) setError(message(cause))
      } finally {
        if (version.current === query) setLoading(false)
      }
    },
    [upcoming],
  )

  useEffect(() => {
    void load()
  }, [revision, load])

  async function cancel(id: string) {
    setCanceling(true)
    setError('')
    try {
      const item = await social.cancel(id)
      setPosts((current) => current.map((post) => (post.id === id ? item : post)))
      setPending(null)
    } catch (cause) {
      setError(message(cause))
    } finally {
      setCanceling(false)
    }
  }

  const visible = upcoming
    ? posts
        .filter((post) => post.status === 'scheduled')
        .sort((a, b) => (a.run_at ?? '').localeCompare(b.run_at ?? ''))
    : posts
  return (
    <section className="social-panel social-stack">
      <div className="social-spread">
        <h2>ViceVox posts</h2>
        <button className="social-text" onClick={() => void load()} disabled={loading || canceling}>
          <RefreshCw className={loading ? 'social-spin' : ''} size={14} /> Refresh
        </button>
      </div>
      <label className="social-row">
        <input
          type="checkbox"
          checked={upcoming}
          disabled={canceling}
          onChange={() => {
            setPending(null)
            setPosts([])
            setCursor(null)
            setLoading(true)
            setUpcoming(!upcoming)
          }}
        />{' '}
        Scheduled only
      </label>
      {error && <p role="alert">{error}</p>}
      {!loading && !error && visible.length === 0 && (
        <p className="social-row">
          <CalendarDays size={17} />{' '}
          {cursor
            ? 'No matches on this page.'
            : upcoming
              ? 'No scheduled posts.'
              : 'No posts on these accounts yet.'}
        </p>
      )}
      {visible.map((post) => {
        const account = accounts.find((item) => post.account_id === item.id)
        const at = post.run_at || post.created_at
        const cancelable = ['queued', 'scheduled', 'needs_input', 'needs_approval'].includes(post.status)
        return (
          <article className="social-post" key={post.id}>
            <div className="social-spread">
              <h3>{account ? network(account) + ' · ' + name(account) : 'ViceVox'}</h3>
              <span data-status={post.status}>{labels[post.status] ?? post.status}</span>
            </div>
            <time dateTime={at}>
              {new Date(at).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}
            </time>
            {post.params.title && <strong>{post.params.title}</strong>}
            <p>{post.params.text || 'Media post'}</p>
            {post.error && (
              <small className="social-danger">
                {post.error.code === 'outcome_unknown'
                  ? 'Check the account before you retry. The post may already be live.'
                  : post.error.code.replaceAll('_', ' ')}
              </small>
            )}
            {resultLink(post)}
            {canPublish &&
              cancelable &&
              (pending === post.id ? (
                <div className="social-row">
                  <button
                    className="social-text social-danger"
                    disabled={canceling || loading}
                    onClick={() => void cancel(post.id)}
                  >
                    Confirm cancellation
                  </button>
                  <button className="social-text" disabled={canceling} onClick={() => setPending(null)}>
                    Keep post
                  </button>
                </div>
              ) : (
                <button
                  className="social-text"
                  disabled={canceling || loading}
                  onClick={() => setPending(post.id)}
                >
                  Cancel post
                </button>
              ))}
          </article>
        )
      })}
      {cursor && (
        <button className="secondary" disabled={loading || canceling} onClick={() => void load(cursor)}>
          More posts
        </button>
      )}
    </section>
  )
}
