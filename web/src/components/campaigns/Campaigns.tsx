import { useCallback, useEffect, useRef, useState } from 'react'
import { ArrowLeft, CalendarClock, MailPlus, Plus, Search, X } from 'lucide-react'
import { api } from '../../lib/session'
import type { Campaign, CampaignListResponse } from './types'
import { absoluteShort, relative } from './types'
import { LIFECYCLE_ICON, STATUS_FILTERS, lifecycleOf, toneText, type StatusFilterId } from './lifecycle'
import CampaignDetail from './CampaignDetail'
import { RowLifecycleAction } from './LifecycleBar'
import './campaigns.css'

interface View {
  id?: string
  create?: boolean
}

function readView(): View {
  const params = new URLSearchParams(location.search)
  return params.has('new') ? { create: true } : { id: params.get('id') || undefined }
}

export default function Campaigns() {
  const [view, setView] = useState<View>({})
  const [open, setOpen] = useState<Campaign>()
  const [filter, setFilter] = useState<StatusFilterId>('all')
  const [search, setSearch] = useState('')
  const [rows, setRows] = useState<Campaign[]>([])
  const [more, setMore] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [reload, setReload] = useState(0)
  const [cursor, setCursor] = useState(0)
  const [now, setNow] = useState(0)
  const current = useRef<AbortController | null>(null)
  const list = useRef<HTMLUListElement>(null)

  useEffect(() => {
    const restore = () => setView(readView())
    restore()
    setNow(Date.now())
    const timer = window.setInterval(() => setNow(Date.now()), 60_000)
    window.addEventListener('popstate', restore)
    return () => {
      window.clearInterval(timer)
      window.removeEventListener('popstate', restore)
    }
  }, [])

  const navigate = useCallback((next: View, row?: Campaign, replace = false) => {
    const query = next.create ? '?new=1' : next.id ? '?id=' + encodeURIComponent(next.id) : ''
    history[replace ? 'replaceState' : 'pushState'](null, '', location.pathname + query)
    setView(next)
    setOpen(row)
    setError('')
  }, [])

  const load = useCallback(
    async (after?: string) => {
      current.current?.abort()
      const controller = new AbortController()
      current.current = controller
      const signal = controller.signal
      setError('')
      setLoading(true)
      try {
        if (view.id) {
          const row = await api<Campaign>('/campaigns/' + encodeURIComponent(view.id), { signal })
          if (!signal.aborted) setOpen(row)
        } else {
          const params = new URLSearchParams({ limit: '50' })
          if (after) params.set('before', after)
          if (filter !== 'all') params.set('status', filter)
          if (search.trim()) params.set('q', search.trim())
          const page = await api<CampaignListResponse>('/campaigns?' + params.toString(), { signal })
          if (signal.aborted) return
          setRows((previous) => (after ? [...previous, ...page.data] : page.data))
          setMore(page.has_more)
          if (!after) setCursor(0)
        }
      } catch (cause) {
        if (!signal.aborted)
          setError(cause instanceof Error ? cause.message : 'Could not open campaigns. Try again.')
      } finally {
        if (!signal.aborted) setLoading(false)
      }
    },
    [filter, search, view],
  )

  useEffect(() => {
    if (view.create) return
    const timer = window.setTimeout(() => void load(), !view.id && search ? 200 : 0)
    return () => {
      window.clearTimeout(timer)
      current.current?.abort()
    }
  }, [load, reload, view, search])

  useEffect(() => {
    if (view.id || view.create) return
    function key(event: KeyboardEvent) {
      if (
        event.metaKey ||
        event.ctrlKey ||
        event.altKey ||
        (event.target instanceof Element &&
          event.target.closest('input,button,textarea,select,a,[contenteditable]'))
      )
        return
      const row = rows[cursor]
      if (event.key === 'Enter' && row) {
        event.preventDefault()
        navigate({ id: row.id }, row)
      }
      if (row && (event.key === 'j' || event.key === 'k')) {
        event.preventDefault()
        const next = Math.max(0, Math.min(rows.length - 1, cursor + (event.key === 'j' ? 1 : -1)))
        setCursor(next)
        list.current?.children.item(next)?.scrollIntoView({ block: 'nearest' })
      }
    }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [view, rows, cursor, navigate])

  const close = () => navigate({})
  const created = (row: Campaign) => {
    setSearch('')
    setFilter('all')
    navigate({ id: row.id }, row, true)
  }

  return (
    <div className="campaigns">
      {view.create ? (
        <NewCampaign onDone={created} onClose={close} />
      ) : view.id ? (
        open?.id === view.id ? (
          <CampaignDetail
            key={open.id}
            campaign={open}
            onChanged={setOpen}
            onClose={close}
            onDuplicate={created}
          />
        ) : (
          <div className="cp-panel">
            <button className="cp-btn" onClick={close}>
              <ArrowLeft /> All campaigns
            </button>
            {loading && <p role="status">Opening campaign…</p>}
          </div>
        )
      ) : (
        <section className="cp-stack">
          <div className="cp-row">
            <label className="cp-search">
              <Search />
              <input
                aria-label="Find campaigns"
                type="search"
                placeholder="Find campaigns"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <button className="cp-btn cp-primary" onClick={() => navigate({ create: true })}>
              <Plus /> New campaign
            </button>
          </div>
          <nav className="cp-tabs" aria-label="Filter campaigns">
            {STATUS_FILTERS.map(({ id, label }) => (
              <button
                key={id}
                onClick={() => setFilter(id)}
                aria-current={filter === id ? 'true' : undefined}
              >
                {label}
              </button>
            ))}
          </nav>
          {!loading && !error && rows.length === 0 && (
            <div className="cp-panel cp-empty">
              <MailPlus aria-hidden="true" />
              <h2>{filter !== 'all' || search ? 'No matching campaigns' : 'Start your first campaign'}</h2>
              <p>
                {filter !== 'all' || search
                  ? 'Try another name or status.'
                  : 'Write your first email and choose when to follow up. Nothing goes out until you launch.'}
              </p>
              {filter !== 'all' || search ? (
                <button
                  className="cp-btn"
                  onClick={() => {
                    setFilter('all')
                    setSearch('')
                  }}
                >
                  Clear filters
                </button>
              ) : (
                <button className="cp-btn cp-primary" onClick={() => navigate({ create: true })}>
                  <Plus /> Create campaign
                </button>
              )}
            </div>
          )}
          {rows.length > 0 && (
            <ul ref={list} className="cp-panel cp-list">
              {rows.map((row, index) => {
                const phase = lifecycleOf(row.status, row.activity_state)
                const Icon = LIFECYCLE_ICON[phase.id]
                return (
                  <li key={row.id} className={cursor === index ? 'cp-current' : ''}>
                    <button className="cp-index" onClick={() => navigate({ id: row.id }, row)}>
                      <span>
                        <strong>{row.name}</strong>
                        <small>
                          {row.status_reason ||
                            (row.live_sequence_version_id ? 'Published sequence' : 'Draft sequence')}
                        </small>
                      </span>
                      <span className={toneText(phase.tone)}>
                        <Icon />
                        {phase.label}
                      </span>
                      <span>
                        {row.starts_at ? (
                          <>
                            <CalendarClock />
                            {absoluteShort(row.starts_at)}
                          </>
                        ) : (
                          relative(row.updated_at, now)
                        )}
                      </span>
                    </button>
                    <RowLifecycleAction
                      campaign={row}
                      onChanged={(fresh) =>
                        setRows((all) => all.map((c) => (c.id === fresh.id ? fresh : c)))
                      }
                    />
                  </li>
                )
              })}
            </ul>
          )}
          {loading ? (
            <p role="status">Loading campaigns…</p>
          ) : (
            more && (
              <button className="cp-btn" onClick={() => void load(rows.at(-1)?.id)}>
                Show more
              </button>
            )
          )}
        </section>
      )}
      {error && (
        <div className="cp-row">
          <p role="alert">{error}</p>
          <button className="cp-btn" onClick={() => setReload((n) => n + 1)}>
            Try again
          </button>
        </div>
      )}
    </div>
  )
}

function NewCampaign({ onDone, onClose }: { onDone: (row: Campaign) => void; onClose: () => void }) {
  const [name, setName] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function create() {
    setBusy(true)
    setError('')
    try {
      const row = await api<Campaign>('/campaigns', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          schedule_tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
        }),
      })
      onDone(row)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Could not create the campaign. Try again.')
      setBusy(false)
    }
  }
  return (
    <form
      className="cp-panel cp-stack cp-create"
      onSubmit={(event) => {
        event.preventDefault()
        void create()
      }}
    >
      <div className="cp-row">
        <h2>New campaign</h2>
        <button className="cp-btn" type="button" aria-label="Close" onClick={onClose} disabled={busy}>
          <X />
        </button>
      </div>
      <label className="cp-field">
        Campaign name
        <input
          autoFocus
          required
          maxLength={120}
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Product introductions"
        />
      </label>
      <p>Only your team sees this name. You can change it later.</p>
      {error && <p role="alert">{error}</p>}
      <button className="cp-btn cp-primary" disabled={!name.trim() || busy}>
        {busy ? 'Creating…' : 'Create draft'}
      </button>
    </form>
  )
}
