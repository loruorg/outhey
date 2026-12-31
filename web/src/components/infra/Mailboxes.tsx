import { api } from '../../lib/session'
import { listMailboxes } from './MailboxList'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { apiSend, errorText, isAbort } from './api'
import type { BulkResult, Mailbox, MailboxPatch } from './api'
import { BLOCKERS, MAILBOX_STATUS, WARMUP_STATE } from './catalog'
import CapacityPlanner from './CapacityPlanner'
import ConnectMailboxes from './ConnectMailboxes'
import MailboxDetail from './MailboxDetail'
import { Empty, Failed, Loading, relative } from './ui'

type View = 'estate' | 'connect' | 'capacity'

const VIEWS: readonly { id: View; label: string }[] = [
  { id: 'estate', label: 'Mailboxes' },
  { id: 'connect', label: 'Connect a mailbox' },
  { id: 'capacity', label: 'Capacity' },
]

const FILTERS = [
  { id: 'blocked', label: 'Cannot send' },
  { id: 'all', label: 'All' },
  { id: 'sending', label: 'Sending' },
  { id: 'retired', label: 'Retired' },
] as const

type FilterId = (typeof FILTERS)[number]['id']

/** A field in the bulk editor. Three states, expressed rather than implied. */
interface EditField {
  value: string
  /** Explicitly clear this field rather than leaving it unchanged. */
  clear: boolean
}

const BLANK: EditField = { value: '', clear: false }

interface EditState {
  sender_first_name: EditField
  sender_last_name: EditField
  reply_to: EditField
  signature_html: EditField
  tags: EditField
  daily_campaign_limit: string
  min_gap_across_campaigns_minutes: string
  enabled_for_campaigns: 'unchanged' | 'yes' | 'no'
}

const EMPTY_EDIT: EditState = {
  sender_first_name: BLANK,
  sender_last_name: BLANK,
  reply_to: BLANK,
  signature_html: BLANK,
  tags: BLANK,
  daily_campaign_limit: '',
  min_gap_across_campaigns_minutes: '',
  enabled_for_campaigns: 'unchanged',
}

/**
 * Turn the editor into a patch.
 *
 * An absent key leaves the field alone; an explicit `null` clears it. The
 * parity target resets blanks to defaults and silently wipes signatures across
 * a whole estate — that failure is unrepresentable here because a blank field
 * simply never appears in the body.
 */
function buildPatch(edit: EditState): MailboxPatch {
  const patch: MailboxPatch = {}
  const text = (
    field: EditField,
    key: 'sender_first_name' | 'sender_last_name' | 'reply_to' | 'signature_html',
  ) => {
    if (field.clear) patch[key] = null
    else if (field.value.trim().length > 0) patch[key] = field.value.trim()
  }
  text(edit.sender_first_name, 'sender_first_name')
  text(edit.sender_last_name, 'sender_last_name')
  text(edit.reply_to, 'reply_to')
  text(edit.signature_html, 'signature_html')

  if (edit.tags.clear) patch.tags = []
  else if (edit.tags.value.trim().length > 0) {
    patch.tags = edit.tags.value
      .split(',')
      .map((tag) => tag.trim())
      .filter((tag) => tag.length > 0)
  }

  const limit = Number.parseInt(edit.daily_campaign_limit, 10)
  if (Number.isFinite(limit)) patch.daily_campaign_limit = limit
  const gap = Number.parseInt(edit.min_gap_across_campaigns_minutes, 10)
  if (Number.isFinite(gap)) patch.min_gap_across_campaigns_minutes = gap

  if (edit.enabled_for_campaigns !== 'unchanged') {
    patch.enabled_for_campaigns = edit.enabled_for_campaigns === 'yes'
  }
  return patch
}

export default function Mailboxes() {
  const [view, setView] = useState<View>('estate')
  const [filter, setFilter] = useState<FilterId>('all')
  const [search, setSearch] = useState('')
  const [rows, setRows] = useState<Mailbox[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [cursor, setCursor] = useState(0)
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set())
  const [detail, setDetail] = useState<string | null>(null)
  const [editing, setEditing] = useState(false)
  const [edit, setEdit] = useState<EditState>(EMPTY_EDIT)
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [now, setNow] = useState(() => Date.now())
  const rowRefs = useRef<Map<string, HTMLLIElement>>(new Map())
  const searchRef = useRef<HTMLInputElement | null>(null)

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000)
    return () => window.clearInterval(timer)
  }, [])

  const load = useCallback((query: string, signal?: AbortSignal) => {
    setState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
    setError('')
    listMailboxes(query, signal)
      .then((page) => {
        setRows(page.data ?? [])
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setError(errorText(cause, 'Mailboxes did not load.'))
        setState('error')
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(() => load(search, controller.signal), 200)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [search, load])

  useEffect(() => {
    const query = new URLSearchParams(window.location.search)
    if (query.has('connect')) setView('connect')
    const token = query.get('state')
    if (!token) return
    history.replaceState(null, '', window.location.pathname)
    void api<{ status: string; mailbox_id: string | null }>(
      '/api/v1/mailboxes/oauth/result/' + encodeURIComponent(token),
    )
      .then((result) => {
        if (result.status === 'succeeded' && result.mailbox_id) {
          setDetail(result.mailbox_id)
          setNotice('Mailbox saved. Outhey will check the connection.')
          load('')
        } else setNotice('The provider did not connect this mailbox. Sign in again and grant mail access.')
      })
      .catch(() => setNotice('The authorization expired. Connect the mailbox again.'))
  }, [load])

  const visible = useMemo(() => {
    switch (filter) {
      case 'blocked':
        return rows.filter((row) => row.sending_blockers.length > 0 && row.retired_at == null)
      case 'sending':
        return rows.filter((row) => row.sending_blockers.length === 0)
      case 'retired':
        return rows.filter((row) => row.retired_at != null)
      default:
        return rows
    }
  }, [rows, filter])

  useEffect(() => {
    setCursor(0)
  }, [filter])

  const current = visible[cursor]
  const selectedMailboxes = rows.filter((row) => selected.has(row.id) && row.retired_at == null)
  const pausable = selectedMailboxes.filter((row) => row.status === 'active').map((row) => row.id)
  const resumable = selectedMailboxes.filter((row) => row.status === 'paused').map((row) => row.id)
  const detailRow = useMemo(
    () => (detail === null ? undefined : rows.find((row) => row.id === detail)),
    [detail, rows],
  )
  const addresses = useMemo(() => new Set(rows.map((row) => row.email.toLowerCase())), [rows])

  const toggle = useCallback((id: string) => {
    setSelected((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }, [])

  const move = useCallback(
    (delta: number) => {
      setCursor((prev) => {
        if (visible.length === 0) return 0
        const next = Math.min(Math.max(prev + delta, 0), visible.length - 1)
        const row = visible[next]
        if (row) rowRefs.current.get(row.id)?.scrollIntoView({ block: 'nearest' })
        return next
      })
    },
    [visible],
  )

  const runOnEach = useCallback(
    async (ids: string[], path: (id: string) => string, verb: string) => {
      setBusy(true)
      setNotice('')
      const outcomes = await Promise.allSettled(ids.map((id) => apiSend<Mailbox>('POST', path(id), {})))
      const ok = outcomes.filter((entry) => entry.status === 'fulfilled').length
      const refused = outcomes.length - ok
      const firstRefusal = outcomes.find((entry) => entry.status === 'rejected')
      setNotice(
        refused === 0
          ? `${verb} ${ok} mailboxes.`
          : `${verb} ${ok}. ${refused} refused — ${
              firstRefusal && firstRefusal.status === 'rejected'
                ? errorText(firstRefusal.reason, 'no reason given')
                : 'no reason given'
            }`,
      )
      setBusy(false)
      load(search)
    },
    [load, search],
  )

  const pauseSelected = useCallback(
    (ids: string[]) => void runOnEach(ids, (id) => `/mailboxes/${id}/pause`, 'Paused'),
    [runOnEach],
  )
  const resumeSelected = useCallback(
    (ids: string[]) => void runOnEach(ids, (id) => `/mailboxes/${id}/resume`, 'Resumed'),
    [runOnEach],
  )

  // Keyboard. Inert while typing: a shortcut that fires inside the bulk-edit
  // signature box costs somebody an estate-wide overwrite.
  useEffect(() => {
    if (view !== 'estate') return undefined
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))
      ) {
        return
      }
      switch (event.key) {
        case 'j':
          event.preventDefault()
          move(1)
          break
        case 'k':
          event.preventDefault()
          move(-1)
          break
        case 'x':
          if (current) {
            event.preventDefault()
            toggle(current.id)
          }
          break
        case 'Enter':
          if (current) {
            event.preventDefault()
            setDetail(current.id)
          }
          break
        case 'p':
          if (current && current.retired_at == null) {
            event.preventDefault()
            if (current.status === 'paused') resumeSelected([current.id])
            else if (current.status === 'active') pauseSelected([current.id])
          }
          break
        case '/':
          event.preventDefault()
          searchRef.current?.focus()
          break
        case 'Escape':
          if (editing) setEditing(false)
          else if (detail !== null) setDetail(null)
          else setSelected(new Set())
          break
        default:
          break
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [current, detail, editing, move, pauseSelected, resumeSelected, toggle, view])

  const patch = useMemo(() => buildPatch(edit), [edit])
  const patchKeys = Object.keys(patch)

  const applyEdit = async () => {
    setBusy(true)
    setNotice('')
    try {
      const result = await apiSend<BulkResult>('PATCH', '/mailboxes/bulk', {
        ids: Array.from(selected),
        changes: patch,
      })
      setNotice(
        `${result.updated} mailboxes updated${
          result.not_found > 0 ? `, ${result.not_found} not found here` : ''
        }. ${patchKeys.length} of 8 fields were sent; the rest were left as they were.`,
      )
      setEditing(false)
      setEdit(EMPTY_EDIT)
      load(search)
    } catch (cause) {
      setNotice(errorText(cause, 'The bulk edit failed.'))
    } finally {
      setBusy(false)
    }
  }

  /** Every field the bulk editor renders is an [`EditField`], tags included. */
  type TextKey = 'sender_first_name' | 'sender_last_name' | 'reply_to' | 'signature_html' | 'tags'

  const textField = (key: TextKey, label: string) => {
    const field = edit[key]
    return (
      <div key={key} className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <label htmlFor={`bulk-${key}`} className="record w-40 shrink-0 text-body-quiet">
          {label}
        </label>
        <input
          id={`bulk-${key}`}
          type="text"
          value={field.value}
          disabled={field.clear}
          placeholder="leave blank to keep"
          onChange={(event) =>
            setEdit((prev) => ({ ...prev, [key]: { ...field, value: event.target.value } }))
          }
          className="record min-w-0 flex-1 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet disabled:opacity-50"
        />
        <label className="record flex shrink-0 items-center gap-1 text-body-quiet">
          <input
            type="checkbox"
            checked={field.clear}
            onChange={(event) =>
              setEdit((prev) => ({ ...prev, [key]: { ...field, clear: event.target.checked } }))
            }
            className="accent-[var(--color-conformance)]"
          />
          clear
        </label>
      </div>
    )
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-2">
        {VIEWS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            onClick={() => setView(entry.id)}
            aria-current={view === entry.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              view === entry.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {entry.label}
          </button>
        ))}
      </div>

      {view === 'capacity' && (
        <div className="min-h-0 flex-1 overflow-y-auto">
          <CapacityPlanner autoFocus />
        </div>
      )}

      {view === 'connect' && (
        <div className="min-h-0 flex-1 overflow-y-auto">
          <ConnectMailboxes existingAddresses={addresses} onConnected={() => load(search)} />
        </div>
      )}

      {view === 'estate' && (
        <>
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-3">
            {FILTERS.map((entry) => (
              <button
                key={entry.id}
                type="button"
                onClick={() => setFilter(entry.id)}
                aria-current={filter === entry.id ? 'true' : undefined}
                className={`record transition-colors duration-150 ${
                  filter === entry.id
                    ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                    : 'text-body-quiet hover:text-body'
                }`}
              >
                {entry.label}
              </button>
            ))}
            <label htmlFor="mailbox-search" className="sr-only">
              Search mailboxes
            </label>
            <input
              id="mailbox-search"
              ref={searchRef}
              type="search"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="address, sender name or tag"
              className="record ml-auto w-56 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
            />
            <span className="record text-body-quiet">
              {state === 'ready' ? `${visible.length} of ${rows.length}` : ''}
            </span>
          </div>

          {selected.size > 0 && (
            <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-stock-rule bg-stock-sunk px-6 py-2">
              <span className="record text-body">{selected.size} selected</span>
              <button
                type="button"
                disabled={busy || pausable.length === 0}
                onClick={() => pauseSelected(pausable)}
                className="record text-body-quiet transition-colors duration-150 hover:text-body disabled:opacity-50"
              >
                Pause {pausable.length}
              </button>
              <button
                type="button"
                disabled={busy || resumable.length === 0}
                onClick={() => resumeSelected(resumable)}
                className="record text-body-quiet transition-colors duration-150 hover:text-body disabled:opacity-50"
              >
                Resume {resumable.length}
              </button>
              <button
                type="button"
                onClick={() => setEditing((prev) => !prev)}
                aria-expanded={editing}
                className="record text-body-quiet transition-colors duration-150 hover:text-body"
              >
                Edit settings
              </button>
              <button
                type="button"
                onClick={() => setSelected(new Set())}
                className="record ml-auto text-body-quiet transition-colors duration-150 hover:text-body"
              >
                Clear <kbd className="text-[0.625rem]">Esc</kbd>
              </button>
            </div>
          )}

          {editing && selected.size > 0 && (
            <div className="border-b border-stock-rule bg-stock-sunk px-6 py-4">
              <p className="measure record text-body-quiet">
                A blank field is left exactly as it is on all {selected.size} mailboxes. Tick{' '}
                <span className="text-body">clear</span> to empty one deliberately. There is no third
                behaviour, and nothing is reset to a default.
              </p>

              <div className="mt-4 max-w-2xl space-y-2">
                {textField('sender_first_name', 'Sender first name')}
                {textField('sender_last_name', 'Sender last name')}
                {textField('reply_to', 'Reply-To')}
                {textField('signature_html', 'Signature HTML')}
                {textField('tags', 'Tags (comma separated)')}

                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <label htmlFor="bulk-limit" className="record w-40 shrink-0 text-body-quiet">
                    Daily campaign limit
                  </label>
                  <input
                    id="bulk-limit"
                    type="number"
                    min={0}
                    max={2000}
                    value={edit.daily_campaign_limit}
                    placeholder="leave blank to keep"
                    onChange={(event) =>
                      setEdit((prev) => ({ ...prev, daily_campaign_limit: event.target.value }))
                    }
                    className="record w-40 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <label htmlFor="bulk-gap" className="record w-40 shrink-0 text-body-quiet">
                    Minimum gap (minutes)
                  </label>
                  <input
                    id="bulk-gap"
                    type="number"
                    min={0}
                    value={edit.min_gap_across_campaigns_minutes}
                    placeholder="leave blank to keep"
                    onChange={(event) =>
                      setEdit((prev) => ({
                        ...prev,
                        min_gap_across_campaigns_minutes: event.target.value,
                      }))
                    }
                    className="record w-40 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
                  />
                </div>

                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <label htmlFor="bulk-enabled" className="record w-40 shrink-0 text-body-quiet">
                    In campaign rotation
                  </label>
                  <select
                    id="bulk-enabled"
                    value={edit.enabled_for_campaigns}
                    onChange={(event) =>
                      setEdit((prev) => ({
                        ...prev,
                        enabled_for_campaigns: event.target.value as EditState['enabled_for_campaigns'],
                      }))
                    }
                    className="record border border-stock-rule bg-stock px-2 py-1 text-body"
                  >
                    <option value="unchanged">leave unchanged</option>
                    <option value="yes">include</option>
                    <option value="no">exclude</option>
                  </select>
                </div>
              </div>

              <p className="record mt-4 text-body-quiet">
                What this sends — {patchKeys.length} of 8 fields:
              </p>
              <pre className="record mt-1 max-w-2xl overflow-x-auto border border-stock-rule bg-stock px-3 py-2 text-body">
                {JSON.stringify(patch, null, 2)}
              </pre>

              <button
                type="button"
                disabled={busy || patchKeys.length === 0}
                onClick={() => void applyEdit()}
                className="record mt-3 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:cursor-not-allowed disabled:opacity-50"
              >
                {busy ? 'Applying…' : `Apply to ${selected.size} mailboxes`}
              </button>
            </div>
          )}

          {notice ? (
            <p className="record border-b border-stock-rule px-6 py-2 text-body">{notice}</p>
          ) : null}

          <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
            <div className="min-h-0 min-w-0 flex-1 overflow-y-auto">
              {state === 'loading' && <Loading what="mailboxes" />}
              {state === 'error' && (
                <Failed what="Mailboxes did not load." detail={error} onRetry={() => load(search)} />
              )}

              {state === 'ready' && visible.length === 0 && (
                <Empty headline={rows.length === 0 ? 'No mailboxes yet' : 'Nothing matches this filter'}>
                  {rows.length === 0 ? (
                    <div className="mail-controls">
                      <p>
                        {search
                          ? 'Try another address or name.'
                          : 'Connect a sender to check its status and start warmup.'}
                      </p>
                      <button
                        className="mail-button mail-submit mt-4"
                        type="button"
                        onClick={() => setView('connect')}
                      >
                        Connect a mailbox
                      </button>
                    </div>
                  ) : (
                    <p>
                      {filter === 'blocked'
                        ? 'Every connected mailbox can send right now.'
                        : 'No mailbox in this workspace matches.'}
                    </p>
                  )}
                </Empty>
              )}

              {state === 'ready' && visible.length > 0 && (
                <ul>
                  {visible.map((row, index) => {
                    const isCursor = index === cursor
                    const isSelected = selected.has(row.id)
                    const blockers = row.sending_blockers
                    const firstBlocker = blockers[0]
                    return (
                      <li
                        key={row.id}
                        ref={(node) => {
                          if (node) rowRefs.current.set(row.id, node)
                          else rowRefs.current.delete(row.id)
                        }}
                        className={`border-b border-stock-rule px-6 py-3 transition-colors duration-100 ${
                          isCursor ? 'bg-stock-sunk' : ''
                        } ${isSelected ? 'shadow-[inset_2px_0_0_var(--color-conformance)]' : ''}`}
                      >
                        <div className="flex items-baseline gap-4">
                          <input
                            type="checkbox"
                            checked={isSelected}
                            onChange={() => toggle(row.id)}
                            aria-label={`Select ${row.email}`}
                            className="mt-1 shrink-0 accent-[var(--color-conformance)]"
                          />

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-baseline gap-x-3">
                              <button
                                type="button"
                                onClick={() => setDetail(row.id)}
                                className="record truncate text-body underline decoration-transparent underline-offset-4 transition-colors duration-150 hover:decoration-conformance"
                              >
                                {row.email}
                              </button>
                              <span className="record text-body-quiet">
                                {MAILBOX_STATUS[row.status] ?? row.status}
                              </span>
                              <span className="record text-body-quiet">
                                {WARMUP_STATE[row.warmup_state] ?? row.warmup_state}
                              </span>
                            </div>
                            <p className="record truncate text-body-quiet">
                              {[row.sender_first_name, row.sender_last_name]
                                .filter((part) => part)
                                .join(' ') || 'no sender name set'}
                              {' · '}
                              {row.daily_campaign_limit}/day ceiling
                              {row.tags.length > 0 ? ` · ${row.tags.join(', ')}` : ''}
                            </p>
                            {firstBlocker ? (
                              <p className="record truncate text-revision">
                                Cannot send: {BLOCKERS[firstBlocker] ?? firstBlocker}
                                {blockers.length > 1
                                  ? ` and ${blockers.length - 1} more reason${
                                      blockers.length > 2 ? 's' : ''
                                    }`
                                  : ''}
                              </p>
                            ) : null}
                          </div>

                          <div className="record shrink-0 text-right text-body-quiet">
                            <div>{relative(row.last_success_at, now)}</div>
                            <div className="truncate">{row.provider}</div>
                          </div>
                        </div>
                      </li>
                    )
                  })}
                </ul>
              )}
            </div>

            {detailRow ? (
              <MailboxDetail
                key={detailRow.id}
                mailbox={detailRow}
                onChecked={() => load(search)}
                onClose={() => setDetail(null)}
              />
            ) : null}
          </div>

          <p className="record border-t border-stock-rule px-6 py-2 text-body-quiet">
            <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>x</kbd> select · <kbd>Enter</kbd> open · <kbd>p</kbd>{' '}
            pause or resume · <kbd>/</kbd> search · <kbd>Esc</kbd> back · <kbd>?</kbd> all shortcuts
          </p>
        </>
      )}
    </div>
  )
}
