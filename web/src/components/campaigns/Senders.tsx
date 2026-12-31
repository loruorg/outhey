import { useEffect, useState } from 'react'
import { api } from '../../lib/session'
import { errorText } from './compose'
import type { EditorProps } from './CampaignDetail'
import { humanize } from './types'

interface Mailbox {
  id: string
  email: string
  daily_campaign_limit: number
  enabled_for_campaigns: boolean
  status: string
  sending_blockers: string[]
}

async function mailboxes(signal: AbortSignal) {
  const items: Mailbox[] = []
  let cursor = ''
  for (;;) {
    const { data } = await api<{ data: Mailbox[] }>(
      '/mailboxes?limit=200' + (cursor ? '&after=' + encodeURIComponent(cursor) : ''),
      { signal },
    )
    items.push(...data)
    const last = data.at(-1)
    if (data.length < 200 || !last || last.id === cursor) return items
    cursor = last.id
  }
}

export default function Senders({ campaign, onChanged, onDirty }: EditorProps) {
  const path = '/campaigns/' + encodeURIComponent(campaign.id) + '/senders'
  const [rows, setRows] = useState<Mailbox[]>()
  const [selected, setSelected] = useState(new Set<string>())
  const [q, setQ] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const editable = ['draft', 'paused', 'blocked'].includes(campaign.status)
  useEffect(() => {
    const read = new AbortController()
    const { signal } = read
    Promise.all([mailboxes(signal), api<{ mailbox_ids: string[] }>(path, { signal })])
      .then(([items, senders]) => {
        setRows(items)
        setSelected(new Set(senders.mailbox_ids))
      })
      .catch((cause) => {
        if (!signal.aborted) setError(errorText(cause))
      })
    return () => read.abort()
  }, [path])

  async function save() {
    setBusy(true)
    setError('')
    try {
      await api(path, { method: 'PUT', body: JSON.stringify({ mailbox_ids: [...selected] }) })
      setNote('Senders saved. Run the launch checks again.')
      onDirty(false)
      onChanged()
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }

  function choose(next: Set<string>) {
    setSelected(next)
    setNote('')
    onDirty(true)
  }
  const ready = (row: Mailbox) =>
    row.enabled_for_campaigns && row.sending_blockers.length === 0 && row.daily_campaign_limit > 0
  const capacity =
    rows
      ?.filter((row) => selected.has(row.id) && ready(row))
      .reduce((total, row) => total + row.daily_campaign_limit, 0) ?? 0
  const visible = rows?.filter((row) => row.email.toLowerCase().includes(q.trim().toLowerCase())) ?? []
  return (
    <section className="cp-panel cp-stack">
      <div className="cp-row">
        <div>
          <h3>Sending mailboxes</h3>
          <p>
            {selected.size} selected · {capacity.toLocaleString()} emails per day before campaign limits
          </p>
        </div>
        <a className="cp-btn" href="/app/mailboxes">
          Manage mailboxes
        </a>
      </div>
      {error && <p role="alert">{error}</p>}
      {!rows && !error && <p>Loading mailboxes…</p>}
      {rows &&
        (rows.length === 0 ? (
          <p>Connect a mailbox to start sending.</p>
        ) : (
          <>
            {!editable && <p>Pause the campaign to change senders.</p>}
            <div className="cp-inline">
              <label className="cp-search">
                <input
                  aria-label="Filter mailboxes"
                  type="search"
                  placeholder="Filter by address"
                  value={q}
                  onChange={(e) => setQ(e.target.value)}
                />
              </label>
              <button
                className="cp-btn"
                disabled={!editable || busy}
                onClick={() =>
                  choose(new Set([...selected, ...visible.filter(ready).map((row) => row.id)]))
                }
              >
                Select ready mailboxes
              </button>
              <button className="cp-btn" disabled={!editable || busy} onClick={() => choose(new Set())}>
                Clear selection
              </button>
            </div>
            <div>
              {visible.map((row) => {
                const checked = selected.has(row.id)
                return (
                  <label key={row.id} className="cp-table">
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={!editable || busy || (!checked && !row.enabled_for_campaigns)}
                      onChange={(e) => {
                        const next = new Set(selected)
                        if (e.target.checked) next.add(row.id)
                        else next.delete(row.id)
                        choose(next)
                      }}
                    />
                    <span>
                      {row.email}
                      <small>{humanize(row.status)}</small>
                    </span>
                    <span className={ready(row) ? 'cp-good' : 'cp-muted'}>
                      {ready(row)
                        ? 'Ready'
                        : !row.enabled_for_campaigns
                          ? 'Campaigns off'
                          : row.sending_blockers.map(humanize).join(', ') || 'Daily limit is zero'}
                    </span>
                    <span>{row.daily_campaign_limit}/day</span>
                  </label>
                )
              })}
            </div>
            {visible.length === 0 && <p>No mailbox matches this address.</p>}
            {editable && (
              <button className="cp-btn cp-primary" disabled={busy} onClick={() => void save()}>
                {busy ? 'Saving…' : 'Save senders'}
              </button>
            )}
            {note && <p role="status">{note}</p>}
          </>
        ))}
    </section>
  )
}
