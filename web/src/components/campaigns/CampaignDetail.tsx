import { useCallback, useEffect, useState } from 'react'
import {
  ArrowLeft,
  CalendarClock,
  ClipboardCheck,
  Copy,
  History,
  ListOrdered,
  Mail,
  Pencil,
  SlidersHorizontal,
  Trash2,
  Users,
} from 'lucide-react'
import { api } from '../../lib/session'
import { absoluteShort, humanize, type Audience, type Campaign } from './types'
import { lifecycleOf } from './lifecycle'
import { LifecycleBar, Outcome, useLifecycle } from './LifecycleBar'
import { errorText } from './compose'
import AudiencePanel from './Audience'
import ClearancePanel from './ClearancePanel'
import SequencePanel from './SequencePanel'
import SchedulePanel from './SchedulePanel'
import SendingOptions from './SendingOptions'
import Senders from './Senders'

const tabs = {
  Sequence: ListOrdered,
  Audience: Users,
  Senders: Mail,
  Schedule: CalendarClock,
  Settings: SlidersHorizontal,
  'Launch checks': ClipboardCheck,
  Activity: History,
}
export type CampaignTab = keyof typeof tabs
export interface EditorProps {
  campaign: Campaign
  onChanged: () => void
  onDirty: (value: boolean) => void
}

interface Props {
  campaign: Campaign
  onClose: () => void
  onChanged: (campaign: Campaign) => void
  onDuplicate: (campaign: Campaign) => void
}

export default function CampaignDetail({ campaign, onClose, onChanged, onDuplicate }: Props) {
  const [tab, setTab] = useState<CampaignTab>(campaign.status === 'draft' ? 'Sequence' : 'Launch checks')
  const [dirty, setDirty] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [action, setAction] = useState<'Rename' | 'Duplicate'>()
  const [name, setName] = useState('')
  const [audience, setAudience] = useState<Audience | null>(null)
  const base = '/campaigns/' + encodeURIComponent(campaign.id)
  const controller = useLifecycle(campaign.id, onChanged)
  const state = lifecycleOf(campaign.status, campaign.activity_state)
  const refresh = useCallback(() => {
    api<Campaign>(base)
      .then(onChanged)
      .catch((cause) => setError(errorText(cause)))
  }, [base, onChanged])
  const editor = { campaign, onChanged: refresh, onDirty: setDirty }
  const canLeave = useCallback(
    () => !busy && (!dirty || window.confirm('Discard unsaved changes?')),
    [busy, dirty],
  )

  useEffect(() => {
    const escape = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented || document.querySelector('dialog[open]')) return
      if (action) setAction(undefined)
      else if (canLeave()) onClose()
    }
    const warn = (event: BeforeUnloadEvent) => {
      if (dirty) event.preventDefault()
    }
    window.addEventListener('keydown', escape)
    window.addEventListener('beforeunload', warn)
    return () => {
      window.removeEventListener('keydown', escape)
      window.removeEventListener('beforeunload', warn)
    }
  }, [onClose, action, canLeave, dirty])

  useEffect(() => {
    if (tab !== 'Audience' && tab !== 'Launch checks') return
    const { signal, abort } = createRead()
    api<Audience>(base + '/audience', { signal })
      .then(setAudience)
      .catch((cause) => {
        if (!signal.aborted) setError(errorText(cause))
      })
    return abort
  }, [base, tab, campaign.audience_revision])

  function switchTab(next: CampaignTab) {
    if (tab === next || !canLeave()) return
    setDirty(false)
    setAction(undefined)
    setError('')
    setTab(next)
  }

  async function update(operation: 'Rename' | 'Duplicate' | 'Delete') {
    if (operation !== 'Rename' && !canLeave()) return
    if (
      operation === 'Delete' &&
      !window.confirm('Delete ' + campaign.name + ' and its schedule? This cannot be undone.')
    )
      return
    setError('')
    setBusy(true)
    try {
      if (operation === 'Delete') {
        await api(base, { method: 'DELETE' })
        onClose()
      } else {
        const duplicate = operation === 'Duplicate'
        const row = await api<Campaign>(base + (duplicate ? '/duplicate' : ''), {
          method: duplicate ? 'POST' : 'PATCH',
          body: JSON.stringify({
            name: name.trim(),
            ...(duplicate ? {} : { row_version: campaign.row_version }),
          }),
        })
        setAction(undefined)
        if (duplicate) onDuplicate(row)
        else onChanged(row)
      }
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <article className="cp-stack cp-motion">
      <header className="cp-stack">
        <div className="cp-row">
          <button
            className="cp-btn"
            onClick={() => {
              if (canLeave()) onClose()
            }}
          >
            <ArrowLeft />
            Campaigns
          </button>
          <div className="cp-inline">
            <LifecycleBar campaign={campaign} controller={controller} />
            <button
              className="cp-btn"
              onClick={() => {
                setName(campaign.name + ' copy')
                setAction('Duplicate')
              }}
            >
              <Copy />
              Duplicate
            </button>
            {campaign.status === 'draft' && (
              <button
                className="cp-btn cp-danger"
                aria-label="Delete campaign"
                onClick={() => void update('Delete')}
                disabled={busy}
              >
                <Trash2 />
              </button>
            )}
          </div>
        </div>
        <div className="cp-inline">
          <h2>{campaign.name}</h2>
          <button
            className="cp-btn"
            aria-label="Rename campaign"
            onClick={() => {
              setName(campaign.name)
              setAction('Rename')
            }}
          >
            <Pencil />
          </button>
          <span className="cp-muted">
            {state.label}
            {campaign.status_reason ? ' · ' + campaign.status_reason : ''}
          </span>
        </div>
        {action && (
          <form
            className="cp-panel cp-stack cp-motion"
            onSubmit={(event) => {
              event.preventDefault()
              void update(action)
            }}
          >
            <label className="cp-field">
              Campaign name
              <input
                autoFocus
                required
                maxLength={120}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </label>
            {action === 'Duplicate' && <p>The copy starts with an empty audience.</p>}
            <div className="cp-inline">
              <button className="cp-btn cp-primary" disabled={busy || !name.trim()}>
                {action}
              </button>
              <button className="cp-btn" type="button" onClick={() => setAction(undefined)}>
                Cancel
              </button>
            </div>
          </form>
        )}
        <nav className="cp-tabs" aria-label="Campaign">
          {(Object.keys(tabs) as CampaignTab[]).map((item) => {
            const Icon = tabs[item]
            return (
              <button
                key={item}
                aria-current={item === tab ? 'page' : undefined}
                onClick={() => switchTab(item)}
              >
                <Icon />
                {item}
              </button>
            )
          })}
        </nav>
      </header>
      {error && <p role="alert">{error}</p>}
      <Outcome controller={controller} refusal="The campaign status did not change." className="" />
      <div key={tab} className="cp-motion">
        {tab === 'Sequence' && <SequencePanel {...editor} />}
        {tab === 'Audience' && (
          <AudiencePanel campaign={campaign} breakdown={audience} onChanged={refresh} />
        )}
        {tab === 'Senders' && <Senders {...editor} />}
        {tab === 'Schedule' && <SchedulePanel {...editor} />}
        {tab === 'Settings' && <SendingOptions {...editor} />}
        {tab === 'Launch checks' && (
          <ClearancePanel
            campaign={campaign}
            controller={controller}
            audience={audience}
            onFix={switchTab}
          />
        )}
        {tab === 'Activity' && <Activity base={base} revision={campaign.row_version} />}
      </div>
    </article>
  )
}

interface Event {
  kind: string
  summary?: string | null
  actor_kind: string
  created_at: string
}

function Activity({ base, revision }: { base: string; revision: number }) {
  const [entries, setEntries] = useState<Event[]>()
  const [error, setError] = useState('')
  useEffect(() => {
    const { signal, abort } = createRead()
    api<{ data: Event[] }>(base + '/timeline', { signal })
      .then(({ data }) => setEntries(data))
      .catch((cause) => {
        if (!signal.aborted) setError(errorText(cause))
      })
    return abort
  }, [base, revision])
  return (
    <section className="cp-panel cp-stack">
      <h3>Campaign activity</h3>
      {error ? (
        <p role="alert">{error}</p>
      ) : !entries ? (
        <p>Loading activity…</p>
      ) : entries.length === 0 ? (
        <p>No changes recorded.</p>
      ) : (
        <ol>
          {entries.map((event, index) => (
            <li key={index} className="cp-table">
              <span>{event.summary || humanize(event.kind)}</span>
              <p>{humanize(event.actor_kind)}</p>
              <time dateTime={event.created_at}>{absoluteShort(event.created_at)}</time>
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}

function createRead() {
  const controller = new AbortController()
  return { signal: controller.signal, abort: () => controller.abort() }
}
