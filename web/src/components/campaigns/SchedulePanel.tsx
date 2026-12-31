import { useEffect, useState } from 'react'
import { Plus, Trash2 } from 'lucide-react'
import { api } from '../../lib/session'
import type { EditorProps } from './CampaignDetail'
import { errorText, localInput, timePercent } from './compose'
import type { Campaign, Schedule, ScheduleWindow } from './types'

const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
const timezone = () => Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
function newWindow(priority = 100): ScheduleWindow {
  return {
    name: null,
    days: [1, 2, 3, 4, 5],
    from_time: '09:00:00',
    to_time: '17:00:00',
    schedule_tz: timezone(),
    priority,
    enabled: true,
  }
}

export function Zone({
  value,
  onChange,
  label = 'Time zone',
}: {
  value: string
  onChange: (zone: string) => void
  label?: string
}) {
  const zones = new Set(['UTC', timezone(), value, ...(Intl.supportedValuesOf?.('timeZone') ?? [])])
  return (
    <label className="cp-field">
      {label}
      <select value={value} onChange={(e) => onChange(e.target.value)}>
        {[...zones].map((zone) => (
          <option key={zone}>{zone}</option>
        ))}
      </select>
    </label>
  )
}

export default function SchedulePanel({ campaign, onChanged, onDirty }: EditorProps) {
  const base = '/campaigns/' + encodeURIComponent(campaign.id)
  const [windows, setWindows] = useState<ScheduleWindow[]>()
  const [starts, setStarts] = useState(localInput(campaign.starts_at))
  const [ends, setEnds] = useState(localInput(campaign.ends_at))
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const editable = ['draft', 'paused', 'blocked'].includes(campaign.status)
  useEffect(() => {
    const controller = new AbortController()
    api<Schedule>(base + '/schedule', { signal: controller.signal })
      .then(({ windows }) => {
        setWindows(windows.length || !editable ? windows : [newWindow()])
      })
      .catch((cause) => {
        if (!controller.signal.aborted) setError(errorText(cause))
      })
    return () => controller.abort()
  }, [base, editable])

  function changed() {
    setError('')
    setNote('')
    onDirty(true)
  }
  function change(items: ScheduleWindow[]) {
    changed()
    setWindows(items)
  }
  function update(index: number, patch: Partial<ScheduleWindow>) {
    if (windows) change(windows.map((item, i) => (i === index ? { ...item, ...patch } : item)))
  }
  async function save() {
    if (!windows) return
    if (!windows.some((item) => item.enabled)) {
      setError('Enable a sending window.')
      return
    }
    if (windows.some((item) => !item.days.length || item.from_time >= item.to_time)) {
      setError('Choose at least one day in each window. End each window after its start on the same day.')
      return
    }
    if (ends && (Date.parse(ends) <= Date.now() || (starts && Date.parse(ends) <= Date.parse(starts)))) {
      setError('Choose an end time after the start and after the current time.')
      return
    }
    const datesChanged = starts !== localInput(campaign.starts_at) || ends !== localInput(campaign.ends_at)
    let datesSaved = false
    setBusy(true)
    setError('')
    setNote('')
    try {
      if (datesChanged) {
        await api<Campaign>(base, {
          method: 'PATCH',
          body: JSON.stringify({
            row_version: campaign.row_version,
            start_mode: starts ? 'at_time' : 'manual',
            starts_at: starts ? new Date(starts).toISOString() : null,
            ends_at: ends ? new Date(ends).toISOString() : null,
            clear_end: !ends,
          }),
        })
        datesSaved = true
      }
      const schedule = await api<Schedule>(base + '/schedule', {
        method: 'PUT',
        body: JSON.stringify({ windows }),
      })
      setWindows(schedule.windows)
      onDirty(false)
      onChanged()
      setNote('Schedule saved. Run the launch checks again.')
    } catch (cause) {
      if (datesSaved) onChanged()
      setError((datesSaved ? 'Dates saved. The sending windows did not change. ' : '') + errorText(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form
      className="cp-stack"
      onSubmit={(event) => {
        event.preventDefault()
        void save()
      }}
    >
      <fieldset disabled={busy || !editable} className="cp-stack">
        <div className="cp-panel cp-stack">
          <div>
            <h3>Campaign dates</h3>
            <p>
              {editable
                ? 'Leave the start blank to send after launch. Leave the end blank to keep sending until the sequence finishes.'
                : 'Pause the campaign to change the schedule.'}
            </p>
          </div>
          <div className="cp-grid">
            <label className="cp-field">
              Start ({timezone()})
              <input
                type="datetime-local"
                value={starts}
                onChange={(e) => {
                  changed()
                  setStarts(e.target.value)
                }}
              />
            </label>
            <label className="cp-field">
              End ({timezone()})
              <input
                type="datetime-local"
                value={ends}
                onChange={(e) => {
                  changed()
                  setEnds(e.target.value)
                }}
              />
            </label>
          </div>
        </div>
        {!windows && !error && <p>Loading sending windows…</p>}
        {windows?.map((item, index) => {
          const from = timePercent(item.from_time)
          const to = timePercent(item.to_time)
          return (
            <section className="cp-panel cp-stack cp-motion" key={index}>
              <div className="cp-row">
                <h3>Sending window {index + 1}</h3>
                <div className="cp-inline">
                  <label className="cp-check">
                    <input
                      type="checkbox"
                      checked={item.enabled}
                      onChange={(e) => update(index, { enabled: e.target.checked })}
                    />
                    Enabled
                  </label>
                  {windows.length > 1 && (
                    <button
                      type="button"
                      className="cp-btn cp-danger"
                      aria-label={'Remove window ' + (index + 1)}
                      onClick={() => change(windows.filter((_, i) => index !== i))}
                    >
                      <Trash2 />
                    </button>
                  )}
                </div>
              </div>
              <div className="cp-days">
                {days.map((name, i) => {
                  const number = i + 1
                  const checked = item.days.includes(number)
                  return (
                    <button
                      type="button"
                      key={number}
                      aria-pressed={checked}
                      onClick={() =>
                        update(index, {
                          days: checked
                            ? item.days.filter((v) => v !== number)
                            : [...item.days, number].sort(),
                        })
                      }
                    >
                      {name}
                    </button>
                  )
                })}
              </div>
              <div className="cp-grid">
                <label className="cp-field">
                  From
                  <input
                    required
                    type="time"
                    value={item.from_time.slice(0, 5)}
                    onChange={(e) => update(index, { from_time: e.target.value && e.target.value + ':00' })}
                  />
                </label>
                <label className="cp-field">
                  To
                  <input
                    required
                    type="time"
                    value={item.to_time.slice(0, 5)}
                    onChange={(e) => update(index, { to_time: e.target.value && e.target.value + ':00' })}
                  />
                </label>
                <Zone value={item.schedule_tz} onChange={(schedule_tz) => update(index, { schedule_tz })} />
              </div>
              <div aria-hidden="true">
                <div className="cp-chart">
                  <div
                    style={{ left: from + '%', width: (item.enabled ? Math.max(to - from, 0) : 0) + '%' }}
                  />
                </div>
                <div className="cp-tick">
                  {['00:00', '06:00', '12:00', '18:00', '24:00'].map((mark) => (
                    <span key={mark}>{mark}</span>
                  ))}
                </div>
              </div>
            </section>
          )
        })}
        {editable && windows && (
          <div className="cp-row">
            <button
              className="cp-btn"
              type="button"
              onClick={() =>
                change([...windows, newWindow(Math.max(0, ...windows.map((v) => v.priority)) + 1)])
              }
            >
              <Plus />
              Add window
            </button>
            <button className="cp-btn cp-primary">{busy ? 'Saving…' : 'Save schedule'}</button>
          </div>
        )}
      </fieldset>
      {error && <p role="alert">{error}</p>}
      {note && <p role="status">{note}</p>}
    </form>
  )
}
