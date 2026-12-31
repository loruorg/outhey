import { useEffect, useState } from 'react'
import { api } from '../../lib/session'

type Schedule = {
  cadence: string
  enabled: boolean
  next_run_at: string | null
  last_run_at: string | null
  reports: string[]
}

const path = '/api/v1/reports/schedule'

export default function ScheduledReports() {
  const [schedule, setSchedule] = useState<Schedule>()
  const [cadence, setCadence] = useState('weekly')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  async function load(signal?: AbortSignal) {
    try {
      const data = await api<Schedule>(path, { signal })
      if (signal?.aborted) return
      setSchedule(data)
      setCadence(data.cadence)
      setError('')
    } catch {
      if (!signal?.aborted) setError('Could not load your reports. Try again.')
    }
  }

  useEffect(() => {
    const controller = new AbortController()
    void load(controller.signal)
    return () => controller.abort()
  }, [])

  async function save(enabled: boolean) {
    setBusy(true)
    try {
      await api<void>(path, {
        method: 'PUT',
        body: JSON.stringify({ enabled, cadence: enabled ? cadence : schedule?.cadence }),
      })
      await load()
    } catch {
      setError('Could not save your report schedule. Try again.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="grid max-w-3xl gap-5">
      {error && (
        <p role="alert">
          {error}{' '}
          <button type="button" className="underline" onClick={() => void load()}>
            Reload
          </button>
        </p>
      )}
      {!schedule && !error && <p role="status">Loading reports…</p>}
      {schedule && (
        <>
          <fieldset disabled={busy} className="flex min-w-0 flex-wrap items-end gap-3">
            <label className="grid min-w-0 gap-2">
              Frequency
              <select
                className="rounded-lg border border-stock-rule bg-[var(--surface)] p-2"
                value={cadence}
                onChange={(event) => setCadence(event.currentTarget.value)}
              >
                <option value="daily">Daily</option>
                <option value="weekly">Weekly on Monday</option>
                <option value="monthly">First day of each month</option>
              </select>
            </label>
            <button
              type="button"
              className="rounded-lg bg-[var(--accent)] px-4 py-2 text-[var(--on-accent)] disabled:opacity-50"
              disabled={schedule.enabled && cadence === schedule.cadence}
              onClick={() => void save(true)}
            >
              {schedule.enabled
                ? 'Save changes'
                : schedule.last_run_at
                  ? 'Resume reports'
                  : 'Start reports'}
            </button>
            {schedule.enabled && (
              <button type="button" className="px-2 py-2 underline" onClick={() => void save(false)}>
                Pause
              </button>
            )}
          </fieldset>
          <p className="text-body-quiet">
            Reports run at 09:00 UTC and cover the previous calendar day, week or month.
          </p>
          <p role="status">
            {schedule.next_run_at
              ? 'Next report on ' + new Date(schedule.next_run_at).toLocaleString()
              : 'Scheduled reports are off.'}
          </p>
          {schedule.reports.length > 0 && (
            <section>
              <h3 className="font-semibold">Recent reports</h3>
              <ul>
                {schedule.reports.map((report) => (
                  <li className="border-b border-stock-rule py-3 tabular-nums" key={report}>
                    {report}
                  </li>
                ))}
              </ul>
            </section>
          )}
        </>
      )}
    </div>
  )
}
