import { useEffect, useState } from 'react'
import { ArrowUpRight, RefreshCw, Send, Reply, Flame, CircleAlert, Plus, Clock } from 'lucide-react'
import { api, workspaceZone } from '../../lib/session'
import { lastDays } from '../../lib/time'
import { getData, rangeQuery } from '../measure/api'
import type { Overview as Report, SeriesPoint } from '../measure/types'
import Count from '../Count'
import Trend from './Trend'
import '../../styles/overview.css'

interface Campaign {
  id: string
  name: string
  status: string
  activity_state: string
  status_reason: string | null
}
interface Mailbox {
  id: string
  email: string
  status: string
  warmup_state: string
  sending_blockers: string[]
}
interface Activity {
  campaigns: Campaign[]
  mailboxes: Mailbox[]
  report: Report
  days: ReturnType<typeof everyDay>
}
/** The API leaves out days without email. The chart shows each day of the period. */
function everyDay(series: SeriesPoint[], from: string, to: string) {
  const known = new Map(series.map((point) => [point.day, point.measures]))
  const days: { day: string; measures?: SeriesPoint['measures'] }[] = []
  const last = Date.parse(to)
  for (let at = Date.parse(from); at <= last; at += 86_400_000) {
    const day = new Date(at).toISOString().slice(0, 10)
    days.push({ day, measures: known.get(day) })
  }
  return days
}
function Sparkline({ values, color }: { values: number[]; color: string }) {
  if (values.length < 2) return null
  const peak = Math.max(1, ...values)
  const path = values
    .map((v, i) => (i ? 'L' : 'M') + (1 + (74 * i) / (values.length - 1)) + ' ' + (29 - (v * 26) / peak))
    .join(' ')
  return (
    <svg viewBox="0 0 76 32" aria-hidden="true" color={color}>
      <path d={path + 'V32H1Z'} fill="currentColor" opacity=".12" />
      <path d={path} fill="none" stroke="currentColor" strokeWidth="2" strokeLinejoin="round" />
    </svg>
  )
}

export default function Overview() {
  const [days, setDays] = useState(28)
  const [activity, setActivity] = useState<Activity>()
  const [error, setError] = useState('')
  const [refresh, reload] = useState(0)
  const [loading, setLoading] = useState(true)
  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    async function load() {
      const range = lastDays(await workspaceZone(), days)
      const query = rangeQuery(range)
      return Promise.all([
        api<{ data: Campaign[] }>('/campaigns?limit=6', { signal }),
        api<{ data: Mailbox[] }>('/mailboxes', { signal }),
        getData<Report>('/analytics/overview?' + query, signal),
        getData<SeriesPoint[]>('/analytics/daily?' + query, signal),
        range,
      ])
    }
    setLoading(true)
    load()
      .then(([campaigns, mailboxes, report, series, range]) => {
        if (!signal.aborted) {
          setActivity({
            campaigns: campaigns.data,
            mailboxes: mailboxes.data,
            report,
            days: everyDay(series, range.from, range.to),
          })
          setError('')
        }
      })
      .catch((reason: unknown) => {
        if (!signal.aborted)
          setError(reason instanceof Error ? reason.message : 'Could not load your workspace. Try again.')
      })
      .finally(() => {
        if (!signal.aborted) setLoading(false)
      })
    return () => controller.abort()
  }, [refresh, days])
  const m = activity?.report.measures
  const stats = [
    { label: 'Emails accepted', metric: 'accepted', color: 'var(--accent)', icon: Send },
    { label: 'Leads who replied', metric: 'leads_replied', color: 'var(--sea)', icon: Reply },
    { label: 'Warmup accepted', metric: 'warmup_accepted', color: 'var(--sun)', icon: Flame },
    { label: 'Hard bounces', metric: 'hard_bounce', color: 'var(--rose)', icon: CircleAlert },
  ] as const
  return (
    <div className="overview grid gap-2 px-2.5 pb-3">
      <div className="flex items-center gap-3 flex-wrap">
        <label className="mr-auto text-muted flex items-center gap-2 text-sm">
          <Clock size={16} />
          <select
            aria-label="Overview period"
            value={days}
            onChange={(e) => {
              setDays(Number(e.currentTarget.value))
            }}
          >
            {[7, 14, 28, 90].map((n) => (
              <option key={n} value={n}>
                Last {n} days
              </option>
            ))}
          </select>
        </label>
        <button
          className="secondary"
          aria-label="Refresh overview"
          disabled={loading}
          onClick={() => reload(refresh + 1)}
        >
          <RefreshCw size={16} />
        </button>
        <a className="action" href="/app/campaigns?new=1">
          <Plus size={16} />
          New campaign
        </a>
      </div>
      {error && <p role="alert">{error}</p>}
      {loading && !activity && (
        <p role="status" className="text-muted text-sm">
          Loading…
        </p>
      )}
      {activity && (
        <>
          {!activity.mailboxes.length && (
            <div className="rounded-2xl bg-stock p-6 flex items-center gap-5 flex-wrap">
              <div className="mr-auto">
                <h2 className="text-xl font-semibold">Connect your first mailbox</h2>
                <p className="text-muted mt-1">
                  Check the connection before you start warmup or send a campaign.
                </p>
              </div>
              <a className="action" href="/app/mailboxes?connect=1">
                Connect mailbox
                <ArrowUpRight size={16} />
              </a>
            </div>
          )}
          <div className="stat-row">
            {stats.map(({ label, metric, color, icon: Icon }) => (
              <div className="stat-group" key={label}>
                <span>
                  <Icon size={15} />
                  {label}
                </span>
                <strong>{m?.[metric] == null ? 'N/A' : <Count value={m[metric]} />}</strong>
                <Sparkline
                  values={activity.days.map((point) => point.measures?.[metric] ?? 0)}
                  color={color}
                />
              </div>
            ))}
          </div>
          <Trend
            days={activity.days.map(({ day, measures }) => ({
              label: new Date(day).toLocaleDateString('en-US', {
                month: 'short',
                day: 'numeric',
                timeZone: 'UTC',
              }),
              sent: measures?.accepted ?? 0,
              replies: measures?.leads_replied ?? 0,
              warmup: measures?.warmup_accepted ?? 0,
            }))}
          />
          <div className="grid gap-2 md:grid-cols-2">
            <section className="summary-list">
              <h3>Recent campaigns</h3>
              {activity.campaigns.map((c) => (
                <a href={'/app/campaigns?id=' + encodeURIComponent(c.id)} key={c.id}>
                  {c.name}
                  <span>{(c.status_reason || c.activity_state || c.status).replaceAll('_', ' ')}</span>
                </a>
              ))}
              <a href="/app/campaigns" className="text-accent">
                View campaigns <ArrowUpRight size={15} />
              </a>
            </section>
            <section className="summary-list">
              <h3>Mailbox health</h3>
              {activity.mailboxes.slice(0, 6).map((box) => (
                <a href="/app/mailboxes" key={box.id}>
                  {box.email}
                  <span>
                    {(box.sending_blockers[0] || box.status).replaceAll('_', ' ')} · Warmup{' '}
                    {box.warmup_state}
                  </span>
                </a>
              ))}
              <a href="/app/warmup" className="text-accent">
                Manage warmup <ArrowUpRight size={15} />
              </a>
            </section>
          </div>
        </>
      )}
    </div>
  )
}
