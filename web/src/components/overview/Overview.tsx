import { useEffect, useState } from 'react'
import { ArrowUpRight, RefreshCw, Send, Reply, Flame, CircleAlert, Plus, Clock } from 'lucide-react'
import { api } from '../../lib/session'
import { getData, defaultRange, rangeQuery } from '../measure/api'
import type { Overview as Report, SeriesPoint } from '../measure/types'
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
  series: SeriesPoint[]
}
export default function Overview() {
  const [activity, setActivity] = useState<Activity>()
  const [error, setError] = useState('')
  const [refresh, reload] = useState(0)
  const [loading, setLoading] = useState(true)
  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    const query = rangeQuery(defaultRange())
    setLoading(true)
    Promise.all([
      api<{ data: Campaign[] }>('/campaigns?limit=6', { signal }),
      api<{ data: Mailbox[] }>('/mailboxes', { signal }),
      getData<Report>('/analytics/overview?' + query, signal),
      getData<SeriesPoint[]>('/analytics/daily?' + query, signal),
    ])
      .then(([campaigns, mailboxes, report, series]) => {
        if (!signal.aborted) {
          setActivity({ campaigns: campaigns.data, mailboxes: mailboxes.data, report, series })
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
  }, [refresh])
  const m = activity?.report.measures
  const stats = [
    { label: 'Emails accepted', value: m?.accepted, icon: Send },
    { label: 'Leads who replied', value: m?.leads_replied, icon: Reply },
    { label: 'Warmup accepted', value: m?.warmup_accepted, icon: Flame },
    { label: 'Hard bounces', value: m?.hard_bounce, icon: CircleAlert },
  ]
  return (
    <div className="overview p-4 sm:p-7 grid gap-4">
      <div className="flex items-center gap-3 flex-wrap">
        <p className="mr-auto text-muted flex items-center gap-2 text-sm">
          <Clock size={16} />
          Last 28 days
        </p>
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
      {loading && !activity && <p role="status">Loading workspace…</p>}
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
              <a className="action" href="/app/mailboxes">
                Connect mailbox
                <ArrowUpRight size={16} />
              </a>
            </div>
          )}
          <div className="stat-row">
            {stats.map(({ label, value, icon: Icon }) => (
              <div className="stat-group" key={label}>
                <span>
                  <Icon size={15} />
                  {label}
                </span>
                <strong>{value?.toLocaleString() ?? 'N/A'}</strong>
              </div>
            ))}
          </div>
          <Trend
            days={activity.series.map(({ day, measures }) => ({
              label: day.slice(5),
              sent: measures.accepted,
              replies: measures.leads_replied,
              warmup: measures.warmup_accepted,
            }))}
          />
          <div className="grid gap-4 md:grid-cols-2">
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
