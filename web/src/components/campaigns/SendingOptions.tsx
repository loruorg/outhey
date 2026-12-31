import { useEffect, useState } from 'react'
import { api } from '../../lib/session'
import { errorText } from './compose'
import type { EditorProps } from './CampaignDetail'
import type { Policy } from './types'
import { Zone } from './SchedulePanel'

type Keys<T> = { [K in keyof Policy]-?: NonNullable<Policy[K]> extends T ? K : never }[keyof Policy]
interface Host {
  id: string
  hostname: string
  serving_links: boolean
}

export default function SendingOptions({ campaign, onChanged, onDirty }: EditorProps) {
  const path = '/campaigns/' + encodeURIComponent(campaign.id) + '/policy'
  const [policy, setPolicy] = useState<Policy>()
  const [hosts, setHosts] = useState<Host[]>([])
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [hostError, setHostError] = useState('')
  const editable = ['draft', 'paused', 'blocked'].includes(campaign.status)
  useEffect(() => {
    const read = new AbortController()
    const { signal } = read
    api<Policy>(path, { signal })
      .then(setPolicy)
      .catch((cause) => {
        if (!signal.aborted) setError(errorText(cause))
      })
    api<{ data: Host[] }>('/tracking_domains', { signal })
      .then(({ data }) => setHosts(data.filter((host) => host.serving_links)))
      .catch((cause) => {
        if (!signal.aborted) setHostError(errorText(cause))
      })
    return () => read.abort()
  }, [path])

  function change(patch: Partial<Policy>) {
    setPolicy((current) => current && { ...current, ...patch })
    setNote('')
    setError('')
    onDirty(true)
  }
  function toggle(key: Keys<boolean>, label: string) {
    return (
      <label className="cp-check">
        <input
          type="checkbox"
          checked={policy?.[key] ?? false}
          onChange={(e) => change({ [key]: e.target.checked })}
        />
        {label}
      </label>
    )
  }
  function number(key: Keys<number>, label: string, min: number, max: number, optional = false) {
    return (
      <label className="cp-field">
        {label}
        <input
          type="number"
          min={min}
          max={max}
          required={!optional}
          placeholder={optional ? 'No extra limit' : undefined}
          value={policy?.[key] ?? ''}
          onChange={(e) => change({ [key]: e.target.value === '' ? null : e.target.valueAsNumber })}
        />
      </label>
    )
  }
  async function save() {
    if (!policy) return
    if (policy.mailbox_max_gap_seconds < policy.mailbox_min_gap_seconds) {
      setError('The maximum mailbox gap must be at least as long as the minimum.')
      return
    }
    if ((policy.open_tracking || policy.link_tracking) && !policy.tracking_domain_id) {
      setError('Choose an active tracking domain or turn tracking off.')
      return
    }
    setBusy(true)
    setError('')
    setNote('')
    try {
      const saved = await api<Policy>(path, { method: 'PUT', body: JSON.stringify(policy) })
      setPolicy(saved)
      onChanged()
      onDirty(false)
      setNote('Settings saved. Run the launch checks again.')
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  if (!policy)
    return <div className="cp-panel">{error ? <p role="alert">{error}</p> : <p>Loading settings…</p>}</div>
  return (
    <form
      className="cp-stack"
      onSubmit={(e) => {
        e.preventDefault()
        void save()
      }}
    >
      {!editable && <p>Pause the campaign to change settings.</p>}
      <fieldset className="cp-stack" disabled={busy || !editable}>
        <section className="cp-panel cp-stack">
          <h3>Daily limits</h3>
          <div className="cp-grid">
            {number('daily_limit', 'Campaign', 1, 100000, true)}
            {number('per_domain_daily_limit', 'Per sending domain', 1, 100000, true)}
            {number('limit_per_company_per_day', 'Per recipient company', 1, 100, true)}
          </div>
          {toggle('slow_ramp_enabled', 'Increase the limit each day')}
          {policy.slow_ramp_enabled && (
            <div className="cp-grid cp-motion">
              {number('slow_ramp_start', 'First day', 1, 1000)}
              {number('slow_ramp_step', 'Daily increase', 1, 1000)}
            </div>
          )}
        </section>
        <section className="cp-panel cp-stack">
          <h3>Send intervals</h3>
          <div className="cp-grid">
            {number('time_gap_minutes', 'Campaign gap (minutes)', 0, 1440)}
            {number('random_extra_minutes_max', 'Extra delay up to (minutes)', 0, 120)}
            {number('mailbox_min_gap_seconds', 'Minimum mailbox gap (seconds)', 0, 86400)}
            {number('mailbox_max_gap_seconds', 'Maximum mailbox gap (seconds)', 0, 86400)}
          </div>
          <div className="cp-grid">
            <label className="cp-field">
              Apply windows in
              <select
                value={policy.timezone_mode}
                onChange={(e) =>
                  change({ timezone_mode: e.target.value, per_lead_timezone: e.target.value === 'lead' })
                }
              >
                <option value="campaign">Campaign time</option>
                <option value="lead">Recipient time</option>
                <option value="mailbox">Mailbox time</option>
              </select>
            </label>
            <Zone
              label="Fallback time zone"
              value={policy.fallback_tz}
              onChange={(fallback_tz) => change({ fallback_tz })}
            />
          </div>
        </section>
        <section className="cp-panel cp-stack">
          <h3>Replies and follow-ups</h3>
          <div className="cp-grid">
            {toggle('stop_on_reply', 'Stop after a reply')}
            {toggle('stop_on_auto_reply', 'Count automatic replies')}
            {toggle('stop_company_on_reply', 'Stop for the whole company after a reply')}
            {toggle('stop_on_goal_reached', 'Stop when the lead meets the goal')}
            {toggle('same_thread_followups', 'Keep follow-ups in one thread')}
            {toggle('sticky_mailbox', 'Keep the same sender for each lead')}
            {number('ooo_defer_days', 'Out-of-office delay (days)', 0, 30)}
          </div>
        </section>
        <section className="cp-panel cp-stack">
          <h3>Delivery and variants</h3>
          <div className="cp-grid">
            {toggle('provider_matching', 'Match email providers')}
            {policy.provider_matching &&
              number('provider_matching_wait_minutes', 'Wait for a match (minutes)', 0, 1440)}
            {toggle('variant_daily_balancing', 'Balance variants each day')}
          </div>
          <div className="cp-grid">
            <label className="cp-field">
              Variant selection
              <select
                value={policy.variant_assignment_mode}
                onChange={(e) => change({ variant_assignment_mode: e.target.value })}
              >
                <option value="consistent_letter">Same variant across steps</option>
                <option value="independent_per_step">Select again for each step</option>
              </select>
            </label>
            <label className="cp-field">
              Plain text
              <select
                value={policy.delivery_optimization}
                onChange={(e) => change({ delivery_optimization: e.target.value })}
              >
                <option value="off">Keep original format</option>
                <option value="text_only">All emails</option>
                <option value="text_only_first">First email only</option>
              </select>
            </label>
          </div>
        </section>
        <section className="cp-panel cp-stack">
          <h3>Sender protection</h3>
          <div className="cp-grid">
            {toggle('protection_enabled', 'Pause on poor delivery')}
            {toggle('bounce_shield', 'Hold domains after a bounce')}
            {toggle('allow_risky_emails', 'Allow risky addresses')}
            {toggle('insert_unsubscribe_header', 'Add one-click unsubscribe headers')}
            {toggle('insert_unsubscribe_link', 'Include an unsubscribe link')}
            {toggle('sender_identification_block', 'Include sender details')}
          </div>
          <h3>Tracking</h3>
          <div className="cp-grid">
            {toggle('open_tracking', 'Track opens')}
            {toggle('link_tracking', 'Track link clicks')}
            <label className="cp-field">
              Tracking domain
              <select
                required={policy.link_tracking || policy.open_tracking}
                value={policy.tracking_domain_id ?? ''}
                onChange={(e) => change({ tracking_domain_id: e.target.value || null })}
              >
                <option value="">None</option>
                {hosts.map((host) => (
                  <option key={host.id} value={host.id}>
                    {host.hostname}
                  </option>
                ))}
              </select>
            </label>
          </div>
          {hostError ? (
            <p role="alert">{hostError}</p>
          ) : (
            !hosts.length && <p>Verify a tracking domain before you turn on tracking.</p>
          )}
        </section>
        {editable && <button className="cp-btn cp-primary">{busy ? 'Saving…' : 'Save settings'}</button>}
      </fieldset>
      {note && <p role="status">{note}</p>}
      {error && <p role="alert">{error}</p>}
    </form>
  )
}
