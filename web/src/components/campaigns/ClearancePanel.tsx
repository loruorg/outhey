import { useEffect, useState } from 'react'
import { CheckCircle2, CircleDashed, CircleX, RefreshCw, Rocket, TriangleAlert } from 'lucide-react'
import { api, RequestError } from '../../lib/session'
import {
  absoluteShort,
  humanize,
  type Audience,
  type Campaign,
  type Clearance,
  type ClearanceCheck,
  type Limits,
} from './types'
import { errorText } from './compose'
import type { CampaignTab } from './CampaignDetail'
import type { LifecycleController } from './LifecycleBar'
import CapacityPanel from './CapacityPanel'

interface Props {
  campaign: Campaign
  controller: LifecycleController
  audience: Audience | null
  onFix: (tab: CampaignTab) => void
}

const names: Record<string, string> = {
  audience_non_empty: 'Leads',
  capacity_vs_list_size: 'Time for the whole list',
  cross_campaign_overlap: 'Leads in other campaigns',
  dkim_verified: 'DKIM',
  dmarc_present: 'DMARC',
  eligible_mailbox_present: 'Mailboxes',
  followup_capacity: 'Time for the follow-ups',
  mailbox_warmth: 'Warmup',
  provider_mix: 'Provider matching',
  render_check: 'Text of each email',
  reply_ingestion_working: 'Replies',
  schedule_can_place_allocation: 'Sending window',
  sender_identification_present: 'Sender details',
  spam_signal_scan: 'Spam words',
  spf_passing: 'SPF',
  step_bodies_present: 'Message',
  step_one_subject_present: 'Subject',
  suppression_import_present: 'Blocked addresses',
  suppression_overlap: 'Blocked leads',
  tracking_domain_ready: 'Tracking domain',
  unsubscribe_header_required: 'One-click unsubscribe',
  unsubscribe_mechanism: 'Unsubscribe link',
  variable_coverage: 'Lead fields',
}
function verdict({ outcome, severity }: ClearanceCheck) {
  if (outcome === 'pass') return 'good'
  if (outcome === 'skipped') return 'skipped'
  return severity === 'blocking' ? 'blocks' : 'warning'
}
const faces = {
  good: { icon: CheckCircle2, tone: 'text-verified' },
  skipped: { icon: CircleDashed, tone: 'text-body-quiet' },
  blocks: { icon: CircleX, tone: 'text-revision' },
  warning: { icon: TriangleAlert, tone: 'text-conformance' },
} as const

function destination(check: ClearanceCheck): CampaignTab {
  const key = check.fix_target || check.code
  if (/window|schedule|timezone/.test(key)) return 'Schedule'
  if (/policy|tracking|unsubscribe|settings/.test(key)) return 'Settings'
  if (check.group === 'audience' || /audience|lead/.test(key)) return 'Audience'
  if (check.group === 'content' || /sequence|variant/.test(key)) return 'Sequence'
  return 'Senders'
}

export default function ClearancePanel({ campaign, controller, audience, onFix }: Props) {
  const base = '/campaigns/' + encodeURIComponent(campaign.id)
  const [result, setResult] = useState<Clearance>()
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')
  const [limits, setLimits] = useState<Limits | null>(null)
  const [limitsStatus, setLimitsStatus] = useState<'loading' | 'none' | 'ready' | 'error'>('loading')
  const [limitsError, setLimitsError] = useState('')
  const [now, setNow] = useState(Date.now)
  const version = campaign.live_sequence_version_id
  const published = version && !campaign.draft_sequence_version_id
  const expired = result?.expires_at && Date.parse(result.expires_at) <= now
  const past = campaign.ends_at && Date.parse(campaign.ends_at) <= now
  const canLaunch =
    result?.launchable && published && !expired && !past && !busy && !error && !controller.busy

  useEffect(() => {
    const read = new AbortController()
    const { signal } = read
    const tick = window.setInterval(() => setNow(Date.now()), 10_000)
    api<Clearance>(base + '/clearance', { signal })
      .then(setResult)
      .catch((cause) => {
        if (!signal.aborted && !(cause instanceof RequestError && cause.status === 404))
          setError(errorText(cause))
      })
      .finally(() => {
        if (!signal.aborted) setBusy(false)
      })
    api<Limits>(base + '/limits', { signal })
      .then((response) => {
        setLimits(response)
        setLimitsStatus('ready')
      })
      .catch((cause) => {
        if (signal.aborted) return
        if (cause instanceof RequestError && cause.status === 404) setLimitsStatus('none')
        else {
          setLimitsStatus('error')
          setLimitsError(errorText(cause))
        }
      })
    return () => {
      read.abort()
      window.clearInterval(tick)
    }
  }, [base])

  async function run() {
    setBusy(true)
    setError('')
    controller.clear()
    try {
      if (version)
        await api(base + '/sequence/coverage/refresh', {
          method: 'POST',
          body: JSON.stringify({ version_id: version }),
        })
      const response = await api<Clearance>(base + '/clearance', {
        method: 'POST',
        body: JSON.stringify({ trigger: 'manual' }),
      })
      setNow(Date.now())
      setResult(response)
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="cp-stack">
      <section className="cp-stack cp-panel">
        <div className="cp-row">
          <div>
            <h3>
              {busy
                ? 'Checking campaign…'
                : !result
                  ? 'Check before launch'
                  : expired || result.status === 'stale'
                    ? 'Run the checks again'
                    : result.launchable
                      ? 'Checks passed'
                      : 'Review the checks'}
            </h3>
            {result ? (
              <p>
                {result.checks_passed} of {result.checks_total} passed · {result.blocking_count} blocking ·{' '}
                {result.warning_count} warnings
                {result.finished_at && ' · ' + absoluteShort(result.finished_at)}
              </p>
            ) : (
              <p>Check the audience, email content, sender health and daily limits.</p>
            )}
          </div>
          <div className="cp-inline">
            <button
              className="cp-btn"
              disabled={busy || Boolean(controller.busy)}
              onClick={() => void run()}
            >
              <RefreshCw className={busy ? 'motion-safe:animate-spin' : ''} />
              Run checks
            </button>
            {campaign.status === 'draft' && (
              <button
                className="cp-btn cp-primary"
                disabled={!canLaunch}
                onClick={() => controller.activate(result?.clearance_hash ?? null)}
              >
                <Rocket />
                {controller.busy === 'activate'
                  ? 'Launching…'
                  : campaign.starts_at && Date.parse(campaign.starts_at) > now
                    ? 'Schedule campaign'
                    : 'Launch campaign'}
              </button>
            )}
          </div>
        </div>
        {error && <p role="alert">{error}</p>}
        {!published && (
          <div className="cp-inline">
            <p>Publish the sequence before launch.</p>
            <button className="cp-btn" onClick={() => onFix('Sequence')}>
              Open sequence
            </button>
          </div>
        )}
        {past && (
          <div className="cp-inline">
            <p>The end time has passed.</p>
            <button className="cp-btn" onClick={() => onFix('Schedule')}>
              Change end time
            </button>
          </div>
        )}
        {result && (
          <>
            <div className="cp-chart">
              <div
                style={{ width: (100 * result.checks_passed) / Math.max(1, result.checks_total) + '%' }}
              />
            </div>
            {[
              'sending_identity',
              'content',
              'audience',
              'capacity',
              ...new Set(result.checks.map((check) => check.group)),
            ]
              .filter((group, i, all) => all.indexOf(group) === i)
              .map((group) => {
                const checks = result.checks.filter((item) => item.group === group)
                if (!checks.length) return null
                const failed = checks.filter(
                  (item) => item.outcome === 'fail' || item.outcome === 'degraded',
                )
                return (
                  <details key={result.id + group} open={checks.some((item) => verdict(item) === 'blocks')}>
                    <summary className="cursor-pointer">
                      {humanize(group)} ·{' '}
                      {failed.length ? failed.length + ' to review' : checks.length + ' checked'}
                    </summary>
                    <ul>
                      {checks.map((check, i) => {
                        const label = check.subject_label
                        const { icon: Icon, tone } = faces[verdict(check)]
                        const fix = destination(check)
                        return (
                          <li key={i} className="cp-row py-2">
                            <div className="cp-inline">
                              <Icon size={17} className={tone} />
                              <span>
                                {names[check.code] ?? humanize(check.code)}
                                {label && ' · ' + label}
                                {check.message && <small className="block">{check.message}</small>}
                              </span>
                            </div>
                            {check.code === 'suppression_import_present' && failed.includes(check) ? (
                              <a href="/app/blocked" className="cp-btn">
                                Block addresses
                              </a>
                            ) : (
                              failed.includes(check) && (
                                <button onClick={() => onFix(fix)} className="cp-btn">
                                  {fix}
                                </button>
                              )
                            )}
                          </li>
                        )
                      })}
                    </ul>
                  </details>
                )
              })}
          </>
        )}
      </section>
      <div className="cp-panel">
        <CapacityPanel
          forecast={result?.forecast ?? null}
          limits={limits}
          limitsStatus={limitsStatus}
          limitsError={limitsError}
          audience={audience}
        />
      </div>
    </div>
  )
}
