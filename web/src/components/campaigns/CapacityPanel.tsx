import { useEffect, useState } from 'react'
import { Gauge, TriangleAlert } from 'lucide-react'
import type { Audience, CapacityPlan, Forecast, Limits } from './types'
import { absoluteShort, calendarDate, getJson, humanize } from './types'

interface Props {
  forecast: Forecast | null
  limits: Limits | null
  limitsStatus: 'loading' | 'ready' | 'none' | 'error'
  limitsError: string
  audience: Audience | null
}

export default function CapacityPanel({ forecast, limits, limitsStatus, limitsError, audience }: Props) {
  const [target, setTarget] = useState<string>(() =>
    forecast && forecast.daily_capacity > 0 ? String(forecast.daily_capacity) : '',
  )
  const [plan, setPlan] = useState<CapacityPlan | null>(null)
  const [planState, setPlanState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [planError, setPlanError] = useState('')

  // The forecast usually arrives after this panel mounts. Seed the target from
  // it once, and never overwrite a number the operator typed.
  useEffect(() => {
    if (!forecast || forecast.daily_capacity <= 0) return
    setTarget((previous) => (previous === '' ? String(forecast.daily_capacity) : previous))
  }, [forecast])

  // The estate question is asked as the operator types a target, so the answer
  // is live rather than behind a Calculate button.
  useEffect(() => {
    const wanted = Number(target)
    if (!Number.isSafeInteger(wanted) || wanted <= 0) {
      setPlan(null)
      setPlanState('idle')
      return
    }
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      setPlanState('loading')
      setPlanError('')
      getJson<CapacityPlan>(
        `/api/v1/mailboxes/capacity?target_daily_sends=${encodeURIComponent(String(wanted))}`,
        controller.signal,
      )
        .then((result) => {
          setPlan(result)
          setPlanState('ready')
        })
        .catch((cause: unknown) => {
          if (controller.signal.aborted) return
          setPlanError(cause instanceof Error ? cause.message : 'The plan could not be computed.')
          setPlanState('error')
        })
    }, 300)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [target])

  const held = audience?.held ?? []
  const missing = audience?.missing_variables ?? []

  const loaded =
    planState === 'ready' && plan && plan.target_daily_sends === Number(target) ? plan : undefined
  return (
    <section className="cp-stack">
      <h3>Sending capacity</h3>
      {forecast && (
        <dl className="cp-grid">
          <Row label="Audience" value={forecast.audience_size.toLocaleString()} />
          <Row label="Daily capacity" value={forecast.daily_capacity.toLocaleString()} />
          <Row
            label="All leads contacted by"
            value={forecast.completion_date ? calendarDate(forecast.completion_date) : 'No forecast'}
          />
        </dl>
      )}
      <div className="cp-grid">
        <label className="cp-field">
          Target emails per day
          <input
            type="number"
            inputMode="numeric"
            min={1}
            value={target}
            onChange={(event) => setTarget(event.target.value)}
            placeholder="400"
          />
        </label>
        {loaded ? (
          <div className="cp-stack">
            <div className="cp-tick">
              <span>Available {loaded.current_daily_capacity.toLocaleString()}</span>
              <span>Target {loaded.target_daily_sends.toLocaleString()}</span>
            </div>
            <div className="cp-chart">
              <div
                style={{
                  width:
                    Math.min(
                      100,
                      (100 * loaded.current_daily_capacity) / Math.max(1, loaded.target_daily_sends),
                    ) + '%',
                }}
              />
            </div>
          </div>
        ) : (
          <p>
            {planState === 'loading'
              ? 'Calculating…'
              : 'Enter a target to estimate how many mailboxes and domains you need.'}
          </p>
        )}
      </div>
      {planState === 'error' && <p role="alert">{planError}</p>}
      {loaded && (
        <>
          <dl className="cp-grid">
            <Row label="Mailboxes required" value={loaded.mailboxes_required.toLocaleString()} />
            <Row label="Domains required" value={loaded.domains_required.toLocaleString()} />
            <Row
              label="Mailboxes to add"
              value={loaded.mailboxes_to_add.toLocaleString()}
              emphasis={loaded.mailboxes_to_add > 0}
            />
            <Row
              label="Domains to add"
              value={loaded.domains_to_add.toLocaleString()}
              emphasis={loaded.domains_to_add > 0}
            />
          </dl>
          <p>
            The estimate uses {loaded.assumptions.per_mailbox_ceiling} emails per mailbox each day and{' '}
            {loaded.assumptions.mailboxes_per_domain} mailboxes per domain.
          </p>
          {loaded.warnings.map((warning) => (
            <p key={warning.code} className="cp-inline">
              <TriangleAlert size={16} />
              {warning.detail}
            </p>
          ))}
        </>
      )}
      <h4 className="cp-inline">
        <Gauge aria-hidden="true" size={16} />
        Sending limits
      </h4>
      {limitsStatus === 'loading' && <p>Loading limits…</p>}
      {limitsStatus === 'none' && <p>Select a sender to check limits.</p>}
      {limitsStatus === 'error' && <p role="alert">{limitsError}</p>}
      {limits && (
        <>
          <p>
            {limits.binding_term
              ? 'Waiting for ' + humanize(limits.binding_term).toLowerCase() + '.'
              : 'No limit is holding this campaign.'}
            {limits.verdict.retry_at ? ' Next check ' + absoluteShort(limits.verdict.retry_at) + '.' : ''}
          </p>
          <ul>
            {limits.verdict.terms.map((term) => (
              <li key={term.term} className="py-2">
                <div className="cp-row">
                  <strong>
                    {humanize(term.term)}
                    {term.binding ? ' · waiting' : ''}
                  </strong>
                  <span>
                    {term.remaining != null &&
                      term.limit != null &&
                      term.remaining.toLocaleString() + ' of ' + term.limit.toLocaleString() + ' left'}
                  </span>
                </div>
                <p>{term.detail}</p>
              </li>
            ))}
          </ul>
        </>
      )}
      {(held.length > 0 || missing.length > 0) && (
        <>
          <h4>Leads on hold</h4>
          <dl className="cp-grid">
            {held.map((bucket) => (
              <Row
                key={bucket.reason}
                label={humanize(bucket.reason)}
                value={bucket.count.toLocaleString()}
              />
            ))}
            {missing.map((bucket) => (
              <Row
                key={'missing-' + bucket.reason}
                label={'Missing ' + bucket.reason}
                value={bucket.count.toLocaleString()}
                emphasis
              />
            ))}
          </dl>
        </>
      )}
    </section>
  )
}

function Row({ label, value, emphasis = false }: { label: string; value: string; emphasis?: boolean }) {
  return (
    <div className="flex justify-between gap-4 border-b border-stock-rule py-1">
      <dt className="text-body-quiet">{label}</dt>
      <dd className={emphasis ? 'font-semibold text-body' : 'text-body'}>{value}</dd>
    </div>
  )
}
