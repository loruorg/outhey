import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { apiGet, errorText, isAbort } from './api'
import type { CapacityPlan } from './api'
import { Heading, count } from './ui'

/**
 * The capacity planner.
 *
 * The operator states a target daily volume; the mailbox and domain counts
 * follow. The walkthrough of the parity target shows an operator doing this
 * arithmetic by hand across three screens — "five mailboxes per domain, thirty
 * a day each" — and then discovering weeks later that the number they arrived
 * at was never enforced anywhere. Here the same ceiling the plan is computed
 * from is the ceiling the ramp enforces at send time, so the plan and the
 * enforcement cannot drift apart.
 *
 * Every number on this panel is arithmetic over inputs the operator can see.
 * The two defaults are **conventions, not measurements**, and the panel says so
 * in the API's own words rather than paraphrasing them into a claim.
 */

interface Props {
  /** Recomputes on keystroke. No submit button — there is nothing to submit. */
  autoFocus?: boolean
}

export default function CapacityPlanner({ autoFocus = false }: Props) {
  const [target, setTarget] = useState('750')
  const [ceiling, setCeiling] = useState('30')
  const [perDomain, setPerDomain] = useState('3')
  const [plan, setPlan] = useState<CapacityPlan | null>(null)
  const [state, setState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [error, setError] = useState('')
  const inflight = useRef<AbortController | null>(null)

  const query = useMemo(() => {
    const params = new URLSearchParams()
    const numeric = (raw: string) => {
      const value = Number.parseInt(raw, 10)
      return Number.isFinite(value) && value >= 0 ? value : null
    }
    const t = numeric(target)
    const c = numeric(ceiling)
    const d = numeric(perDomain)
    if (t !== null) params.set('target_daily_sends', String(t))
    if (c !== null) params.set('per_mailbox_ceiling', String(c))
    if (d !== null) params.set('mailboxes_per_domain', String(d))
    return params.toString()
  }, [target, ceiling, perDomain])

  useEffect(() => {
    // Recompute on keystroke, but never let a slow response overwrite a newer
    // one: an operator typing "7", "75", "750" must not land on the plan for 7.
    inflight.current?.abort()
    const controller = new AbortController()
    inflight.current = controller
    const timer = window.setTimeout(() => {
      setState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
      apiGet<CapacityPlan>(`/mailboxes/capacity?${query}`, controller.signal)
        .then((next) => {
          setPlan(next)
          setState('ready')
          setError('')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setError(errorText(cause, 'The plan could not be computed.'))
          setState('error')
        })
    }, 200)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [query])

  const field = useCallback(
    (
      id: string,
      label: string,
      value: string,
      onChange: (next: string) => void,
      focus = false,
    ) => (
      <label htmlFor={id} className="block">
        <span className="record block text-body-quiet">{label}</span>
        <input
          id={id}
          type="number"
          min={0}
          inputMode="numeric"
          value={value}
          autoFocus={focus}
          onChange={(event) => onChange(event.target.value)}
          className="record mt-1 w-32 border border-stock-rule bg-stock px-2 py-1 text-body"
        />
      </label>
    ),
    [],
  )

  return (
    <section className="border-b border-stock-rule px-6 py-6">
      <Heading>Capacity</Heading>
      <p className="measure record mt-2 text-body-quiet">
        State the volume you want to reach. The estate it requires follows, and the same
        per-mailbox ceiling is enforced at send time — the plan is not advice you then have to
        remember.
      </p>

      <div className="mt-5 flex flex-wrap items-start gap-x-8 gap-y-4">
        {field('cap-target', 'Target sends per day', target, setTarget, autoFocus)}
        {field('cap-ceiling', 'Per-mailbox daily ceiling', ceiling, setCeiling)}
        {field('cap-density', 'Mailboxes per domain', perDomain, setPerDomain)}
      </div>

      {state === 'error' && (
        <p className="measure record mt-5 text-revision">{error}</p>
      )}

      {plan && (
        <div className="mt-6">
          <p className="measure text-body">
            <span className="record text-body-quiet">This plan needs </span>
            <strong className="record text-body">
              {count(plan.mailboxes_required)} mailboxes
            </strong>
            <span className="record text-body-quiet"> across </span>
            <strong className="record text-body">{count(plan.domains_required)} domains</strong>
            <span className="record text-body-quiet">
              {' '}
              to send {count(plan.target_daily_sends)}/day at a ceiling of{' '}
              {count(plan.assumptions.per_mailbox_ceiling)}.
            </span>
          </p>

          <dl className="record mt-5 grid max-w-2xl grid-cols-[1fr_auto] gap-x-8 border-t border-stock-rule">
            <dt className="border-b border-stock-rule py-1.5 text-body-quiet">
              What the estate you have can send today
            </dt>
            <dd className="border-b border-stock-rule py-1.5 text-right text-body">
              {count(plan.current_daily_capacity)}/day
            </dd>

            <dt className="border-b border-stock-rule py-1.5 text-body-quiet">Mailboxes to add</dt>
            <dd
              className={`border-b border-stock-rule py-1.5 text-right ${
                plan.mailboxes_to_add > 0 ? 'text-conformance' : 'text-verified'
              }`}
            >
              {count(plan.mailboxes_to_add)}
            </dd>

            <dt className="border-b border-stock-rule py-1.5 text-body-quiet">Domains to add</dt>
            <dd
              className={`border-b border-stock-rule py-1.5 text-right ${
                plan.domains_to_add > 0 ? 'text-conformance' : 'text-verified'
              }`}
            >
              {count(plan.domains_to_add)}
            </dd>
          </dl>

          {plan.warnings.length > 0 && (
            <ul className="mt-5 space-y-3">
              {plan.warnings.map((warning) => (
                <li key={warning.code} className="revised measure ml-5">
                  <p className="record text-body">{warning.detail}</p>
                  <p className="record text-body-quiet">{warning.code}</p>
                </li>
              ))}
            </ul>
          )}

          <p className="measure record mt-5 text-body-quiet">{plan.assumptions.note}</p>
        </div>
      )}
    </section>
  )
}
