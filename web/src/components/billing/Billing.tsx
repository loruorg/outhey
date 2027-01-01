import { useCallback, useEffect, useState } from 'react'
import { Check, CreditCard, ExternalLink } from 'lucide-react'
import { RequestError, requireSession } from '../../lib/session'
import { play } from '../../lib/sound'
import { contents, count, dollars, plans, type Plan } from '../../data/pricing'
import Count from '../Count'
import {
  buyMonths,
  changePlan,
  checkout,
  go,
  openPortal,
  readPayments,
  readSubscription,
  readUsage,
  refresh,
  type Meter,
  type Payment,
  type Subscription,
  type Usage,
} from './api'
import {
  day,
  forgetPlan,
  months,
  offer,
  outlook,
  planName,
  rememberedPlan,
  runs,
  type Method,
} from './model'

function Use({ label, meter, note }: { label: string; meter: Meter; note?: string }) {
  const share = meter.limit ? Math.min(1, meter.used / meter.limit) : 0
  return (
    <div className={'bill-use' + (share >= 1 ? ' full' : share >= 0.8 ? ' near' : '')}>
      <span>{label}</span>
      <strong>
        <Count value={meter.used} />
        {meter.limit !== null && <small> of {count(meter.limit)}</small>}
      </strong>
      {meter.limit !== null && <i style={{ '--share': share } as React.CSSProperties} />}
      {note && <small>{note}</small>}
    </div>
  )
}

function PlanCard({
  plan,
  state,
  method,
  time,
  chosen,
  busy,
  act,
}: {
  plan: Plan
  state: Subscription
  method: Method
  time: number
  chosen: boolean
  busy: string
  act: (plan: Plan, action: NonNullable<ReturnType<typeof offer>['action']>) => void
}) {
  const { label, note, action } = offer(plan, state, method)
  const current = runs(state) && state.plan_key === plan.key
  const upgrade = action === 'months' && runs(state) && !current
  return (
    <li className={current ? 'current' : chosen ? 'chosen' : undefined}>
      <div>
        <h3>{plan.name}</h3>
        <p>
          <b>{dollars(plan.monthlyCents)}</b> a month
        </p>
        <ul>
          {contents(plan).map((line) => (
            <li key={line}>
              <Check size={14} aria-hidden="true" />
              {line}
            </li>
          ))}
        </ul>
      </div>
      {action ? (
        <button
          type="button"
          className={chosen || (action === 'months' && current) ? 'action' : 'secondary'}
          disabled={busy !== ''}
          onClick={() => act(plan, action)}
        >
          {busy === plan.key ? 'Opening…' : label}
          {action === 'months' && !upgrade && busy !== plan.key && (
            <span>· {dollars(plan.monthlyCents * time)}</span>
          )}
        </button>
      ) : (
        <span className="bill-state">{label}</span>
      )}
      {note && <small>{note}</small>}
    </li>
  )
}

function Payments({ rows }: { rows: Payment[] }) {
  return (
    <section>
      <h2 className="heading">Payments</h2>
      <table>
        <thead>
          <tr>
            <th scope="col">Date</th>
            <th scope="col">Amount</th>
            <th scope="col">Method</th>
            <th scope="col">Status</th>
            <th scope="col">
              <span className="sr-only">Invoice</span>
            </th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id}>
              <td>{day(row.issued_at)}</td>
              <td>{amount(row.total_cents)}</td>
              <td>{row.method === 'card' ? 'Card' : 'Crypto'}</td>
              <td>{row.status[0]?.toUpperCase() + row.status.slice(1)}</td>
              <td>
                {row.url && (
                  <a href={row.url} target="_blank" rel="noreferrer">
                    {row.method === 'card' ? 'Invoice' : 'Receipt'} <ExternalLink size={13} />
                  </a>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  )
}

const amount = (cents: number) =>
  (cents / 100).toLocaleString('en-US', { style: 'currency', currency: 'USD' })
const pause = (ms: number) => new Promise((done) => setTimeout(done, ms))

export default function Billing() {
  const [state, setState] = useState<Subscription>()
  const [usage, setUsage] = useState<Usage>()
  const [payments, setPayments] = useState<Payment[]>([])
  const [method, setMethod] = useState<Method>('card')
  const [time, setTime] = useState<number>(1)
  const [chosen, setChosen] = useState<string | null>(null)
  const [busy, setBusy] = useState('')
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')

  const load = useCallback(async (signal?: AbortSignal) => {
    const next = await readSubscription(signal)
    setState(next)
    if (next.provider === 'prepaid' && runs(next)) setMethod('crypto')
    const [used, paid] = await Promise.all([
      readUsage(signal),
      next.billing_enabled ? readPayments(signal) : Promise.resolve([]),
    ])
    setUsage(used)
    setPayments(paid)
    return { ...next, paid: paid.map((row) => row.id) }
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    const query = new URLSearchParams(location.search)
    const back = query.get('paid')
    setChosen(query.get('plan') ?? rememberedPlan())
    if (location.search) history.replaceState(null, '', location.pathname)

    async function open() {
      if (!(await requireSession()) || signal.aborted) return
      const before = await load(signal)
      if (!back) return
      // The browser can be here before the payment service has told anyone. Ask it, and give a
      // crypto payment that the network has not confirmed a few more seconds.
      setNotice('Checking your payment…')
      for (let attempt = 0; attempt < 6 && !signal.aborted; attempt++) {
        const now = await refresh()
        if (signal.aborted) return
        const changed =
          now.plan_key !== before.plan_key ||
          now.status !== before.status ||
          now.next_plan_key !== before.next_plan_key ||
          now.current_period_end !== before.current_period_end ||
          now.cancel_at_period_end !== before.cancel_at_period_end
        // A card is charged before the browser comes back. A crypto order comes back with its number.
        const arrived = back === 'card' ? !now.read_only : before.paid.includes(back)
        if (changed || arrived) {
          await load(signal)
          const stays = runs(now) && (now.provider === 'prepaid' || !now.cancel_at_period_end)
          setNotice(stays ? planName(now.plan_key) + ' is active.' : '')
          if (changed) play('done')
          if (runs(now)) forgetPlan()
          return
        }
        await pause(2500)
      }
      if (!signal.aborted)
        setNotice(
          'No payment arrived yet. With crypto this can take some minutes. Open this page again later.',
        )
    }
    open().catch((reason: unknown) => {
      if (signal.aborted) return
      setNotice('')
      setError(
        reason instanceof RequestError && reason.status === 403
          ? 'The owner and the admins of this workspace manage its plan.'
          : reason instanceof Error
            ? reason.message
            : 'Could not load the plan. Try again.',
      )
    })
    return () => controller.abort()
  }, [load])

  async function run(key: string, open: () => Promise<{ url: string | null }>) {
    setBusy(key)
    setError('')
    setNotice('')
    try {
      if (go(await open())) return
      await load()
      setNotice('Your plan stays as it is.')
    } catch (reason) {
      play('fail')
      setError(reason instanceof Error ? reason.message : 'Could not open the payment page. Try again.')
    }
    setBusy('')
  }

  if (!state)
    return (
      <div className="billing">
        <p role={error ? 'alert' : 'status'}>{error || 'Loading your plan…'}</p>
      </div>
    )

  const card = state.provider === 'stripe' && runs(state)
  return (
    <div className="billing">
      <header>
        <div>
          <h2>{runs(state) || state.status === 'canceled' ? planName(state.plan_key) : 'Choose a plan'}</h2>
          <p>
            {state.covered
              ? 'Another workspace pays for this one. Open that workspace to change the plan.'
              : outlook(state)}
          </p>
        </div>
        {!state.covered && state.provider === 'stripe' && (
          <button
            type="button"
            className={state.banner === 'payment_failed' ? 'action' : 'secondary'}
            disabled={busy !== ''}
            onClick={() => void run('portal', openPortal)}
          >
            <CreditCard size={15} />
            {busy === 'portal' ? 'Opening…' : 'Manage card and invoices'}
          </button>
        )}
      </header>
      {error && <p role="alert">{error}</p>}
      {notice && <p role="status">{notice}</p>}

      {usage && state.status !== 'none' && (
        <section className="bill-usage">
          <Use label="Emails" meter={usage.emails} note={'Starts again on ' + day(usage.period_end)} />
          <Use label="Contacts here" meter={usage.contacts} />
          <Use label="Workspaces" meter={usage.workspaces} />
        </section>
      )}

      {state.billing_enabled && !state.covered && (
        <section>
          <div className="bill-bar">
            {state.takes_crypto && !card && (
              <div className="tabs" role="group" aria-label="Payment method">
                <button type="button" aria-pressed={method === 'card'} onClick={() => setMethod('card')}>
                  Card
                </button>
                <button
                  type="button"
                  aria-pressed={method === 'crypto'}
                  onClick={() => setMethod('crypto')}
                >
                  Crypto
                </button>
              </div>
            )}
            {method === 'crypto' && !card && (
              <label>
                Pay for
                <select value={time} onChange={(event) => setTime(Number(event.currentTarget.value))}>
                  {months.map((n) => (
                    <option key={n} value={n}>
                      {n} {n === 1 ? 'month' : 'months'}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
          <ul className="bill-plans">
            {plans.map((plan) => (
              <PlanCard
                key={plan.key}
                plan={plan}
                state={state}
                method={card ? 'card' : method}
                time={time}
                chosen={!runs(state) && (chosen ?? 'growth') === plan.key}
                busy={busy}
                act={(wanted, action) =>
                  void run(wanted.key, () =>
                    action === 'months'
                      ? buyMonths(wanted.key, time)
                      : action === 'checkout'
                        ? checkout(wanted.key)
                        : changePlan(wanted.key),
                  )
                }
              />
            ))}
          </ul>
          <p className="bill-more">
            Each plan has every feature. <a href="/docs/billing">How limits and changes work</a>
          </p>
        </section>
      )}
      {payments.length > 0 && <Payments rows={payments} />}
    </div>
  )
}
