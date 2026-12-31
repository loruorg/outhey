import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { count, idempotencyKey, messageOf, post } from './api'
import type { LeadList } from './types'
import { compareDecimal, decimalTimes, money } from './quality'
import type { JobSubmission, PricingResponse, ProviderPrice } from './quality'
import { Announce } from './QualityUi'

/**
 * What a verification run will cost, **before** it is spent.
 *
 * This product ships no verification provider. The operator brings a key, the
 * vendor bills the operator, and this instance takes no margin — which means it
 * genuinely does not know what a call costs until the operator says so. That
 * constraint decides the whole component:
 *
 * - With a rate card, the estimate is arithmetic over the operator's own
 *   number, and it says so on the face of it.
 * - Without one, **no number is shown at all**. Not a range, not a typical
 *   price, not a vendor's list price scraped from somewhere. The screen asks
 *   for the price instead, because a guessed cost that turns out low is how
 *   somebody spends four figures on a Tuesday.
 *
 * The floor is zero and that is not hedging: the local tier (syntax, MX, role,
 * disposable) and the answer cache are free, so a run over already-verified
 * leads costs nothing at all.
 */

interface Props {
  lists: LeadList[]
  pricing: PricingResponse | null
  /** Told once a run exists, so the run list can refresh. */
  onSubmitted: (jobId: string) => void
}

type ScopeMode = 'list' | 'emails'

/** Addresses, one per line or comma-separated, de-duplicated, order kept. */
function parseAddresses(text: string): string[] {
  const seen = new Set<string>()
  const out: string[] = []
  for (const piece of text.split(/[\s,;]+/)) {
    const address = piece.trim()
    if (address === '') continue
    const key = address.toLowerCase()
    if (seen.has(key)) continue
    seen.add(key)
    out.push(address)
  }
  return out
}

export default function RunPlanner({ lists, pricing, onSubmitted }: Props) {
  const [mode, setMode] = useState<ScopeMode>('list')
  const [listId, setListId] = useState('')
  const [addressText, setAddressText] = useState('')
  const [capAmount, setCapAmount] = useState('')
  const [capCurrency, setCapCurrency] = useState('')
  const [onCap, setOnCap] = useState('pause')

  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [submission, setSubmission] = useState<JobSubmission | null>(null)

  const submitKeyRef = useRef<string | null>(null)

  const addresses = useMemo(() => parseAddresses(addressText), [addressText])
  const list = useMemo(() => lists.find((entry) => entry.id === listId), [listId, lists])

  // An Idempotency-Key claims one request body. Change the scope or the cap and
  // the next attempt is a different request, so the key must not be reused —
  // the API answers 409 for a key used on another body.
  useEffect(() => {
    submitKeyRef.current = null
  }, [mode, listId, addressText, capAmount, capCurrency, onCap])

  /** Providers that could actually take a paid call, in waterfall order. */
  const usable = useMemo<ProviderPrice[]>(
    () =>
      (pricing?.providers ?? [])
        .filter((provider) => provider.enabled && provider.adapter_available && provider.has_key)
        .sort((a, b) => a.priority - b.priority),
    [pricing],
  )

  /** Of those, the ones the operator has told us the price of. */
  const priced = useMemo(() => usable.filter((provider) => provider.unit_price !== null), [usable])

  const scopeSize = mode === 'list' ? (list?.lead_count ?? null) : addresses.length
  const scopeIsEstimate = mode === 'list' && (list?.count_is_estimate ?? false)

  /** The dearest rate the operator has recorded — the honest ceiling. */
  const dearest = useMemo(() => {
    let worst: ProviderPrice | null = null
    for (const provider of priced) {
      const price = provider.unit_price
      if (price === null) continue
      if (worst === null || compareDecimal(price, worst.unit_price ?? '0') > 0) worst = provider
    }
    return worst
  }, [priced])

  const ceiling =
    dearest !== null && dearest.unit_price !== null && scopeSize !== null && scopeSize > 0
      ? decimalTimes(dearest.unit_price, scopeSize)
      : null

  const submit = useCallback(async () => {
    setBusy(true)
    setError('')
    setSubmission(null)
    if (submitKeyRef.current === null) submitKeyRef.current = idempotencyKey()
    try {
      const body: Record<string, unknown> =
        mode === 'list' ? { lead_list_id: listId } : { emails: addresses }
      if (capAmount.trim() !== '') {
        body.budget_cap_amount = capAmount.trim()
        body.budget_cap_currency = capCurrency.trim().toLowerCase()
        body.on_budget_cap = onCap
      }
      const result = await post<JobSubmission>('/verification/jobs', body, submitKeyRef.current)
      setSubmission(result)
      onSubmitted(result.job.id)
    } catch (cause) {
      setError(messageOf(cause, 'The run was not submitted. Nothing was queued and nothing was spent.'))
    } finally {
      setBusy(false)
    }
  }, [addresses, capAmount, capCurrency, listId, mode, onCap, onSubmitted])

  const ready = (mode === 'list' && listId !== '') || (mode === 'emails' && addresses.length > 0)
  const capIncomplete = capAmount.trim() !== '' && capCurrency.trim().length !== 3

  return (
    <div>
      <Announce
        message={
          submission === null
            ? ''
            : `Run submitted. ${submission.units} leads pinned, ${submission.enqueued} enqueued.`
        }
      />

      <div className="grid max-w-4xl gap-6 md:grid-cols-2">
        {/* Scope. */}
        <div>
          <span className="record text-body-quiet">Verify</span>
          <ul className="mt-2">
            <li className="py-1">
              <label className="record flex items-baseline gap-2 text-body">
                <input
                  type="radio"
                  name="verify-scope"
                  checked={mode === 'list'}
                  onChange={() => setMode('list')}
                  className="accent-[var(--color-conformance)]"
                />
                every live lead on a list
              </label>
            </li>
            <li className="py-1">
              <label className="record flex items-baseline gap-2 text-body">
                <input
                  type="radio"
                  name="verify-scope"
                  checked={mode === 'emails'}
                  onChange={() => setMode('emails')}
                  className="accent-[var(--color-conformance)]"
                />
                these addresses
              </label>
            </li>
          </ul>

          {mode === 'list' ? (
            <label className="record mt-3 grid gap-1 text-body-quiet">
              List
              <select
                value={listId}
                onChange={(event) => setListId(event.target.value)}
                className="record max-w-sm border border-stock-rule bg-stock px-2 py-1 text-body"
              >
                <option value="">Choose a list</option>
                {lists.map((entry) => (
                  <option key={entry.id} value={entry.id}>
                    {entry.name} ({entry.count_is_estimate ? '≈' : ''}
                    {count(entry.lead_count)})
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <label className="record mt-3 grid gap-1 text-body-quiet">
              One address per line
              <textarea
                value={addressText}
                onChange={(event) => setAddressText(event.target.value)}
                rows={5}
                className="record max-w-sm border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
                placeholder={'name@example.com\nother@example.com'}
              />
              <span>
                An address with no lead in this workspace is reported back by name and{' '}
                <strong className="font-semibold">is not turned into a lead</strong> — importing a contact
                is a separate, explicit act.
              </span>
            </label>
          )}
        </div>

        {/* The ceiling. */}
        <div>
          <span className="record text-body-quiet">What this will cost</span>

          {scopeSize === null || scopeSize === 0 ? (
            <p className="record mt-2 text-body-quiet">
              Choose a scope and the cost of running it appears here, before anything is queued.
            </p>
          ) : priced.length === 0 ? (
            <div className="mt-2">
              <p className="measure record text-body">
                No cost can be shown: you have not recorded what your provider charges you.
              </p>
              <p className="measure record mt-2 text-body-quiet">
                This instance is not your vendor and takes no margin, so it does not know your prices and
                will not invent one. Record a per-call price in section 3 and the figure appears here. The
                run itself is not blocked — you would simply be spending an amount this screen cannot state.
              </p>
            </div>
          ) : (
            <div className="mt-2">
              <p className="text-body">
                Between <span className="record tabular-nums">0</span> and{' '}
                <span className="record font-semibold tabular-nums text-body">
                  {ceiling === null ? '—' : money(ceiling, dearest?.currency ?? null)}
                </span>
              </p>
              <p className="measure record mt-2 text-body-quiet">
                {scopeIsEstimate ? '≈' : ''}
                {count(scopeSize)} lead{scopeSize === 1 ? '' : 's'} in scope
                {scopeIsEstimate && ' (the list count is a planner estimate, not a count)'} ×{' '}
                {dearest?.unit_price ?? '—'} per call, the dearest rate you have recorded (
                {dearest?.display_name ?? '—'}). The floor is zero because the local tier and the answer
                cache are free: a run over leads that are already verified spends nothing.
              </p>
              <p className="measure record mt-2 text-body-quiet">
                That ceiling counts one paid call per lead. A waterfall that retries a lead against a second
                provider can spend past it — the budget cap below is the only thing that cannot be spent
                past.
              </p>
            </div>
          )}

          {/* The cap. */}
          <div className="mt-5 grid gap-3">
            <div className="flex flex-wrap items-end gap-3">
              <label className="record grid gap-1 text-body-quiet">
                Stop at
                <input
                  inputMode="decimal"
                  value={capAmount}
                  onChange={(event) => setCapAmount(event.target.value.replace(/[^0-9.]/g, ''))}
                  placeholder="25.00"
                  className="record max-w-28 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
                />
              </label>
              <label className="record grid gap-1 text-body-quiet">
                Currency
                <input
                  value={capCurrency}
                  onChange={(event) =>
                    setCapCurrency(event.target.value.replace(/[^A-Za-z]/g, '').slice(0, 3))
                  }
                  placeholder={dearest?.currency ?? 'usd'}
                  aria-label="Budget cap currency, three letters"
                  className="record max-w-20 border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
                />
              </label>
              <label className="record grid gap-1 text-body-quiet">
                On reaching it
                <select
                  value={onCap}
                  onChange={(event) => setOnCap(event.target.value)}
                  className="record border border-stock-rule bg-stock px-2 py-1 text-body"
                >
                  <option value="pause">pause the run</option>
                  <option value="stop">stop the run</option>
                  <option value="warn">carry on, and say so</option>
                </select>
              </label>
            </div>
            {capIncomplete && (
              <p className="record text-revision">
                An amount without a three-letter currency is not a budget. The run will be refused.
              </p>
            )}
          </div>
        </div>
      </div>

      <div className="mt-6 flex flex-wrap items-center gap-4">
        <button
          type="button"
          onClick={() => void submit()}
          disabled={busy || !ready || capIncomplete}
          className="record bg-conformance px-5 py-2 text-ink-deep transition-opacity duration-150 hover:opacity-90 disabled:opacity-40"
        >
          {busy ? 'Submitting…' : 'Submit this run'}
        </button>
        <span className="record text-body-quiet">
          Submitting queues the run. Your vendor bills you directly; this instance takes no margin.
        </span>
      </div>

      {error !== '' && <p className="record mt-4 text-revision">{error}</p>}

      {submission !== null && (
        <div className="tp-q-settle mt-5 border-t border-stock-rule pt-4">
          <p className="text-body">
            Run submitted. {count(submission.units)} lead
            {submission.units === 1 ? '' : 's'} pinned into it.
          </p>

          {/* No number shrinks without a reason. */}
          {submission.enqueued < submission.units && (
            <p className="measure record mt-2 text-body">
              {count(submission.enqueued)} of them were enqueued. The other{' '}
              {count(submission.units - submission.enqueued)} were not: a pinned lead with no address has
              nothing to check, and a lead already queued for verification is not queued twice. They stay in
              the run and are reported in its outcome counts.
            </p>
          )}

          {submission.unmatched_emails.length > 0 && (
            <div className="mt-3">
              <p className="record text-revision">
                {count(submission.unmatched_emails.length)} address
                {submission.unmatched_emails.length === 1 ? '' : 'es'} matched no lead here, so nothing was
                verified for them and nothing was charged:
              </p>
              <ul className="record mt-1 max-h-40 overflow-y-auto text-body-quiet">
                {submission.unmatched_emails.map((address) => (
                  <li key={address}>{address}</li>
                ))}
              </ul>
              <p className="measure record mt-1 text-body-quiet">
                They were not turned into leads. Import them from the Imports screen if that is what you
                meant.
              </p>
            </div>
          )}

          {!submission.provider_configured && (
            <p className="measure record mt-3 text-body">
              Outhey will check address format, role names, disposable domains and DNS. A mail route does
              not confirm that a mailbox exists.
            </p>
          )}
        </div>
      )}
    </div>
  )
}
