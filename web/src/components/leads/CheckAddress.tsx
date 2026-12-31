import { useState, type FormEvent } from 'react'
import { Search, Check, AlertTriangle } from 'lucide-react'
import { api } from '../../lib/session'
import { errorText, pretty } from '../connectors/model'

interface Check {
  result: {
    email: string
    status: string
    sub_status: string | null
    provider_raw_code: string | null
    tier: string
    cost_currency: string | null
    seg_detected: string | null
    free_provider: boolean | null
  }
  send_policy: { policy: string; sends: boolean; reason: string }
  cost_amount: string
  cost_source: string
  cache_hit: boolean
}

const evidence: Record<string, string> = {
  mx: 'The domain publishes a mail exchanger. DNS cannot confirm this mailbox.',
  address_fallback:
    'The domain has an address record and no MX record. A mail server can try that address.',
  no_mail_route: 'The domain rejects mail or has no mail route.',
  dns_unavailable: 'The DNS check could not establish a mail route. Try again later.',
}

export default function CheckAddress({ onComplete }: { onComplete: () => void }) {
  const [check, setCheck] = useState<Check>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const email = String(new FormData(event.currentTarget).get('email') ?? '').trim()
    setCheck(undefined)
    setError('')
    setBusy(true)
    try {
      setCheck(await api<Check>('verification/check', { method: 'POST', body: JSON.stringify({ email }) }))
      onComplete()
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="grid gap-3 rounded-xl bg-paper p-4 text-sm">
      <form className="flex flex-wrap items-end gap-3" onSubmit={(event) => void submit(event)}>
        <label className="grid min-w-0 flex-1 basis-56 gap-2 font-medium">
          Check one email address
          <input
            name="email"
            type="email"
            className="min-w-0 rounded-lg bg-stock px-3 py-2 font-normal"
            required
            maxLength={254}
            placeholder="name@example.com"
            disabled={busy}
          />
        </label>
        <button className="action" disabled={busy}>
          <Search size={15} />
          {busy ? 'Checking…' : 'Check address'}
        </button>
      </form>
      {error && (
        <p role="alert" className="text-revision">
          {error}
        </p>
      )}
      {check ? (
        <div role="status" className="grid gap-1">
          <div className="flex items-center gap-2 font-medium">
            {check.result.status === 'valid' ? <Check size={15} /> : <AlertTriangle size={15} />}
            {pretty(check.result.status)}
            {check.result.sub_status && ' · ' + pretty(check.result.sub_status)} ·{' '}
            {pretty(check.send_policy.policy)}
          </div>
          <p className="break-words">{check.result.email}</p>
          <p className="text-muted">
            {evidence[check.result.provider_raw_code ?? ''] || check.send_policy.reason}
          </p>
          {check.result.free_provider && <p>Consumer email service</p>}
          {check.result.seg_detected && <p>Mail gateway · {check.result.seg_detected}</p>}
          {check.result.tier && (
            <small className="text-muted">
              {pretty(check.result.tier)} check
              {check.cache_hit
                ? ' · Cached'
                : check.cost_source === 'none'
                  ? ' · No charge recorded'
                  : ' · ' + check.cost_amount + ' ' + (check.result.cost_currency ?? '')}
            </small>
          )}
        </div>
      ) : (
        <p className="text-muted">
          Outhey checks the address format, role names, disposable domains and DNS. The check sends no
          email.
        </p>
      )}
    </section>
  )
}
