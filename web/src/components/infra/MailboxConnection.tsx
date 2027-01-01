import { useState } from 'react'
import { Check, CircleAlert, Minus, RefreshCw } from 'lucide-react'
import { api } from '../../lib/session'
import type { Mailbox } from './api'
import './MailboxControls.css'

export interface Probe {
  outcome: 'ok' | 'partial' | 'failed'
  stages: {
    stage: string
    ran: boolean
    ok: boolean
    latency_ms: number | null
    error_code: string | null
  }[]
}

export async function authorize(provider: string, mailboxId?: string) {
  const result = await api<{ authorize_url: string }>(
    mailboxId
      ? '/api/v1/mailboxes/' + encodeURIComponent(mailboxId) + '/reauth'
      : '/api/v1/mailboxes/oauth/start',
    { method: 'POST', body: mailboxId ? undefined : JSON.stringify({ provider }) },
  )
  const url = new URL(result.authorize_url)
  if (
    url.protocol !== 'https:' ||
    !['accounts.google.com', 'login.microsoftonline.com'].includes(url.hostname)
  ) {
    throw new Error('Check the authorization URL in the provider settings.')
  }
  window.location.assign(url)
}

export function ProbeReport({ probe }: { probe: Probe }) {
  return (
    <details className="mail-probe" open={probe.outcome !== 'ok'}>
      <summary>
        {probe.outcome === 'ok'
          ? 'Connection verified'
          : probe.outcome === 'partial'
            ? 'Some checks did not run'
            : 'Connection failed'}
      </summary>
      <ol>
        {probe.stages.map((step) => {
          const Icon = !step.ran ? Minus : step.ok ? Check : CircleAlert
          return (
            <li key={step.stage} data-state={!step.ran ? 'skipped' : step.ok ? 'ok' : 'failed'}>
              <Icon size={15} aria-hidden="true" />
              <span>{step.stage.replaceAll('_', ' ')}</span>
              <span>
                {!step.ran
                  ? 'Skipped'
                  : step.ok
                    ? 'Passed'
                    : (step.error_code?.replaceAll('_', ' ') ?? 'Failed')}
              </span>
              {step.latency_ms !== null && <span>{step.latency_ms} ms</span>}
            </li>
          )
        })}
      </ol>
    </details>
  )
}

export default function MailboxConnection({
  mailbox,
  onChecked,
}: {
  mailbox: Mailbox
  onChecked: () => void
}) {
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState('')
  const [probe, setProbe] = useState<Probe | null>(null)
  const run = async (reconnect: boolean) => {
    setFailure('')
    setBusy(true)
    try {
      if (reconnect) await authorize(mailbox.provider, mailbox.id)
      else {
        setProbe(
          await api<Probe>('/api/v1/mailboxes/' + encodeURIComponent(mailbox.id) + '/test_connection', {
            method: 'POST',
            body: JSON.stringify({ probe_send: false }),
          }),
        )
        onChecked()
      }
    } catch (error) {
      setFailure(error instanceof Error ? error.message : 'Check the mailbox settings, then try again.')
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="mail-controls px-5 py-2.5">
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className="mail-button" onClick={() => void run(false)} disabled={busy}>
          <RefreshCw size={15} className={busy ? 'mail-spin' : ''} aria-hidden="true" />
          Test connection
        </button>
        {mailbox.provider.endsWith('_oauth') && (
          <button type="button" className="mail-button" disabled={busy} onClick={() => void run(true)}>
            Reconnect
          </button>
        )}
        <a href={'/app/warmup?mailbox=' + encodeURIComponent(mailbox.id)}>Warmup settings</a>
      </div>
      {failure && <p role="alert">{failure}</p>}
      {probe && <ProbeReport probe={probe} />}
    </div>
  )
}
