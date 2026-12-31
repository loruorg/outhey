import type { ReactNode } from 'react'
import { Cpu, ShieldCheck, ShieldAlert } from 'lucide-react'
import type { ModelStatus } from './types'

export default function ModelBanner({ status }: { status: ModelStatus }): ReactNode {
  const Icon = status.configured ? (status.is_local ? ShieldCheck : ShieldAlert) : Cpu

  return (
    <div className="border-b border-stock-rule bg-stock-sunk px-6 py-3">
      <div className="flex flex-wrap items-baseline gap-x-6 gap-y-1">
        <span
          className={`record inline-flex items-center gap-1.5 font-semibold tracking-[0.06em] uppercase ${
            status.configured ? 'text-verified' : 'text-body-quiet'
          }`}
        >
          <Icon aria-hidden="true" className="size-3.5 shrink-0" strokeWidth={2} />
          {status.configured ? 'Model configured' : 'No model configured'}
        </span>

        {status.configured && (
          <>
            {status.model_id !== null && (
              <span className="record text-body">
                <span className="text-body-quiet">model </span>
                {status.model_id}
              </span>
            )}
            {status.provider !== null && (
              <span className="record text-body">
                <span className="text-body-quiet">via </span>
                {status.provider}
              </span>
            )}
            {status.base_url !== null && (
              <span className="record min-w-0 truncate text-body">
                <span className="text-body-quiet">at </span>
                {status.base_url}
              </span>
            )}
            <span className="record text-body-quiet">
              configured on the {status.source === 'workspace_provider' ? 'workspace' : 'instance'}
            </span>
          </>
        )}
      </div>

      <p className="measure record mt-1 text-body-quiet">{status.detail}</p>
      {status.limit_resets_at && (
        <p role="status">
          The server reached its monthly model request limit. Try again on{' '}
          {new Date(status.limit_resets_at).toLocaleString()}.
        </p>
      )}
      {status.configured ? (
        <p className="measure record mt-1 text-body-quiet">
          Each request includes the prompt and the lead fields used in it.{' '}
          {!status.can_price_spend && 'Add a rate card to track prompt costs.'}
        </p>
      ) : (
        <p className="measure record mt-1 text-body-quiet">
          You can still edit prompts and briefs.{' '}
          <a className="text-accent underline" href="/app/automations?tab=assistant">
            Set up OpenRouter
          </a>
        </p>
      )}
    </div>
  )
}
