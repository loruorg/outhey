import { KeyRound, LoaderCircle, Search } from 'lucide-react'
import { useState } from 'react'
import type { Domain } from './api'
import { readSelectors, suggestions } from './dkim'
import { severityInk } from './ui'

const results: Record<string, string> = {
  pass: 'Public keys verified',
  warn: 'Key needs attention',
  fail: 'Key check failed',
  unknown: 'DNS check incomplete',
}

interface Props {
  domain: Domain
  status: string | null
  busy: boolean
  onSave: (selectors: string[]) => Promise<void>
}

export function DomainDkim({ domain, status, busy, onSave }: Props) {
  const saved = domain.provider_dkim_selectors ?? []
  const [value, setValue] = useState(saved.join(', '))
  const { selectors, error } = readSelectors(value, domain.domain)
  const changed = saved.join(',') !== selectors.join(',')
  const clearing = !selectors.length && saved.length > 0
  const current = changed || busy ? null : status
  const label = busy
    ? 'Checking DNS…'
    : changed
      ? 'Unsaved changes'
      : !saved.length
        ? 'No selectors'
        : (results[status ?? ''] ?? 'Not checked')

  return (
    <form
      className="border-b border-rule px-5 py-4 text-sm"
      onSubmit={(event) => {
        event.preventDefault()
        if (!busy && !error && changed) void onSave(selectors)
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label htmlFor="domain-dkim" className="flex items-center gap-2 text-base font-semibold">
          <KeyRound size={17} aria-hidden="true" className="text-accent" />
          DKIM selectors
        </label>
        <span
          role="status"
          className={`record inline-flex items-center gap-2 ${severityInk(current ?? '')}`}
        >
          {busy ? (
            <LoaderCircle size={14} className="animate-spin" aria-hidden="true" />
          ) : (
            <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />
          )}
          {label}
        </span>
      </div>
      <p id="domain-dkim-help" className="mt-2 max-w-3xl text-muted">
        Find a sent message with <code className="record break-all">d={domain.domain}</code> in its
        DKIM-Signature header. Enter the <code className="record">s=</code> value. Separate multiple
        selectors with commas.
      </p>
      <div className="mt-3 flex flex-col gap-2 sm:flex-row">
        <input
          id="domain-dkim"
          aria-describedby="domain-dkim-help domain-dkim-note"
          aria-invalid={!!error}
          className="min-h-10 min-w-0 flex-1 rounded-[9px] border border-rule bg-stock px-3 font-record text-sm"
          autoCapitalize="off"
          autoComplete="off"
          spellCheck={false}
          placeholder="Enter a selector"
          disabled={busy}
          value={value}
          onChange={(event) => setValue(event.target.value)}
        />
        <button type="submit" className="action" disabled={busy || !!error || !changed}>
          {clearing ? 'Remove selectors' : 'Save and check'}
        </button>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs">
        <span className="text-muted">Common selectors</span>
        {suggestions(domain.provider_preset).map((option) => (
          <button
            key={option.id}
            type="button"
            className="rounded-md bg-paper px-2 py-1 text-accent transition-colors hover:bg-[var(--soft)] disabled:opacity-60"
            disabled={busy}
            onClick={() => setValue(option.selectors)}
          >
            {option.name} <span className="record">{option.selectors}</span>
          </button>
        ))}
        {changed && (
          <button
            type="button"
            disabled={busy}
            className="px-2 py-1 text-muted underline"
            onClick={() => setValue(saved.join(', '))}
          >
            Reset
          </button>
        )}
      </div>
      <div id="domain-dkim-note" aria-live="polite" className="mt-3 text-xs text-muted">
        {error ? (
          <p className="text-revision">{error}</p>
        ) : clearing ? (
          <p className="text-conformance">Removing all selectors clears the last DNS check.</p>
        ) : selectors.length > 0 ? (
          <>
            <ul className="mb-2 space-y-1">
              {selectors.map((name) => (
                <li key={name} className="record flex items-center gap-2 break-all">
                  <Search size={13} aria-hidden="true" />
                  <span>
                    <span className="font-semibold text-body">{name}</span>._domainkey.{domain.domain}
                  </span>
                </li>
              ))}
            </ul>
            DNS confirms that each public key is available. It cannot confirm that your provider signs
            messages.
          </>
        ) : null}
      </div>
    </form>
  )
}
