import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { apiGet, apiSend, errorText, isAbort } from './api'
import { DomainDkim } from './DomainDkim'
import type { DnsCheck, DnsRecordList, Domain, DomainList, FailureGroupList } from './api'
import { FINDINGS, HEADLINE_FINDINGS, RECORD_KIND } from './catalog'
import { CopyButton, Empty, Failed, Heading, Loading, asText, relative, severityInk, useCopy } from './ui'

/**
 * Sending domains: the records to publish, live verification, and the failure
 * catalogue **by name**.
 *
 * The naming is the product. A red cross next to "DKIM" tells an operator
 * something is wrong, which they already knew. Telling them the record exists
 * at `selector1._domainkey.acme.com.acme.com` because their registrar's Host
 * field appends the zone — that is one extra DNS query to detect and is
 * undetectable from any registrar's own guide, which is exactly why it is
 * worth naming.
 *
 * Verification runs against the operator's resolvers and reports how many
 * agreed. Disagreement is propagation, not failure, and is said that way.
 */

const PRESETS = [
  { id: 'google_workspace', label: 'Google Workspace' },
  { id: 'microsoft_365', label: 'Microsoft 365' },
  { id: 'own_mta', label: 'My own MTA' },
  { id: 'relay', label: 'A relay' },
  { id: 'other', label: 'Other provider' },
] as const

const CADENCE: Readonly<Record<string, string>> = {
  fast: 're-checking every 30s',
  medium: 're-checking every 2 minutes',
  slow: 're-checking every 15 minutes',
  paused: 'not being re-checked',
}

export default function Domains() {
  const [domains, setDomains] = useState<Domain[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [records, setRecords] = useState<DnsRecordList | null>(null)
  const [recordState, setRecordState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [recordError, setRecordError] = useState('')
  const [check, setCheck] = useState<DnsCheck | null>(null)
  const [checking, setChecking] = useState(false)
  const [checkError, setCheckError] = useState('')
  const [flash, setFlash] = useState(false)
  const [checkSeq, setCheckSeq] = useState(0)
  const [failures, setFailures] = useState<FailureGroupList | null>(null)
  const [newDomain, setNewDomain] = useState('')
  const [preset, setPreset] = useState<string>('other')
  const [adding, setAdding] = useState(false)
  const [addError, setAddError] = useState('')
  const [now, setNow] = useState(() => Date.now())
  const clipboard = useCopy()
  const flashTimer = useRef<number | undefined>(undefined)

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000)
    return () => window.clearInterval(timer)
  }, [])
  useEffect(() => () => window.clearTimeout(flashTimer.current), [])

  const load = useCallback((signal?: AbortSignal) => {
    setState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
    setError('')
    apiGet<DomainList>('/domains?limit=200', signal)
      .then((page) => {
        const next = page.data ?? []
        setDomains(next)
        setSelectedId((prev) => prev ?? next[0]?.id ?? null)
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setError(errorText(cause, 'Domains could not be read.'))
        setState('error')
      })
    apiGet<FailureGroupList>('/domains/failures', signal)
      .then(setFailures)
      .catch(() => {
        // A failing rollup must not take the record table down with it: the
        // rollup is a convenience, the records are the work.
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  const selected = useMemo(() => domains.find((entry) => entry.id === selectedId), [domains, selectedId])

  useEffect(() => {
    setCheck(null)
    setCheckError('')
  }, [selectedId])

  useEffect(() => {
    setRecords(null)
    if (!selectedId) return undefined
    const controller = new AbortController()
    setRecordState('loading')
    setRecordError('')
    apiGet<DnsRecordList>(`/domains/${selectedId}/records`, controller.signal)
      .then((next) => {
        setRecords(next)
        setRecordState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setRecordError(errorText(cause, 'The record set could not be generated.'))
        setRecordState('error')
      })
    return () => controller.abort()
  }, [selectedId, checkSeq])

  const runCheck = async (selectors?: string[]) => {
    if (!selectedId || checking || adding) return
    setChecking(true)
    setCheckError('')
    let saved = false
    try {
      if (selectors) {
        const row = await apiSend<Domain>('PATCH', `/domains/${selectedId}/dkim`, { selectors })
        saved = true
        setDomains((previous) => previous.map((entry) => (entry.id === row.id ? row : entry)))
        setRecords(null)
        setCheck(null)
        if (!selectors.length) return
      }
      const result = await apiSend<DnsCheck>('POST', `/domains/${selectedId}/check`, { deep: false })
      setCheck(result)
      setFlash(true)
      window.clearTimeout(flashTimer.current)
      flashTimer.current = window.setTimeout(() => setFlash(false), 60)
      load()
    } catch (cause) {
      const problem = errorText(
        cause,
        selectors && !saved ? 'Could not save the selectors.' : 'The DNS check did not run.',
      )
      setCheckError(saved ? `Selectors saved. ${problem}` : problem)
    } finally {
      setCheckSeq((seq) => seq + 1)
      setChecking(false)
    }
  }

  const addDomain = async () => {
    setAdding(true)
    setAddError('')
    try {
      const created = await apiSend<Domain>('POST', '/domains', {
        domain: newDomain.trim(),
        provider_preset: preset,
      })
      setNewDomain('')
      setSelectedId(created.id)
      load()
    } catch (cause) {
      setAddError(errorText(cause, 'That domain was not added.'))
    } finally {
      setAdding(false)
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
      {/* The matrix, worst first. An operator opens this page because
          something is wrong; alphabetical order hides it below the fold. */}
      <div className="flex min-h-0 flex-col lg:w-72 lg:shrink-0">
        <div className="px-5 py-2.5">
          <label htmlFor="new-domain" className="record block text-body-quiet">
            Add a sending domain
          </label>
          <input
            id="new-domain"
            type="text"
            value={newDomain}
            placeholder="mail.yourdomain.com"
            onChange={(event) => setNewDomain(event.target.value)}
            className="field mt-1 w-full"
          />
          <label htmlFor="new-domain-preset" className="sr-only">
            Provider preset
          </label>
          <select
            id="new-domain-preset"
            value={preset}
            onChange={(event) => setPreset(event.target.value)}
            className="field mt-2 w-full"
          >
            {PRESETS.map((entry) => (
              <option key={entry.id} value={entry.id}>
                {entry.label}
              </option>
            ))}
          </select>
          <button
            type="button"
            disabled={checking || adding || newDomain.trim().length === 0}
            onClick={() => void addDomain()}
            className="action mt-2 w-full"
          >
            {adding ? 'Adding…' : 'Add'}
          </button>
          {addError ? <p className="record mt-2 text-revision">{addError}</p> : null}
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto">
          {state === 'loading' && <Loading what="domains" />}
          {state === 'error' && (
            <Failed what="Domains did not load." detail={error} onRetry={() => load()} />
          )}
          {state === 'ready' && domains.length === 0 && (
            <Empty headline="No domains yet">
              <p>Add your sending domain. Then enter your mail provider’s DKIM selectors and check DNS.</p>
            </Empty>
          )}
          {state === 'ready' && domains.length > 0 && (
            <ul>
              {domains.map((entry) => (
                <li key={entry.id}>
                  <button
                    type="button"
                    disabled={checking || adding}
                    onClick={() => setSelectedId(entry.id)}
                    aria-current={entry.id === selectedId ? 'true' : undefined}
                    className={`block w-full px-5 py-2 text-left transition-colors duration-150 ${
                      entry.id === selectedId ? 'bg-stock-sunk' : 'hover:bg-stock-sunk'
                    }`}
                  >
                    <span className="record block truncate text-body">{entry.domain}</span>
                    <span className={`record block ${severityInk(entry.status)}`}>
                      {entry.status === 'unchecked' ? 'not checked yet' : entry.status}
                      {' · '}
                      {relative(entry.last_checked_at, now)}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {/* The record table and the verification result. */}
      <div className="min-h-0 min-w-0 flex-1 overflow-y-auto">
        {!selected && state === 'ready' && domains.length > 0 && (
          <p className="record px-5 py-5 text-body-quiet">Choose a domain.</p>
        )}

        {selected && (
          <>
            <section className="px-5 py-4">
              <Heading>{selected.domain}</Heading>
              <p className="record mt-1 text-body-quiet">
                {selected.provider_preset} · DMARC policy {selected.dmarc_ladder_stage} ·{' '}
                {selected.dmarc_ladder_gate_days} of {selected.dmarc_ladder_gate_required} days of reports ·{' '}
                {CADENCE[selected.check_cadence] ?? selected.check_cadence}
              </p>
              {selected.dmarc_ladder_blocked_reason ? (
                <p className="measure record mt-1 text-conformance">
                  {selected.dmarc_ladder_blocked_reason}
                </p>
              ) : null}

              <div className="mt-4 flex flex-wrap items-center gap-x-5 gap-y-2">
                <button
                  type="button"
                  disabled={checking || adding}
                  onClick={() => void runCheck()}
                  className="action"
                >
                  {checking ? 'Checking…' : 'Check now'}
                </button>
                {records ? (
                  <CopyButton
                    value={records.zone_file}
                    copyKey="zone"
                    label="Copy the whole record set as BIND zone lines"
                    state={clipboard}
                    onCopy={clipboard.copy}
                  />
                ) : null}
                {records ? <span className="record text-body-quiet">Copy all as a zone file</span> : null}
              </div>
              {clipboard.failed ? (
                <p className="record mt-2 text-revision">
                  The browser blocked the copy. Select the value and copy it.
                </p>
              ) : null}
              {checkError ? <p className="measure record mt-2 text-revision">{checkError}</p> : null}
            </section>

            {selected.purpose === 'sending' && (
              <DomainDkim
                key={selected.id}
                domain={selected}
                busy={checking || adding}
                status={records?.dkim_status ?? null}
                onSave={runCheck}
              />
            )}

            {check && (
              <section
                key={checkSeq}
                className={`px-5 py-4 transition-colors duration-700 ${
                  flash ? 'bg-conformance/15' : 'bg-transparent'
                }`}
              >
                <Heading>DNS answers</Heading>
                <p className="record mt-1 text-body-quiet">
                  {check.resolvers_used.length > 0
                    ? `${check.resolvers_used.length} resolvers answered: ${check.resolvers_used.join(', ')}.`
                    : 'No resolver answered.'}{' '}
                  {check.pass_count} pass · {check.warn_count} warnings · {check.fail_count} failures ·{' '}
                  {check.info_count} informational.
                </p>

                {check.findings.length === 0 ? (
                  <p className="measure record mt-3 text-body-quiet">The check found nothing.</p>
                ) : (
                  <ul className="mt-4">
                    {check.findings.map((finding, index) => {
                      const meta = FINDINGS[finding.code]
                      return (
                        <li key={`${finding.code}-${index}`} className="py-3">
                          <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                            <span className="text-body">{meta?.title ?? finding.code}</span>
                            <span
                              className={`record ${severityInk(
                                finding.advisory ? 'warn' : (meta?.severity ?? 'warn'),
                              )}`}
                            >
                              {finding.code}
                              {finding.advisory ? ' · advisory' : ''}
                            </span>
                          </div>
                          <p className="measure record break-words text-body">{finding.detail}</p>
                          {meta?.meaning ? (
                            <p className="measure record text-body-quiet">{meta.meaning}</p>
                          ) : null}
                          {meta?.fix ? <p className="measure record text-body-quiet">{meta.fix}</p> : null}
                          {finding.advisory ? (
                            <p className="measure record text-body-quiet">
                              This is an estimate. Please check it.
                            </p>
                          ) : null}
                          {!finding.code.startsWith('dkim.') && (
                            <p className="measure record break-all text-body-quiet">
                              {asText(finding.data)}
                            </p>
                          )}
                        </li>
                      )
                    })}
                  </ul>
                )}
              </section>
            )}

            <section className="px-5 py-4">
              <Heading>Records to publish</Heading>
              {recordState === 'loading' && <p className="record text-body-quiet">Generating…</p>}
              {recordState === 'error' && <p className="measure record text-revision">{recordError}</p>}
              {recordState === 'ready' && records && (
                <>
                  <p className="measure record mt-1 text-body-quiet">
                    Each host is a full name. If your DNS provider adds the domain by itself, enter only the
                    first part.
                  </p>
                  <ul className="mt-4">
                    {records.data.map((record) => (
                      <li key={`${record.dns_type}-${record.host}-${record.record_kind}`} className="py-3">
                        <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                          <span className="text-body">
                            {RECORD_KIND[record.record_kind] ?? record.record_kind}
                          </span>
                          <span className="record text-body-quiet">
                            {record.dns_type}
                            {record.mx_priority !== null && record.mx_priority !== undefined
                              ? ` · preference ${record.mx_priority}`
                              : ''}
                            {record.ttl_seconds ? ` · TTL ${record.ttl_seconds}` : ''}
                            {record.required ? '' : ' · optional'}
                          </span>
                        </div>

                        <div className="mt-1 flex items-baseline gap-2">
                          <span className="record shrink-0 text-body-quiet">host</span>
                          <span className="record min-w-0 flex-1 break-all text-body">{record.host}</span>
                          <CopyButton
                            value={record.host}
                            copyKey={`host-${record.host}-${record.record_kind}`}
                            label={`Copy the host for ${record.record_kind}`}
                            state={clipboard}
                            onCopy={clipboard.copy}
                          />
                        </div>

                        <div className="mt-1 flex items-baseline gap-2">
                          <span className="record shrink-0 text-body-quiet">value</span>
                          <span className="record min-w-0 flex-1 break-all text-body">{record.value}</span>
                          <CopyButton
                            value={record.value}
                            copyKey={`value-${record.host}-${record.record_kind}`}
                            label={`Copy the value for ${record.record_kind}`}
                            state={clipboard}
                            onCopy={clipboard.copy}
                          />
                        </div>

                        {record.split_value.length > 1 && (
                          <div className="mt-1 flex items-baseline gap-2">
                            <span className="record shrink-0 text-body-quiet">split</span>
                            <span className="record min-w-0 flex-1 break-all text-body-quiet">
                              {record.split_value.map((part) => `"${part}"`).join(' ')}
                            </span>
                            <CopyButton
                              value={record.split_value.map((part) => `"${part}"`).join(' ')}
                              copyKey={`split-${record.host}-${record.record_kind}`}
                              label={`Copy the 255-octet split value for ${record.record_kind}`}
                              state={clipboard}
                              onCopy={clipboard.copy}
                            />
                          </div>
                        )}

                        <div className="mt-1 flex items-baseline gap-2">
                          <span className="record shrink-0 text-body-quiet">verify</span>
                          <span className="record min-w-0 flex-1 break-all text-body-quiet">
                            {record.dig_command}
                          </span>
                          <CopyButton
                            value={record.dig_command}
                            copyKey={`dig-${record.host}-${record.record_kind}`}
                            label={`Copy the dig command for ${record.record_kind}`}
                            state={clipboard}
                            onCopy={clipboard.copy}
                          />
                        </div>

                        {record.merge_policy === 'merge' && (
                          <p className="measure record mt-1 text-conformance">
                            Merge this value with the SPF record that you have. Two SPF records at one name
                            make SPF fail.
                          </p>
                        )}
                        {record.split_value.length > 1 && (
                          <p className="measure record text-body-quiet">
                            This value is longer than 255 characters. Use the split form if your DNS
                            provider cuts long values.
                          </p>
                        )}
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </section>
          </>
        )}

        {/* The catalogue. Named failures, and how many domains have each. */}
        <section className="px-5 py-4">
          <Heading>Recent problems</Heading>
          <p className="measure record mt-1 text-body-quiet">
            Problems with the same cause are in one group. They appear after a check.
          </p>

          {failures && failures.data.length > 0 ? (
            <ul className="mt-4">
              {failures.data.map((group) => {
                const meta = FINDINGS[group.code]
                return (
                  <li key={group.code} className="py-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                      <span className="text-body">{meta?.title ?? group.code}</span>
                      <span className="record text-conformance">
                        {group.domain_count} domain{group.domain_count === 1 ? '' : 's'}
                      </span>
                    </div>
                    {meta?.meaning ? (
                      <p className="measure record text-body-quiet">{meta.meaning}</p>
                    ) : null}
                    <p className="record text-body-quiet">{group.code}</p>
                  </li>
                )
              })}
            </ul>
          ) : (
            <p className="measure record mt-3 text-body-quiet">
              No failure has been recorded in the last seven days. Groups appear here as verification finds
              them; this list is never populated with examples.
            </p>
          )}

          <h3 className="mt-8 heading">Common mistakes</h3>
          <p className="measure record mt-1 text-body-quiet">
            A check finds these mistakes. Most DNS providers do not warn about them.
          </p>
          <ul className="mt-3">
            {HEADLINE_FINDINGS.map((code) => {
              const meta = FINDINGS[code]
              if (!meta) return null
              return (
                <li key={code} className="py-2">
                  <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                    <span className="text-body">{meta.title}</span>
                    <span className="record text-body-quiet">{code}</span>
                  </div>
                  <p className="measure record text-body-quiet">{meta.meaning}</p>
                  {meta.fix ? <p className="measure record text-body-quiet">{meta.fix}</p> : null}
                </li>
              )
            })}
          </ul>
        </section>
      </div>
    </div>
  )
}
