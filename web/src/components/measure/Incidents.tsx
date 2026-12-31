import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { getData, isAbort, messageFor } from './api'
import { count, humanise, stamp } from './format'
import { num } from './types'
import type { Incident } from './types'
import { Empty, Failed, Loading, VerdictMark, severityVerdict } from './ui'

/**
 * The alert feed: what fired, what it did, and the evidence it did it on.
 *
 * An incident here is a **permanent record**, not a notification. It carries
 * the rule as it read at fire time, the value and window that crossed it, the
 * frozen evidence snapshot and the automated action with its timestamp. An
 * agency can hand a client one of these as the complete account of what
 * happened to their campaign, without either party having to take the other's
 * word for the reconstruction.
 *
 * The evidence snapshot is rendered as raw JSON on purpose. It is whatever the
 * rule froze at the moment it fired; summarising it in the client would mean
 * choosing which parts of the evidence the reader is allowed to see.
 */

export default function Incidents(): ReactNode {
  const [openOnly, setOpenOnly] = useState(true)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [detail, setDetail] = useState('')
  const [rows, setRows] = useState<Incident[]>([])
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set())

  const load = useCallback(
    (which: boolean, signal?: AbortSignal) => {
      setState('loading')
      getData<Incident[]>(`/analytics/incidents?open=${which}&limit=200`, signal)
        .then((result) => {
          setRows(result)
          setState('ready')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setDetail(messageFor(cause))
          setState('error')
        })
    },
    [],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(openOnly, controller.signal)
    return () => controller.abort()
  }, [openOnly, load])

  const toggle = (id: string): void => {
    setExpanded((prev) => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  return (
    <div>
      <div className="flex flex-wrap items-baseline gap-x-6 gap-y-2">
        {[
          { id: true, label: 'Live' },
          { id: false, label: 'All' },
        ].map((choice) => (
          <button
            key={String(choice.id)}
            type="button"
            onClick={() => setOpenOnly(choice.id)}
            aria-current={openOnly === choice.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              openOnly === choice.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {choice.label}
          </button>
        ))}
        {state === 'ready' && (
          <span className="record ml-auto text-body-quiet">
            {rows.length} {rows.length === 1 ? 'incident' : 'incidents'}
          </span>
        )}
      </div>

      <div className="mt-4">
        {state === 'loading' && <Loading what="the incident feed" />}
        {state === 'error' && (
          <Failed what="The incident feed" detail={detail} onRetry={() => load(openOnly)} />
        )}
        {state === 'ready' && rows.length === 0 && (
          <Empty title={openOnly ? 'Nothing is firing' : 'No incident has ever fired here'}>
            <p>
              A protection rule fires when a signal it watches crosses its threshold on a large
              enough sample. When one does, the row that appears here holds the rule as it read at
              that moment, the value and window that crossed it, the evidence frozen at fire time
              and whatever the system did automatically.
            </p>
            <p>
              Rules do not fire on small samples. Below a rule's minimum sample it reports nothing
              rather than reacting to noise.
            </p>
          </Empty>
        )}
        {state === 'ready' &&
          rows.map((incident) => {
            const triggered = num(incident.triggered_value)
            const threshold = num(incident.threshold_value)
            const isOpen = expanded.has(incident.id)
            return (
              <article
                key={incident.id}
                className="border-b border-stock-rule py-4 last:border-b-0"
              >
                <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
                  <h3 className="text-sm font-semibold text-body">
                    <span className="record">{incident.code}</span> on {incident.scope_kind}
                  </h3>
                  <VerdictMark verdict={severityVerdict(incident.severity)} />
                </div>
                <dl className="record mt-2 grid gap-x-8 gap-y-1 sm:grid-cols-2">
                  <Pair label="Opened">{stamp(incident.opened_at)}</Pair>
                  <Pair label="State">{humanise(incident.state)}</Pair>
                  <Pair label="Value that fired it">
                    {triggered === null ? '—' : <span className="tabular-nums">{triggered}</span>}
                  </Pair>
                  <Pair label="Threshold crossed">
                    {threshold === null ? '—' : <span className="tabular-nums">{threshold}</span>}
                  </Pair>
                  <Pair label="Sample">
                    {incident.sample_size === null ? '—' : count(incident.sample_size)}
                  </Pair>
                  <Pair label="Scope">
                    <span className="break-all">{incident.scope_id}</span>
                  </Pair>
                  <Pair label="Action taken">
                    {humanise(incident.action_taken)}
                    {incident.action_at ? ` at ${stamp(incident.action_at)}` : ''}
                  </Pair>
                  <Pair label="Resolved">
                    {incident.resolved_at
                      ? `${stamp(incident.resolved_at)}${
                          incident.resolution ? ` — ${humanise(incident.resolution)}` : ''
                        }`
                      : 'Not yet'}
                  </Pair>
                </dl>
                <button
                  type="button"
                  aria-expanded={isOpen}
                  onClick={() => toggle(incident.id)}
                  className="record mt-2 text-body-quiet transition-colors duration-150 hover:text-body"
                >
                  {isOpen ? 'Hide' : 'Show'} the frozen evidence
                </button>
                {isOpen && (
                  <pre className="record mt-2 max-h-80 overflow-auto border-l-2 border-stock-rule bg-stock-sunk px-4 py-2 text-body">
                    {JSON.stringify(incident.evidence, null, 2)}
                  </pre>
                )}
              </article>
            )
          })}
      </div>
    </div>
  )
}

function Pair({ label, children }: { label: string; children: ReactNode }): ReactNode {
  return (
    <div className="min-w-0">
      <dt className="inline text-body-quiet">{label}: </dt>
      <dd className="inline text-body">{children}</dd>
    </div>
  )
}
