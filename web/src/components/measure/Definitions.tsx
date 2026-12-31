import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { getEnvelope, isAbort, messageFor } from './api'
import { count } from './format'
import type { DefinitionsResponse } from './types'
import { Failed, Loading } from './ui'

/**
 * The published metric registry.
 *
 * Every number elsewhere on this surface is computed from exactly one of these
 * rows, and each row carries a hash over its numerator, denominator, window
 * rule, unit and sample floor. Every export embeds that hash, so two reports
 * that disagree can be *shown* to be measuring different things rather than
 * argued about — which is the difference between a reporting tool and a
 * reporting argument.
 *
 * The anchor ids match the `definition_anchor` each metric returns, so
 * "Definition and decomposition" on a tile links straight to the clause.
 */

export default function Definitions(): ReactNode {
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [detail, setDetail] = useState('')
  const [body, setBody] = useState<DefinitionsResponse | null>(null)

  const load = useCallback((signal?: AbortSignal) => {
    setState('loading')
    getEnvelope<DefinitionsResponse>('/reports/definitions', signal)
      .then((result) => {
        setBody(result)
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setDetail(messageFor(cause))
        setState('error')
      })
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  if (state === 'loading') return <Loading what="the metric registry" />
  if (state === 'error') {
    return <Failed what="The metric registry" detail={detail} onRetry={() => load()} />
  }
  if (!body) return null

  return (
    <div>
      <p className="measure text-sm text-body-quiet">{body.preamble}</p>
      <ol className="mt-6">
        {body.data.map((definition, index) => (
          <li
            key={definition.key}
            id={`metric-${definition.key}`}
            className="border-b border-stock-rule py-5 last:border-b-0"
          >
            <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
              <h3 className="font-display text-base font-semibold text-body">
                <span className="record mr-2 text-body-quiet">{index + 1}.</span>
                {definition.title}
              </h3>
              {!definition.headline_allowed && (
                <span className="keyword">Never a headline number</span>
              )}
            </div>
            <dl className="mt-2">
              <Line label="Key">{definition.key}</Line>
              <Line label="Unit">{definition.unit}</Line>
              <Line label="Numerator">{definition.numerator}</Line>
              <Line label="Denominator">{definition.denominator ?? 'none — this is a count'}</Line>
              <Line label="Window rule">{definition.window_rule}</Line>
              <Line label="Sample floor">
                {count(definition.sample_floor)} — below this the value is reported and flagged
                unreadable rather than presented as evidence
              </Line>
              <Line label="Reliability">{definition.reliability}</Line>
              {definition.caveat && <Line label="Caveat">{definition.caveat}</Line>}
              <Line label="Registry version">{definition.registry_version}</Line>
              <Line label="Definition hash">
                <span className="break-all">{definition.definition_hash}</span>
              </Line>
            </dl>
          </li>
        ))}
      </ol>
    </div>
  )
}

function Line({ label, children }: { label: string; children: ReactNode }): ReactNode {
  return (
    <div className="grid grid-cols-[minmax(8rem,12rem)_1fr] gap-x-4 border-b border-stock-rule py-1.5 last:border-b-0">
      <dt className="record text-body-quiet">{label}</dt>
      <dd className="record min-w-0 break-words text-body">{children}</dd>
    </div>
  )
}
