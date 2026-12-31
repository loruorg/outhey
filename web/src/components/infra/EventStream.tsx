import { Fragment, useCallback, useEffect, useMemo, useState } from 'react'
import { apiGet, errorText, isAbort } from './api'
import {
  ACTOR_KINDS,
  evidence,
  stamp,
  type EventTypeList,
  type EventTypeView,
  type EventView,
  type Page,
} from './opsApi'
import { Empty, Failed, Loading, relative } from './ui'
import { Disclosure, TableScroll, Th } from './opsUi'

/**
 * The workspace event stream — what the system did, for reconstructing what
 * happened.
 *
 * Not the audit log. `GET /audit_logs` answers "who changed this configuration";
 * this answers "a reply arrived, a send bounced, an import finished, a domain
 * check failed". They are different logs with different retention, and the API
 * keeps them apart deliberately.
 *
 * Two API behaviours are load-bearing in this UI and are surfaced rather than
 * hidden:
 *
 *   - **An unknown `type` is a 400, not an empty page.** A typo that returned
 *     zero rows would read as "nothing happened", the most misleading answer an
 *     audit surface can give. So the type filter is a select populated from
 *     `GET /events/types` — there is no free-text box to typo into.
 *   - **A redacted event is a visible fact.** When a GDPR erasure rewrites
 *     `data`, the event survives as proof it happened and the payload does not.
 *     The row says so instead of showing an empty payload that looks like a bug.
 */

const WINDOWS = [
  { id: '1h', label: 'Last hour', hours: 1 },
  { id: '24h', label: 'Last 24 hours', hours: 24 },
  { id: '7d', label: 'Last 7 days', hours: 168 },
  { id: 'all', label: 'Everything', hours: 0 },
] as const

type WindowId = (typeof WINDOWS)[number]['id']

export default function EventStream() {
  const [types, setTypes] = useState<EventTypeView[]>([])
  const [type, setType] = useState('')
  const [actor, setActor] = useState('')
  const [window_, setWindow] = useState<WindowId>('24h')
  const [events, setEvents] = useState<EventView[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [openId, setOpenId] = useState<string | null>(null)
  const [now, setNow] = useState(() => Date.now())

  useEffect(() => {
    const timer = globalThis.setInterval(() => setNow(Date.now()), 60_000)
    return () => globalThis.clearInterval(timer)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    apiGet<EventTypeList>('/events/types', controller.signal)
      .then((page) => setTypes(page.data ?? []))
      .catch(() => {
        // The catalogue only populates a filter control. Losing it costs the
        // filter, not the stream, so the stream must not fail with it.
      })
    return () => controller.abort()
  }, [])

  const query = useCallback(
    (after: string | null): string => {
      const params = new URLSearchParams({ limit: '50' })
      if (type) params.set('type', type)
      if (actor) params.set('actor_kind', actor)
      const hours = WINDOWS.find((entry) => entry.id === window_)?.hours ?? 0
      if (hours > 0) {
        // `from` prunes partitions: `event` is range-partitioned on
        // `occurred_at`, and a lower bound is what stops the read opening two
        // years of them.
        params.set('from', new Date(Date.now() - hours * 3_600_000).toISOString())
      }
      if (after) params.set('cursor', after)
      return params.toString()
    },
    [actor, type, window_],
  )

  const load = useCallback(
    (after: string | null, signal?: AbortSignal) => {
      setPhase((prev) => (prev === 'ready' && after ? 'ready' : 'loading'))
      setError('')
      apiGet<Page<EventView>>(`/events?${query(after)}`, signal)
        .then((page) => {
          setEvents((prev) => (after ? [...prev, ...(page.data ?? [])] : (page.data ?? [])))
          setCursor(page.next_cursor)
          setPhase('ready')
          if (!after) setOpenId(null)
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setError(errorText(cause, 'The event stream could not be read.'))
          setPhase('error')
        })
    },
    [query],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(null, controller.signal)
    return () => controller.abort()
  }, [load])

  const grouped = useMemo(() => {
    const byCategory = new Map<string, EventTypeView[]>()
    for (const entry of types) {
      const list = byCategory.get(entry.category)
      if (list) list.push(entry)
      else byCategory.set(entry.category, [entry])
    }
    return [...byCategory.entries()].sort(([a], [b]) => a.localeCompare(b))
  }, [types])

  return (
    <div className="min-h-0 flex-1 overflow-y-auto">
      <div className="flex flex-wrap items-end gap-x-6 gap-y-3 border-b border-stock-rule px-6 py-3">
        <div>
          <label htmlFor="event-type" className="record block text-body-quiet">
            Type
          </label>
          <select
            id="event-type"
            value={type}
            onChange={(event) => setType(event.target.value)}
            className="record mt-1 border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">Every type</option>
            {grouped.map(([category, entries]) => (
              <optgroup key={category} label={category}>
                {entries.map((entry) => (
                  <option key={entry.name} value={entry.name}>
                    {entry.name}
                    {entry.deprecated_at ? ' (deprecated)' : ''}
                  </option>
                ))}
              </optgroup>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="event-actor" className="record block text-body-quiet">
            Actor
          </label>
          <select
            id="event-actor"
            value={actor}
            onChange={(event) => setActor(event.target.value)}
            className="record mt-1 border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            <option value="">Any actor</option>
            {ACTOR_KINDS.map((kind) => (
              <option key={kind} value={kind}>
                {kind}
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="event-window" className="record block text-body-quiet">
            Window
          </label>
          <select
            id="event-window"
            value={window_}
            onChange={(event) => setWindow(event.target.value as WindowId)}
            className="record mt-1 border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            {WINDOWS.map((entry) => (
              <option key={entry.id} value={entry.id}>
                {entry.label}
              </option>
            ))}
          </select>
        </div>

        <p className="record ml-auto text-body-quiet">
          {phase === 'ready' ? `${events.length} loaded${cursor ? ' · more available' : ''}` : ''}
        </p>
      </div>

      {type && (
        <p className="measure record px-6 pt-3 text-body-quiet">
          {types.find((entry) => entry.name === type)?.description ?? ''}
        </p>
      )}

      {phase === 'loading' && <Loading what="the event stream" />}
      {phase === 'error' && (
        <Failed what="The event stream did not load." detail={error} onRetry={() => load(null)} />
      )}

      {phase === 'ready' && events.length === 0 && (
        <Empty headline="No event in this window">
          <p>
            Nothing the system did in the selected window matches these filters. This is a real
            answer, not a failed query: an unknown type would have been refused by name rather than
            returning an empty page.
          </p>
          <p>
            Widen the window before you conclude anything. If the stream is empty over{' '}
            <span className="text-body">Everything</span>, no workspace event has been recorded
            yet — which for a new instance is expected, and for a sending one is worth taking to
            the Queue view.
          </p>
        </Empty>
      )}

      {phase === 'ready' && events.length > 0 && (
        <TableScroll>
          <table className="w-full border-collapse text-left">
            <caption className="sr-only">
              Workspace events, newest first. Select a row to see the payload as it was delivered.
            </caption>
            <thead>
              <tr>
                <Th>Occurred</Th>
                <Th>Type</Th>
                <Th>Subject</Th>
                <Th>Actor</Th>
                <Th>Payload</Th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => {
                const isOpen = openId === event.id
                const payload = evidence(event.data)
                return (
                  <Fragment key={event.id}>
                    <tr className="border-b border-stock-rule">
                      <td className="record py-2 pl-6 text-body-quiet">
                        <span title={stamp(event.occurred_at)}>
                          {relative(event.occurred_at, now)}
                        </span>
                      </td>
                      <td className="record py-2 text-body">{event.type}</td>
                      <td className="record py-2 text-body-quiet">
                        {event.resource_type}{' '}
                        <span className="text-body-quiet/80">
                          {event.resource_id.slice(0, 8)}
                        </span>
                      </td>
                      <td className="record py-2 text-body-quiet">{event.actor_kind}</td>
                      <td className="record py-2 pr-6">
                        {event.redacted_at ? (
                          <span className="text-conformance">
                            redacted {relative(event.redacted_at, now)}
                          </span>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setOpenId(isOpen ? null : event.id)}
                            aria-expanded={isOpen}
                            className="text-body-quiet transition-colors duration-150 hover:text-body"
                          >
                            {isOpen ? 'Hide' : 'Show'}
                          </button>
                        )}
                      </td>
                    </tr>
                    <tr>
                      <td colSpan={5} className="p-0">
                        <Disclosure open={isOpen}>
                          <div className="border-b border-stock-rule bg-stock-sunk px-6 py-3">
                            <p className="record text-body-quiet">
                              {stamp(event.occurred_at)} · id {event.id}
                              {event.campaign_id ? ` · campaign ${event.campaign_id}` : ''}
                              {event.lead_id ? ` · lead ${event.lead_id}` : ''}
                            </p>
                            {payload ? (
                              <pre className="record mt-2 overflow-x-auto whitespace-pre text-body">
                                {payload}
                              </pre>
                            ) : (
                              <p className="record mt-2 text-body-quiet">
                                This event carried no payload. The stream stores what was
                                delivered, so an empty payload here is what the subscriber saw.
                              </p>
                            )}
                          </div>
                        </Disclosure>
                      </td>
                    </tr>
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </TableScroll>
      )}

      {phase === 'ready' && events.some((event) => event.redacted_at !== null) && (
        <p className="measure record px-6 pt-4 text-body-quiet">
          A redacted event kept its type, its time and its subject and lost its payload to a GDPR
          erasure. The event survives as proof it happened; the personal data does not.
        </p>
      )}

      {phase === 'ready' && cursor && (
        <div className="px-6 py-4">
          <button
            type="button"
            onClick={() => load(cursor)}
            className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
          >
            Load more
          </button>
        </div>
      )}
    </div>
  )
}
