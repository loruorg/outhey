import { useEffect, useId, useState } from 'react'
import { api, RequestError } from '../lib/session'
import { initials, pageLabel, sectionFor } from './presenceModel'
import './presence.css'

interface Colleague {
  id: string
  name: string
  page: string
}

const interval = 20_000
const idle = 120_000

export default function Presence() {
  const [people, setPeople] = useState<Colleague[]>([])
  const popup = useId()
  useEffect(() => {
    const page = sectionFor(location.pathname)
    if (!page) return
    let tab: string | undefined
    let timer: number | undefined
    let lastActivity = Date.now()
    let stopped = false

    function leave() {
      window.clearTimeout(timer)
      if (!tab) return
      const departed = tab
      tab = undefined
      setPeople([])
      // A closed page may lose its final request. The server expires the entry independently.
      void api('presence', {
        method: 'POST',
        keepalive: true,
        body: JSON.stringify({ tab_id: departed, page: null }),
      }).catch(() => undefined)
    }

    async function refresh(current: string) {
      if (stopped || tab !== current) return
      if (document.hidden || Date.now() - lastActivity >= idle) {
        leave()
        return
      }
      try {
        const active = await api<Colleague[]>('presence', {
          method: 'POST',
          signal: AbortSignal.timeout(12_000),
          body: JSON.stringify({ tab_id: current, page }),
        })
        if (tab === current) setPeople(active)
      } catch (error) {
        if (tab !== current) return
        setPeople([])
        if (error instanceof RequestError && [401, 403, 404].includes(error.status)) {
          stopped = true
          tab = undefined
          return
        }
      }
      if (!stopped && tab === current) timer = window.setTimeout(() => void refresh(current), interval)
    }

    function activate() {
      if (stopped || document.hidden) return
      lastActivity = Date.now()
      if (tab) return
      // A new activation gets a new ID so a delayed release cannot close it.
      tab = Array.from(crypto.getRandomValues(new Uint8Array(16)), (value) =>
        value.toString(16).padStart(2, '0'),
      ).join('')
      void refresh(tab)
    }
    function visible() {
      if (document.hidden) leave()
      else activate()
    }
    const controller = new AbortController()
    const { signal } = controller
    for (const event of ['pageshow', 'pointerdown', 'keydown', 'focus', 'scroll']) {
      window.addEventListener(event, activate, { signal, passive: true, capture: true })
    }
    document.addEventListener('visibilitychange', visible, { signal })
    window.addEventListener('pagehide', leave, { signal })
    activate()
    return () => {
      stopped = true
      controller.abort()
      leave()
    }
  }, [])

  if (!people.length) return null
  const first = people[0]
  const summary =
    people.length === 1 && first
      ? first.name + ' · ' + pageLabel(first.page)
      : people.length + ' teammates active'
  return (
    <>
      <button
        popoverTarget={popup}
        className="presence-toggle"
        type="button"
        title={summary}
        aria-label={summary}
      >
        <span className="presence-faces" aria-hidden="true">
          {people.slice(0, 3).map((person) => (
            <span key={person.id} className="presence-initials">
              {initials(person.name)}
            </span>
          ))}
        </span>
        {people.length > 3 && <span className="presence-count">+{people.length - 3}</span>}
        {people.length === 1 && first && <span className="presence-page">{pageLabel(first.page)}</span>}
      </button>
      <section id={popup} popover="auto" className="presence-roster" aria-label="Active teammates">
        <h2>
          Active now <span>{people.length}</span>
        </h2>
        <ul>
          {people.map((person) => (
            <li key={person.id}>
              <span aria-hidden="true" className="presence-initials">
                {initials(person.name)}
              </span>
              <span>
                {person.name}
                <small>{pageLabel(person.page)}</small>
              </span>
            </li>
          ))}
        </ul>
      </section>
    </>
  )
}
