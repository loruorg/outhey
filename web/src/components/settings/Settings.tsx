import { useCallback, useEffect, useRef, useState } from 'react'
import { isAbort, readInstanceState, type InstanceState } from './api'
import { BUILT } from './sections'
import InstanceStatePanel from './InstanceState'
import { Loading } from '../infra/ui'
import { useGoToGuard } from '../infra/opsUi'

export default function Settings() {
  const [state, setState] = useState<InstanceState | null>(null)
  const [notice, setNotice] = useState('')
  const [reloads, setReloads] = useState(0)
  const links = useRef<(HTMLAnchorElement | null)[]>([])
  const guard = useGoToGuard()

  // There is deliberately no error phase. `readInstanceState` resolves each fact
  // independently and reports the ones it could not read as unknown, in the row
  // they belong to — a screen-wide "failed" would throw away the two facts that
  // did load, and a retry button would be the only thing left saying anything.
  useEffect(() => {
    const controller = new AbortController()
    readInstanceState(controller.signal)
      .then((next) => {
        setState(next)
        // Announced rather than merely repainted: a reload that changes nothing
        // visible still has to confirm it happened.
        setNotice(reloads === 0 ? '' : 'Instance state reloaded.')
      })
      .catch((cause: unknown) => {
        if (!isAbort(cause)) throw cause
      })
    return () => controller.abort()
  }, [reloads])

  const focusLink = useCallback((index: number) => {
    const list = links.current.filter((node): node is HTMLAnchorElement => node !== null)
    if (list.length === 0) return
    const at = list.findIndex((node) => node === document.activeElement)
    const next = list[Math.min(Math.max((at === -1 ? -1 : at) + index, 0), list.length - 1)]
    next?.focus()
  }, [])

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))
      ) {
        return
      }
      // `g` and the key after it belong to the shell's go-to model.
      if (guard(event)) return
      if (event.key === 'j') {
        event.preventDefault()
        focusLink(1)
      } else if (event.key === 'k') {
        event.preventDefault()
        focusLink(-1)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [focusLink, guard])

  // A customer with a plan cannot change the server, so its settings would only confuse.
  const server = state?.system.known && state.system.value.billing_enabled ? null : state

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <section aria-labelledby="sections" className="px-5 py-4">
        <h2 id="sections" className="sr-only">
          Sections
        </h2>
        <ul className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
          {BUILT.map((section, index) => (
            <li key={section.id}>
              <a
                ref={(node) => {
                  links.current[index] = node
                }}
                href={section.href}
                className="block h-full rounded-2xl bg-stock-sunk px-4 py-3 transition-colors duration-150 hover:bg-[var(--quiet)]"
              >
                <span className="heading">{section.title}</span>
                <span className="record mt-0.5 block text-body-quiet">{section.summary}</span>
              </a>
            </li>
          ))}
        </ul>
      </section>

      {state === null && <Loading what="the server state" />}

      {server && <InstanceStatePanel state={server} />}

      {server && (
        <div className="flex flex-wrap items-baseline gap-x-4 px-5 py-2">
          <button
            type="button"
            onClick={() => {
              setNotice('')
              setReloads((n) => n + 1)
            }}
            className="plain"
          >
            Reload
          </button>
          <p role="status" aria-live="polite" className="record text-body-quiet">
            {notice || ' '}
          </p>
        </div>
      )}

      <p className="record mt-auto px-5 py-2 text-body-quiet">
        <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>Enter</kbd> open · <kbd>?</kbd> all shortcuts
      </p>
    </div>
  )
}
