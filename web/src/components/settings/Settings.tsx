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

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {state === null && <Loading what="the instance state" />}

      {state !== null && <InstanceStatePanel state={state} />}

      {state !== null && (
        <div className="flex flex-wrap items-baseline gap-x-4 border-b border-stock-rule px-6 py-2">
          <button
            type="button"
            onClick={() => {
              setNotice('')
              setReloads((n) => n + 1)
            }}
            className="record text-body-quiet transition-colors duration-150 hover:text-body"
          >
            Reload instance state
          </button>
          <p role="status" aria-live="polite" className="record text-body-quiet">
            {notice || ' '}
          </p>
        </div>
      )}

      <section aria-labelledby="sections" className="px-6 py-5">
        <h2 id="sections" className="font-display text-base font-semibold text-body">
          Sections
        </h2>
        <ul className="mt-3 border-t border-stock-rule">
          {BUILT.map((section, index) => (
            <li key={section.id} className="border-b border-stock-rule">
              <a
                ref={(node) => {
                  links.current[index] = node
                }}
                href={section.href}
                className="block px-1 py-3 transition-colors duration-150 hover:bg-stock-sunk"
              >
                <span className="font-display font-semibold text-body">{section.title}</span>

                <span className="measure record mt-1 block text-body-quiet">
                  {section.summary}
                </span>
              </a>
            </li>
          ))}
        </ul>

      </section>

      <p className="record mt-auto border-t border-stock-rule px-6 py-2 text-body-quiet">
        <kbd>j</kbd> / <kbd>k</kbd> move · <kbd>Enter</kbd> open · <kbd>?</kbd> all shortcuts
      </p>
    </div>
  )
}
