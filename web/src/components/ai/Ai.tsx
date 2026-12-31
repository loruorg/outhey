import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { get, isAbort, messageOf } from './api'
import Briefs from './Briefs'
import Generations from './Generations'
import ModelBanner from './ModelBanner'
import Prompts from './Prompts'
import Review from './Review'
import type { Brief, ListEnvelope, ModelStatus, Prompt } from './types'
import { Failed, Loading, SETTLE_CSS } from './ui'

/**
 * The AI surface: prompts, the preview loop, generation history, review, and
 * the briefs that ground all of it.
 *
 * Three rules hold this screen together, and each of them is a decision about
 * honesty rather than layout.
 *
 * **With no model configured, the feature is inert and says so.** The banner
 * carries the API's own sentence, every run control is disabled with its
 * reason, and everything durable — prompts, versions, briefs, past runs —
 * stays readable. A fresh self-hosted install is a working instance that has
 * not been pointed at an endpoint, and it should read like one.
 *
 * **No output appears that a model did not produce.** There is no sample
 * generation anywhere on this surface, in any state, including the empty ones.
 * A demo line here would be an invented figure *and* a lesson in trusting text
 * nobody read — the exact habit the preview loop exists to break.
 *
 * **Review is the path, not a setting to find.** New prompts require review,
 * the queue is a first-class tab beside the prompts themselves, an approval is
 * only reachable from inside an opened line, and approving a batch unread is
 * recorded as a different act from reading one.
 */

const TABS = [
  { id: 'prompts', label: 'Prompts' },
  { id: 'review', label: 'Review' },
  { id: 'runs', label: 'Generations' },
  { id: 'briefs', label: 'Briefs' },
] as const

type TabId = (typeof TABS)[number]['id']

export default function Ai(): ReactNode {
  const [tab, setTab] = useState<TabId>('prompts')
  const [model, setModel] = useState<ModelStatus | null>(null)
  const [briefs, setBriefs] = useState<Brief[]>([])
  const [prompts, setPrompts] = useState<Prompt[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    setState('loading')
    setError('')
    try {
      // The model status is the one request whose failure is fatal to the
      // screen: without it, nothing here can honestly say whether a run would
      // do anything. The other two are context and are allowed to be empty.
      const status = await get<ModelStatus>('/ai/model')
      setModel(status)
      const [briefPage, promptPage] = await Promise.all([
        get<ListEnvelope<Brief>>('/briefs?limit=100').catch(() => null),
        get<ListEnvelope<Prompt>>('/ai/prompts?limit=100').catch(() => null),
      ])
      setBriefs(briefPage?.data ?? [])
      setPrompts(promptPage?.data ?? [])
      setState('ready')
    } catch (cause) {
      if (isAbort(cause)) return
      setError(messageOf(cause, 'The AI surface did not load.'))
      setState('error')
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  // Review and Generations label rows by prompt name, and a prompt created a
  // moment ago on the first tab would otherwise show as a uuid. Re-reading the
  // index on arrival is cheap and keeps the two tabs honest about what they are
  // naming.
  useEffect(() => {
    if (tab !== 'review' && tab !== 'runs') return
    let cancelled = false
    void (async () => {
      const page = await get<ListEnvelope<Prompt>>('/ai/prompts?limit=100').catch(() => null)
      if (!cancelled && page !== null) setPrompts(page.data ?? [])
    })()
    return () => {
      cancelled = true
    }
  }, [tab])

  // Numbered tab shortcuts, on the shell's contract: inert while typing, inert
  // with a modifier held, so they never steal a browser binding.
  useEffect(() => {
    const onKey = (event: KeyboardEvent): void => {
      if (event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target &&
        (target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName))
      ) {
        return
      }
      const index = Number(event.key)
      if (!Number.isInteger(index) || index < 1 || index > TABS.length) return
      const next = TABS[index - 1]
      if (next) {
        event.preventDefault()
        setTab(next.id)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <style>{SETTLE_CSS}</style>

      {state === 'loading' && (
        <div className="px-6 py-10">
          <Loading what="this instance's model configuration" />
        </div>
      )}

      {state === 'error' && (
        <div className="px-6 py-10">
          <Failed what="The AI surface" detail={error} onRetry={() => void load()} />
        </div>
      )}

      {state === 'ready' && model !== null && (
        <>
          <ModelBanner status={model} />

          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-stock-rule px-6 py-3">
            {TABS.map((entry, index) => (
              <button
                key={entry.id}
                type="button"
                onClick={() => setTab(entry.id)}
                aria-current={tab === entry.id ? 'true' : undefined}
                className={`record transition-colors duration-150 ${
                  tab === entry.id
                    ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                    : 'text-body-quiet hover:text-body'
                }`}
              >
                {entry.label}
                <kbd className="ml-1.5 text-[0.625rem] text-body-quiet">{index + 1}</kbd>
              </button>
            ))}
          </div>

          <div className="min-h-0 flex-1 overflow-y-auto">
            {tab === 'prompts' && <Prompts briefs={briefs} model={model} />}
            {tab === 'review' && <Review prompts={prompts} />}
            {tab === 'runs' && <Generations prompts={prompts} />}
            {tab === 'briefs' && <Briefs onChanged={() => void load()} />}
          </div>
        </>
      )}
    </div>
  )
}
