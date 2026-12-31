import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { get, isAbort, messageOf, post } from './api'
import PromptDetail from './PromptDetail'
import type { Brief, ListEnvelope, ModelStatus, Prompt, PromptCreated } from './types'
import { AreaField, Empty, Failed, Loading, Primary, Secondary, TextField, count, stamp } from './ui'

/**
 * The prompts in this workspace, and the way in to one of them.
 *
 * The list carries the two facts that decide whether a prompt is safe to point
 * at a campaign — which version is active, and whether its output is read
 * before it is used — because those are the two that get discovered too late.
 */

export default function Prompts({ briefs, model }: { briefs: Brief[]; model: ModelStatus }): ReactNode {
  const [prompts, setPrompts] = useState<Prompt[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [openId, setOpenId] = useState<string | null>(null)
  const [creating, setCreating] = useState(false)

  const load = useCallback(async () => {
    setState('loading')
    setError('')
    try {
      const page = await get<ListEnvelope<Prompt>>('/ai/prompts?limit=100')
      setPrompts(page.data ?? [])
      setState('ready')
    } catch (cause) {
      if (isAbort(cause)) return
      setError(messageOf(cause, 'The prompts did not load.'))
      setState('error')
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const open = prompts.find((prompt) => prompt.id === openId) ?? null

  if (open !== null) {
    return (
      <PromptDetail
        prompt={open}
        briefs={briefs}
        model={model}
        onBack={() => {
          setOpenId(null)
          void load()
        }}
        onChanged={(next) => setPrompts((prev) => prev.map((row) => (row.id === next.id ? next : row)))}
      />
    )
  }

  return (
    <div className="px-6 py-8">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 className="font-display text-lg font-semibold text-body">Prompts</h2>
        <Secondary onClick={() => setCreating((value) => !value)}>
          {creating ? 'Cancel' : 'New prompt'}
        </Secondary>
      </div>

      {creating && (
        <div className="tp-settle mt-6 border-b border-stock-rule pb-8">
          <NewPrompt
            onCreated={(created) => {
              setCreating(false)
              setPrompts((prev) => [created.prompt, ...prev])
              setOpenId(created.prompt.id)
            }}
          />
        </div>
      )}

      <div className="mt-6">
        {state === 'loading' && <Loading what="prompts" />}
        {state === 'error' && <Failed what="The prompts" detail={error} onRetry={() => void load()} />}

        {state === 'ready' && prompts.length === 0 && !creating && (
          <Empty title="No prompts yet">
            <p>
              A prompt is a template, a model and the rules its output has to satisfy. Write one, preview it
              against a handful of real leads, read what comes back, and only then commit it to a list.
            </p>
            <p>
              {model.configured
                ? 'A model is configured, so a preview will really call it.'
                : 'No model is configured yet, so you can write and version prompts here but not run them.'}
            </p>
          </Empty>
        )}

        {state === 'ready' && prompts.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <caption className="sr-only">Prompts in this workspace</caption>
              <thead>
                <tr className="border-b border-stock-rule">
                  <th scope="col" className="record py-1 font-normal text-body-quiet">
                    Name
                  </th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">
                    Review
                  </th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">
                    Empty cell
                  </th>
                  <th scope="col" className="record py-1 font-normal text-body-quiet">
                    Changed
                  </th>
                </tr>
              </thead>
              <tbody>
                {prompts.map((prompt) => (
                  <tr key={prompt.id} className="border-b border-stock-rule">
                    <td className="py-2">
                      <button
                        type="button"
                        onClick={() => setOpenId(prompt.id)}
                        className="text-left text-body transition-colors duration-150 hover:text-conformance"
                      >
                        {prompt.name}
                      </button>
                      {prompt.current_version_id === null && (
                        <span className="keyword ml-2 text-revision">NO VERSION</span>
                      )}
                      {prompt.deleted && <span className="keyword ml-2 text-body-quiet">DELETED</span>}
                    </td>
                    <td className="record py-2">
                      {prompt.require_review ? (
                        <span className="text-body">required</span>
                      ) : (
                        <span className="text-revision">off — output can reach a campaign unread</span>
                      )}
                    </td>
                    <td className="record py-2 text-body">
                      {prompt.fallback_kind === 'exclude_lead'
                        ? 'lead is not mailed'
                        : prompt.fallback_kind === 'static'
                          ? `fixed text: ${prompt.fallback_value ?? ''}`
                          : `expression: ${prompt.fallback_value ?? ''}`}
                    </td>
                    <td className="record py-2 text-body-quiet">{stamp(prompt.updated_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="record mt-3 text-body-quiet">
              {count(prompts.length)} prompt{prompts.length === 1 ? '' : 's'}
            </p>
          </div>
        )}
      </div>
    </div>
  )
}

/**
 * Create a prompt and its first version in one call.
 *
 * `require_review` starts **on**, and the form says what turning it off means
 * rather than presenting it as a neutral toggle. Review being the default path
 * is the whole point; a default a user has to discover is not a default.
 */
function NewPrompt({ onCreated }: { onCreated: (created: PromptCreated) => void }): ReactNode {
  const [name, setName] = useState('')
  const [template, setTemplate] = useState('')
  const [modelId, setModelId] = useState('')
  const [requireReview, setRequireReview] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const submit = async (): Promise<void> => {
    setBusy(true)
    setError('')
    try {
      const created = await post<PromptCreated>('/ai/prompts', {
        name,
        require_review: requireReview,
        // `exclude_lead` is the API's own default and the only fallback that
        // cannot render an empty personalisation slot into a prospect's inbox.
        fallback_kind: 'exclude_lead',
        version: { template, model_id: modelId },
      })
      onCreated(created)
    } catch (cause) {
      if (!isAbort(cause)) setError(messageOf(cause, 'The prompt was not created.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="max-w-2xl">
      <h3 className="font-display text-base font-semibold text-body">New prompt</h3>
      <TextField id="tp-p-name" label="Name" value={name} onChange={setName} />
      <AreaField
        id="tp-p-template"
        label="First version's template"
        hint={
          <>
            <code>{'{{first_name}}'}</code>, <code>{'{{company_name}}'}</code>,{' '}
            <code>{'{{custom_fields.<key>}}'}</code>.
          </>
        }
        rows={8}
        value={template}
        onChange={setTemplate}
      />
      <TextField
        id="tp-p-model"
        label="Model id"
        hint="Use the exact model ID from your provider."
        value={modelId}
        onChange={setModelId}
      />

      <label className="record mt-4 flex items-baseline gap-2 text-body">
        <input
          type="checkbox"
          checked={requireReview}
          onChange={(event) => setRequireReview(event.target.checked)}
          className="accent-[var(--color-conformance)]"
        />
        A person reads every produced line before a campaign can use it
      </label>
      <p className="measure record mt-1 text-body-quiet">
        Leave this on. With it off, text a model wrote reaches prospects having been read by nobody, and a
        bad line is discovered from a spam folder.
      </p>

      {error !== '' && <p className="record mt-3 border-l-2 border-revision pl-3 text-revision">{error}</p>}

      <div className="mt-4">
        <Primary
          disabled={busy || name.trim() === '' || template.trim() === '' || modelId.trim() === ''}
          onClick={() => void submit()}
        >
          Create
        </Primary>
      </div>
    </div>
  )
}
