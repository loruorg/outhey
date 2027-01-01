import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { ArrowLeft } from 'lucide-react'
import { get, isAbort, messageOf, patch, post } from './api'
import Preview from './Preview'
import Versions from './Versions'
import type { Brief, ListEnvelope, ModelStatus, Prompt, PromptUsage, PromptVersion } from './types'
import { AreaField, Empty, Failed, Field, Loading, Primary, Secondary, TextField, count, stamp } from './ui'

/**
 * One prompt: what it is, every version it has ever had, the preview loop, and
 * what it has cost.
 *
 * The panels are ordered by what an operator does, not by what the API exposes:
 * the loop first, history second, settings and spend after. A screen that opens
 * on a settings form invites editing a template that ten thousand lines depend
 * on, which is precisely what the version model exists to prevent.
 */

type Panel = 'run' | 'versions' | 'settings' | 'spend'

const PANELS: readonly { id: Panel; label: string }[] = [
  { id: 'run', label: 'Preview and run' },
  { id: 'versions', label: 'Version history' },
  { id: 'settings', label: 'Settings' },
  { id: 'spend', label: 'Spend and review debt' },
]

export default function PromptDetail({
  prompt,
  briefs,
  model,
  onBack,
  onChanged,
}: {
  prompt: Prompt
  briefs: Brief[]
  model: ModelStatus
  onBack: () => void
  /** Fired whenever the prompt row itself changed, so the list can re-read. */
  onChanged: (next: Prompt) => void
}): ReactNode {
  const [panel, setPanel] = useState<Panel>('run')
  const [versions, setVersions] = useState<PromptVersion[]>([])
  const [usage, setUsage] = useState<PromptUsage | null>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState('')
  const [reading, setReading] = useState<number | null>(null)

  const load = useCallback(async () => {
    setState('loading')
    setError('')
    try {
      const [list, spend] = await Promise.all([
        get<ListEnvelope<PromptVersion>>(`/ai/prompts/${prompt.id}/versions?limit=100`),
        get<PromptUsage>(`/ai/prompts/${prompt.id}/usage`),
      ])
      const rows = [...(list.data ?? [])].sort((a, b) => b.version - a.version)
      setVersions(rows)
      setUsage(spend)
      setState('ready')
    } catch (cause) {
      if (isAbort(cause)) return
      setError(messageOf(cause, 'This prompt did not load.'))
      setState('error')
    }
  }, [prompt.id])

  useEffect(() => {
    void load()
  }, [load])

  const act = useCallback(
    async (run: () => Promise<void>) => {
      setBusy(true)
      setActionError('')
      try {
        await run()
        await load()
      } catch (cause) {
        if (!isAbort(cause)) setActionError(messageOf(cause, 'That did not go through.'))
      } finally {
        setBusy(false)
      }
    },
    [load],
  )

  const activeVersion = useMemo(
    () => versions.find((version) => version.id === prompt.current_version_id) ?? versions[0],
    [versions, prompt.current_version_id],
  )

  return (
    <div>
      <div className="bar">
        <div className="flex items-baseline gap-3">
          <button type="button" onClick={onBack} className="plain inline-flex items-center gap-1">
            <ArrowLeft aria-hidden="true" className="size-3.5" />
            All prompts
          </button>
          <h2 className="heading">{prompt.name}</h2>
          {prompt.require_review ? (
            <span className="keyword">REVIEW REQUIRED</span>
          ) : (
            <span className="keyword text-revision">REVIEW OFF</span>
          )}
        </div>
        {usage !== null && usage.unreviewed > 0 && (
          <p className="record text-conformance">
            {count(usage.unreviewed)} line{usage.unreviewed === 1 ? '' : 's'} awaiting review
          </p>
        )}
      </div>

      <div className="flex flex-wrap gap-x-6 gap-y-2 px-5 py-2">
        <div className="tabs">
          {PANELS.map((entry) => (
            <button
              key={entry.id}
              type="button"
              onClick={() => setPanel(entry.id)}
              aria-current={panel === entry.id ? 'true' : undefined}
            >
              {entry.label}
            </button>
          ))}
        </div>
      </div>

      <div className="px-5 py-5">
        {state === 'loading' && <Loading what="this prompt" />}
        {state === 'error' && <Failed what="This prompt" detail={error} onRetry={() => void load()} />}

        {state === 'ready' && (
          <>
            {actionError !== '' && <p className="record mb-4 text-revision">{actionError}</p>}

            {panel === 'run' &&
              (versions.length === 0 ? (
                <Empty title="No version to run">
                  <p>This prompt has no version yet. Write the first one under Version history.</p>
                </Empty>
              ) : (
                <Preview
                  prompt={prompt}
                  versions={versions}
                  briefs={briefs}
                  model={model}
                  onCommitted={() => void load()}
                />
              ))}

            {panel === 'versions' && (
              <div>
                <Versions
                  prompt={prompt}
                  versions={versions}
                  selected={reading ?? activeVersion?.version ?? 0}
                  onSelect={setReading}
                  busy={busy}
                  onActivate={(version) =>
                    void act(async () => {
                      await post(`/ai/prompts/${prompt.id}/versions/${version}/activate`)
                      const next = await get<Prompt>(`/ai/prompts/${prompt.id}`)
                      onChanged(next)
                    })
                  }
                  onRetire={(version) =>
                    void act(async () => {
                      await post(`/ai/prompts/${prompt.id}/versions/${version}/retire`)
                    })
                  }
                />
                <div className="mt-10 pt-8">
                  <NewVersion
                    prompt={prompt}
                    from={activeVersion}
                    busy={busy}
                    onCreate={(body, activate) =>
                      void act(async () => {
                        await post(`/ai/prompts/${prompt.id}/versions`, {
                          version: body,
                          activate,
                        })
                        const next = await get<Prompt>(`/ai/prompts/${prompt.id}`)
                        onChanged(next)
                      })
                    }
                  />
                </div>
              </div>
            )}

            {panel === 'settings' && (
              <Settings
                prompt={prompt}
                busy={busy}
                onSave={(body) =>
                  void act(async () => {
                    const next = await patch<Prompt>(`/ai/prompts/${prompt.id}`, body)
                    onChanged(next)
                  })
                }
              />
            )}

            {panel === 'spend' && <Spend usage={usage} />}
          </>
        )}
      </div>
    </div>
  )
}

/**
 * Mint a new version.
 *
 * Pre-filled from the active version, because the normal edit is a small change
 * to a working template and retyping it invites a different mistake. It is
 * still a new immutable record; the one it was copied from is untouched.
 */
function NewVersion({
  prompt,
  from,
  busy,
  onCreate,
}: {
  prompt: Prompt
  from: PromptVersion | undefined
  busy: boolean
  onCreate: (body: Record<string, unknown>, activate: boolean) => void
}): ReactNode {
  const [template, setTemplate] = useState(from?.template ?? '')
  const [modelId, setModelId] = useState(from?.model_id ?? '')
  const [inputs, setInputs] = useState((from?.input_fields ?? []).join(', '))
  const [maxTokens, setMaxTokens] = useState(
    from?.max_output_tokens === null || from?.max_output_tokens === undefined
      ? ''
      : String(from.max_output_tokens),
  )
  const [validators, setValidators] = useState(
    from?.validators === undefined || from.validators === null
      ? ''
      : JSON.stringify(from.validators, null, 2),
  )
  const [activate, setActivate] = useState(true)
  const [problem, setProblem] = useState('')

  const submit = (): void => {
    setProblem('')
    let parsedValidators: unknown
    if (validators.trim() !== '') {
      try {
        parsedValidators = JSON.parse(validators)
      } catch {
        setProblem('The validators are not valid JSON, so nothing was sent.')
        return
      }
    }
    const declared = inputs
      .split(',')
      .map((value) => value.trim())
      .filter((value) => value !== '')
    const tokens = maxTokens.trim() === '' ? undefined : Number(maxTokens)
    if (tokens !== undefined && !Number.isFinite(tokens)) {
      setProblem('Longest answer in tokens must be a number.')
      return
    }
    onCreate(
      {
        template,
        model_id: modelId,
        ...(declared.length > 0 ? { input_fields: declared } : {}),
        ...(parsedValidators === undefined ? {} : { validators: parsedValidators }),
        ...(tokens === undefined ? {} : { max_output_tokens: tokens }),
      },
      activate,
    )
  }

  return (
    <div>
      <h3 className="heading">
        {from === undefined ? 'Write the first version' : `New version, from v${from.version}`}
      </h3>
      <p className="measure record mt-1 text-body-quiet">
        {/* Only name a prior version when one exists. With `from` undefined
            there is no v1 yet, and naming it would assert a record the prompt
            does not have. */}
        {from === undefined
          ? 'Each text shows the version that wrote it.'
          : `This makes a new version. v${from.version} stays as it is.`}
      </p>

      <AreaField
        id="tp-new-template"
        label="Template"
        hint={
          <>
            <code>{'{{first_name}}'}</code>, <code>{'{{company_name}}'}</code>,{' '}
            <code>{'{{custom_fields.<key>}}'}</code> for your own fields.
          </>
        }
        rows={10}
        value={template}
        onChange={setTemplate}
      />
      <TextField
        id="tp-new-model"
        label="Model id"
        hint="Enter the name of the model."
        value={modelId}
        onChange={setModelId}
      />
      <TextField
        id="tp-new-inputs"
        label="Required inputs, comma separated"
        hint="If a lead has no value for one of these, the run skips it at no cost."
        value={inputs}
        onChange={setInputs}
      />
      <TextField
        id="tp-new-tokens"
        label="Longest answer in tokens"
        hint="Blank leaves it to the provider's default."
        value={maxTokens}
        onChange={setMaxTokens}
      />
      <AreaField
        id="tp-new-validators"
        label="Checks (JSON)"
        hint={
          'Each {"kind": …, "value": …}. Kinds: max_chars, min_chars, forbid, require_contains, single_line, no_unrendered_placeholder.'
        }
        rows={5}
        value={validators}
        onChange={setValidators}
      />

      <label className="record mt-4 flex items-baseline gap-2 text-body">
        <input type="checkbox" checked={activate} onChange={(event) => setActivate(event.target.checked)} />{' '}
        Use this version for new runs
      </label>

      {problem !== '' && <p className="record mt-3 text-revision">{problem}</p>}

      <div className="mt-4 flex flex-wrap items-center gap-3">
        <Primary onClick={submit} disabled={busy || template.trim() === '' || modelId.trim() === ''}>
          Create version
        </Primary>
        <span className="record text-body-quiet">
          {prompt.name} keeps its active version until you save.
        </span>
      </div>
    </div>
  )
}

/**
 * The prompt's mutable settings.
 *
 * Deliberately short: the API refuses to change a template, a model or params
 * here, and this form does not offer to. What it does carry is the review
 * requirement, which is the one setting on this screen that can cost a domain
 * its reputation.
 */
function Settings({
  prompt,
  busy,
  onSave,
}: {
  prompt: Prompt
  busy: boolean
  onSave: (body: Record<string, unknown>) => void
}): ReactNode {
  const [name, setName] = useState(prompt.name)
  const [requireReview, setRequireReview] = useState(prompt.require_review)
  const [fallbackKind, setFallbackKind] = useState(prompt.fallback_kind)
  const [fallbackValue, setFallbackValue] = useState(prompt.fallback_value ?? '')

  return (
    <div className="max-w-2xl">
      <TextField id="tp-prompt-name" label="Name" value={name} onChange={setName} />

      <div className="mt-6">
        <h3 className="record text-body-quiet">Review</h3>
        <label className="record mt-1 flex items-baseline gap-2 text-body">
          <input
            type="checkbox"
            checked={requireReview}
            onChange={(event) => setRequireReview(event.target.checked)}
            className="accent-[var(--color-conformance)]"
          />
          A person must read every produced line before a campaign can use it
        </label>
        <p className="measure record mt-1 text-body-quiet">
          With review on, a person approves each text before a campaign can use it.
        </p>
        {!requireReview && (
          <p className="measure record mt-2 text-revision">
            Texts that already wait for review stay there.
          </p>
        )}
      </div>

      <div className="mt-6">
        <label htmlFor="tp-fallback" className="record block text-body-quiet">
          If the text is empty
        </label>
        <select
          id="tp-fallback"
          value={fallbackKind}
          onChange={(event) => setFallbackKind(event.target.value)}
          className="field mt-1"
        >
          <option value="exclude_lead">Do not email this lead</option>
          <option value="static">Use fixed text</option>
          <option value="expression">Use an expression</option>
        </select>
        <p className="measure record mt-1 text-body-quiet">
          {fallbackKind === 'exclude_lead'
            ? 'Leads without a text do not get the email.'
            : 'The lead gets the fallback in place of the text. Read it as if you were the lead.'}
        </p>
        {fallbackKind !== 'exclude_lead' && (
          <TextField
            id="tp-fallback-value"
            label={fallbackKind === 'static' ? 'Fixed text' : 'Expression'}
            value={fallbackValue}
            onChange={setFallbackValue}
          />
        )}
      </div>

      <div className="mt-6">
        <Primary
          disabled={busy}
          onClick={() =>
            onSave({
              name,
              require_review: requireReview,
              fallback_kind: fallbackKind,
              ...(fallbackKind === 'exclude_lead'
                ? { fallback_value: null }
                : { fallback_value: fallbackValue }),
            })
          }
        >
          Save
        </Primary>
      </div>

      <dl className="mt-8">
        <Field label="Created">{stamp(prompt.created_at)}</Field>
        <Field label="Last changed">{stamp(prompt.updated_at)}</Field>
        <Field label="Writes into">
          {prompt.output_custom_field_id ?? (
            <span className="text-body-quiet">no custom field, so the text is saved only here</span>
          )}
        </Field>
      </dl>
    </div>
  )
}

/** What this prompt has cost, per model, and what it still owes a reviewer. */
function Spend({ usage }: { usage: PromptUsage | null }): ReactNode {
  if (usage === null) return <Loading what="spend" />
  if (usage.data.length === 0) {
    return (
      <Empty title="No runs yet">
        <p>The cost appears after a run. Previews are not listed.</p>
      </Empty>
    )
  }

  return (
    <div>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left">
          <caption className="record pb-2 text-left text-body-quiet">
            Per model, over every committed run of this prompt
          </caption>
          <thead>
            <tr className="border-b border-stock-rule">
              <th scope="col" className="record py-1 font-normal text-body-quiet">
                Model
              </th>
              <th scope="col" className="record py-1 text-right font-normal text-body-quiet">
                Rows
              </th>
              <th scope="col" className="record py-1 text-right font-normal text-body-quiet">
                Produced
              </th>
              <th scope="col" className="record py-1 text-right font-normal text-body-quiet">
                Tokens in
              </th>
              <th scope="col" className="record py-1 text-right font-normal text-body-quiet">
                Tokens out
              </th>
              <th scope="col" className="record py-1 text-right font-normal text-body-quiet">
                Cost
              </th>
            </tr>
          </thead>
          <tbody>
            {usage.data.map((line) => {
              const unpriced = line.generations - line.priced_count
              return (
                <tr key={line.model_id} className="border-b border-stock-rule align-top">
                  <td className="record py-1.5 text-body">{line.model_id}</td>
                  <td className="record py-1.5 text-right tabular-nums text-body">
                    {count(line.generations)}
                  </td>
                  <td className="record py-1.5 text-right tabular-nums text-body">
                    {count(line.ok_count)}
                  </td>
                  <td className="record py-1.5 text-right tabular-nums text-body">
                    {count(line.tokens_in)}
                  </td>
                  <td className="record py-1.5 text-right tabular-nums text-body">
                    {count(line.tokens_out)}
                  </td>
                  <td className="record py-1.5 text-right text-body">
                    {line.priced_count === 0 ? (
                      <span className="text-body-quiet">no price recorded</span>
                    ) : (
                      <>
                        <span className="tabular-nums">
                          {line.cost_amount}
                          {line.cost_currency !== null && ` ${line.cost_currency}`}
                        </span>
                        {line.cost_currency === null && (
                          <span className="block text-body-quiet">
                            more than one currency, so there is no total
                          </span>
                        )}
                        {unpriced > 0 && (
                          <span className="block text-body-quiet">
                            {count(unpriced)} of {count(line.generations)} rows have no price
                          </span>
                        )}
                      </>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>

      <p className="measure record mt-4 text-body-quiet">
        {usage.unreviewed === 0
          ? 'No produced line is waiting on a reviewer.'
          : `${count(usage.unreviewed)} text${usage.unreviewed === 1 ? ' waits' : 's wait'} for review. Campaigns that use this prompt cannot start before that.`}
      </p>
    </div>
  )
}
