import { useCallback, useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { del, get, isAbort, messageOf, patch, post } from './api'
import type { Brief, ListEnvelope } from './types'
import { factsOf } from './types'
import {
  AreaField,
  Empty,
  Failed,
  Field,
  Loading,
  Primary,
  Secondary,
  TextField,
  count,
  stamp,
} from './ui'

/**
 * Briefs — the durable business context a generation is grounded on.
 *
 * A prompt is a shape; a brief is what is true. Offer, audience, what qualifies
 * a prospect and what disqualifies one, plus the facts the model is allowed to
 * assert. Keeping them here rather than pasted into every template is what
 * makes it possible to change the claim once and know that every prompt now
 * says the new thing.
 *
 * The `facts` list is deliberately called facts and not "selling points": these
 * are statements that will end up in a stranger's inbox with your domain on
 * them. Anything in this list that is not verifiable is a deliverability
 * problem waiting to be discovered from a spam complaint.
 */

const EMPTY_DRAFT = {
  name: '',
  tone: '',
  offer: '',
  audience: '',
  qualifying_criteria: '',
  disqualifying_criteria: '',
  company_context: '',
  facts: '',
}

type Draft = typeof EMPTY_DRAFT

function draftFrom(brief: Brief): Draft {
  return {
    name: brief.name,
    tone: brief.tone ?? '',
    offer: brief.offer ?? '',
    audience: brief.audience ?? '',
    qualifying_criteria: brief.qualifying_criteria ?? '',
    disqualifying_criteria: brief.disqualifying_criteria ?? '',
    company_context: brief.company_context ?? '',
    facts: factsOf(brief).join('\n'),
  }
}

function bodyFrom(draft: Draft): Record<string, unknown> {
  const facts = draft.facts
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line !== '')
  const optional = (value: string): string | null => (value.trim() === '' ? null : value)
  return {
    name: draft.name,
    tone: optional(draft.tone),
    offer: optional(draft.offer),
    audience: optional(draft.audience),
    qualifying_criteria: optional(draft.qualifying_criteria),
    disqualifying_criteria: optional(draft.disqualifying_criteria),
    company_context: optional(draft.company_context),
    facts,
  }
}

export default function Briefs({ onChanged }: { onChanged: () => void }): ReactNode {
  const [briefs, setBriefs] = useState<Brief[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<string | 'new' | null>(null)
  const [draft, setDraft] = useState<Draft>(EMPTY_DRAFT)
  const [busy, setBusy] = useState(false)
  const [actionError, setActionError] = useState('')

  const load = useCallback(async () => {
    setState('loading')
    setError('')
    try {
      const page = await get<ListEnvelope<Brief>>('/briefs?limit=100')
      setBriefs(page.data ?? [])
      setState('ready')
    } catch (cause) {
      if (isAbort(cause)) return
      setError(messageOf(cause, 'The briefs did not load.'))
      setState('error')
    }
  }, [])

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
        onChanged()
      } catch (cause) {
        if (!isAbort(cause)) setActionError(messageOf(cause, 'That did not go through.'))
      } finally {
        setBusy(false)
      }
    },
    [load, onChanged],
  )

  return (
    <div className="px-6 py-8">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2 className="font-display text-lg font-semibold text-body">Briefs</h2>
        <Secondary
          onClick={() => {
            setEditing(editing === 'new' ? null : 'new')
            setDraft(EMPTY_DRAFT)
          }}
        >
          {editing === 'new' ? 'Cancel' : 'New brief'}
        </Secondary>
      </div>

      <p className="measure record mt-2 text-body-quiet">
        The durable context a run is grounded on. A prompt is a shape; a brief is what is true about
        your offer, your audience and who is not a fit. A run records which brief grounded it — or
        that none did, which is stated rather than implied.
      </p>

      {actionError !== '' && (
        <p className="record mt-4 border-l-2 border-revision pl-3 text-revision">{actionError}</p>
      )}

      {editing === 'new' && (
        <div className="tp-settle mt-6 border-b border-stock-rule pb-8">
          <Editor
            draft={draft}
            onDraft={setDraft}
            busy={busy}
            submitLabel="Create brief"
            onSubmit={() =>
              void act(async () => {
                await post<Brief>('/briefs', bodyFrom(draft))
                setEditing(null)
              })
            }
          />
        </div>
      )}

      <div className="mt-6">
        {state === 'loading' && <Loading what="briefs" />}
        {state === 'error' && <Failed what="The briefs" detail={error} onRetry={() => void load()} />}

        {state === 'ready' && briefs.length === 0 && editing !== 'new' && (
          <Empty title="No briefs yet">
            <p>
              Without a brief, a generation is grounded on the template alone: the model is told
              nothing about what you sell, who you sell it to, or what would make a prospect a bad
              fit. It will still produce text. It will just be producing it from nothing.
            </p>
            <p>Write one, and every prompt can be grounded on the same set of facts.</p>
          </Empty>
        )}

        {state === 'ready' &&
          briefs.map((brief) => {
            const isEditing = editing === brief.id
            const facts = factsOf(brief)
            return (
              <div key={brief.id} className="border-b border-stock-rule py-6 first:border-t">
                <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
                  <h3 className="font-display text-base font-semibold text-body">
                    {brief.name}
                    {brief.is_default && <span className="keyword ml-2">DEFAULT</span>}
                    {brief.archived && (
                      <span className="keyword ml-2 text-body-quiet">ARCHIVED</span>
                    )}
                  </h3>
                  <div className="flex flex-wrap gap-2">
                    {!brief.is_default && !brief.archived && (
                      <Secondary
                        disabled={busy}
                        onClick={() =>
                          void act(async () => {
                            await post(`/briefs/${brief.id}/default`)
                          })
                        }
                        title="Runs that name no brief will use this one."
                      >
                        Make default
                      </Secondary>
                    )}
                    <Secondary
                      disabled={busy}
                      onClick={() => {
                        setEditing(isEditing ? null : brief.id)
                        setDraft(draftFrom(brief))
                      }}
                    >
                      {isEditing ? 'Cancel' : 'Edit'}
                    </Secondary>
                    {!brief.archived && (
                      <Secondary
                        disabled={busy}
                        onClick={() =>
                          void act(async () => {
                            await del(`/briefs/${brief.id}`)
                          })
                        }
                        title="Archives it. Runs that already cited it keep citing it."
                      >
                        Archive
                      </Secondary>
                    )}
                  </div>
                </div>

                {isEditing ? (
                  <div className="tp-settle mt-4">
                    <Editor
                      draft={draft}
                      onDraft={setDraft}
                      busy={busy}
                      submitLabel="Save brief"
                      onSubmit={() =>
                        void act(async () => {
                          await patch<Brief>(`/briefs/${brief.id}`, bodyFrom(draft))
                          setEditing(null)
                        })
                      }
                    />
                  </div>
                ) : (
                  <dl className="mt-4 border-t border-stock-rule">
                    <Field label="Offer">
                      {brief.offer ?? <span className="text-body-quiet">not stated</span>}
                    </Field>
                    <Field label="Audience">
                      {brief.audience ?? <span className="text-body-quiet">not stated</span>}
                    </Field>
                    <Field label="Qualifies">
                      {brief.qualifying_criteria ?? (
                        <span className="text-body-quiet">not stated</span>
                      )}
                    </Field>
                    <Field label="Disqualifies">
                      {brief.disqualifying_criteria ?? (
                        <span className="text-body-quiet">
                          not stated — the model has no way to hold back on a bad fit
                        </span>
                      )}
                    </Field>
                    <Field label="Tone">
                      {brief.tone ?? <span className="text-body-quiet">not stated</span>}
                    </Field>
                    <Field label="Company context">
                      {brief.company_context ?? <span className="text-body-quiet">not stated</span>}
                    </Field>
                    <Field label="Facts the model may assert">
                      {facts.length === 0 ? (
                        <span className="text-body-quiet">none — it has no claims to work from</span>
                      ) : (
                        <ul>
                          {facts.map((fact, index) => (
                            <li key={`${fact}-${index}`}>{fact}</li>
                          ))}
                        </ul>
                      )}
                    </Field>
                    <Field label="Last changed">{stamp(brief.updated_at)}</Field>
                  </dl>
                )}
              </div>
            )
          })}

        {state === 'ready' && briefs.length > 0 && (
          <p className="record mt-4 text-body-quiet">
            {count(briefs.length)} brief{briefs.length === 1 ? '' : 's'}
          </p>
        )}
      </div>
    </div>
  )
}

function Editor({
  draft,
  onDraft,
  busy,
  submitLabel,
  onSubmit,
}: {
  draft: Draft
  onDraft: (next: Draft) => void
  busy: boolean
  submitLabel: string
  onSubmit: () => void
}): ReactNode {
  const set = (key: keyof Draft) => (value: string) => onDraft({ ...draft, [key]: value })

  return (
    <div className="max-w-2xl">
      <TextField id="tp-b-name" label="Name" value={draft.name} onChange={set('name')} />
      <AreaField
        id="tp-b-offer"
        label="Offer"
        hint="What you actually sell, in the words a buyer would recognise."
        rows={3}
        value={draft.offer}
        onChange={set('offer')}
      />
      <AreaField
        id="tp-b-audience"
        label="Audience"
        hint="Who it is for. Specific enough that a model can tell when a lead is not one of them."
        rows={3}
        value={draft.audience}
        onChange={set('audience')}
      />
      <AreaField
        id="tp-b-qualify"
        label="Qualifies a prospect"
        rows={3}
        value={draft.qualifying_criteria}
        onChange={set('qualifying_criteria')}
      />
      <AreaField
        id="tp-b-disqualify"
        label="Disqualifies a prospect"
        hint="The half people skip. Without it a model writes a confident pitch to somebody who was never going to buy, and you pay for it in complaints."
        rows={3}
        value={draft.disqualifying_criteria}
        onChange={set('disqualifying_criteria')}
      />
      <TextField id="tp-b-tone" label="Tone" value={draft.tone} onChange={set('tone')} />
      <AreaField
        id="tp-b-context"
        label="Company context"
        rows={3}
        value={draft.company_context}
        onChange={set('company_context')}
      />
      <AreaField
        id="tp-b-facts"
        label="Facts the model may assert, one per line"
        hint="These will be sent to strangers with your domain on them. Put nothing here you could not defend."
        rows={5}
        value={draft.facts}
        onChange={set('facts')}
      />
      <div className="mt-4">
        <Primary disabled={busy || draft.name.trim() === ''} onClick={onSubmit}>
          {submitLabel}
        </Primary>
      </div>
    </div>
  )
}
