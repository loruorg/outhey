import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { ArrowUpRight, RefreshCw } from 'lucide-react'
import { api } from '../../lib/session'
import type { ModelStatus as Model } from '../ai/types'
import { message, type Label } from './rules'

type Agent = { id: string; name: string; mode: string; enabled: boolean }
type Draft = {
  id: string
  agent_id: string
  thread_id: string
  model_id: string | null
  generated_body_text: string | null
  escalation_reason: string | null
  created_at: string
}
type Setup = { model: Model; allowKeys: boolean; agents: Agent[] }
type Props = { labels: Label[]; onLabel: (value: Label) => void }
type List<T> = { data: T[] }
type Info = { features: { workspace_provider_keys: boolean } }
const provider = '/api/v1/providers/llm/openrouter'
const write = (body: object, method = 'POST') => ({ method, body: JSON.stringify(body) })

function values(event: FormEvent<HTMLFormElement>) {
  event.preventDefault()
  const fields = new FormData(event.currentTarget)
  return (name: string) => String(fields.get(name) ?? '').trim()
}

export default function Assistant({ labels, onLabel }: Props) {
  const [setup, setSetup] = useState<Setup>()
  const [queue, setQueue] = useState('pending')
  const [drafts, setDrafts] = useState<Draft[]>([])
  const [issue, setIssue] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  const [selected, setSelected] = useState('')
  const label = labels.find((item) => item.id === selected)
  const liveLabels = labels.filter((item) => item.ai_auto_apply)
  const openRouter = setup?.model.provider === 'openrouter'
  const capped = setup?.model.limit_resets_at
  const ready = !!(openRouter && setup.model.configured && setup.model.model_id && !capped)
  const custom = openRouter && setup.model.source === 'workspace_provider'
  const update = useCallback(
    async (perform?: () => Promise<string>) => {
      setBusy(true)
      setNotice('')
      setIssue('')
      try {
        if (perform) setNotice(await perform())
        const [model, info, agents, list] = await Promise.all([
          api<Model>('/api/v1/ai/model'),
          api<Info>('/api/v1/system/info'),
          api<List<Agent>>('/api/v1/agents?type=reply'),
          api<List<Draft>>('/api/v1/agent_approvals?status=' + queue),
        ])
        setDrafts(list.data)
        setSetup({ model, allowKeys: info.features.workspace_provider_keys, agents: agents.data })
      } catch (error) {
        setIssue(message(error))
      } finally {
        setBusy(false)
      }
    },
    [queue],
  )
  useEffect(() => {
    void update()
  }, [update])

  function saveProvider(event: FormEvent<HTMLFormElement>) {
    const get = values(event)
    const form = event.currentTarget
    void update(async () => {
      await api(
        provider,
        write(
          {
            display_name: 'OpenRouter',
            api_key: get('key') || undefined,
            options: { default_model: get('model') },
            priority: 0,
            enabled: true,
          },
          'PUT',
        ),
      )
      form.reset()
      return 'Workspace settings saved. No test request was sent.'
    })
  }
  function configureLabel(event: FormEvent<HTMLFormElement>) {
    const get = values(event)
    void update(async () => {
      const props = { description: get('description'), ai_auto_apply: true }
      const result = label
        ? await api<Label>('/api/v1/lead_labels/' + label.id, write(props, 'PATCH'))
        : await api<Label>(
            '/api/v1/lead_labels',
            write({ ...props, name: get('label'), polarity: get('polarity') }),
          )
      onLabel(result)
      setSelected(result.id)
      return 'Saved the definition for ' + result.name + '.'
    })
  }
  function createAgent(event: FormEvent<HTMLFormElement>) {
    const get = values(event)
    const form = event.currentTarget
    void update(async () => {
      await api<Agent>(
        '/api/v1/agents',
        write({
          type: 'reply',
          name: get('agent'),
          model_provider: 'openrouter',
          only_trigger_label_ids: get('scope') ? [get('scope')] : [],
          business_days_only: false,
          handle_follow_ups: true,
        }),
      )
      form.reset()
      return 'Assistant created. Turn it on to start drafting replies.'
    })
  }
  function review(draft: Draft, approve: boolean) {
    void update(async () => {
      await api('/api/v1/agent_approvals/' + draft.id + (approve ? '/approve' : '/reject'), write({}))
      if (approve) location.assign('/app/inbox?thread=' + draft.thread_id)
      return approve ? 'Draft saved in the conversation.' : 'Draft dismissed.'
    })
  }
  return (
    <>
      <div className="ar-row">
        <h2>Reply assistant</h2>
        <button type="button" disabled={busy} onClick={() => void update()}>
          <RefreshCw className={busy ? 'ar-spin' : ''} />
          Refresh
        </button>
      </div>
      {issue && <p role="alert">{issue}</p>}
      {notice && <p role="status">{notice}</p>}
      {!setup && busy && <p role="status">Loading settings…</p>}
      {setup && (
        <div className="ar-assistant">
          <div className="ar-flow">
            <section className="ar-block">
              <div className="ar-row">
                <h3>Drafts</h3>
                <select
                  value={queue}
                  disabled={busy}
                  aria-label="Draft status"
                  onChange={(event) => {
                    setDrafts([])
                    setQueue(event.target.value)
                  }}
                >
                  <option value="pending">For review</option>
                  <option value="escalated">Needs a decision</option>
                  <option value="blocked">Blocked</option>
                  <option value="approved">Added to inbox</option>
                  <option value="rejected">Dismissed</option>
                </select>
              </div>
              {!drafts.length && (
                <p>
                  {queue === 'pending'
                    ? 'No drafts to review. Each draft needs a reply with a verified label and a confidence score of at least 85%.'
                    : 'No drafts with this status.'}
                </p>
              )}
              {drafts.map((draft) => (
                <article key={draft.id} className="ar-result">
                  <div className="ar-row">
                    <strong>
                      {setup.agents.find((agent) => agent.id === draft.agent_id)?.name ?? 'Reply assistant'}
                    </strong>
                    <time dateTime={draft.created_at}>{new Date(draft.created_at).toLocaleString()}</time>
                  </div>
                  {draft.escalation_reason && (
                    <p>Review reason · {draft.escalation_reason.replaceAll('_', ' ')}</p>
                  )}
                  <div className="ar-text">
                    {draft.generated_body_text ?? 'Open the conversation to review the original message.'}
                  </div>
                  <div className="ar-row">
                    <a href={'/app/inbox?thread=' + draft.thread_id}>
                      Conversation
                      <ArrowUpRight />
                    </a>
                    {(queue === 'pending' || queue === 'escalated') && (
                      <>
                        <button type="button" disabled={busy} onClick={() => review(draft, false)}>
                          Dismiss
                        </button>
                        <button
                          type="button"
                          className="ar-primary"
                          disabled={busy || !draft.generated_body_text}
                          onClick={() => review(draft, true)}
                        >
                          Edit in inbox
                        </button>
                      </>
                    )}
                  </div>
                </article>
              ))}
              <p>You can edit approved drafts in the inbox. You choose when to send them.</p>
            </section>
            <section className="ar-block">
              <h3>Assistants</h3>
              {setup.agents.map((agent) => (
                <div className="ar-row" key={agent.id}>
                  <strong>{agent.name}</strong>
                  <button
                    type="button"
                    disabled={
                      busy || (!agent.enabled && (!ready || !liveLabels.length || agent.mode !== 'review'))
                    }
                    onClick={() =>
                      void update(async () => {
                        await api(
                          '/api/v1/agents/' + agent.id + '/enabled',
                          write({ enabled: !agent.enabled }, 'PUT'),
                        )
                        return agent.name + (agent.enabled ? ' is off.' : ' is on.')
                      })
                    }
                  >
                    {agent.enabled ? 'Turn off' : 'Turn on'}
                  </button>
                </div>
              ))}
              <p>
                Each assistant uses the{' '}
                <a className="ar-inline" href="/app/ai">
                  default brief
                </a>{' '}
                for facts and tone.
              </p>
              {capped ? (
                <p>
                  The server reached its monthly model request limit. Drafts resume on{' '}
                  {new Date(capped).toLocaleString()}.
                </p>
              ) : !ready || !liveLabels.length ? (
                <p>Connect OpenRouter and define a label to start.</p>
              ) : (
                <form className="ar-step" onSubmit={createAgent}>
                  <label>
                    Assistant name
                    <input name="agent" maxLength={80} placeholder="Sales desk" required />
                  </label>
                  <label>
                    Draft for
                    <select name="scope">
                      <option value="">All enabled labels</option>
                      {liveLabels.map((item) => (
                        <option key={item.id} value={item.id}>
                          {item.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <button className="ar-add" disabled={busy}>
                    Create assistant
                  </button>
                </form>
              )}
            </section>
          </div>
          <div className="ar-flow">
            <section className="ar-block">
              <div className="ar-row">
                <h3>OpenRouter</h3>
                <strong className={ready ? 'ar-good' : ''}>
                  {ready ? 'Configured' : capped ? 'Monthly limit reached' : 'Off'}
                </strong>
              </div>
              {ready && (
                <p>
                  {setup.model.model_id} · {custom ? 'Workspace key' : 'Instance key'}
                </p>
              )}
              <p>
                OpenRouter receives the reply text and label definitions. Draft requests also include the
                brief.
              </p>
              {setup.allowKeys ? (
                <details open={!ready}>
                  <summary>{custom ? 'Update workspace key' : 'Set workspace key'}</summary>
                  <form className="ar-step" onSubmit={saveProvider}>
                    <label>
                      Model ID
                      <input
                        name="model"
                        required
                        maxLength={200}
                        defaultValue={openRouter ? (setup.model.model_id ?? '') : ''}
                        placeholder="provider/model"
                      />
                    </label>
                    <label>
                      API key
                      <input
                        name="key"
                        type="password"
                        autoComplete="off"
                        maxLength={8192}
                        required={!(ready && custom)}
                        placeholder={ready && custom ? 'Keep saved key' : ''}
                      />
                    </label>
                    <p>The workspace key also applies to AI prompts.</p>
                    <button className="ar-add" disabled={busy}>
                      Save settings
                    </button>
                    {custom && (
                      <button
                        type="button"
                        className="ar-danger"
                        disabled={busy}
                        onClick={() => {
                          if (
                            window.confirm(
                              'Remove the workspace key? Outhey will use the instance settings.',
                            )
                          )
                            void update(async () => {
                              await api(provider, { method: 'DELETE' })
                              return 'Workspace key removed.'
                            })
                        }}
                      >
                        Remove workspace key
                      </button>
                    )}
                  </form>
                </details>
              ) : (
                !ready &&
                !capped && (
                  <p>
                    Set TP_LLM_PROVIDER to openrouter on the server. Set TP_LLM_MODEL and TP_LLM_API_KEY.
                  </p>
                )
              )}
            </section>
            <section className="ar-block">
              <h3>Reply labels</h3>
              <p>
                Enable a label to classify new replies from leads. You can use labels without an assistant.
              </p>
              {liveLabels.map((item) => (
                <div className="ar-row" key={item.id}>
                  <strong>{item.name}</strong>
                  <button
                    type="button"
                    disabled={busy}
                    aria-label={'Disable ' + item.name}
                    onClick={() =>
                      void update(async () => {
                        onLabel(
                          await api<Label>(
                            '/api/v1/lead_labels/' + item.id,
                            write({ ai_auto_apply: false }, 'PATCH'),
                          ),
                        )
                        return item.name + ' is off.'
                      })
                    }
                  >
                    Disable
                  </button>
                </div>
              ))}
              <form className="ar-step" onSubmit={configureLabel}>
                <label>
                  Label
                  <select value={selected} onChange={(event) => setSelected(event.target.value)}>
                    <option value="">New label</option>
                    {labels.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.name}
                      </option>
                    ))}
                  </select>
                </label>
                {!label && (
                  <>
                    <label>
                      Name
                      <input required name="label" maxLength={100} placeholder="Pricing question" />
                    </label>
                    <label>
                      Sentiment
                      <select name="polarity">
                        <option value="neutral">Neutral</option>
                        <option value="positive">Positive</option>
                        <option value="negative">Negative</option>
                      </select>
                    </label>
                  </>
                )}
                <label>
                  Apply when
                  <textarea
                    key={selected}
                    name="description"
                    minLength={10}
                    maxLength={1000}
                    required
                    rows={3}
                    defaultValue={label?.description ?? ''}
                    placeholder="The sender asks about prices or payment terms."
                  />
                </label>
                <button disabled={busy} className="ar-add">
                  {label?.ai_auto_apply ? 'Save definition' : 'Enable label'}
                </button>
              </form>
            </section>
          </div>
        </div>
      )}
    </>
  )
}
