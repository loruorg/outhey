import { ArrowLeft, ArrowUpRight, Check, Play, Trash2 } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { api } from '../../lib/session'
import { Conditions, Steps } from './Steps'
import {
  message,
  triggers,
  type Flow,
  type Label,
  type Roster,
  type Outcome,
  type Rule,
  type Saved,
} from './rules'

type Preview = Outcome & { previews: (string | null)[] }
type Props = {
  initial: Rule
  members: Roster[]
  labels: Label[]
  onLabel: (label: Label) => void
  onClose: () => void
  onSave: (saved: Saved) => void
  onDelete: (id: string) => void
}
const example = {
  sender: 'alex@example.com',
  subject: 'Re: Product tour',
  campaign: 'Product tour',
  body: 'What is the price for a team of four?',
}

export default function Editor({ initial, members, labels, onLabel, onClose, onSave, onDelete }: Props) {
  const [rule, setRule] = useState(initial)
  const [sample, setSample] = useState(example)
  const [result, setResult] = useState<Preview>()
  const [issue, setIssue] = useState('')
  const [testing, setTesting] = useState(false)
  const [pending, setPending] = useState(false)
  const [discard, setDiscard] = useState<'cancel' | 'delete'>()
  const flow = rule.definition
  function update(change: Partial<Flow>) {
    setRule((previous) => ({ ...previous, definition: { ...previous.definition, ...change } }))
    setResult(undefined)
    setIssue('')
  }
  async function perform(action: 'test' | 'save' | 'delete') {
    setPending(true)
    setIssue('')
    const path = '/api/v1/automations'
    try {
      if (action === 'test') {
        setTesting(true)
        setResult(
          await api<Preview>(path + '/test', {
            method: 'POST',
            body: JSON.stringify({ sample, definition: flow }),
          }),
        )
      } else if (action === 'delete' && rule.id) {
        await api<void>(path + '/' + rule.id + '?revision=' + rule.revision, { method: 'DELETE' })
        onDelete(rule.id)
      } else {
        const { id, ...body } = rule
        onSave(
          await api<Saved>(id ? path + '/' + id : path, {
            method: id ? 'PUT' : 'POST',
            body: JSON.stringify(body),
          }),
        )
      }
    } catch (error) {
      setIssue(message(error))
    } finally {
      setPending(false)
      setDiscard(undefined)
    }
  }
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!pending) void perform('save')
  }
  function cancel() {
    if (JSON.stringify(rule) === JSON.stringify(initial)) onClose()
    else setDiscard('cancel')
  }
  const canTest =
    flow.actions.length > 0 &&
    !pending &&
    [...flow.actions, ...flow.otherwise].every(
      (item) => (item.kind !== 'assign' || item.user_id) && (item.kind !== 'label' || item.label_id),
    )
  return (
    <form onSubmit={submit}>
      <div className="ar-tools">
        <button type="button" disabled={pending} onClick={cancel}>
          <ArrowLeft />
          Rules
        </button>
        <span className="ar-fill" />
        {rule.id && (
          <button type="button" disabled={pending} onClick={() => setDiscard('delete')}>
            <Trash2 />
            Delete
          </button>
        )}
        <button
          type="button"
          disabled={pending}
          aria-expanded={testing}
          onClick={() => setTesting(!testing)}
        >
          <Play />
          Test
        </button>
        <button className="ar-primary" type="submit" disabled={pending || !!discard}>
          <Check />
          Save rule
        </button>
      </div>
      {discard && (
        <div className="ar-row ar-confirm" role="alert">
          <span>
            {discard === 'delete' ? 'Delete this rule and its history?' : 'Discard unsaved changes?'}
          </span>
          <button
            className="ar-danger"
            type="button"
            disabled={pending}
            onClick={() => (discard === 'delete' ? void perform('delete') : onClose())}
          >
            {discard === 'delete' ? 'Delete rule' : 'Discard'}
          </button>
          <button type="button" disabled={pending} onClick={() => setDiscard(undefined)}>
            Keep editing
          </button>
        </div>
      )}
      {issue && <p role="alert">{issue}</p>}
      <fieldset disabled={pending || !!discard} className="ar-grid">
        <div className="ar-flow">
          <section className="ar-block">
            <div className="ar-row">
              <label className="ar-fill">
                Rule name
                <input
                  value={rule.name}
                  required
                  maxLength={100}
                  onChange={(event) => setRule({ ...rule, name: event.currentTarget.value })}
                  placeholder="Name this rule"
                />
              </label>
              <label className="ar-toggle">
                <input
                  type="checkbox"
                  role="switch"
                  checked={rule.enabled}
                  onChange={(event) => setRule({ ...rule, enabled: event.currentTarget.checked })}
                />
                {rule.enabled ? 'Active' : 'Paused'}
              </label>
            </div>
            <label>
              Run when
              <select
                value={flow.trigger}
                onChange={(event) => update({ trigger: event.currentTarget.value as Flow['trigger'] })}
              >
                {Object.entries(triggers).map(([key, title]) => (
                  <option key={key} value={key}>
                    {title}
                  </option>
                ))}
              </select>
            </label>
            {flow.trigger !== 'reply' &&
              [...flow.actions, ...flow.otherwise].some((item) => item.kind === 'draft') && (
                <p role="alert">Remove the reply suggestion. This trigger cannot create one.</p>
              )}
          </section>
          <Conditions flow={flow} update={update} />
          <div className="ar-branches">
            <Steps
              branch="actions"
              {...{ labels, members, onLabel, flow, update }}
              selected={result?.matched}
            />
            {flow.conditions.length > 0 && (
              <Steps
                branch="otherwise"
                {...{ labels, members, onLabel, flow, update }}
                selected={result ? !result.matched : undefined}
              />
            )}
          </div>
          <p>
            Use {'{{sender}}'}, {'{{subject}}'} and {'{{campaign}}'} in tasks, notes and reply suggestions.
          </p>
        </div>
        <aside className="ar-sample">
          {testing ? (
            <>
              <h3>
                Test a{' '}
                {flow.trigger === 'reply'
                  ? 'personal reply'
                  : flow.trigger === 'auto_reply'
                    ? 'reply from an autoresponder'
                    : 'request to unsubscribe'}
              </h3>
              <p>Test the conditions and preview the actions. This changes no records.</p>
              {(['sender', 'subject', 'campaign', 'body'] as const).map((key) => {
                const values = {
                  value: sample[key],
                  onChange: (event: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => {
                    setSample({ ...sample, [key]: event.currentTarget.value })
                    setResult(undefined)
                  },
                }
                return (
                  <label key={key}>
                    {
                      {
                        sender: 'Sender email',
                        subject: 'Subject',
                        campaign: 'Campaign name',
                        body: 'Reply text',
                      }[key]
                    }
                    {key === 'body' ? <textarea {...values} rows={4} /> : <input {...values} />}
                  </label>
                )
              })}
              <button
                type="button"
                className="ar-primary"
                disabled={!canTest}
                onClick={() => void perform('test')}
              >
                <Play />
                Run test
              </button>
              {result && (
                <div className="ar-result" role="status">
                  <strong>{result.matched ? 'Matched' : 'No match'}</strong>
                  {result.results.length === 0 && <p>No actions.</p>}
                  {result.results.map((outcome, i) => (
                    <div key={i}>
                      <span>{outcome.action}</span>
                      {outcome.issue && <p role="alert">{outcome.issue}</p>}
                      {result.previews[i] && <p className="ar-text">{result.previews[i]}</p>}
                    </div>
                  ))}
                </div>
              )}
            </>
          ) : (
            <>
              <h3>When the rule runs</h3>
              <p>Outhey checks new messages from the lead in each conversation. It skips quoted text.</p>
              <p>
                {rule.enabled
                  ? 'The rule starts when you save it.'
                  : 'This rule stays paused until you turn it on.'}
              </p>
              <button type="button" onClick={() => setTesting(true)}>
                <Play />
                Try a sample
              </button>
              <section className="ar-webhook">
                <h3>Send a webhook</h3>
                <p>
                  In Integrations, choose{' '}
                  <strong>
                    {flow.trigger === 'auto_reply' ? 'Auto reply received' : 'Reply received'}
                  </strong>{' '}
                  and select a campaign.
                  {flow.trigger === 'unsubscribe' && ' This event includes all personal replies.'}
                </p>
                <p>Webhooks use their own filters. They still run when this rule is paused.</p>
                <a href="/app/integrations" target="_blank" rel="noopener noreferrer">
                  Open integrations <ArrowUpRight aria-hidden="true" />
                </a>
              </section>
            </>
          )}
        </aside>
      </fieldset>
    </form>
  )
}
