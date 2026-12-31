import { ArrowDown, ArrowUp, Plus, Trash2 } from 'lucide-react'
import { useState } from 'react'
import { api } from '../../lib/session'
import {
  actions,
  fields,
  operators,
  newAction,
  message,
  type Action,
  type Flow,
  type Condition,
  type Label,
  type Roster,
} from './rules'

type Choices = {
  members: Roster[]
  labels: Label[]
  onLabel: (label: Label) => void
}

export function Conditions({ flow, update }: { flow: Flow; update: (change: Partial<Flow>) => void }) {
  function change(index: number, value: Partial<Condition>) {
    update({
      conditions: flow.conditions.map((item, position) =>
        index === position ? { ...item, ...value } : item,
      ),
    })
  }
  const canRemoveLast = flow.otherwise.length === 0 || flow.conditions.length > 1
  return (
    <section className="ar-block">
      <div className="ar-row">
        <h3>Conditions</h3>
        {flow.conditions.length > 1 && (
          <select
            aria-label="Match conditions"
            value={flow.require_all ? 'all' : 'any'}
            onChange={(event) => update({ require_all: event.target.value === 'all' })}
          >
            <option value="all">Match all</option>
            <option value="any">Match any</option>
          </select>
        )}
      </div>
      {flow.conditions.length === 0 && <p>This rule applies to every message with this trigger.</p>}
      {flow.conditions.map((item, index) => (
        <div className="ar-condition" key={index}>
          <select
            aria-label={'Field ' + (index + 1)}
            value={item.field}
            onChange={(event) => change(index, { field: event.currentTarget.value as Condition['field'] })}
          >
            {Object.entries(fields).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
          <select
            aria-label={'Comparison ' + (index + 1)}
            value={item.operator}
            onChange={(event) =>
              change(index, { operator: event.currentTarget.value as Condition['operator'] })
            }
          >
            {Object.entries(operators).map(([id, name]) => (
              <option key={id} value={id}>
                {name}
              </option>
            ))}
          </select>
          <input
            aria-label={'Value ' + (index + 1)}
            value={item.value}
            required
            maxLength={256}
            onChange={(event) => change(index, { value: event.currentTarget.value })}
          />
          <button
            type="button"
            aria-label={'Remove condition ' + (index + 1)}
            disabled={!canRemoveLast}
            onClick={() =>
              update({ conditions: flow.conditions.filter((_, position) => position !== index) })
            }
          >
            <Trash2 />
          </button>
        </div>
      ))}
      {!canRemoveLast && <p>Remove the actions under Otherwise before you remove the last condition.</p>}
      {flow.conditions.length < 12 && (
        <button
          className="ar-add"
          type="button"
          onClick={() =>
            update({ conditions: [...flow.conditions, { field: 'body', operator: 'contains', value: '' }] })
          }
        >
          <Plus /> Add condition
        </button>
      )}
    </section>
  )
}

function LabelSelect({
  labels,
  onLabel,
  action,
  change,
}: Pick<Choices, 'labels' | 'onLabel'> & {
  action: Extract<Action, { kind: 'label' }>
  change: (action: Action) => void
}) {
  const [name, setName] = useState('')
  const [creating, setCreating] = useState(false)
  const [issue, setIssue] = useState('')
  async function add() {
    if (!name.trim()) return
    setCreating(true)
    setIssue('')
    try {
      const label = await api<Label>('/api/v1/lead_labels', {
        method: 'POST',
        body: JSON.stringify({ name: name.trim(), polarity: 'neutral' }),
      })
      onLabel(label)
      change({ kind: 'label', label_id: label.id })
      setName('')
    } catch (error) {
      setIssue(message(error))
    } finally {
      setCreating(false)
    }
  }
  return (
    <>
      <label>
        Conversation and lead label
        <select
          value={action.label_id}
          required
          onChange={(event) => change({ kind: 'label', label_id: event.currentTarget.value })}
        >
          <option value="">Select a label</option>
          {labels.map((label) => (
            <option key={label.id} value={label.id}>
              {label.name}
            </option>
          ))}
        </select>
      </label>
      <details>
        <summary>New neutral label</summary>
        <div className="ar-row">
          <input
            aria-label="New label name"
            value={name}
            maxLength={100}
            onChange={(event) => setName(event.currentTarget.value)}
          />
          <button type="button" onClick={() => void add()} disabled={creating || !name.trim()}>
            Create label
          </button>
        </div>
        {issue && <p role="alert">{issue}</p>}
      </details>
    </>
  )
}

type StepsProps = Choices & {
  branch: 'actions' | 'otherwise'
  flow: Flow
  update: (change: Partial<Flow>) => void
  selected?: boolean
}

export function Steps({ branch, flow, members, labels, onLabel, update, selected }: StepsProps) {
  const items = flow[branch]
  const set = (value: Action[]) => update({ [branch]: value })
  function move(index: number, offset: number) {
    const next = [...items]
    const [entry] = next.splice(index, 1)
    if (entry) next.splice(index + offset, 0, entry)
    set(next)
  }
  const heading = branch === 'otherwise' ? 'Otherwise' : flow.conditions.length ? 'If matched' : 'Actions'
  return (
    <section className="ar-block" aria-label={heading} data-selected={selected}>
      <h3>{heading}</h3>
      {items.length === 0 && <p>{branch === 'otherwise' ? 'No action.' : 'Choose at least one action.'}</p>}
      {items.map((item, index) => {
        const change = (next: Action) =>
          set(items.map((existing, position) => (position === index ? next : existing)))
        const key = heading + ', action ' + (index + 1)
        return (
          <div className="ar-step" key={index}>
            <div className="ar-row">
              <select
                aria-label={key}
                value={item.kind}
                onChange={(event) => change(newAction(event.currentTarget.value as Action['kind']))}
              >
                {Object.entries(actions).map(([id, name]) => (
                  <option key={id} value={id} disabled={id === 'draft' && flow.trigger !== 'reply'}>
                    {name}
                  </option>
                ))}
              </select>
              <div className="ar-arrows">
                {items.length > 1 && (
                  <>
                    <button
                      type="button"
                      aria-label={'Move up, ' + key}
                      onClick={() => move(index, -1)}
                      disabled={index === 0}
                    >
                      <ArrowUp />
                    </button>
                    <button
                      type="button"
                      aria-label={'Move down, ' + key}
                      onClick={() => move(index, 1)}
                      disabled={index === items.length - 1}
                    >
                      <ArrowDown />
                    </button>
                  </>
                )}
                <button
                  type="button"
                  aria-label={'Remove ' + key}
                  onClick={() => set(items.filter((_, position) => index !== position))}
                >
                  <Trash2 />
                </button>
              </div>
            </div>
            {item.kind === 'task' && (
              <>
                <label>
                  Task title
                  <input
                    value={item.title}
                    required
                    maxLength={200}
                    onChange={(event) => change({ ...item, title: event.currentTarget.value })}
                  />
                </label>
                <label>
                  Due in hours
                  <input
                    type="number"
                    value={item.due_hours}
                    min={0}
                    max={8760}
                    required
                    onChange={(event) => change({ ...item, due_hours: Number(event.currentTarget.value) })}
                  />
                </label>
                <p>
                  The current conversation owner gets this task. Assign the conversation first to choose the
                  owner.
                </p>
              </>
            )}
            {item.kind === 'label' && <LabelSelect {...{ action: item, labels, onLabel, change }} />}
            {item.kind === 'assign' && (
              <label>
                Workspace member
                <select
                  value={item.user_id}
                  required
                  onChange={(event) => change({ ...item, user_id: event.currentTarget.value })}
                >
                  <option value="">Select a member</option>
                  {members.map((member) => (
                    <option key={member.user_id} value={member.user_id}>
                      {member.name}
                    </option>
                  ))}
                </select>
              </label>
            )}
            {(item.kind === 'note' || item.kind === 'draft') && (
              <>
                <label>
                  {item.kind === 'draft' ? 'Reply for review' : 'Internal note'}
                  <textarea
                    rows={3}
                    required
                    maxLength={4000}
                    value={item.text}
                    onChange={(event) => change({ ...item, text: event.currentTarget.value })}
                  />
                </label>
                {item.kind === 'draft' && (
                  <p>The suggestion appears in the conversation notes. A person must send it.</p>
                )}
              </>
            )}
            {item.kind === 'stop' && <p>Cancel pending follow-ups for this lead in this campaign.</p>}
          </div>
        )
      })}
      {items.length < 12 && (
        <button type="button" className="ar-add" onClick={() => set([...items, newAction('task')])}>
          <Plus />
          Add action
        </button>
      )}
    </section>
  )
}
