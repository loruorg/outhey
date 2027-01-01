import {
  Archive,
  ArrowUpRight,
  CalendarCheck,
  ClipboardList,
  Copy,
  FilePenLine,
  History,
  ListFilter,
  MailMinus,
  MailOpen,
  MessageSquareText,
  Pause,
  Play,
  Plus,
  RefreshCw,
  StickyNote,
} from 'lucide-react'
import { useCallback, useEffect, useState } from 'react'
import { api } from '../../lib/session'
import Editor from './Editor'
import Assistant from './Assistant'
import {
  message,
  newRule,
  recipes,
  triggers,
  actions,
  type Rule,
  type Saved,
  type Run,
  type Label,
  type Roster,
} from './rules'
import './automations.css'

type Data = { data: Saved[]; history: Run[] }

function Route({ rule }: { rule: Rule }) {
  const Start = { reply: MailOpen, auto_reply: CalendarCheck, unsubscribe: MailMinus }[
    rule.definition.trigger
  ]
  const symbols = { task: ClipboardList, draft: FilePenLine, note: StickyNote, archive: Archive }
  return (
    <span aria-hidden="true" className="ar-route">
      <Start />
      {rule.definition.actions.map((item, index) => {
        const Icon =
          item.kind === 'task' || item.kind === 'draft' || item.kind === 'note' || item.kind === 'archive'
            ? symbols[item.kind]
            : null
        return Icon ? (
          <span key={index}>
            <Icon />
          </span>
        ) : null
      })}
    </span>
  )
}

export default function Automations() {
  const [data, setData] = useState<Data>()
  const [labels, setLabels] = useState<Label[]>([])
  const [members, setMembers] = useState<Roster[]>([])
  const [editing, setEditing] = useState<Rule>()
  const [issue, setIssue] = useState('')
  const [notice, setNotice] = useState('')
  const [tab, setTab] = useState<'rules' | 'history' | 'assistant'>('rules')
  const [busy, setBusy] = useState(false)
  const [filter, setFilter] = useState('')
  const load = useCallback(async () => {
    setBusy(true)
    setIssue('')
    try {
      const [result, roster, catalog] = await Promise.all([
        api<Data>('/api/v1/automations'),
        api<{ data: Roster[] }>('/api/v1/members?limit=200'),
        api<{ data: Label[] }>('/api/v1/lead_labels?limit=100'),
      ])
      setData(result)
      setMembers(roster.data.filter((person) => person.status === 'active'))
      setLabels(
        catalog.data.filter(
          (item) => !['meeting_booked', 'meeting_completed', 'won', 'lost'].includes(item.system_key ?? ''),
        ),
      )
    } catch (error) {
      setIssue(message(error))
    } finally {
      setBusy(false)
    }
  }, [])
  useEffect(() => {
    if (new URLSearchParams(location.search).get('tab') === 'assistant') setTab('assistant')
    void load()
  }, [load])
  function edit(rule: Rule) {
    setEditing(rule)
    setIssue('')
    setNotice('')
  }
  function saved(rule: Saved) {
    setEditing(undefined)
    setData(
      (current) =>
        current && { ...current, data: [rule, ...current.data.filter((item) => item.id !== rule.id)] },
    )
    setNotice(rule.name + (rule.enabled ? ' is active.' : ' is paused.'))
  }
  async function toggle(rule: Saved) {
    setBusy(true)
    setIssue('')
    setNotice('')
    const { id, ...body } = rule
    try {
      saved(
        await api<Saved>('/api/v1/automations/' + id, {
          method: 'PUT',
          body: JSON.stringify({ ...body, enabled: !body.enabled }),
        }),
      )
    } catch (error) {
      setIssue(message(error))
    } finally {
      setBusy(false)
    }
  }
  const runs = data?.history.filter((item) => !filter || item.automation_id === filter) ?? []
  return (
    <div className="ar">
      {editing ? (
        <Editor
          initial={editing}
          labels={labels}
          members={members}
          onClose={() => setEditing(undefined)}
          onLabel={(label) => setLabels((list) => [...list, label])}
          onSave={saved}
          onDelete={(id) => {
            setEditing(undefined)
            setData(
              (current) =>
                current && {
                  data: current.data.filter((item) => item.id !== id),
                  history: current.history.filter((item) => item.automation_id !== id),
                },
            )
            setFilter('')
            setNotice('Rule deleted.')
          }}
        />
      ) : (
        <>
          <div className="ar-tools ar-main-tools">
            <div className="tabs" role="group" aria-label="Automation views">
              <button type="button" aria-pressed={tab === 'rules'} onClick={() => setTab('rules')}>
                <ListFilter />
                Rules
              </button>
              <button
                type="button"
                aria-pressed={tab === 'history'}
                disabled={busy}
                onClick={() => {
                  setTab('history')
                  void load()
                }}
              >
                <History />
                History
              </button>
              <button
                type="button"
                aria-pressed={tab === 'assistant'}
                onClick={() => {
                  setTab('assistant')
                  setNotice('')
                }}
              >
                <MessageSquareText />
                Assistant
              </button>
            </div>
            <span className="ar-fill" />
            {tab !== 'assistant' && (
              <>
                <button
                  type="button"
                  disabled={busy}
                  aria-label="Refresh rules and history"
                  onClick={() => void load()}
                >
                  <RefreshCw className={busy ? 'ar-spin' : ''} />
                  <span className="ar-refresh-label">Refresh</span>
                </button>
                <button
                  type="button"
                  disabled={!data || busy}
                  className="ar-primary"
                  onClick={() => edit(newRule())}
                >
                  <Plus />
                  New rule
                </button>
              </>
            )}
          </div>
          {issue && (
            <p role="alert">
              {issue}{' '}
              <button type="button" onClick={() => void load()}>
                Retry
              </button>
            </p>
          )}
          {notice && <p role="status">{notice}</p>}
          {!data && !issue && <p role="status">Loading rules…</p>}
          {tab === 'assistant' ? (
            <Assistant
              labels={labels}
              onLabel={(label) =>
                setLabels((prev) => [label, ...prev.filter((item) => item.id !== label.id)])
              }
            />
          ) : tab === 'history' ? (
            <section className="ar-section">
              <div className="ar-row">
                <h2>Recent runs</h2>
                <select
                  value={filter}
                  aria-label="Filter history by rule"
                  onChange={(event) => setFilter(event.target.value)}
                >
                  <option value="">All rules</option>
                  {data?.data.map((rule) => (
                    <option key={rule.id} value={rule.id}>
                      {rule.name}
                    </option>
                  ))}
                </select>
              </div>
              {data && !runs.length && <p>No runs in the last 100 records for this selection.</p>}
              {runs.map((run, index) => (
                <article className="ar-log" key={index}>
                  <div className="ar-row">
                    <strong>{data?.data.find((item) => item.id === run.automation_id)?.name}</strong>
                    <time dateTime={run.created_at}>{new Date(run.created_at).toLocaleString()}</time>
                    <a href={'/app/inbox?thread=' + run.thread_id}>
                      Conversation <ArrowUpRight />
                    </a>
                  </div>
                  <p>
                    Version {run.revision} · {run.matched ? 'Matched' : 'No match'}
                    {!run.results.length ? ' · No actions' : ''}
                  </p>
                  {run.results.map((result, i) => (
                    <div key={i}>
                      {result.action}
                      {result.issue && <p role="alert">{result.issue}</p>}
                    </div>
                  ))}
                </article>
              ))}
            </section>
          ) : (
            <>
              {!!data?.data.length && (
                <section className="ar-section">
                  <h2>Reply rules</h2>
                  {data.data.map((rule) => (
                    <div className="ar-rule" key={rule.id}>
                      <button className="ar-link" type="button" disabled={busy} onClick={() => edit(rule)}>
                        <strong>{rule.name}</strong>
                        <span>
                          {triggers[rule.definition.trigger]} ·{' '}
                          {rule.definition.actions.map((item) => actions[item.kind]).join(', ')}
                        </span>
                      </button>
                      <div className="ar-row">
                        <span className={rule.enabled ? 'ar-good' : ''}>
                          {rule.enabled ? 'Active' : 'Paused'}
                        </span>
                        <button
                          type="button"
                          disabled={busy}
                          aria-label={(rule.enabled ? 'Pause ' : 'Activate ') + rule.name}
                          onClick={() => void toggle(rule)}
                        >
                          {rule.enabled ? <Pause /> : <Play />}
                        </button>
                        <button
                          type="button"
                          disabled={busy}
                          aria-label={'Duplicate ' + rule.name}
                          onClick={() => edit(newRule('Copy of ' + rule.name, rule.definition))}
                        >
                          <Copy />
                        </button>
                      </div>
                    </div>
                  ))}
                </section>
              )}
              <section className="ar-section">
                <h2>Start with a template</h2>
                <p>Set a rule for new replies from leads. Test it with a sample before you turn it on.</p>
                <div className="ar-recipes">
                  {recipes.map((rule) => (
                    <button
                      type="button"
                      className="ar-link"
                      disabled={!data || busy}
                      key={rule.name}
                      onClick={() => edit(rule)}
                    >
                      <Route rule={rule} />
                      <strong>
                        {rule.name}
                        <ArrowUpRight />
                      </strong>
                      <span>{rule.definition.actions.map((item) => actions[item.kind]).join(' · ')}</span>
                    </button>
                  ))}
                </div>
              </section>
            </>
          )}
        </>
      )}
    </div>
  )
}
