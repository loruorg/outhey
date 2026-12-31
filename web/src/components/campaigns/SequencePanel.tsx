import { useCallback, useEffect, useRef, useState } from 'react'
import { ArrowDown, ArrowUp, Check, Eye, FileText, Mail, Plus, Save, Trash2 } from 'lucide-react'
import { api } from '../../lib/session'
import type { Campaign } from './types'
import { Preview, Templates } from './Templates'
import { textToHtml } from './htmlPreview'
import {
  blankDelay,
  delayName,
  errorText,
  missingCopy,
  percentage,
  variantPayload,
  type BodyField,
  type Copy,
  type Delay,
  type Graph,
  type Step,
  type Variant,
} from './compose'

interface Props {
  campaign: Campaign
  onChanged: () => void
  onDirty: (dirty: boolean) => void
}

type Target = { step?: string; variant?: string }
const empty: Copy = { subject: '', body_text: '', body_html: '', weight: 100 }
const tags = [
  ['First name', '{{first_name|there}}'],
  ['Company', '{{company_name|your team}}'],
  ['Email', '{{email}}'],
  ['Job title', '{{title|your role}}'],
] as const

export default function SequencePanel({ campaign, onChanged, onDirty }: Props) {
  const base = '/campaigns/' + encodeURIComponent(campaign.id)
  const [graph, setGraph] = useState<Graph>()
  const [target, setTarget] = useState<Target>({})
  const [copy, setCopy] = useState<Copy>(empty)
  const [format, setFormat] = useState<BodyField>('body_text')
  const [delay, setDelay] = useState<Delay>(blankDelay(true))
  const [dirty, setDirty] = useState(false)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [error, setError] = useState('')
  const [panel, setPanel] = useState<'templates' | 'preview'>()
  const subject = useRef<HTMLInputElement>(null)
  const message = useRef<HTMLTextAreaElement>(null)
  const activeField = useRef<'subject' | BodyField>('body_text')
  const main = graph?.tracks.find((t) => t.kind === 'main')
  const steps = graph?.steps.filter((s) => s.track_id === main?.id) ?? []
  const step = steps.find((s) => s.id === target.step)
  const variant = step?.variants.find((v) => v.id === target.variant)
  const position = step ? steps.indexOf(step) : steps.length
  const draft = graph?.version.status === 'draft'
  const editable = campaign.status === 'draft' || campaign.status === 'paused'
  const canWrite = editable && draft
  const enabled = steps.filter((s) => s.enabled && s.type === 'email')
  const complete = Boolean(copy.subject.trim() && (copy.body_text.trim() || copy.body_html.trim()))
  const previewField: BodyField = copy[format].trim()
    ? format
    : format === 'body_html'
      ? 'body_text'
      : 'body_html'
  function switchFormat(next: BodyField) {
    activeField.current = next
    setFormat(next)
  }
  const other = (step?.variants ?? []).reduce(
    (sum, v) => sum + (v.id !== variant?.id && v.enabled && !v.paused_at ? v.weight : 0),
    0,
  )
  const select = useCallback(
    (next?: Step, item?: Variant, first = false) => {
      setTarget({ step: next?.id, variant: item?.id })
      switchFormat(item?.body_html && !item.body_text ? 'body_html' : 'body_text')
      setCopy(
        item
          ? {
              subject: item.subject ?? '',
              body_text: item.body_text ?? '',
              body_html: item.body_html ?? '',
              weight: item.weight,
            }
          : empty,
      )
      setDelay(next ?? blankDelay(first))
      setPanel(undefined)
      setDirty(false)
      onDirty(false)
      setError('')
      setNotice('')
    },
    [onDirty],
  )
  const refresh = useCallback(
    async (next?: Target, signal?: AbortSignal) => {
      const data = await api<Graph>(base + '/sequence', { signal })
      if (signal?.aborted) return
      setGraph(data)
      const track = data.tracks.find((t) => t.kind === 'main')
      const all = data.steps.filter((s) => s.track_id === track?.id)
      const entry = all.find((s) => s.id === next?.step) ?? all[0]
      const item = entry?.variants.find((v) => v.id === next?.variant) ?? entry?.variants[0]
      select(entry, item, !all.length)
    },
    [base, select],
  )
  useEffect(() => {
    const controller = new AbortController()
    void refresh(undefined, controller.signal).catch((cause: unknown) => {
      if (!controller.signal.aborted) setError(errorText(cause))
    })
    return () => controller.abort()
  }, [refresh])

  function change() {
    setDirty(true)
    onDirty(true)
    setNotice('')
    setError('')
  }

  function choose(next?: Step, item?: Variant) {
    if (busy || (dirty && !window.confirm('Discard your unsaved email changes?'))) return
    select(next, item, !steps.length)
  }

  async function mutate(action: () => Promise<Target | undefined>, note: string) {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const next = await action()
      onChanged()
      await refresh(next)
      if (next?.variant || next?.step) switchFormat(format)
      setNotice(note)
    } catch (cause) {
      setError(errorText(cause))
    } finally {
      setBusy(false)
    }
  }

  async function save() {
    const timing: Delay =
      position === 0
        ? blankDelay(true)
        : {
            delay_days: delay.delay_days,
            delay_hours: delay.delay_hours,
            delay_minutes: delay.delay_minutes,
            delay_day_basis: delay.delay_day_basis,
          }
    const content = variantPayload(copy, variant)
    if (!step) {
      const created = await api<Step>(base + '/steps', {
        method: 'POST',
        body: JSON.stringify({ ...timing, type: 'email', variants: [content] }),
      })
      return { step: created.id }
    }
    const path = base + '/steps/' + step.id
    if (Object.entries(timing).some(([key, value]) => step[key as keyof Delay] !== value)) {
      await api<Step>(path, { method: 'PATCH', body: JSON.stringify(timing) })
    }
    const saved = await api<Variant>(path + '/variants' + (variant ? '/' + variant.id : ''), {
      method: variant ? 'PATCH' : 'POST',
      body: JSON.stringify(content),
    })
    return { step: step.id, variant: saved.id }
  }

  function reorder(direction: number) {
    if (!step) return
    const order = steps.map((s) => s.id)
    order.splice(position, 1)
    order.splice(position + direction, 0, step.id)
    void mutate(async () => {
      await api(base + '/steps/reorder', {
        method: 'POST',
        body: JSON.stringify({ track_id: step.track_id, ordered_step_ids: order }),
      })
      return target
    }, 'Step order saved.')
  }

  function insert(text: string) {
    const key = activeField.current
    const input = key === 'subject' ? subject.current : message.current
    if (!input) return
    const start = input.selectionStart ?? copy[key].length
    const end = input.selectionEnd ?? start
    const value = copy[key].slice(0, start) + text + copy[key].slice(end)
    if (key === 'subject' && value.length > 255) {
      setError('Shorten the subject before you add a field.')
      return
    }
    setCopy({ ...copy, [key]: value })
    change()
    input.focus()
    requestAnimationFrame(() => input.setSelectionRange(start + text.length, start + text.length))
  }

  if (!graph)
    return <div className="cp-panel">{error ? <p role="alert">{error}</p> : <p>Loading sequence…</p>}</div>

  return (
    <section className="cp-stack">
      <div className="cp-row">
        <div>
          <h3>
            {draft ? 'Draft' : 'Published'} version {graph.version.version_no}
          </h3>
          <p>
            {editable
              ? draft
                ? 'Publish the sequence before you run the launch checks.'
                : 'New leads receive this version. Existing leads keep the version they started.'
              : campaign.status === 'active'
                ? 'Pause the campaign to edit the sequence.'
                : 'This sequence is read-only.'}
          </p>
        </div>
        {editable &&
          (draft ? (
            <button
              className="cp-btn cp-primary"
              disabled={busy || dirty || !enabled.length || enabled.some(missingCopy)}
              onClick={() =>
                void mutate(async () => {
                  await api(base + '/sequence/publish', { method: 'POST' })
                  return target
                }, 'Sequence published. The campaign has not started.')
              }
            >
              <Check /> Publish sequence
            </button>
          ) : (
            <button
              className="cp-btn"
              disabled={busy}
              onClick={() =>
                void mutate(async () => {
                  await api(base + '/sequence/versions', {
                    method: 'POST',
                    body: JSON.stringify({ parent_version_id: graph.version.id }),
                  })
                  return undefined
                }, 'Draft created. The live version is unchanged.')
              }
            >
              Edit a new version
            </button>
          ))}
      </div>
      <div className="cp-two">
        <aside className="cp-panel cp-stack cp-steps" aria-label="Email steps">
          {steps.map((s, i) => (
            <button
              key={s.id}
              aria-current={s === step ? 'step' : undefined}
              onClick={() => choose(s, s.variants[0])}
            >
              <span>
                <Mail size={15} />
                {s.type === 'email' ? 'Email' : s.type} {i + 1}
                {s.enabled ? '' : ' (off)'}
              </span>
              <strong>{s.variants[0]?.subject || 'No subject'}</strong>
              <small>
                {i ? delayName(s) : 'First available time'} · {s.variants.length}{' '}
                {s.variants.length === 1 ? 'variant' : 'variants'}
              </small>
            </button>
          ))}
          {!step && (
            <div className="cp-stack">
              <strong>{steps.length ? 'New follow-up' : 'First email'}</strong>
              <small>Save this email to add a step.</small>
            </div>
          )}
          {canWrite && step && (
            <button className="cp-btn" onClick={() => choose()}>
              <span>
                <Plus size={16} /> Add follow-up
              </span>
            </button>
          )}
        </aside>
        <div className="cp-stack cp-panel cp-motion" key={step?.id ?? 'new'}>
          {step && canWrite && (
            <div className="cp-row">
              <label className="cp-check">
                <input
                  type="checkbox"
                  disabled={busy || dirty}
                  checked={step.enabled}
                  onChange={() =>
                    void mutate(async () => {
                      await api(base + '/steps/' + step.id, {
                        method: 'PATCH',
                        body: JSON.stringify({ enabled: !step.enabled }),
                      })
                      return target
                    }, 'Step updated.')
                  }
                />{' '}
                Include this step
              </label>
              <div className="cp-inline">
                <button
                  className="cp-btn"
                  aria-label="Move step up"
                  disabled={busy || dirty || !position}
                  onClick={() => reorder(-1)}
                >
                  <ArrowUp />
                </button>
                <button
                  className="cp-btn"
                  aria-label="Move step down"
                  disabled={busy || dirty || position === steps.length - 1}
                  onClick={() => reorder(1)}
                >
                  <ArrowDown />
                </button>
                <button
                  className="cp-btn cp-danger"
                  aria-label="Delete step"
                  disabled={busy || dirty}
                  onClick={() => {
                    if (window.confirm('Delete this step and all of its variants?'))
                      void mutate(async () => {
                        await api(base + '/steps/' + step.id, { method: 'DELETE' })
                        return undefined
                      }, 'Step deleted.')
                  }}
                >
                  <Trash2 />
                </button>
              </div>
            </div>
          )}
          {step && (
            <nav className="cp-tabs" aria-label="Email variants">
              {step.variants.map((v) => (
                <button
                  key={v.id}
                  onClick={() => choose(step, v)}
                  aria-current={variant === v ? 'true' : undefined}
                >
                  Variant {v.label}
                  {!v.enabled || v.paused_at ? ' (off)' : ''}
                </button>
              ))}
              {canWrite && step.variants.length < 26 && (
                <button onClick={() => choose(step)} aria-current={!variant ? 'true' : undefined}>
                  <Plus />
                  New variant
                </button>
              )}
            </nav>
          )}
          {(!step || step.type === 'email') && (
            <form
              className="cp-stack"
              onSubmit={(event) => {
                event.preventDefault()
                if (complete && canWrite && !busy) void mutate(save, 'Email saved.')
              }}
            >
              <fieldset disabled={busy} className="cp-editor">
                <fieldset disabled={!canWrite} className="cp-editor">
                  {position > 0 && (
                    <div className="cp-inline">
                      <label className="cp-field">
                        Wait
                        <input
                          type="number"
                          min={0}
                          max={365}
                          required
                          value={delay.delay_days}
                          onChange={(e) => {
                            setDelay({ ...delay, delay_days: Number(e.target.value) })
                            change()
                          }}
                        />
                      </label>
                      <label className="cp-field" style={{ flexBasis: '130px' }}>
                        Day type
                        <select
                          value={delay.delay_day_basis}
                          onChange={(e) => {
                            setDelay({ ...delay, delay_day_basis: e.target.value })
                            change()
                          }}
                        >
                          <option value="sending_days">Sending days</option>
                          <option value="calendar_days">Calendar days</option>
                        </select>
                      </label>
                      <label className="cp-field">
                        Hours
                        <input
                          type="number"
                          min={0}
                          max={23}
                          required
                          value={delay.delay_hours}
                          onChange={(e) => {
                            setDelay({ ...delay, delay_hours: Number(e.target.value) })
                            change()
                          }}
                        />
                      </label>
                      <label className="cp-field">
                        Minutes
                        <input
                          type="number"
                          min={0}
                          max={59}
                          required
                          value={delay.delay_minutes}
                          onChange={(e) => {
                            setDelay({ ...delay, delay_minutes: Number(e.target.value) })
                            change()
                          }}
                        />
                      </label>
                    </div>
                  )}
                  <label className="cp-field">
                    Subject
                    <input
                      value={copy.subject}
                      ref={subject}
                      onFocus={() => {
                        activeField.current = 'subject'
                      }}
                      onChange={(e) => {
                        setCopy({ ...copy, subject: e.target.value })
                        change()
                      }}
                      maxLength={255}
                      required
                    />
                  </label>
                  {canWrite && (
                    <div className="cp-inline">
                      <span className="cp-muted">Insert</span>
                      {tags.map(([label, text]) => (
                        <button key={label} type="button" className="cp-btn" onClick={() => insert(text)}>
                          {label}
                        </button>
                      ))}
                    </div>
                  )}
                </fieldset>
                <div className="cp-row">
                  <div className="cp-tabs" role="group" aria-label="Message format">
                    <button
                      type="button"
                      aria-pressed={format === 'body_text'}
                      onClick={() => switchFormat('body_text')}
                    >
                      Plain text
                    </button>
                    <button
                      type="button"
                      aria-pressed={format === 'body_html'}
                      onClick={() => switchFormat('body_html')}
                    >
                      HTML
                    </button>
                  </div>
                  {canWrite &&
                    format === 'body_html' &&
                    !copy.body_html.trim() &&
                    copy.body_text.trim() && (
                      <button
                        type="button"
                        className="cp-btn"
                        onClick={() => {
                          setCopy({ ...copy, body_html: textToHtml(copy.body_text) })
                          change()
                        }}
                      >
                        Copy from plain text
                      </button>
                    )}
                </div>
                <label className="cp-field">
                  {format === 'body_html' ? 'HTML source' : 'Message'}
                  <textarea
                    readOnly={!canWrite}
                    key={format}
                    value={copy[format]}
                    ref={message}
                    className={format === 'body_html' ? 'cp-source' : undefined}
                    spellCheck={format === 'body_text'}
                    onFocus={() => {
                      activeField.current = format
                    }}
                    onChange={(e) => {
                      setCopy({ ...copy, [format]: e.target.value })
                      change()
                    }}
                    maxLength={100000}
                  />
                </label>
                {copy.body_html.trim() && (
                  <small>
                    {copy.body_text.trim()
                      ? 'Both formats are saved separately. Update both when you change the message.'
                      : 'This email has HTML only. Add plain text for readers who turn HTML off.'}
                  </small>
                )}
                {(other > 0 || copy.weight !== 100) && (
                  <div className="cp-inline">
                    <label className="cp-field">
                      Variant weight
                      <input
                        type="number"
                        min={1}
                        max={100}
                        disabled={!canWrite}
                        value={copy.weight}
                        required
                        onChange={(e) => {
                          setCopy({ ...copy, weight: Number(e.target.value) })
                          change()
                        }}
                      />
                    </label>
                    <div style={{ flex: '2 1 170px' }}>
                      <div className="cp-chart">
                        <div style={{ width: percentage(copy.weight, other) }} />
                      </div>
                      <p className="cp-muted">
                        {percentage(copy.weight, other)} of new assignments when enabled
                      </p>
                    </div>
                  </div>
                )}
              </fieldset>
              <div className="cp-row">
                <div className="cp-inline">
                  <button
                    className="cp-btn"
                    disabled={!complete || busy}
                    type="button"
                    aria-pressed={panel === 'preview'}
                    onClick={() => setPanel(panel === 'preview' ? undefined : 'preview')}
                  >
                    <Eye /> Preview
                  </button>
                  {canWrite && (
                    <button
                      className="cp-btn"
                      type="button"
                      disabled={busy}
                      aria-pressed={panel === 'templates'}
                      onClick={() => setPanel(panel === 'templates' ? undefined : 'templates')}
                    >
                      <FileText /> Templates
                    </button>
                  )}
                </div>
                {canWrite && (
                  <button className="cp-btn cp-primary" disabled={busy || !complete || !dirty}>
                    <Save />
                    {busy ? 'Saving…' : 'Save email'}
                  </button>
                )}
              </div>
            </form>
          )}
          {notice && (
            <p className="cp-good" role="status">
              {notice}
            </p>
          )}
          {error && <p role="alert">{error}</p>}
          {panel === 'templates' && (
            <Templates
              copy={copy}
              onUse={(text) => {
                setCopy({ ...copy, subject: text.subject, body_text: text.body_text })
                switchFormat('body_text')
                change()
                setPanel(undefined)
              }}
            />
          )}
          {panel === 'preview' && <Preview copy={copy} format={previewField} />}
          {(canWrite || campaign.status === 'active') && step && variant && step.variants.length > 1 && (
            <div className="cp-inline">
              <button
                className="cp-btn"
                disabled={busy || dirty}
                onClick={() =>
                  void mutate(async () => {
                    await api(base + '/steps/' + step.id + '/variants/' + variant.id + '/toggle', {
                      method: 'POST',
                      body: JSON.stringify({ enabled: Boolean(variant.paused_at) }),
                    })
                    return target
                  }, 'Variant updated.')
                }
              >
                {variant.paused_at ? 'Resume' : 'Pause'} variant {variant.label}
              </button>
              {canWrite && (
                <button
                  className="cp-btn cp-danger"
                  disabled={busy || dirty}
                  onClick={() => {
                    if (window.confirm('Delete variant ' + variant.label + '?'))
                      void mutate(async () => {
                        await api(base + '/steps/' + step.id + '/variants/' + variant.id, {
                          method: 'DELETE',
                        })
                        return { step: step.id }
                      }, 'Variant deleted.')
                  }}
                >
                  Delete variant
                </button>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
