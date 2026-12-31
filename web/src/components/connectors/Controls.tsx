import { Check, Copy, Search, X } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'

interface DialogProps {
  title: string
  close: () => void
  busy: boolean
  children: ReactNode
  error?: string
}

export function Panel({ title, close, busy, children, error }: DialogProps) {
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const node = dialog.current
    node?.showModal()
    return () => node?.close()
  }, [])
  return (
    <dialog
      ref={dialog}
      className="connect-panel"
      aria-labelledby="integration-title"
      onCancel={(event) => {
        event.preventDefault()
        if (!busy) close()
      }}
    >
      <div className="connect-head">
        <h2 id="integration-title">{title}</h2>
        <button type="button" className="connect-button" disabled={busy} onClick={close} aria-label="Close">
          <X size={18} />
        </button>
      </div>
      {children}
      {error && (
        <p className="connect-alert" role="alert">
          {error}
        </p>
      )}
    </dialog>
  )
}

export function OneTime({ value, close }: { value: string; close: () => void }) {
  const [copy, setCopy] = useState<'ready' | 'copied' | 'failed'>('ready')
  const field = useRef<HTMLInputElement>(null)
  async function copyValue() {
    try {
      await navigator.clipboard.writeText(value)
      setCopy('copied')
    } catch {
      setCopy('failed')
      requestAnimationFrame(() => field.current?.select())
    }
  }
  return (
    <>
      <p>Save this value in your password manager. You cannot view it again after you close this window.</p>
      <div className="connect-line">
        <input
          ref={field}
          autoComplete="off"
          readOnly
          type={copy === 'failed' ? 'text' : 'password'}
          aria-label="Secret"
          value={value}
        />
        <button className="secondary" onClick={() => void copyValue()}>
          {copy === 'copied' ? <Check size={15} /> : <Copy size={15} />}{' '}
          {copy === 'copied' ? 'Copied' : 'Copy'}
        </button>
      </div>
      {copy === 'failed' && (
        <p role="alert">Clipboard access failed. Select and copy the value manually.</p>
      )}
      <div className="connect-actions">
        <button className="action" onClick={close}>
          Done
        </button>
      </div>
    </>
  )
}

interface Choice {
  id: string
  name: string
  hint: string
  review?: boolean
}

export function Choices({
  label,
  items,
  values,
  setValues,
  limit = Infinity,
}: {
  label: string
  items: Choice[]
  values: string[]
  setValues: (next: string[]) => void
  limit?: number
}) {
  const [query, setQuery] = useState('')
  const term = query.trim().toLowerCase()
  const filtered = items.filter((item) =>
    [item.id, item.name, item.hint].join(' ').toLowerCase().includes(term),
  )
  return (
    <fieldset>
      <legend>
        {label} ({values.length} selected)
      </legend>
      <label className="connect-search">
        <Search size={16} aria-hidden="true" />
        <input
          type="search"
          aria-label={'Filter ' + label.toLowerCase()}
          placeholder={'Filter ' + label.toLowerCase()}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
        />
      </label>
      <div className="connect-choices">
        {filtered.map((item) => {
          const selected = values.includes(item.id)
          return (
            <label key={item.id} className="connect-choice">
              <input
                type="checkbox"
                checked={selected}
                disabled={!selected && values.length >= limit}
                onChange={() =>
                  setValues(selected ? values.filter((value) => value !== item.id) : [...values, item.id])
                }
              />
              <span>
                {item.name}
                <small>{item.hint}</small>
                {item.review && (
                  <small className="connect-warn">This permission allows sensitive changes.</small>
                )}
              </span>
            </label>
          )
        })}
        {!filtered.length && <p>No matches. Try a different search.</p>}
      </div>
    </fieldset>
  )
}
