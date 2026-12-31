import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { X } from 'lucide-react'
import { api } from '../../lib/session'
import type { Lead } from '../leads/types'
import { fetchMemberNames } from './api'
import './forms.css'

export function failure(e: unknown) {
  return e instanceof Error ? e.message : 'Check your connection and try again.'
}

export function Editor({
  title,
  children,
  submit,
  onClose,
  onSave,
}: {
  title: string
  children: ReactNode
  submit: string
  onClose: () => void
  onSave: (data: FormData) => Promise<void>
}) {
  const box = useRef<HTMLDialogElement>(null)
  const id = useId()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    const el = box.current
    el?.showModal()
    return () => el?.close()
  }, [])
  return (
    <dialog
      ref={box}
      aria-labelledby={id}
      className="work-dialog"
      onCancel={(event) => {
        event.preventDefault()
        if (!busy) onClose()
      }}
    >
      <form
        onSubmit={async (event) => {
          event.preventDefault()
          if (busy) return
          setError('')
          setBusy(true)
          try {
            await onSave(new FormData(event.currentTarget))
            onClose()
          } catch (e) {
            setError(failure(e))
            setBusy(false)
          }
        }}
      >
        <header className="work-line">
          <h2 id={id}>{title}</h2>
          <button
            className="work-button"
            type="button"
            aria-label="Close"
            disabled={busy}
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </header>
        <fieldset className="work-form" disabled={busy}>
          {children}
        </fieldset>
        {error && (
          <p className="work-error" role="alert">
            {error}
          </p>
        )}
        <footer className="work-line">
          <button type="button" className="work-button" disabled={busy} onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="work-button primary" disabled={busy}>
            {busy ? 'Saving…' : submit}
          </button>
        </footer>
      </form>
    </dialog>
  )
}

export function read(data: FormData, name: string) {
  return String(data.get(name) ?? '').trim() || undefined
}

export function ContactPicker({ leadId }: { leadId?: string }) {
  const [query, setQuery] = useState('')
  const [lead, setLead] = useState(leadId ?? '')
  const [results, setResults] = useState<Lead[]>([])
  const [error, setError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    const timer = window.setTimeout(async () => {
      try {
        const found = lead
          ? [await api<Lead>('leads/' + encodeURIComponent(lead), { signal: controller.signal })]
          : (
              await api<{ data: Lead[] }>('leads?limit=20&q=' + encodeURIComponent(query.trim()), {
                signal: controller.signal,
              })
            ).data
        if (!controller.signal.aborted) {
          setResults(found)
          setError('')
        }
      } catch (e) {
        if (!controller.signal.aborted) setError(failure(e))
      }
    }, 180)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [query, lead])
  return (
    <div className="work-split">
      <label>
        Find a contact
        <input
          type="search"
          placeholder="Name or email"
          value={query}
          onChange={(e) => {
            setQuery(e.target.value)
            setResults([])
            setLead('')
          }}
        />
      </label>
      <label>
        Contact
        <select name="lead_id" value={lead} onChange={(e) => setLead(e.target.value)}>
          <option value="">No contact</option>
          {lead && !results.some((row) => row.id === lead) && <option value={lead}>Linked contact</option>}
          {results.map((r) => (
            <option value={r.id} key={r.id}>
              {[r.first_name, r.last_name, r.email].filter(Boolean).join(' ') || r.company_name || r.id}
            </option>
          ))}
        </select>
      </label>
      {error && (
        <p className="work-error" role="alert">
          {error}
        </p>
      )}
    </div>
  )
}

export function OwnerPicker() {
  const [owners, setOwners] = useState(new Map<string, string>())
  useEffect(() => {
    const controller = new AbortController()
    void fetchMemberNames(controller.signal).then(setOwners)
    return () => controller.abort()
  }, [])
  return (
    <label>
      Owner
      <select name="owner">
        <option value="">Unassigned</option>
        {[...owners].map(([id, name]) => (
          <option key={id} value={id}>
            {name}
          </option>
        ))}
      </select>
    </label>
  )
}
