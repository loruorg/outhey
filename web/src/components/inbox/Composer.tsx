import { useCallback, useEffect, useId, useRef, useState } from 'react'
import { X } from 'lucide-react'

/** What the operator wrote, and when they want it to leave. */
export interface ReplyDraft {
  body: string
  /** ISO-8601 instant to send at. `null` sends as soon as the queue allows. */
  sendAt: string | null
}

/** The originating mailbox, once it has been resolved. */
export interface ComposerMailbox {
  id: string
  address: string
  /** The mailbox state machine: `active`, `paused`, `retired`, … */
  status: string
  /** Every structural reason it may not send right now. Empty when nothing holds it. */
  blockers: string[]
}

/**
 * The API speaks RFC 9457, so the text worth showing an operator is in
 * `detail`. Falling back to the status code alone is a last resort — "HTTP 500"
 * tells nobody anything they can act on.
 */
export async function problemDetail(res: Response, fallback: string): Promise<string> {
  const payload = (await res.json().catch(() => null)) as unknown
  if (payload && typeof payload === 'object') {
    const problem = payload as Record<string, unknown>
    if (typeof problem['detail'] === 'string' && problem['detail'].length > 0) {
      return problem['detail']
    }
    if (typeof problem['title'] === 'string' && problem['title'].length > 0) {
      return problem['title']
    }
  }
  return `${fallback} (HTTP ${res.status})`
}

/** `datetime-local` gives a local wall-clock string; the API wants an instant. */
function toInstant(local: string): string | null {
  const parsed = Date.parse(local)
  if (Number.isNaN(parsed)) return null
  return new Date(parsed).toISOString()
}

/** The earliest value the send-later control will accept: one minute out. */
function nowLocalValue(): string {
  const at = new Date(Date.now() + 120_000)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())}T${pad(at.getHours())}:${pad(at.getMinutes())}`
}

interface ComposerProps {
  initialBody?: string
  open: boolean
  /** The thread's subject, so the operator can see what they are replying under. */
  subject: string
  /** Who the reply goes to. */
  to: string
  /** The originating mailbox. `null` until resolved, or when there is none. */
  mailbox: ComposerMailbox | null
  /**
   * Why the mailbox cannot be shown, verbatim from the API. A thread with no
   * originating mailbox is an error, not a fallback — the composer refuses to
   * send rather than quietly picking another identity.
   */
  mailboxProblem: string | null
  /** True while a send is in flight. */
  sending: boolean
  /** The real reason the last send failed, from the problem document. */
  sendError: string | null
  onSend: (draft: ReplyDraft) => void
  /** Resolves to an error string, or `null` when the note was stored. */
  onNote: (body: string) => Promise<string | null>
  onClose: () => void
}

export default function Composer({
  initialBody,
  open,
  subject,
  to,
  mailbox,
  mailboxProblem,
  sending,
  sendError,
  onSend,
  onNote,
  onClose,
}: ComposerProps) {
  const rootRef = useRef<HTMLDivElement | null>(null)
  const bodyRef = useRef<HTMLTextAreaElement | null>(null)
  const fieldId = useId()

  const [body, setBody] = useState(initialBody ?? '')
  const [later, setLater] = useState(false)
  const [sendAtLocal, setSendAtLocal] = useState('')
  const [localError, setLocalError] = useState<string | null>(null)

  const [note, setNote] = useState('')
  const [noteState, setNoteState] = useState<'idle' | 'saving' | 'saved'>('idle')
  const [noteError, setNoteError] = useState<string | null>(null)

  const canSend = Boolean(to) && mailbox !== null && !mailbox.blockers.length && !sending

  const submit = useCallback(() => {
    if (sending || !canSend) return
    setLocalError(null)
    if (body.trim().length === 0) {
      setLocalError('Write something before sending.')
      return
    }
    if (mailbox === null) {
      setLocalError(
        mailboxProblem ??
          'The mailbox this conversation went out from is not known yet, so there is no address to reply from.',
      )
      return
    }
    let sendAt: string | null = null
    if (later) {
      const instant = sendAtLocal.length > 0 ? toInstant(sendAtLocal) : null
      if (instant === null) {
        setLocalError('Pick a date and time to send at, or turn send later off.')
        return
      }
      if (Date.parse(instant) < Date.now() + 60_000 || Date.parse(instant) > Date.now() + 60 * 86400000) {
        setLocalError('Choose a time between one minute and 60 days from now.')
        return
      }
      sendAt = instant
    }
    onSend({ body, sendAt })
  }, [sending, canSend, body, later, mailbox, mailboxProblem, onSend, sendAtLocal])

  // Clear the draft only once a send has been accepted, never optimistically —
  // losing what somebody typed is worse than showing it twice.
  useEffect(() => {
    if (!open) {
      setBody('')
      setLater(false)
      setSendAtLocal('')
      setLocalError(null)
      setNote('')
      setNoteState('idle')
      setNoteError(null)
    }
  }, [open])

  useEffect(() => {
    if (open) bodyRef.current?.focus()
  }, [open])

  // The keyboard boundary. Capture phase on `document`, so it runs before the
  // shell's bubble-phase handler and before the list's window handler.
  useEffect(() => {
    if (!open) return undefined
    const onKey = (event: KeyboardEvent) => {
      const root = rootRef.current
      const target = event.target as Node | null
      if (!root || !target || !root.contains(target)) return
      event.stopPropagation()
      if (!sending && event.key === 'Escape') {
        event.preventDefault()
        onClose()
        return
      }
      if (event.target === bodyRef.current && event.key === 'Enter' && (event.metaKey || event.ctrlKey)) {
        event.preventDefault()
        submit()
      }
    }
    document.addEventListener('keydown', onKey, true)
    return () => document.removeEventListener('keydown', onKey, true)
  }, [open, onClose, submit, sending])

  const saveNote = useCallback(async () => {
    const trimmed = note.trim()
    setNoteError(null)
    if (trimmed.length === 0) {
      setNoteError('A note needs some text.')
      return
    }
    setNoteState('saving')
    const failure = await onNote(trimmed)
    if (failure === null) {
      setNote('')
      setNoteState('saved')
    } else {
      setNoteError(failure)
      setNoteState('idle')
    }
  }, [note, onNote])

  if (!open) return null

  return (
    <div ref={rootRef} className="border-t border-stock-rule bg-stock-sunk px-6 py-4" aria-label="Reply">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <div className="min-w-0">
          {/* Shown, not assumed: the address is read back from the mailbox
              record, and its sending state comes with it. */}
          {mailbox !== null ? (
            <p className="record text-body">
              <span className="text-body-quiet">From </span>
              {mailbox.address}
              {mailbox.status !== 'active' && (
                <span className="ml-2 text-revision">· {mailbox.status}</span>
              )}
            </p>
          ) : (
            <p className="record text-revision">{mailboxProblem ?? 'Resolving the originating mailbox…'}</p>
          )}
          <p className="record truncate text-body-quiet">
            To {to} · Re: {subject}
          </p>
        </div>
        <button
          type="button"
          onClick={onClose}
          disabled={sending}
          className="record flex items-center gap-1 text-body-quiet transition-colors duration-150 hover:text-body"
        >
          <X aria-hidden="true" className="size-3.5" />
          Close <kbd className="text-[0.625rem]">Esc</kbd>
        </button>
      </div>

      {mailbox !== null && mailbox.blockers.length > 0 && (
        <p className="record mt-2 text-revision">This mailbox is held: {mailbox.blockers.join(' · ')}</p>
      )}

      {!to && (
        <p className="work-error" role="alert">
          This conversation has no reply address.
        </p>
      )}

      <label htmlFor={`${fieldId}-body`} className="sr-only">
        Reply body
      </label>
      <textarea
        id={`${fieldId}-body`}
        ref={bodyRef}
        value={body}
        onChange={(event) => setBody(event.target.value)}
        rows={7}
        spellCheck
        placeholder="Write a reply"
        disabled={sending}
        className="mt-3 w-full resize-y border border-stock-rule bg-stock px-3 py-2 text-body placeholder:text-body-quiet"
      />

      <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2">
        <button
          type="button"
          onClick={submit}
          disabled={!canSend}
          className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:cursor-not-allowed disabled:opacity-60"
        >
          {sending ? 'Sending…' : later ? 'Schedule' : 'Send'}{' '}
          <kbd className="ml-1 text-[0.625rem]">⌘⏎</kbd>
        </button>

        <label className="record flex items-center gap-2 text-body-quiet">
          <input
            type="checkbox"
            checked={later}
            onChange={(event) => {
              setLater(event.target.checked)
              if (event.target.checked && sendAtLocal.length === 0) setSendAtLocal(nowLocalValue())
            }}
            className="accent-[var(--color-conformance)]"
          />
          Send later
        </label>

        {later && (
          <>
            <label htmlFor={`${fieldId}-at`} className="sr-only">
              Send at
            </label>
            <input
              id={`${fieldId}-at`}
              type="datetime-local"
              value={sendAtLocal}
              min={nowLocalValue()}
              onChange={(event) => setSendAtLocal(event.target.value)}
              className="record border border-stock-rule bg-stock px-2 py-1 text-body"
            />
            <span className="record text-body-quiet">
              Local time. The mailbox send limit still applies.
            </span>
          </>
        )}
      </div>

      {localError !== null && <p className="record mt-2 text-revision">{localError}</p>}
      {sendError !== null && (
        <div className="mt-3 border-l-2 border-revision pl-3">
          <p className="record text-revision">We could not confirm the reply.</p>
          <p className="measure record text-body-quiet">{sendError}</p>
          <p className="measure record text-body-quiet">
            Your draft is still here. Retry without changes to avoid a duplicate.
          </p>
        </div>
      )}

      {/* The note field. Internal, never sent to anybody outside the instance —
          which is what the API promises and what the label must say. */}
      <div className="mt-5 border-t border-stock-rule pt-4">
        <label htmlFor={`${fieldId}-note`} className="record text-body">
          Internal note
        </label>
        <p className="measure record text-body-quiet">
          Visible to your workspace only. It never leaves this instance and is not part of the reply.
        </p>
        <textarea
          id={`${fieldId}-note`}
          value={note}
          onChange={(event) => {
            setNote(event.target.value)
            if (noteState === 'saved') setNoteState('idle')
          }}
          rows={2}
          className="mt-2 w-full resize-y border border-stock-rule bg-stock px-3 py-2 text-body placeholder:text-body-quiet"
          placeholder="What a colleague picking this up needs to know."
        />
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1">
          <button
            type="button"
            onClick={() => void saveNote()}
            disabled={noteState === 'saving'}
            className="record border border-stock-rule px-3 py-1 text-body transition-colors duration-150 hover:bg-stock disabled:opacity-60"
          >
            {noteState === 'saving' ? 'Saving…' : 'Save note'}
          </button>
          {noteState === 'saved' && <span className="record text-verified">Note saved.</span>}
          {noteError !== null && <span className="record text-revision">{noteError}</span>}
        </div>
      </div>
    </div>
  )
}
