import { useCallback, useRef, useState } from 'react'
import { Pause, Play, Square } from 'lucide-react'
import type { Campaign } from './types'
import { ApiError, getJson, postJson } from './types'

export interface PauseReport {
  object: string
  withdrawn_sends: number
  in_flight_remaining: boolean
}

/** Which write is in flight, if any. */
export type LifecycleBusy = '' | 'activate' | 'pause' | 'resume' | 'stop'

export interface LifecycleController {
  busy: LifecycleBusy
  /**
   * Which write produced the current `note`/`error`, so two places on one screen
   * can each show only their own outcome instead of echoing each other.
   */
  lastAction: LifecycleBusy
  /** What the API confirmed. Never set before a `2xx`. */
  note: string
  /** What the API refused, in its own words. */
  error: string
  /** Stable `errors[].code` values from the refusal, if it carried any. */
  refusalCodes: string[]
  /** Launch. Pass the hash the operator actually read, or `null` if none. */
  activate: (clearanceHash: string | null) => void
  pause: () => void
  resume: () => void
  stop: () => void
  clear: () => void
}

/** 8–255 printable ASCII, per the backend extractor. */
function newIdempotencyKey(): string {
  const uuid = globalThis.crypto?.randomUUID?.()
  if (uuid) return uuid
  return `k-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 12)}`
}

/**
 * Every lifecycle write for one campaign.
 *
 * `onChanged` is handed the campaign row the API returned, so the list and the
 * detail agree without either of them guessing at the new state.
 */
export function useLifecycle(
  campaignId: string,
  onChanged: (campaign: Campaign) => void,
): LifecycleController {
  const [busy, setBusy] = useState<LifecycleBusy>('')
  const [lastAction, setLastAction] = useState<LifecycleBusy>('')
  const [note, setNote] = useState('')
  const [error, setError] = useState('')
  const [refusalCodes, setRefusalCodes] = useState<string[]>([])

  // Each path is written out in full at the call site rather than assembled from
  // a `base` variable. `scripts/check-api-contract.mjs` greps for a literal, so
  // a path built by concatenation is a path the gate cannot see — and the whole
  // point of that gate is that the send path's last mile is reachable.
  const cid = encodeURIComponent(campaignId)

  // One key per launch intent, kept across retries of that intent. Cleared on
  // success so the next deliberate launch is a new intent rather than a replay
  // of the last one.
  const intent = useRef<{ hash: string; key: string } | null>(null)

  const clear = useCallback(() => {
    setNote('')
    setError('')
    setRefusalCodes([])
  }, [])

  const fail = useCallback((cause: unknown, fallback: string) => {
    setError(cause instanceof Error ? cause.message : fallback)
    setRefusalCodes(cause instanceof ApiError ? cause.codes : [])
  }, [])

  const activate = useCallback(
    (clearanceHash: string | null) => {
      // `hash` also identifies the intent: a body that changed is a different
      // request, and replaying a key against a different body is a conflict.
      const hash = clearanceHash ?? ''
      if (intent.current?.hash !== hash) {
        intent.current = { hash, key: newIdempotencyKey() }
      }
      const key = intent.current.key

      setBusy('activate')
      setLastAction('activate')
      clear()
      postJson<Campaign>(
        `/api/v1/campaigns/${cid}/activate`,
        clearanceHash === null ? {} : { clearance_hash: clearanceHash },
        key,
      )
        .then((fresh) => {
          intent.current = null
          onChanged(fresh)
          setNote('Campaign launched.')
        })
        // The key is deliberately kept on failure: whether the API refused this
        // launch or the connection dropped mid-flight, pressing the button
        // again must replay the first attempt rather than start a second one.
        .catch((cause: unknown) => fail(cause, 'The launch was refused.'))
        .finally(() => setBusy(''))
    },
    [cid, clear, fail, onChanged],
  )

  /**
   * `PauseView` says what happened but is not a campaign row, so the new status
   * is re-read rather than assumed. A pause that worked and a re-read that
   * failed is still a pause that worked, so the report survives either way.
   */
  const report = useCallback(
    async (which: 'pause' | 'stop', pause: PauseReport) => {
      const withdrawn = pause.withdrawn_sends
      const verb = which === 'pause' ? 'Paused' : 'Stopping'
      setNote(
        `${verb}. ${which === 'pause' ? 'Held' : 'Canceled'} ${withdrawn.toLocaleString()} pending email${withdrawn === 1 ? '' : 's'}.` +
          (pause.in_flight_remaining ? ' Emails in transit can still arrive.' : ''),
      )
      try {
        onChanged(await getJson<Campaign>(`/api/v1/campaigns/${cid}`))
      } catch {
        setError('The action succeeded, but this campaign’s new state could not be re-read.')
      }
    },
    [cid, onChanged],
  )

  const pause = useCallback(() => {
    setBusy('pause')
    setLastAction('pause')
    clear()
    postJson<PauseReport>(`/api/v1/campaigns/${cid}/pause`, { mode: 'all' })
      .then((result) => report('pause', result))
      .catch((cause: unknown) => fail(cause, 'The pause was refused.'))
      .finally(() => setBusy(''))
  }, [cid, clear, fail, report])

  const resume = useCallback(() => {
    setBusy('resume')
    setLastAction('resume')
    clear()
    postJson<Campaign>(`/api/v1/campaigns/${cid}/resume`, {})
      .then((fresh) => {
        onChanged(fresh)
        setNote('Campaign resumed.')
      })
      .catch((cause: unknown) => fail(cause, 'The resume was refused.'))
      .finally(() => setBusy(''))
  }, [cid, clear, fail, onChanged])

  const stop = useCallback(() => {
    if (
      !window.confirm('Stop this campaign? You cannot resume it later. Emails in transit can still arrive.')
    )
      return
    setBusy('stop')
    setLastAction('stop')
    clear()
    postJson<PauseReport>(`/api/v1/campaigns/${cid}/stop`, { finish_in_flight: true })
      .then((result) => report('stop', result))
      .catch((cause: unknown) => fail(cause, 'The stop was refused.'))
      .finally(() => setBusy(''))
  }, [cid, clear, fail, report])

  return { busy, lastAction, note, error, refusalCodes, activate, pause, resume, stop, clear }
}

const CONTROL = 'cp-btn'

interface BarProps {
  campaign: Campaign
  controller: LifecycleController
}

/**
 * Pause, resume and stop, in the campaign header.
 *
 * No confirmation step on pause: the automated protection system pauses without
 * asking anyone, and an operator watching a campaign misbehave should not be
 * slower than it. Pause is reversible — resume is right here — which is what
 * makes a one-press brake the safe design rather than a reckless one.
 */
export function LifecycleBar({ campaign, controller }: BarProps) {
  const anyBusy = controller.busy !== ''
  const running = campaign.status === 'active'
  const paused = campaign.status === 'paused'

  return (
    <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-2">
      {running && (
        <button
          type="button"
          onClick={controller.pause}
          disabled={anyBusy}
          className={CONTROL}
          title="Pause pending emails now."
        >
          <Pause aria-hidden="true" className="size-3.5" />
          {controller.busy === 'pause' ? 'Pausing…' : 'Pause'}
        </button>
      )}

      {paused && (
        <button type="button" onClick={controller.resume} disabled={anyBusy} className={CONTROL}>
          <Play aria-hidden="true" className="size-3.5" />
          {controller.busy === 'resume' ? 'Resuming…' : 'Resume'}
        </button>
      )}

      {(running || paused) && (
        <button
          type="button"
          onClick={controller.stop}
          disabled={anyBusy}
          className={CONTROL}
          title="End this campaign. In-flight sends are allowed to finish."
        >
          <Square aria-hidden="true" className="size-3.5" />
          {controller.busy === 'stop' ? 'Stopping…' : 'Stop'}
        </button>
      )}
    </div>
  )
}

/**
 * What the API said about the last write.
 *
 * Nothing is announced until a `2xx` came back, and the refusal is shown in the
 * API's own sentence rather than a status code.
 */
export function Outcome({
  controller,
  refusal,
  className = 'mt-3',
}: {
  controller: LifecycleController
  refusal: string
  className?: string
}) {
  if (!controller.note && !controller.error) return null
  return (
    <div role="status" className={className}>
      {controller.note && <p className="measure record text-body">{controller.note}</p>}
      {controller.error && (
        <>
          <p className="record text-revision">{refusal}</p>
          <p className="measure record mt-1 text-body-quiet">{controller.error}</p>
        </>
      )}
      {controller.refusalCodes.length > 0 && (
        <ul className="record mt-1">
          {controller.refusalCodes.map((code) => (
            <li key={code} className="text-body-quiet">
              {code}
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/**
 * The brake on a list row.
 *
 * The list is where an operator watching a fleet actually is, so pausing there
 * costs one press and no navigation. Only pause and resume appear here: stop is
 * not reversible from a row the operator has not opened.
 */
export function RowLifecycleAction({
  campaign,
  onChanged,
}: {
  campaign: Campaign
  onChanged: (campaign: Campaign) => void
}) {
  const controller = useLifecycle(campaign.id, onChanged)
  const running = campaign.status === 'active'
  const paused = campaign.status === 'paused'
  if (!running && !paused) return null

  const label = running ? 'Pause' : 'Resume'
  const pending = running ? controller.busy === 'pause' : controller.busy === 'resume'

  return (
    <div className="flex flex-col items-end gap-1">
      <button
        type="button"
        onClick={running ? controller.pause : controller.resume}
        disabled={controller.busy !== ''}
        aria-label={`${label} ${campaign.name}`}
        className="record inline-flex items-center gap-1.5 border border-stock-rule px-2 py-1 text-body transition-colors duration-150 hover:bg-stock-sunk disabled:cursor-not-allowed disabled:opacity-60"
      >
        {running ? (
          <Pause aria-hidden="true" className="size-3" />
        ) : (
          <Play aria-hidden="true" className="size-3" />
        )}
        {pending ? '…' : label}
      </button>
      {controller.error && (
        <p className="record max-w-[16rem] text-right text-revision">{controller.error}</p>
      )}
      {controller.note && (
        <p className="record max-w-[16rem] text-right text-body-quiet">{controller.note}</p>
      )}
    </div>
  )
}
