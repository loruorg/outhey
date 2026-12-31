import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { TriangleAlert, UserMinus, UserPlus } from 'lucide-react'
import type {
  Audience as AudienceBreakdown,
  AudienceRemovalReport,
  Campaign,
  EnrolmentReport,
  LeadListRow,
  LeadListsResponse,
  LeadRow,
  LeadsPage,
  SegmentCountResponse,
  SegmentListResponse,
  SegmentRow,
  SequenceStep,
  StepListResponse,
} from './types'
import Members from './Members'
import { absoluteShort, deleteJson, getJson, humanize, postJson } from './types'

const MAX_ENROLMENT_BATCH = 5000

const LEAD_PAGE = 25

type Load = 'loading' | 'ready' | 'error'

type Probe =
  | { state: 'loading' }
  | { state: 'error'; detail: string }
  | { state: 'ready'; total: number; source: string }

type SegmentProbe =
  | { state: 'loading' }
  | { state: 'error'; detail: string }
  | { state: 'ready'; count: SegmentCountResponse }

interface Props {
  campaign: Campaign
  breakdown: AudienceBreakdown | null
  onChanged: () => void
}

export default function Audience({ campaign, breakdown, onChanged }: Props) {
  const campaignId = campaign.id

  const cid = encodeURIComponent(campaignId)

  const [lists, setLists] = useState<LeadListRow[]>([])
  const [listsState, setListsState] = useState<Load>('loading')
  const [listsError, setListsError] = useState('')

  const [segments, setSegments] = useState<SegmentRow[]>([])
  const [segmentsState, setSegmentsState] = useState<Load>('loading')
  const [segmentsError, setSegmentsError] = useState('')

  const [steps, setSteps] = useState<SequenceStep[]>([])
  const [stepsState, setStepsState] = useState<Load | 'none'>('loading')
  const [stepsError, setStepsError] = useState('')

  const [chosenLists, setChosenLists] = useState<string[]>([])
  const [chosenSegment, setChosenSegment] = useState<string | null>(null)
  const [chosenLeads, setChosenLeads] = useState<LeadRow[]>([])

  const [listProbes, setListProbes] = useState<Record<string, Probe>>({})
  const [segmentProbe, setSegmentProbe] = useState<SegmentProbe | null>(null)

  const [armed, setArmed] = useState(false)
  const [enrolling, setEnrolling] = useState(false)
  const [report, setReport] = useState<EnrolmentReport | null>(null)
  const [enrolError, setEnrolError] = useState('')

  const [removeLeads, setRemoveLeads] = useState<LeadRow[]>([])
  const [removing, setRemoving] = useState(false)
  const [removal, setRemoval] = useState<AudienceRemovalReport | null>(null)
  const [removeError, setRemoveError] = useState('')

  const live = campaign.live_sequence_version_id ?? campaign.draft_sequence_version_id ?? null

  useEffect(() => {
    const controller = new AbortController()
    const signal = controller.signal

    const loadLists = async () => {
      setListsState('loading')
      try {
        const page: LeadListsResponse = await getJson('/api/v1/lead_lists?limit=200', signal)
        setLists(page.data ?? [])
        setListsState('ready')
      } catch (cause) {
        if (signal.aborted) return
        setListsError(messageOf(cause, 'The lists could not be read.'))
        setListsState('error')
      }
    }
    void loadLists()

    setSegmentsState('loading')
    getJson<SegmentListResponse>('/api/v1/segments', signal)
      .then((page) => {
        setSegments((page.data ?? []).filter((row) => row.entity === 'lead'))
        setSegmentsState('ready')
      })
      .catch((cause: unknown) => {
        if (signal.aborted) return
        setSegmentsError(messageOf(cause, 'The saved segments could not be read.'))
        setSegmentsState('error')
      })

    return () => controller.abort()
  }, [])

  useEffect(() => {
    if (live === null) {
      setSteps([])
      setStepsState('none')
      return
    }
    const controller = new AbortController()
    const signal = controller.signal
    const loadSteps = async () => {
      setStepsState('loading')
      try {
        const page: StepListResponse = await getJson(
          `/api/v1/campaigns/${encodeURIComponent(campaignId)}/steps?version_id=${encodeURIComponent(live)}`,
          signal,
        )
        setSteps(page.data ?? [])
        setStepsState('ready')
      } catch (cause) {
        if (signal.aborted) return
        setStepsError(messageOf(cause, 'Could not load the sequence steps.'))
        setStepsState('error')
      }
    }
    void loadSteps()
    return () => controller.abort()
  }, [campaignId, live])

  const probesRef = useRef<AbortController[]>([])
  useEffect(() => {
    const started = probesRef.current
    return () => {
      for (const controller of started) controller.abort()
    }
  }, [])

  const probeList = useCallback((id: string) => {
    const controller = new AbortController()
    probesRef.current.push(controller)
    setListProbes((previous) => ({ ...previous, [id]: { state: 'loading' } }))
    const probe = async () => {
      try {
        const page: LeadsPage = await getJson(
          `/api/v1/leads?list_id=${encodeURIComponent(id)}&suppressed=false&include_total=true&limit=1`,
          controller.signal,
        )
        setListProbes((previous) => ({
          ...previous,
          [id]:
            typeof page.total === 'number' && typeof page.total_source === 'string'
              ? { state: 'ready', total: page.total, source: page.total_source }
              : { state: 'error', detail: 'List count unavailable.' },
        }))
      } catch (cause) {
        if (controller.signal.aborted) return
        setListProbes((previous) => ({
          ...previous,
          [id]: { state: 'error', detail: messageOf(cause, 'The count could not be read.') },
        }))
      }
    }
    void probe()
  }, [])

  const toggleList = useCallback(
    (id: string) => {
      setArmed(false)
      if (chosenLists.includes(id)) {
        setChosenLists(chosenLists.filter((value) => value !== id))
        setListProbes((probes) => {
          const next = { ...probes }
          delete next[id]
          return next
        })
        return
      }
      setChosenLists([...chosenLists, id])
      probeList(id)
    },
    [chosenLists, probeList],
  )

  const segmentTicket = useRef(0)
  const chooseSegment = useCallback((id: string | null) => {
    setArmed(false)
    setChosenSegment(id)
    setSegmentProbe(null)
    const ticket = segmentTicket.current + 1
    segmentTicket.current = ticket
    if (id === null) return
    setSegmentProbe({ state: 'loading' })
    postJson<SegmentCountResponse>(`/api/v1/segments/${encodeURIComponent(id)}/count`, {})
      .then((count) => {
        if (segmentTicket.current !== ticket) return
        setSegmentProbe({ state: 'ready', count })
      })
      .catch((cause: unknown) => {
        if (segmentTicket.current !== ticket) return
        setSegmentProbe({
          state: 'error',
          detail: messageOf(cause, 'The segment could not be counted.'),
        })
      })
  }, [])

  const namedSuppressed = chosenLeads.filter((lead) => lead.suppressed).length
  const selectionEmpty = chosenLists.length === 0 && chosenSegment === null && chosenLeads.length === 0

  const bound = useMemo<{ total: number; kind: 'ceiling' | 'floor' | 'estimate' } | null>(() => {
    let total = chosenLeads.length
    let estimated = false
    let floorOnly = false
    for (const id of chosenLists) {
      const probe = listProbes[id]
      if (!probe || probe.state !== 'ready') return null
      total += probe.total
      if (probe.source !== 'exact') estimated = true
    }
    if (chosenSegment !== null) {
      if (!segmentProbe || segmentProbe.state !== 'ready') return null
      total += segmentProbe.count.count
      if (segmentProbe.count.at_least) floorOnly = true
    }
    return { total, kind: estimated ? 'estimate' : floorOnly ? 'floor' : 'ceiling' }
  }, [chosenLeads.length, chosenLists, chosenSegment, listProbes, segmentProbe])

  const emailsPerTrack = useMemo(() => {
    const byTrack = new Map<string, number>()
    for (const step of steps) {
      if (!step.enabled || step.type !== 'email') continue
      byTrack.set(step.track_id, (byTrack.get(step.track_id) ?? 0) + 1)
    }
    return [...byTrack.values()]
  }, [steps])

  const maxEmails = emailsPerTrack.length === 0 ? 0 : Math.max(...emailsPerTrack)
  const minEmails = emailsPerTrack.length === 0 ? 0 : Math.min(...emailsPerTrack)

  const enrol = useCallback(() => {
    setEnrolling(true)
    setEnrolError('')
    setReport(null)
    postJson<EnrolmentReport>(`/api/v1/campaigns/${cid}/audience`, {
      lead_ids: chosenLeads.map((lead) => lead.id),
      list_ids: chosenLists,
      segment_id: chosenSegment,
    })
      .then((result) => {
        setReport(result)
        setChosenLeads([])
        setChosenLists([])
        setChosenSegment(null)
        setArmed(false)
        onChanged()
      })
      .catch((cause: unknown) => {
        setEnrolError(messageOf(cause, 'Could not enroll the selected leads.'))
      })
      .finally(() => setEnrolling(false))
  }, [cid, chosenLeads, chosenLists, chosenSegment, onChanged])

  const remove = useCallback(() => {
    setRemoving(true)
    setRemoveError('')
    setRemoval(null)
    deleteJson<AudienceRemovalReport>(`/api/v1/campaigns/${cid}/audience`, {
      lead_ids: removeLeads.map((lead) => lead.id),
    })
      .then((result) => {
        setRemoval(result)
        setRemoveLeads([])
        onChanged()
      })
      .catch((cause: unknown) => {
        setRemoveError(messageOf(cause, 'The removal was refused.'))
      })
      .finally(() => setRemoving(false))
  }, [cid, onChanged, removeLeads])

  const count = bound
    ? (bound.kind === 'ceiling' ? 'Up to ' : bound.kind === 'floor' ? 'At least ' : 'About ') +
      bound.total.toLocaleString() +
      ' matches'
    : 'Count unavailable'
  return (
    <div className="cp-stack">
      <section className="cp-stack cp-panel">
        <div>
          <h3>Enroll leads</h3>
          <p>
            Choose up to {MAX_ENROLMENT_BATCH.toLocaleString()} leads at a time. We skip suppressed
            addresses and duplicates.
          </p>
        </div>
        <fieldset className="cp-stack" disabled={enrolling}>
          <div className="cp-grid">
            <div>
              <h4>Lists</h4>
              {listsState === 'loading' && <p>Loading lists…</p>}
              {listsState === 'error' && <p role="alert">{listsError}</p>}
              {listsState === 'ready' && !lists.length && (
                <p>
                  <a className="underline" href="/app/leads">
                    Import a list
                  </a>{' '}
                  to select it here.
                </p>
              )}
              {lists.map((list) => {
                const checked = chosenLists.includes(list.id)
                const probe = listProbes[list.id]
                return (
                  <label key={list.id} className="cp-check py-2">
                    <input type="checkbox" checked={checked} onChange={() => toggleList(list.id)} />
                    <span>
                      {list.name}
                      <small>
                        {list.count_is_estimate ? 'About ' : ''}
                        {list.lead_count.toLocaleString()} leads
                        {list.counted_at && ' · ' + absoluteShort(list.counted_at)}
                      </small>
                      {checked && (
                        <small>
                          {probe?.state === 'ready'
                            ? (probe.source === 'exact' ? '' : 'About ') +
                              probe.total.toLocaleString() +
                              ' eligible'
                            : probe?.state === 'error'
                              ? probe.detail
                              : 'Counting…'}
                        </small>
                      )}
                    </span>
                  </label>
                )
              })}
            </div>
            <div>
              <label className="cp-field">
                Saved segment
                <select
                  disabled={segmentsState !== 'ready'}
                  value={chosenSegment ?? ''}
                  onChange={(e) => chooseSegment(e.target.value || null)}
                >
                  <option value="">{segmentsState === 'loading' ? 'Loading…' : 'None'}</option>
                  {segments.map((segment) => (
                    <option key={segment.id} value={segment.id}>
                      {segment.name}
                    </option>
                  ))}
                </select>
              </label>
              {segmentsState === 'error' && <p role="alert">{segmentsError}</p>}
              {chosenSegment && (
                <p>
                  {segmentProbe?.state === 'ready'
                    ? (segmentProbe.count.at_least ? 'At least ' : '') +
                      segmentProbe.count.count.toLocaleString() +
                      ' leads before exclusions'
                    : segmentProbe?.state === 'error'
                      ? segmentProbe.detail
                      : 'Counting…'}
                </p>
              )}
            </div>
          </div>
          <div>
            <h4>Individual leads</h4>
            <LeadChooser
              idPrefix="add"
              label="Find leads to enroll"
              chosen={chosenLeads}
              onChange={(leads) => {
                setArmed(false)
                setChosenLeads(leads)
              }}
            />
          </div>
          {namedSuppressed > 0 && <p>{namedSuppressed} suppressed. These leads will be skipped.</p>}
          {!selectionEmpty && (
            <div className="cp-stack cp-motion">
              <div>
                <strong>{count}</strong>
                <p>Leads can appear in more than one source.</p>
              </div>
              {bound && bound.total > MAX_ENROLMENT_BATCH && (
                <p className="cp-inline">
                  <TriangleAlert size={16} />
                  Only the first {MAX_ENROLMENT_BATCH.toLocaleString()} matches can enroll. Use a smaller
                  list or segment.
                </p>
              )}
              {stepsState === 'loading' && <p>Counting steps…</p>}
              {stepsState === 'error' && <p role="alert">{stepsError}</p>}
              {stepsState === 'ready' && (
                <p>
                  {minEmails === maxEmails ? maxEmails : minEmails + ' to ' + maxEmails} enabled email steps
                  per track.
                </p>
              )}
              {campaign.status === 'active' && (
                <p className="cp-inline">
                  <TriangleAlert size={16} />
                  This campaign is active. Newly enrolled leads can receive email right away.
                </p>
              )}
            </div>
          )}
          <div className="cp-inline">
            {armed ? (
              <>
                <button className="cp-btn cp-primary" onClick={enrol}>
                  {enrolling ? 'Enrolling…' : 'Confirm enrollment'}
                </button>
                <button className="cp-btn" onClick={() => setArmed(false)}>
                  Cancel
                </button>
              </>
            ) : (
              <button
                className="cp-btn cp-primary"
                onClick={() => setArmed(true)}
                disabled={selectionEmpty || !live}
              >
                <UserPlus />
                Enroll leads
              </button>
            )}
          </div>
          {!live && <p>Create a sequence before you enroll leads.</p>}
        </fieldset>
        {enrolError && <p role="alert">{enrolError}</p>}
        {report && (
          <div role="status">
            <h4>
              {report.enrolled.toLocaleString()} enrolled from {report.matched.toLocaleString()} matches
            </h4>
            <dl className="cp-grid">
              <Figure label="Already enrolled" value={report.already_enrolled} />
              <Figure label="Suppressed" value={report.suppressed} />
              <Figure label="Missing address" value={report.excluded} />
              <Figure label="Unknown lead" value={report.unknown} />
            </dl>
            {report.truncated && (
              <p>
                Only the first {MAX_ENROLMENT_BATCH.toLocaleString()} matches were processed. Split the rest
                into smaller lists.
              </p>
            )}
          </div>
        )}
      </section>
      <section className="cp-stack cp-panel">
        <h3>Campaign leads</h3>
        <Members
          campaignId={campaign.id}
          key={campaign.audience_revision}
          chosen={removeLeads}
          onChange={setRemoveLeads}
        />
        {removeLeads.length > 0 && (
          <div className="cp-inline">
            <button
              disabled={removing}
              className="cp-btn cp-danger"
              onClick={() => {
                if (window.confirm('Remove the selected leads and cancel their pending emails?')) remove()
              }}
            >
              <UserMinus />
              {removing ? 'Removing…' : 'Remove selected (' + removeLeads.length + ')'}
            </button>
            <button disabled={removing} className="cp-btn" onClick={() => setRemoveLeads([])}>
              Clear selection
            </button>
          </div>
        )}
        {removeError && <p role="alert">{removeError}</p>}
        {removal && (
          <p role="status">
            {removal.removed} removed · {removal.not_enrolled} already absent · {removal.cancelled_sends}{' '}
            pending emails canceled. {removal.in_flight_remaining && 'Emails in transit can still arrive.'}
          </p>
        )}
        {breakdown && breakdown.excluded.length > 0 && (
          <div>
            <h4>Excluded leads</h4>
            <dl>
              {breakdown.excluded.map((bucket) => (
                <Figure key={bucket.reason} label={humanize(bucket.reason)} value={bucket.count} />
              ))}
            </dl>
          </div>
        )}
      </section>
    </div>
  )
}

function LeadChooser({
  idPrefix,
  label,
  chosen,
  onChange,
}: {
  idPrefix: string
  label: string
  chosen: LeadRow[]
  onChange: (next: LeadRow[]) => void
}) {
  const [query, setQuery] = useState('')
  const [applied, setApplied] = useState('')
  const [rows, setRows] = useState<LeadRow[]>([])
  const [state, setState] = useState<Load | 'idle'>('idle')
  const [error, setError] = useState('')
  const abortRef = useRef<AbortController | null>(null)

  useEffect(() => {
    if (applied === '') {
      setRows([])
      setState('idle')
      return
    }
    const controller = new AbortController()
    abortRef.current?.abort()
    abortRef.current = controller
    setState('loading')
    setError('')
    const search = async () => {
      try {
        const page: LeadsPage = await getJson(
          `/api/v1/leads?q=${encodeURIComponent(applied)}&limit=${LEAD_PAGE}`,
          controller.signal,
        )
        setRows(page.data ?? [])
        setState('ready')
      } catch (cause) {
        if (controller.signal.aborted) return
        setError(messageOf(cause, 'The leads could not be read.'))
        setState('error')
      }
    }
    void search()
    return () => controller.abort()
  }, [applied])

  const chosenIds = new Set(chosen.map((lead) => lead.id))
  const atCeiling = chosen.length >= MAX_ENROLMENT_BATCH

  const toggle = (lead: LeadRow) => {
    if (chosenIds.has(lead.id)) {
      onChange(chosen.filter((entry) => entry.id !== lead.id))
      return
    }
    if (atCeiling) return
    onChange([...chosen, lead])
  }

  return (
    <div>
      <form
        onSubmit={(event) => {
          event.preventDefault()
          setApplied(query.trim())
        }}
        className="flex flex-wrap items-center gap-2"
      >
        <label htmlFor={`tp-${idPrefix}-lead-q`} className="sr-only">
          {label}
        </label>
        <input
          id={`tp-${idPrefix}-lead-q`}
          type="search"
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Name, email or company"
          className="cp-search"
        />
        <button type="submit" className="cp-btn">
          Search
        </button>
        <span className="record text-body-quiet" aria-live="polite">
          {chosen.length.toLocaleString()} chosen
          {atCeiling && ` · ${MAX_ENROLMENT_BATCH.toLocaleString()} is the ceiling for one call`}
        </span>
      </form>

      {state === 'loading' && <p className="record mt-1 text-body-quiet">Searching…</p>}
      {state === 'error' && <p className="record mt-1 text-revision">{error}</p>}
      {state === 'ready' && rows.length === 0 && (
        <p className="measure record mt-1 text-body-quiet">
          Nothing matched “{applied}”. Only the first {LEAD_PAGE} matches are shown, so a broad search is
          worth narrowing rather than scrolling.
        </p>
      )}
      {state === 'ready' && rows.length > 0 && (
        <ul className="mt-1 max-h-56 overflow-y-auto border border-stock-rule">
          {rows.map((lead) => (
            <li key={lead.id} className="border-t border-stock-rule first:border-t-0">
              <label className="record flex flex-wrap items-baseline gap-x-3 px-2 py-1">
                <input
                  type="checkbox"
                  checked={chosenIds.has(lead.id)}
                  disabled={!chosenIds.has(lead.id) && atCeiling}
                  onChange={() => toggle(lead)}
                  className="accent-[var(--color-conformance)]"
                />
                <span className="text-body">
                  {[lead.first_name, lead.last_name].filter(Boolean).join(' ') || (
                    <span className="text-body-quiet">name not recorded</span>
                  )}
                </span>
                <span className="text-body-quiet">
                  {lead.email ?? <span className="text-revision">no address</span>}
                </span>
                {lead.company_name && <span className="text-body-quiet">{lead.company_name}</span>}
                {lead.suppressed && <span className="keyword">suppressed</span>}
              </label>
            </li>
          ))}
        </ul>
      )}

      {chosen.length > 0 && (
        <ul className="mt-1 flex flex-wrap gap-x-3 gap-y-1">
          {chosen.map((lead) => (
            <li key={lead.id}>
              <button
                type="button"
                onClick={() => toggle(lead)}
                className="record border border-stock-rule px-2 py-0.5 text-body-quiet transition-colors duration-150 hover:text-body"
              >
                {lead.email ?? ([lead.first_name, lead.last_name].filter(Boolean).join(' ') || lead.id)} ×
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

function Figure({ label, value, emphasis = false }: { label: string; value: number; emphasis?: boolean }) {
  return (
    <div className="flex justify-between gap-4 border-b border-stock-rule py-1">
      <dt className="text-body-quiet">{label}</dt>
      <dd className={`tabular-nums ${emphasis ? 'font-semibold text-body' : 'text-body'}`}>
        {value.toLocaleString()}
      </dd>
    </div>
  )
}

function messageOf(cause: unknown, fallback: string): string {
  if (cause instanceof Error && cause.message !== '') return cause.message
  return fallback
}
