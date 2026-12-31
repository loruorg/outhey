import { useWarmupPage } from './useWarmupPage'
import { useCallback, useEffect, useMemo, useState } from 'react'
import { errorText, isAbort } from './api'
import { GATES } from './catalog'
import { Empty, Heading, Loading, asText, count, ratio, relative, severityInk } from './ui'
import {
  CAPPED_BY,
  HARDNESS,
  OUTCOME,
  PLACEMENT,
  RATIO_GATES,
  disableWarmup,
  enableWarmup,
  getFilterRecipes,
  getSettings,
  getWarmupAnalytics,
  getWarmupMessages,
  getWarmupPairings,
  getWarmupReadiness,
  patchSettings,
  reactivateWarmup,
  recipeSteps,
  regenerateFilterTag,
  statusOf,
} from './warmupApi'
import type {
  FilterRecipe,
  Ramp,
  WarmupAnalytics,
  WarmupGate,
  WarmupPool,
  WarmupReadiness,
  WarmupSettings,
  WarmupSettingsPatch,
} from './warmupApi'

type Tab = 'ramp' | 'readiness' | 'placement' | 'messages' | 'pairings' | 'filter'

const TABS: { id: Tab; label: string }[] = [
  { id: 'ramp', label: 'Ramp' },
  { id: 'readiness', label: 'Readiness' },
  { id: 'placement', label: 'Placement' },
  { id: 'messages', label: 'Messages' },
  { id: 'pairings', label: 'Pairings' },
  { id: 'filter', label: 'Filter' },
]

const LOG_PAGE = 50
const WINDOWS = [7, 30, 90] as const

/** A gate's number, in the unit that gate is set in. */
function gateNumber(gate: WarmupGate, value: unknown): string {
  if (value === null || value === undefined) return 'not measured'
  if (RATIO_GATES.has(gate.key) && typeof value === 'number') return ratio(value)
  if (typeof value === 'number') return count(value)
  return asText(value)
}

/** Today's ceiling, and the named rule that produced it. */
function RampPanel({ ramp }: { ramp: Ramp }) {
  const maximum = Math.max(1, ramp.daily_limit, ...ramp.schedule.map((d) => d.ceiling_emails))
  const width = 440 / Math.max(1, ramp.schedule.length)
  const today = ramp.ramp_day
  return (
    <figure className="mail-ramp mt-4" aria-label="Warmup volume">
      <figcaption className="flex flex-wrap items-baseline justify-between gap-2">
        <strong>
          {count(ramp.ceiling_emails)} {ramp.ceiling_emails === 1 ? 'email' : 'emails'} today
        </strong>
        <span>
          Day {count(today)} · Daily limit {count(ramp.daily_limit)}
        </span>
      </figcaption>
      {ramp.schedule.length > 0 && (
        <>
          <svg
            key={ramp.schedule.map((d) => d.ceiling_emails).join(',')}
            role="img"
            aria-label={`Planned volume. ${ramp.schedule.map((d) => `Day ${d.ramp_day}, ${d.ceiling_emails} emails`).join('. ')}`}
            viewBox="0 0 440 76"
            preserveAspectRatio="none"
          >
            {ramp.schedule.map(({ ramp_day: day, ceiling_emails: volume }, i) => {
              const height = Math.max(1, (volume * 74) / maximum)
              return (
                <rect
                  key={day}
                  className={day === today ? 'current' : day < today ? 'past' : 'future'}
                  rx={Math.min(3, width * 0.2)}
                  x={width * i}
                  y={76 - height}
                  width={width * 0.81}
                  height={height}
                >
                  <title>
                    Day {count(day)} · {count(volume)} emails
                  </title>
                </rect>
              )
            })}
          </svg>
          <div className="flex justify-between">
            <span>Day {ramp.schedule[0]?.ramp_day}</span>
            <span>Day {ramp.schedule.at(-1)?.ramp_day}</span>
          </div>
        </>
      )}
      <p>Each day with a successful send counts toward the ramp.</p>
      {ramp.capped_by && (
        <p className="mail-cap">
          {ramp.capped_by === 'pool_size' && !ramp.ceiling_emails
            ? 'No partners are available today. Check the cooldown or add another domain.'
            : `Limited by ${CAPPED_BY[ramp.capped_by] ?? ramp.capped_by}. ${ramp.capped_detail ?? ''}`}
        </p>
      )}
    </figure>
  )
}

export default function WarmupMailbox({
  mailboxId,
  pools,
  email,
  onPoolChange,
  onChanged,
}: {
  mailboxId: string
  email: string
  pools: WarmupPool[]
  onPoolChange?: (poolId: string | null) => void
  onChanged?: () => void
}) {
  const [choice, setChoice] = useState('')
  const [tab, setTab] = useState<Tab>('ramp')
  const [settings, setSettings] = useState<WarmupSettings | null>(null)
  const [settingsState, setSettingsState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [settingsError, setSettingsError] = useState('')
  const [busy, setBusy] = useState('')
  const [actionError, setActionError] = useState('')
  const [notice, setNotice] = useState('')

  const [readiness, setReadiness] = useState<WarmupReadiness | null>(null)
  const [readinessState, setReadinessState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [readinessError, setReadinessError] = useState('')

  const [days, setDays] = useState<number>(30)
  const [analytics, setAnalytics] = useState<WarmupAnalytics | null>(null)
  const [analyticsState, setAnalyticsState] = useState<'idle' | 'loading' | 'ready' | 'error'>('idle')
  const [analyticsError, setAnalyticsError] = useState('')

  const {
    rows: messages,
    more: messagesMore,
    error: messagesError,
    busy: messagesBusy,
    load: moreMessages,
  } = useWarmupPage(tab === 'messages' ? mailboxId : null, LOG_PAGE, getWarmupMessages)
  const {
    rows: pairings,
    more: pairingsMore,
    error: pairingsError,
    busy: pairingsBusy,
    load: morePairings,
  } = useWarmupPage(tab === 'pairings' ? mailboxId : null, LOG_PAGE, getWarmupPairings)

  const [recipes, setRecipes] = useState<FilterRecipe[] | null>(null)
  const [recipesError, setRecipesError] = useState('')

  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 60_000)
    return () => window.clearInterval(timer)
  }, [])

  // Every panel is per mailbox, so a change of mailbox invalidates all of them.
  useEffect(() => {
    setSettings(null)
    setReadiness(null)
    setAnalytics(null)
    setRecipes(null)
    setReadinessState('idle')
    setAnalyticsState('idle')
    setNotice('')
    setActionError('')
  }, [mailboxId])

  const loadSettings = useCallback(
    (signal?: AbortSignal) => {
      setSettingsState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
      setSettingsError('')
      getSettings(mailboxId, signal)
        .then((next) => {
          setSettings(next)
          setChoice(next.pool_id ?? '')
          setSettingsState('ready')
          onPoolChange?.(next.pool_id ?? null)
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setSettingsError(errorText(cause, 'Warmup settings could not be read.'))
          setSettingsState('error')
        })
    },
    [mailboxId, onPoolChange],
  )

  useEffect(() => {
    const controller = new AbortController()
    loadSettings(controller.signal)
    return () => controller.abort()
  }, [loadSettings])

  useEffect(() => {
    if (tab !== 'readiness') return undefined
    const controller = new AbortController()
    setReadinessState('loading')
    setReadinessError('')
    getWarmupReadiness(mailboxId, controller.signal)
      .then((next) => {
        setReadiness(next)
        setReadinessState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setReadinessError(errorText(cause, 'Readiness could not be read.'))
        setReadinessState('error')
      })
    return () => controller.abort()
  }, [mailboxId, tab])

  useEffect(() => {
    if (tab !== 'placement') return undefined
    const controller = new AbortController()
    setAnalyticsState('loading')
    setAnalyticsError('')
    getWarmupAnalytics(mailboxId, days, controller.signal)
      .then((next) => {
        setAnalytics(next)
        setAnalyticsState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setAnalyticsError(errorText(cause, 'Warmup analytics could not be read.'))
        setAnalyticsState('error')
      })
    return () => controller.abort()
  }, [days, mailboxId, tab])

  useEffect(() => {
    if (tab !== 'filter') return undefined
    const controller = new AbortController()
    setRecipesError('')
    getFilterRecipes(mailboxId, controller.signal)
      .then((list) => setRecipes(list.data ?? []))
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setRecipesError(errorText(cause, 'Filter recipes could not be read.'))
      })
    return () => controller.abort()
  }, [mailboxId, tab])

  /** Run a write, then re-read the settings it changed. */
  const run = useCallback(
    (key: string, work: () => Promise<unknown>, said: string) => {
      if (busy) return
      setBusy(key)
      setActionError('')
      setNotice('')
      work()
        .then(() => {
          setNotice(said)
          loadSettings()
          onChanged?.()
        })
        .catch((cause: unknown) => {
          const status = statusOf(cause)
          setActionError(
            status === 409
              ? errorText(cause, 'This mailbox was not disabled automatically.')
              : errorText(cause, 'That did not go through.'),
          )
        })
        .finally(() => setBusy(''))
    },
    [busy, loadSettings, onChanged],
  )

  const patch = useCallback(
    (changes: WarmupSettingsPatch, said: string) =>
      run('patch', () => patchSettings(mailboxId, changes), said),
    [mailboxId, run],
  )

  const gates = readiness?.checks ?? []
  const blocking = useMemo(() => new Set(readiness?.blocked_by ?? []), [readiness])

  return (
    <section className="min-w-0 px-6 py-6 xl:w-[38rem] xl:shrink-0 [overflow-wrap:anywhere]">
      <Heading>{email}</Heading>

      <div className="mail-tabs mt-2 flex flex-wrap items-center gap-1">
        {TABS.map((entry) => (
          <button
            key={entry.id}
            type="button"
            onClick={() => setTab(entry.id)}
            aria-current={tab === entry.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              tab === entry.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {entry.label}
          </button>
        ))}
      </div>

      {settingsState === 'loading' && <Loading what="warmup settings" />}
      {settingsState === 'error' && <p className="measure record mt-3 text-revision">{settingsError}</p>}

      {notice ? (
        <p aria-live="polite" className="measure record mt-3 text-verified">
          {notice}
        </p>
      ) : null}
      {actionError ? (
        <p role="alert" className="measure record mt-3 text-revision">
          {actionError}
        </p>
      ) : null}

      {/* ── Ramp and settings ── */}
      {tab === 'ramp' && settingsState === 'ready' && settings && (
        <>
          <p className="record mt-3 text-body">
            {settings.enabled ? 'Warmup is on.' : 'Warmup is off.'}{' '}
            {settings.started_at ? `Started ${relative(settings.started_at, now)}.` : ''}
          </p>

          {settings.auto_disabled_at ? (
            <p className="measure record mt-1 text-revision">
              Warmup stopped automatically {relative(settings.auto_disabled_at, now)}
              {settings.auto_disabled_reason
                ? `: ${settings.auto_disabled_reason}`
                : '. No reason was recorded.'}
            </p>
          ) : null}

          {settings.warnings.map((warning) => (
            <p key={warning} className="measure record mt-1 text-conformance">
              {warning}
            </p>
          ))}

          <RampPanel ramp={settings.ramp} />
          <div className="mail-controls">
            {settings.enabled ? (
              <p className="mt-3">
                Pool · {pools.find((p) => p.id === settings.pool_id)?.name ?? 'Default pool'}
              </p>
            ) : (
              <label>
                Warmup pool
                <select value={choice} onChange={(e) => setChoice(e.target.value)} disabled={Boolean(busy)}>
                  <option value="">Default private pool</option>
                  {pools.map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} · {p.visibility === 'instance' ? 'Shared' : 'Private'} ·{' '}
                      {p.participant_count} enrolled
                    </option>
                  ))}
                </select>
              </label>
            )}
            {pools.some((p) => p.id === choice && p.visibility === 'instance') && (
              <p>
                Other workspaces in this pool can see your email address when they receive your messages.
              </p>
            )}
          </div>

          <div className="mail-controls mt-4 flex flex-wrap gap-x-4 gap-y-2">
            {settings.enabled ? (
              <button
                type="button"
                disabled={busy !== ''}
                onClick={() =>
                  run('disable', () => disableWarmup(mailboxId), 'Warmup stopped for this mailbox.')
                }
                className="mail-button"
              >
                Stop warmup
              </button>
            ) : (
              <button
                type="button"
                disabled={busy !== ''}
                onClick={() =>
                  run('enable', () => enableWarmup(mailboxId, choice || undefined), 'Warmup started.')
                }
                className="mail-button mail-submit"
              >
                Start warmup
              </button>
            )}
            {settings.auto_disabled_at ? (
              <button
                type="button"
                disabled={busy !== ''}
                onClick={() => run('reactivate', () => reactivateWarmup(mailboxId), 'Warmup resumed.')}
                className="record text-body-quiet transition-colors duration-150 hover:text-body disabled:opacity-50"
              >
                Resume warmup
              </button>
            ) : null}
            {settings.filter_tag && (
              <button
                type="button"
                disabled={busy !== ''}
                onClick={() => run('tag', () => regenerateFilterTag(mailboxId), 'Filter tag changed.')}
                className="record text-body-quiet transition-colors duration-150 hover:text-body disabled:opacity-50"
              >
                Change filter tag
              </button>
            )}
          </div>

          {settings.filter_tag && (
            <p className="measure record mt-3 text-body-quiet">
              Filter tag · <span className="text-body">{settings.filter_tag}</span>
              {settings.filter_tag_effective_from
                ? ` · in force since ${relative(settings.filter_tag_effective_from, now)}`
                : ''}
            </p>
          )}

          <details className="mt-4">
            <summary className="cursor-pointer text-sm font-medium">All warmup settings</summary>
            <dl className="mt-4 border-t border-stock-rule">
              {[
                ['Ramp starts at', `${count(settings.ramp_start)} emails`],
                ['Grows by', `${count(settings.increase_by_day)} emails per accrued ramp day`],
                ['Plateau from', `accrued day ${count(settings.plateau_from_day)}`],
                ['Ramp skipped', settings.disable_slow_warmup ? 'yes' : 'no'],
                ['Pool replies to', `${count(settings.reply_rate_pct)}% of warmup mail`],
                ['Pool opens', `${count(settings.open_rate_pct)}%`],
                ['Marked important', `${count(settings.mark_important_pct)}%`],
                [
                  'Spam rescue instruction',
                  `${count(settings.spam_protection_pct)}% of pool mail found in spam`,
                ],
                ['Read emulation', settings.read_emulation ? 'on' : 'off'],
                ['Weekdays only', settings.weekdays_only ? 'yes' : 'no'],
                ['Weekend damping', `${count(settings.weekend_damping_pct)}%`],
                ['Holiday damping', `${count(settings.holiday_damping_pct)}%`],
                ['Holiday calendar', settings.holiday_calendar ?? 'none set'],
                ['Partner cooldown', `${count(settings.pair_cooldown_days)} days`],
                ['Receive cap', `${settings.receive_cap_multiplier}× the daily limit`],
                ['Warms the tracking domain', settings.warm_tracking_domain ? 'yes' : 'no'],
                [
                  'Once warm',
                  `floor ${count(settings.steady_state_floor)}, ceiling ${count(
                    settings.steady_state_ceiling,
                  )}, tracking ${ratio(settings.steady_state_share)} of campaign volume`,
                ],
              ].map(([label, value]) => (
                <div
                  key={label}
                  className="flex flex-wrap items-baseline justify-between gap-x-4 border-b border-stock-rule py-1"
                >
                  <dt className="record text-body-quiet">{label}</dt>
                  <dd className="record text-body">{value}</dd>
                </div>
              ))}
            </dl>
          </details>
          <SettingsForm settings={settings} busy={busy !== ''} onApply={patch} />
        </>
      )}

      {/* ── Readiness ── */}
      {tab === 'readiness' && (
        <>
          <p className="measure record mt-3 text-body-quiet">
            Check each limit before you start a campaign.
          </p>
          {readinessState === 'loading' && <Loading what="the gates" />}
          {readinessState === 'error' && (
            <p className="measure record mt-2 text-revision">{readinessError}</p>
          )}
          {readinessState === 'ready' && readiness && (
            <>
              <p className="measure record mt-3 text-body">
                {readiness.ready
                  ? 'No condition is blocking this mailbox from campaign volume.'
                  : `Blocked by: ${readiness.blocked_by
                      .map((key) => GATES[key]?.label ?? key)
                      .join(', ')}.`}
              </p>
              {!readiness.ready ? (
                <p className="measure record text-body-quiet">
                  {readiness.eta_days === null || readiness.eta_days === undefined
                    ? 'At least one blocking condition has no estimate, so no date is given. A made-up date would be worse than none.'
                    : `Expected to clear in ${count(readiness.eta_days)} days if nothing changes.`}
                </p>
              ) : null}

              <RampPanel ramp={readiness.ramp} />

              {gates.length === 0 ? (
                <p className="measure record mt-3 text-body-quiet">
                  No warmup condition has been evaluated for this mailbox yet.
                </p>
              ) : (
                <ul className="mt-4 border-t border-stock-rule">
                  {gates.map((gate) => {
                    const meta = GATES[gate.key]
                    const isBlocking = gate.blocking || blocking.has(gate.key)
                    return (
                      <li key={gate.key} className="border-b border-stock-rule py-2">
                        <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                          <span className="text-body">{meta?.label ?? gate.key}</span>
                          <span
                            className={`record ${severityInk(
                              gate.outcome === 'pass'
                                ? 'pass'
                                : isBlocking
                                  ? 'fail'
                                  : gate.outcome === 'fail'
                                    ? 'warn'
                                    : 'unmeasured',
                            )}`}
                          >
                            {OUTCOME[gate.outcome] ?? gate.outcome}
                            {isBlocking ? ' · blocking' : ''}
                          </span>
                        </div>
                        <p className="measure record text-body">
                          Observed {gateNumber(gate, gate.value)} · threshold{' '}
                          {gateNumber(gate, gate.threshold)}
                        </p>
                        <p className="measure record text-body-quiet">{gate.detail}</p>
                        {meta ? (
                          <p className="measure record text-body-quiet">Computed from: {meta.evidence}</p>
                        ) : null}
                        <p className="measure record text-body-quiet">
                          {HARDNESS[gate.hardness] ?? gate.hardness}
                        </p>
                        {gate.key === 'pool_placement_ratio' ? (
                          <p className="measure record text-body-quiet">
                            This condition is measured among warmup peers in your own pool, not at real
                            recipients.
                          </p>
                        ) : null}
                        {gate.eta_days !== null && gate.eta_days !== undefined ? (
                          <p className="record text-body-quiet">
                            {count(gate.eta_days)} days away if nothing changes.
                          </p>
                        ) : null}
                        {gate.outcome !== 'pass' && meta?.fix ? (
                          <p className="measure record text-body-quiet">{meta.fix}</p>
                        ) : null}
                      </li>
                    )
                  })}
                </ul>
              )}
            </>
          )}
        </>
      )}

      {/* ── Placement in pool ── */}
      {tab === 'placement' && (
        <>
          <div className="mt-3 flex flex-wrap items-center gap-x-4">
            <span className="record text-body-quiet">Window</span>
            {WINDOWS.map((window) => (
              <button
                key={window}
                type="button"
                onClick={() => setDays(window)}
                aria-current={days === window ? 'true' : undefined}
                className={`record transition-colors duration-150 ${
                  days === window
                    ? 'text-body underline underline-offset-4'
                    : 'text-body-quiet hover:text-body'
                }`}
              >
                {window} days
              </button>
            ))}
          </div>

          {analyticsState === 'loading' && <Loading what="the rollups" />}
          {analyticsState === 'error' && (
            <p className="measure record mt-2 text-revision">{analyticsError}</p>
          )}

          {analyticsState === 'ready' && analytics && (
            <>
              <p className="record mt-3 text-body">
                Inbox placement among warmup peers:{' '}
                {analytics.placement_ratio_in_pool === null ||
                analytics.placement_ratio_in_pool === undefined
                  ? 'not measured yet'
                  : ratio(analytics.placement_ratio_in_pool)}
              </p>
              {analytics.placement_ratio_in_pool === null ||
              analytics.placement_ratio_in_pool === undefined ? (
                <p className="measure record text-body-quiet">
                  No placements have been confirmed for this period.
                </p>
              ) : (
                <p className="measure record text-body-quiet">
                  {count(analytics.totals.landed_inbox)} of {count(analytics.totals.resolved_placements)}{' '}
                  reached the inbox. {count(analytics.totals.still_pending)} are pending.
                </p>
              )}

              {/* The API's own sentence, printed verbatim. */}
              <p className="measure record mt-2 text-conformance">{analytics.caveat}</p>

              <p className="measure record mt-2 text-body-quiet">
                Measured against {count(analytics.measured_against.pool_participants)} mailboxes on{' '}
                {count(analytics.measured_against.pool_providers)} providers and{' '}
                {count(analytics.measured_against.pool_domains)} domains
                {analytics.measured_against.concentrated
                  ? '. This pool has limited provider coverage.'
                  : '.'}
              </p>

              <dl className="mt-4 border-t border-stock-rule">
                {[
                  ['Sent into the pool', analytics.totals.sent],
                  ['Received from the pool', analytics.totals.received],
                  ['Replied to by the pool', analytics.totals.replied],
                  ['Found in a peer inbox', analytics.totals.landed_inbox],
                  ['Found in a peer spam folder', analytics.totals.landed_spam],
                  ['Found in a peer promotions tab', analytics.totals.landed_promotions],
                  ['Found in another peer folder', analytics.totals.landed_other],
                  ['Rescued out of spam', analytics.totals.rescued_from_spam],
                  ['Never found', analytics.totals.not_found],
                  ['Still being looked for', analytics.totals.still_pending],
                ].map(([label, value]) => (
                  <div
                    key={String(label)}
                    className="flex flex-wrap items-baseline justify-between gap-x-4 border-b border-stock-rule py-1"
                  >
                    <dt className="record text-body-quiet">{label}</dt>
                    <dd className="record text-body">{count(Number(value))}</dd>
                  </div>
                ))}
              </dl>

              {analytics.series.length === 0 ? (
                <p className="measure record mt-3 text-body-quiet">
                  No day in this window has a warmup rollup. Days with no warmup activity have no row and
                  are not back-filled with zeroes.
                </p>
              ) : (
                <>
                  <p className="record mt-4 text-body-quiet">By day</p>
                  <ul className="mt-1 border-t border-stock-rule">
                    {analytics.series.map((day) => (
                      <li
                        key={day.on}
                        className="flex flex-wrap items-baseline justify-between gap-x-4 border-b border-stock-rule py-1"
                      >
                        <span className="record text-body">{day.on}</span>
                        <span className="record text-body-quiet">
                          {count(day.sent)} sent · {count(day.landed_inbox)} peer inbox ·{' '}
                          {count(day.landed_spam)} peer spam · {count(day.not_found)} never found ·{' '}
                          {count(day.still_pending)} pending ·{' '}
                          {day.placement_ratio === null || day.placement_ratio === undefined
                            ? 'no ratio (nothing resolved)'
                            : `${ratio(day.placement_ratio)} in peer inbox`}
                          {day.volume_capped_by
                            ? ` · capped by ${CAPPED_BY[day.volume_capped_by] ?? day.volume_capped_by}`
                            : ''}
                        </span>
                      </li>
                    ))}
                  </ul>
                </>
              )}
            </>
          )}
        </>
      )}

      {/* ── Messages ── */}
      {tab === 'messages' && (
        <>
          <p className="measure record mt-3 text-body-quiet">
            Every warmup message this mailbox sent or received, with where the receiving side actually found
            it over its own IMAP or API connection. A placement here is a peer folder, never a real
            recipient's.
          </p>
          {messagesError ? <p className="measure record mt-2 text-revision">{messagesError}</p> : null}
          {messages === null && !messagesError && <Loading what="the message log" />}
          {messages !== null && messages.length === 0 && (
            <Empty headline="No warmup messages in the window">
              <p>
                The log reads back 30 days. Once warmup sends, each message appears here with its placement,
                whether it was rescued from spam, and the receiver's own Authentication-Results.
              </p>
            </Empty>
          )}
          {messages !== null && messages.length > 0 && (
            <>
              <ul className="mt-3 border-t border-stock-rule">
                {messages.map((message) => (
                  <li key={message.id} className="border-b border-stock-rule py-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                      <span className="record text-body">
                        {message.direction === 'sent' ? 'Sent' : 'Received'} ·{' '}
                        {relative(message.sent_at, now)}
                      </span>
                      <span
                        className={`record ${severityInk(
                          message.placement === 'inbox'
                            ? 'pass'
                            : message.placement === 'spam' || message.placement === 'undelivered'
                              ? 'fail'
                              : 'unmeasured',
                        )}`}
                      >
                        {PLACEMENT[message.placement] ?? message.placement}
                      </span>
                    </div>
                    <p className="measure record text-body-quiet">
                      {message.send_status} · depth {count(message.depth)} · tag {message.filter_tag} ·{' '}
                      {message.partner_in_this_workspace
                        ? 'partner in this workspace'
                        : 'partner in another workspace'}
                      {message.carries_tracking_domain ? ' · carries the tracking host' : ''}
                    </p>
                    <p className="measure record text-body-quiet">
                      {message.placement_at
                        ? `Placement established ${relative(message.placement_at, now)}`
                        : 'Placement not yet established'}
                      {message.placement_folder ? ` in ${message.placement_folder}` : ''} ·{' '}
                      {count(message.probe_attempts)} probes
                      {message.rescued ? ` · rescued from spam ${relative(message.rescued_at, now)}` : ''}
                    </p>
                    <p className="measure record text-body-quiet">
                      {message.authentication_results
                        ? `Receiver's Authentication-Results: ${message.authentication_results}`
                        : 'The receiver recorded no Authentication-Results for this message.'}
                    </p>
                  </li>
                ))}
              </ul>
              {messagesMore && (
                <div className="mail-controls mt-3">
                  <button
                    className="mail-button"
                    type="button"
                    disabled={messagesBusy}
                    onClick={moreMessages}
                  >
                    Load older messages
                  </button>
                </div>
              )}
            </>
          )}
        </>
      )}

      {/* ── Pairings ── */}
      {tab === 'pairings' && (
        <>
          <p className="measure record mt-3 text-body-quiet">
            Compare planned and sent warmup messages for each partner.
          </p>
          {pairingsError ? <p className="measure record mt-2 text-revision">{pairingsError}</p> : null}
          {pairings === null && !pairingsError && <Loading what="the pairing log" />}
          {pairings !== null && pairings.length === 0 && (
            <Empty headline="No pairings in the window">
              <p>Outhey checks the pool every hour. Check the domain and cooldown for each partner.</p>
            </Empty>
          )}
          {pairings !== null && pairings.length > 0 && (
            <>
              <ul className="mt-3 border-t border-stock-rule">
                {pairings.map((pairing) => (
                  <li key={pairing.id} className="border-b border-stock-rule py-2">
                    <div className="flex flex-wrap items-baseline justify-between gap-x-4">
                      <span className="record text-body">
                        {pairing.paired_on} · {pairing.direction}
                      </span>
                      <span
                        className={`record ${
                          pairing.sent_count < pairing.planned_count
                            ? 'text-conformance'
                            : 'text-body-quiet'
                        }`}
                      >
                        {count(pairing.sent_count)} sent of {count(pairing.planned_count)} planned
                      </span>
                    </div>
                    <p className="measure record text-body-quiet">
                      Partner: {pairing.partner_esp ?? 'provider not recorded'}
                      {pairing.partner_domain
                        ? ` · ${pairing.partner_domain}`
                        : pairing.partner_in_this_workspace
                          ? ' · sending domain not recorded'
                          : " · another workspace's sending domain, not ours to show"}{' '}
                      · from {pairing.own_domain} · paired {count(pairing.pair_count_to_date)} times before
                    </p>
                  </li>
                ))}
              </ul>
              {pairingsMore && (
                <div className="mail-controls mt-3">
                  <button
                    className="mail-button"
                    type="button"
                    disabled={pairingsBusy}
                    onClick={morePairings}
                  >
                    Load older pairings
                  </button>
                </div>
              )}
            </>
          )}
        </>
      )}

      {/* ── Filter rule ── */}
      {tab === 'filter' && (
        <>
          <p className="measure record mt-3 text-body-quiet">
            Use the mailbox tag to file warmup messages in a separate folder.
          </p>
          {recipesError ? <p className="measure record mt-2 text-revision">{recipesError}</p> : null}
          {recipes === null && !recipesError && <Loading what="filter recipes" />}
          {recipes !== null && recipes.length === 0 && (
            <Empty headline="No filter instructions available">
              <p>Find this mailbox’s filter tag on the Ramp tab.</p>
            </Empty>
          )}
          {recipes?.map((recipe) => (
            <div key={`${recipe.provider}-${recipe.title}`} className="mt-4">
              <p className="record text-body">
                {recipe.title} · {recipe.provider}
              </p>
              <ol className="mt-1 border-t border-stock-rule">
                {recipeSteps(recipe.steps).map((step, index) => (
                  <li key={step.n ?? index} className="border-b border-stock-rule py-1">
                    <p className="measure record text-body">
                      {step.n ?? index + 1}. {step.text ?? '—'}
                    </p>
                    {step.note ? <p className="measure record text-body-quiet">{step.note}</p> : null}
                  </li>
                ))}
              </ol>
              <p className="measure record mt-1 text-body-quiet">
                Rule · <span className="text-body">{recipe.filter_query}</span>
              </p>
              {recipe.filter_query.includes('{tag}') ? (
                <p className="measure record text-conformance">
                  Start warmup to get a filter tag for this mailbox.
                </p>
              ) : null}
              <p className="measure record text-body-quiet">Folder · {recipe.target_folder}</p>
              {recipe.caveat ? <p className="measure record text-conformance">{recipe.caveat}</p> : null}
            </div>
          ))}
        </>
      )}
    </section>
  )
}

/**
 * The patchable subset of the settings, as a form.
 *
 * Out-of-range values are refused field by field by the API with a JSON
 * Pointer rather than clamped, and the sentence it returns is what appears
 * above — silently clamping is how an operator ends up believing a limit they
 * did not set, so nothing here rounds a value into range before sending it.
 */
function SettingsForm({
  settings,
  busy,
  onApply,
}: {
  settings: WarmupSettings
  busy: boolean
  onApply: (changes: WarmupSettingsPatch, said: string) => void
}) {
  const [limit, setLimit] = useState(String(settings.daily_limit))
  const [step, setStep] = useState(String(settings.increase_by_day))
  const [opening, setOpening] = useState(String(settings.open_rate_pct))
  const [important, setImportant] = useState(String(settings.mark_important_pct))
  const [emulate, setEmulate] = useState(settings.read_emulation)
  const [start, setStart] = useState(String(settings.ramp_start))
  const [reply, setReply] = useState(String(settings.reply_rate_pct))
  const [rescue, setRescue] = useState(String(settings.spam_protection_pct))
  const [weekdays, setWeekdays] = useState(settings.weekdays_only)
  const [skip, setSkip] = useState(settings.disable_slow_warmup)

  // The form is a view of the row; a write elsewhere has to move it.
  useEffect(() => {
    setLimit(String(settings.daily_limit))
    setStep(String(settings.increase_by_day))
    setReply(String(settings.reply_rate_pct))
    setOpening(String(settings.open_rate_pct))
    setImportant(String(settings.mark_important_pct))
    setEmulate(settings.read_emulation)
    setStart(String(settings.ramp_start))
    setRescue(String(settings.spam_protection_pct))
    setWeekdays(settings.weekdays_only)
    setSkip(settings.disable_slow_warmup)
  }, [settings])

  const submit = (event: React.FormEvent) => {
    event.preventDefault()
    onApply(
      {
        daily_limit: Number(limit),
        ramp_start: Number(start),
        open_rate_pct: Number(opening),
        mark_important_pct: Number(important),
        read_emulation: emulate,
        increase_by_day: Number(step),
        reply_rate_pct: Number(reply),
        spam_protection_pct: Number(rescue),
        weekdays_only: weekdays,
        disable_slow_warmup: skip,
      },
      'Settings saved.',
    )
  }

  const field = (label: string, value: string, set: (next: string) => void, max: number, min = 0) => (
    <label>
      {label}
      <input
        required
        type="number"
        min={min}
        max={max}
        value={value}
        onChange={(event) => set(event.target.value)}
      />
      <span className="text-xs text-body-quiet">
        {min}–{max}
      </span>
    </label>
  )

  return (
    <form onSubmit={submit} className="mail-controls mt-5 border-t border-stock-rule pt-4">
      <h3 className="font-medium">Edit warmup settings</h3>
      <div className="grid grid-cols-2 gap-x-4 sm:grid-cols-3">
        {field('Daily limit', limit, setLimit, 200, 1)}
        {field('First day', start, setStart, 200)}
        {field('Daily increase', step, setStep, 10)}
        {field('Reply %', reply, setReply, 45)}
        {field('Move to inbox %', rescue, setRescue, 100)}
        {field('Mark important %', important, setImportant, 100)}
        {field('Mark read %', opening, setOpening, 100)}
      </div>
      <div className="flex flex-wrap gap-x-4">
        <label className="mail-check">
          <input type="checkbox" checked={emulate} onChange={(e) => setEmulate(e.target.checked)} />
          Mark warmup mail as read
        </label>
        <label className="mail-check">
          <input
            type="checkbox"
            checked={weekdays}
            onChange={(event) => setWeekdays(event.target.checked)}
          />
          Send on weekdays only
        </label>
        <label className="mail-check">
          <input type="checkbox" checked={skip} onChange={(event) => setSkip(event.target.checked)} />
          Skip the ramp
        </label>
      </div>
      <button type="submit" disabled={busy} className="mail-button mail-submit mt-3">
        {busy ? 'Saving…' : 'Save settings'}
      </button>
    </form>
  )
}
