import { Fragment, useCallback, useEffect, useMemo, useState } from 'react'
import { apiGet, apiSend, errorText, isAbort } from './api'
import {
  DELIVERABLE_KINDS,
  SEVERITIES,
  apiAction,
  evidence,
  severityRank,
  stamp,
  type ChannelView,
  type DeliveryView,
  type Page,
  type PolicyView,
  type SystemInfo,
} from './opsApi'
import { Empty, Failed, Heading, Loading, relative } from './ui'
import { ActionResult, Disclosure, TableScroll, Th, Warning, deliveryInk } from './opsUi'

/**
 * Notification settings — channels, routing policy, quiet hours, and the
 * delivery log.
 *
 * **The failure this screen exists to prevent is a paused campaign nobody hears
 * about.** So the first thing on it is not a form: it is the answer to "would an
 * alert actually reach me right now", worked out from the same rules the
 * notification service uses — the severity floor, the channels the policy
 * accepts, the quiet-hours window read in its own timezone, and whether this
 * instance has an SMTP relay at all.
 *
 * Two honesty rules are structural here:
 *
 *   - **A channel that has never delivered says so.** `last_success_at: null`
 *     with failures behind it is a channel that looks configured and has never
 *     worked, which is worse than an obviously missing one.
 *   - **Held is not sent, and held is not failed.** A `suppressed_quiet_hours`
 *     row keeps that status forever even after a digest carries it, because
 *     rewriting it to `sent` would destroy the only evidence that quiet hours
 *     ever applied. The log shows the status and the delivery instant side by
 *     side rather than collapsing them.
 */

const DELIVERY_STATUSES = [
  { id: '', label: 'Every status' },
  { id: 'sent', label: 'Sent' },
  { id: 'failed', label: 'Failed' },
  { id: 'queued', label: 'Queued' },
  { id: 'suppressed_quiet_hours', label: 'Held by quiet hours' },
  { id: 'suppressed_digest', label: 'Held for a digest' },
  { id: 'suppressed_duplicate', label: 'Duplicate' },
] as const

const CADENCES = ['off', 'hourly', 'daily'] as const

/** The two kinds a person's own routing can use. `in_app` is a row, not a channel. */
const PERSONAL_KINDS = ['in_app', 'email'] as const

/** The current wall-clock time in an IANA zone, or null if the zone is unusable. */
function timeIn(zone: string): string | null {
  try {
    return new Intl.DateTimeFormat('en-GB', {
      timeZone: zone,
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }).format(new Date())
  } catch {
    return null
  }
}

/**
 * Is a wall-clock time inside `[start, end)`, allowing the window to wrap
 * midnight? `22:00`–`07:00` wraps; `12:00`–`14:00` does not.
 *
 * Deliberately the same shape as `tp_app::services::notification::in_window`.
 * `HH:MM:SS` strings compare lexicographically in the same order as the times
 * they spell, so no parsing is needed and none is done.
 */
function inWindow(now: string, start: string, end: string): boolean {
  return start <= end ? now >= start && now < end : now >= start || now < end
}

/**
 * What a channel's config points at, without asserting a shape it may not have.
 *
 * An instance-level channel (`workspace_id === null`) has its `config` withheld
 * by the API on purpose: a webhook channel's config is `{"url": ...}`, and a
 * Slack or Teams incoming-webhook URL *is* a bearer credential, so it is not
 * one workspace's to read across the instance boundary. That must not render as
 * an em-dash — "—" reads as *nothing is configured*, which would be false and
 * would send an operator hunting for a channel that is working correctly.
 */
function destination(channel: ChannelView): string {
  const config = channel.config
  if (config && typeof config === 'object') {
    const record = config as Record<string, unknown>
    if (typeof record.url === 'string') return record.url
    if (Array.isArray(record.to)) return record.to.filter((x) => typeof x === 'string').join(', ')
  }
  return channel.workspace_id === null ? 'not shown' : '—'
}

/** One line of the "would this reach me" verdict. */
interface Carrier {
  label: string
  detail?: string
  state: 'carries' | 'held' | 'blocked'
}

export default function Notifications() {
  const [info, setInfo] = useState<SystemInfo | null>(null)
  const [policy, setPolicy] = useState<PolicyView | null>(null)
  const [policyError, setPolicyError] = useState('')
  const [channels, setChannels] = useState<ChannelView[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [result, setResult] = useState<{ message: string; tone: 'ok' | 'refused' }>({
    message: '',
    tone: 'ok',
  })
  const [tested, setTested] = useState<Record<string, DeliveryView>>({})
  const [pending, setPending] = useState<string | null>(null)
  const [now, setNow] = useState(() => Date.now())
  const [reloads, setReloads] = useState(0)

  useEffect(() => {
    const timer = globalThis.setInterval(() => setNow(Date.now()), 30_000)
    return () => globalThis.clearInterval(timer)
  }, [])

  useEffect(() => {
    const controller = new AbortController()
    setState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
    setError('')
    apiGet<Page<ChannelView>>('/notification_channels?limit=100', controller.signal)
      .then((page) => {
        setChannels(page.data ?? [])
        setState('ready')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setError(errorText(cause, 'The channel list could not be read.'))
        setState('error')
      })
    // A policy belongs to a person: an API-key session has none, and the API
    // says so with a 404. That is a fact to report, not an error to retry.
    apiGet<PolicyView>('/notification_policy', controller.signal)
      .then((row) => {
        setPolicy(row)
        setPolicyError('')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setPolicyError(errorText(cause, 'Your routing policy could not be read.'))
      })
    apiGet<SystemInfo>('/system/info', controller.signal)
      .then(setInfo)
      .catch(() => undefined)
    return () => controller.abort()
  }, [reloads])

  const reload = useCallback(() => setReloads((n) => n + 1), [])

  const smtp = info?.providers_configured.transactional_smtp ?? null
  const zoneNow = policy ? timeIn(policy.quiet_hours_tz) : null
  const quietNow =
    policy && zoneNow && policy.quiet_hours_start && policy.quiet_hours_end
      ? inWindow(zoneNow, policy.quiet_hours_start, policy.quiet_hours_end)
      : false

  /**
   * What would carry an alert of each severity, right now.
   *
   * This mirrors `NotificationService::notify` deliberately: the per-person
   * routing (severity floor, enabled kinds, quiet hours that hold email only),
   * then the workspace channels (enabled, kind deliverable, own severity floor).
   * Where a rule cannot be evaluated — no policy, or `system/info` unread — the
   * row says it is unknown rather than showing a reassuring answer.
   */
  const reachability = useMemo(() => {
    return SEVERITIES.map((severity) => {
      const carriers: Carrier[] = []

      if (policy) {
        if (severityRank(severity) < severityRank(policy.min_severity)) {
          carriers.push({
            label: 'You',
            detail: `below your floor of ${policy.min_severity}`,
            state: 'blocked',
          })
        } else {
          for (const kind of PERSONAL_KINDS) {
            if (!policy.channels_enabled.includes(kind)) continue
            if (kind === 'in_app') {
              carriers.push({
                label: 'In-app feed',
                detail: 'quiet hours never hold this — nothing wakes anybody up',
                state: 'carries',
              })
              continue
            }
            if (smtp === false) {
              carriers.push({
                label: 'Email to you',
                detail: 'this instance has no transactional SMTP configured',
                state: 'blocked',
              })
            } else if (quietNow && severity !== 'critical') {
              carriers.push({
                label: 'Email to you',
                detail:
                  policy.digest_cadence === 'off'
                    ? 'held by quiet hours, and your digest is off'
                    : `held by quiet hours until the ${policy.digest_cadence} digest`,
                state: 'held',
              })
            } else {
              carriers.push({
                label: 'Email to you',
                detail:
                  quietNow && severity === 'critical'
                    ? 'critical ignores the quiet-hours window'
                    : undefined,
                state: 'carries',
              })
            }
          }
        }
      }

      for (const channel of channels) {
        if (!channel.enabled) continue
        if (!(DELIVERABLE_KINDS as readonly string[]).includes(channel.kind)) continue
        if (severityRank(severity) < severityRank(channel.min_severity)) continue
        const never = channel.last_success_at === null
        if (channel.kind === 'email' && smtp === false) {
          carriers.push({
            label: `${channel.name} (email)`,
            detail: 'this instance has no transactional SMTP configured',
            state: 'blocked',
          })
          continue
        }
        carriers.push({
          label: `${channel.name} (${channel.kind})`,
          detail: never
            ? 'has never delivered successfully'
            : channel.consecutive_failures > 0
              ? `${channel.consecutive_failures} consecutive failures since its last success`
              : undefined,
          state: 'carries',
        })
      }

      return { severity, carriers }
    })
  }, [channels, policy, quietNow, smtp])

  const unreachable = reachability.filter(
    (row) => row.carriers.filter((carrier) => carrier.state === 'carries').length === 0,
  )

  const test = useCallback(async (channel: ChannelView) => {
    setPending(channel.id)
    try {
      const delivery = await apiAction<DeliveryView>(
        `/notification_channels/${channel.id}/test`,
        {},
      )
      setTested((prev) => ({ ...prev, [channel.id]: delivery }))
      setResult({
        message:
          delivery.status === 'sent'
            ? `${channel.name} answered: the test was delivered.`
            : `${channel.name}: the attempt is recorded as ${delivery.status}.`,
        tone: delivery.status === 'sent' ? 'ok' : 'refused',
      })
    } catch (cause) {
      setResult({ message: errorText(cause, 'The test did not run.'), tone: 'refused' })
    } finally {
      setPending(null)
    }
  }, [])

  const toggle = useCallback(
    async (channel: ChannelView) => {
      setPending(channel.id)
      try {
        const updated = await apiSend<ChannelView>(
          'PATCH',
          `/notification_channels/${channel.id}`,
          { enabled: !channel.enabled },
        )
        setChannels((prev) =>
          prev.map((entry) => (entry.id === channel.id ? updated : entry)),
        )
        setResult({
          message: updated.enabled
            ? `${updated.name} is armed. It has ${updated.last_success_at ? 'delivered before' : 'never delivered successfully'}.`
            : `${updated.name} is disabled. Nothing will be attempted through it.`,
          tone: 'ok',
        })
      } catch (cause) {
        setResult({ message: errorText(cause, 'That change was refused.'), tone: 'refused' })
      } finally {
        setPending(null)
      }
    },
    [],
  )

  if (state === 'loading') return <Loading what="notification settings" />
  if (state === 'error')
    return <Failed what="Notification settings did not load." detail={error} onRetry={reload} />

  return (
    <div className="min-h-0 flex-1 overflow-y-auto">
      {/* The verdict, before any form. An operator must be able to answer
          "would I hear about it" without reading three sections. */}
      {unreachable.length > 0 && (
        <div className="border-b border-stock-rule">
          <Warning
            tone={unreachable.some((row) => row.severity === 'critical') ? 'stopped' : 'attention'}
            headline={
              unreachable.some((row) => row.severity === 'critical')
                ? 'A critical alert would reach nobody'
                : `Nothing would carry ${unreachable.map((row) => row.severity).join(' or ')}`
            }
          >
            <p>
              An incident of that severity would be recorded and acted on — the protection system
              does not depend on this screen — but no channel below would tell you it happened.
            </p>
          </Warning>
        </div>
      )}

      <section className="border-b border-stock-rule px-6 py-5">
        <Heading>Would an alert reach you right now?</Heading>
        <p className="measure record mt-1 text-body-quiet">
          Worked out from your policy and this workspace's channels, using the same rules the
          notification service applies. It is a statement about this moment: a quiet-hours window
          changes the answer at 22:00.
        </p>

        <TableScroll>
          <table className="mt-4 w-full border-collapse text-left">
            <caption className="sr-only">
              What would carry an alert of each severity at this moment
            </caption>
            <thead>
              <tr>
                <Th>Severity</Th>
                <Th>What would carry it</Th>
              </tr>
            </thead>
            <tbody>
              {reachability.map((row) => {
                const carrying = row.carriers.filter((carrier) => carrier.state === 'carries')
                return (
                  <tr key={row.severity} className="border-b border-stock-rule align-top">
                    <td className="record py-2 text-body">{row.severity}</td>
                    <td className="record py-2">
                      {carrying.length === 0 ? (
                        <span className="text-revision">Nothing.</span>
                      ) : null}
                      <ul>
                        {row.carriers.map((carrier, index) => (
                          <li
                            key={`${carrier.label}-${index}`}
                            className={
                              carrier.state === 'carries'
                                ? 'text-body'
                                : carrier.state === 'held'
                                  ? 'text-conformance'
                                  : 'text-body-quiet'
                            }
                          >
                            {carrier.state === 'carries' ? '' : carrier.state === 'held' ? 'Held · ' : 'Blocked · '}
                            {carrier.label}
                            {carrier.detail ? ` — ${carrier.detail}` : ''}
                          </li>
                        ))}
                      </ul>
                      {row.carriers.length === 0 && (
                        <span className="text-body-quiet">
                          {policy
                            ? ' No policy channel and no workspace channel accepts this severity.'
                            : ' Your policy could not be read, so only channels were considered.'}
                        </span>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </TableScroll>

        {smtp === false && (
          <p className="measure record mt-3 text-body-quiet">
            This instance has no transactional SMTP configured, so every email route above is
            blocked whatever it is set to. Set <span className="text-body">TP_SMTP_HOST</span> and{' '}
            <span className="text-body">TP_MAIL_FROM</span>, or route alerts to a webhook instead.
          </p>
        )}
        {smtp === null && (
          <p className="measure record mt-3 text-body-quiet">
            <code>GET /system/info</code> did not answer, so whether this instance can send email
            at all is unknown — the email rows above assume nothing.
          </p>
        )}
      </section>

      <ActionResult message={result.message} tone={result.tone} />

      <ChannelTable
        channels={channels}
        tested={tested}
        pending={pending}
        now={now}
        onTest={test}
        onToggle={toggle}
        onChanged={reload}
        onResult={setResult}
      />

      <PolicyForm
        policy={policy}
        policyError={policyError}
        quietNow={quietNow}
        zoneNow={zoneNow}
        onSaved={(next) => {
          setPolicy(next)
          setResult({ message: 'Your routing policy was saved.', tone: 'ok' })
        }}
        onError={(message) => setResult({ message, tone: 'refused' })}
      />

      <DeliveryLog now={now} />
    </div>
  )
}

// ── Channels ────────────────────────────────────────────────────────────────

function ChannelTable({
  channels,
  tested,
  pending,
  now,
  onTest,
  onToggle,
  onChanged,
  onResult,
}: {
  channels: ChannelView[]
  tested: Record<string, DeliveryView>
  pending: string | null
  now: number
  onTest: (channel: ChannelView) => void
  onToggle: (channel: ChannelView) => void
  onChanged: () => void
  onResult: (result: { message: string; tone: 'ok' | 'refused' }) => void
}) {
  const [adding, setAdding] = useState(false)
  const [kind, setKind] = useState<string>('webhook')
  const [name, setName] = useState('')
  const [minSeverity, setMinSeverity] = useState<string>('warning')
  const [target, setTarget] = useState('')
  const [secret, setSecret] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async () => {
    setBusy(true)
    try {
      const config =
        kind === 'webhook'
          ? { url: target.trim() }
          : { to: target.split(',').map((entry) => entry.trim()).filter(Boolean) }
      await apiAction<ChannelView>('/notification_channels', {
        kind,
        name: name.trim(),
        min_severity: minSeverity,
        config,
        ...(kind === 'webhook' && secret.trim().length > 0
          ? { signing_secret: secret.trim() }
          : {}),
      })
      setName('')
      setTarget('')
      setSecret('')
      setAdding(false)
      onResult({
        message:
          'Channel created. It has never delivered anything yet — send a test before you rely on it.',
        tone: 'ok',
      })
      onChanged()
    } catch (cause) {
      onResult({ message: errorText(cause, 'That channel was not created.'), tone: 'refused' })
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="border-b border-stock-rule px-6 py-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <Heading>Channels</Heading>
        <button
          type="button"
          onClick={() => setAdding((prev) => !prev)}
          aria-expanded={adding}
          className="record text-body-quiet transition-colors duration-150 hover:text-body"
        >
          {adding ? 'Cancel' : 'Add a channel'}
        </button>
      </div>

      <Disclosure open={adding}>
        <form
          className="mt-3 grid max-w-3xl gap-3 border border-stock-rule bg-stock-sunk p-4 sm:grid-cols-2"
          onSubmit={(event) => {
            event.preventDefault()
            void submit()
          }}
        >
          <div>
            <label htmlFor="channel-kind" className="record block text-body-quiet">
              Kind
            </label>
            <select
              id="channel-kind"
              value={kind}
              onChange={(event) => setKind(event.target.value)}
              className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
            >
              {DELIVERABLE_KINDS.map((entry) => (
                <option key={entry} value={entry}>
                  {entry}
                </option>
              ))}
            </select>
            <p className="record mt-1 text-body-quiet">
              These two are what this build can deliver to. Slack, Teams, web push and Prometheus
              are in the schema and have no transport here, so asking for one is refused by name
              rather than stored as a channel that never fires.
            </p>
          </div>

          <div>
            <label htmlFor="channel-name" className="record block text-body-quiet">
              Name
            </label>
            <input
              id="channel-name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              required
              maxLength={120}
              className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
            />
          </div>

          <div>
            <label htmlFor="channel-target" className="record block text-body-quiet">
              {kind === 'webhook' ? 'URL' : 'Addresses, comma separated'}
            </label>
            <input
              id="channel-target"
              value={target}
              onChange={(event) => setTarget(event.target.value)}
              required
              placeholder={kind === 'webhook' ? 'https://' : 'ops@example.com'}
              className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
            />
          </div>

          <div>
            <label htmlFor="channel-severity" className="record block text-body-quiet">
              Minimum severity
            </label>
            <select
              id="channel-severity"
              value={minSeverity}
              onChange={(event) => setMinSeverity(event.target.value)}
              className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
            >
              {SEVERITIES.map((entry) => (
                <option key={entry} value={entry}>
                  {entry}
                </option>
              ))}
            </select>
          </div>

          {kind === 'webhook' && (
            <div className="sm:col-span-2">
              <label htmlFor="channel-secret" className="record block text-body-quiet">
                Signing secret — optional, at least 16 characters
              </label>
              <input
                id="channel-secret"
                type="password"
                value={secret}
                onChange={(event) => setSecret(event.target.value)}
                className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
              />
              <p className="record mt-1 text-body-quiet">
                Stored encrypted and never returned. A read answers only whether one is set, so
                this field is the last time anyone can see it.
              </p>
            </div>
          )}

          <div className="sm:col-span-2">
            <button
              type="submit"
              disabled={busy}
              className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-60"
            >
              {busy ? 'Creating…' : 'Create channel'}
            </button>
          </div>
        </form>
      </Disclosure>

      {channels.length === 0 ? (
        <Empty headline="No channel is configured">
          <p>
            Incidents are still opened and the protection system still acts — auto-pause does not
            depend on anything here. What is missing is anyone being told.
          </p>
          <p>
            Add a webhook or an email channel above. A channel is not proven until it has delivered
            once, so send a test immediately after creating it.
          </p>
        </Empty>
      ) : (
        <TableScroll>
          <table className="mt-4 w-full border-collapse text-left">
            <caption className="sr-only">
              Notification channels, their routing state and their delivery history
            </caption>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Kind</Th>
                <Th>Destination</Th>
                <Th>Floor</Th>
                <Th>Routing state</Th>
                <Th>Act</Th>
              </tr>
            </thead>
            <tbody>
              {channels.map((channel) => {
                const instanceLevel = channel.workspace_id === null
                const unimplemented = !(DELIVERABLE_KINDS as readonly string[]).includes(
                  channel.kind,
                )
                const test = tested[channel.id]
                return (
                  <Fragment key={channel.id}>
                    <tr className="border-b border-stock-rule align-top">
                      <td className="record py-2 text-body">
                        {channel.name}
                        {instanceLevel ? (
                          <span className="text-body-quiet"> · instance-level</span>
                        ) : null}
                      </td>
                      <td className="record py-2 text-body-quiet">{channel.kind}</td>
                      <td className="record max-w-64 truncate py-2 text-body-quiet">
                        {destination(channel)}
                        {channel.has_credential ? ' · signed' : ''}
                      </td>
                      <td className="record py-2 text-body-quiet">{channel.min_severity}</td>
                      <td className="record py-2">
                        {unimplemented ? (
                          <span className="text-revision">
                            No transport in this build — nothing is ever attempted
                          </span>
                        ) : !channel.enabled ? (
                          <span className="text-body-quiet">
                            Disabled — nothing is attempted
                          </span>
                        ) : channel.last_success_at === null &&
                          channel.last_failure_at === null ? (
                          <span className="text-conformance">
                            Never attempted — untested
                          </span>
                        ) : channel.last_success_at === null ? (
                          <span className="text-revision">
                            Has never delivered successfully · {channel.consecutive_failures}{' '}
                            consecutive failures · last tried{' '}
                            {relative(channel.last_failure_at, now)}
                          </span>
                        ) : channel.consecutive_failures > 0 ? (
                          <span className="text-revision">
                            Failing · {channel.consecutive_failures} in a row since it last
                            delivered {relative(channel.last_success_at, now)}
                          </span>
                        ) : (
                          <span className="text-verified">
                            Delivered {relative(channel.last_success_at, now)}
                          </span>
                        )}
                      </td>
                      <td className="record py-2">
                        <span className="flex gap-3">
                          <button
                            type="button"
                            disabled={pending === channel.id || unimplemented}
                            onClick={() => onTest(channel)}
                            className="text-body-quiet transition-colors duration-150 hover:text-body disabled:text-body-quiet/50"
                          >
                            Test
                          </button>
                          {!instanceLevel && (
                            <button
                              type="button"
                              disabled={pending === channel.id}
                              onClick={() => onToggle(channel)}
                              className="text-body-quiet transition-colors duration-150 hover:text-body disabled:text-body-quiet/50"
                            >
                              {channel.enabled ? 'Disable' : 'Enable'}
                            </button>
                          )}
                        </span>
                      </td>
                    </tr>
                    <tr>
                      <td colSpan={6} className="p-0">
                        <Disclosure open={test !== undefined}>
                          <div className="border-b border-stock-rule bg-stock-sunk px-4 py-3">
                            {test && (
                              <>
                                <p className={`record ${deliveryInk(test.status)}`}>
                                  Test recorded as {test.status} at {stamp(test.attempted_at)}
                                  {test.delivered_at
                                    ? ` · delivered ${stamp(test.delivered_at)}`
                                    : ' · nothing was delivered'}
                                </p>
                                {evidence(test.error) ? (
                                  <pre className="record mt-2 overflow-x-auto whitespace-pre text-body">
                                    {evidence(test.error)}
                                  </pre>
                                ) : null}
                                <p className="record mt-2 text-body-quiet">
                                  The test is written to the delivery log alongside real attempts,
                                  so there is one place to look for "did my channel answer" rather
                                  than two that can disagree.
                                </p>
                              </>
                            )}
                          </div>
                        </Disclosure>
                      </td>
                    </tr>
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        </TableScroll>
      )}

      {channels.some((channel) => channel.workspace_id === null) && (
        <p className="measure record mt-3 text-body-quiet">
          An instance-level channel was configured by whoever runs this install. It is visible from
          every workspace and cannot be edited from one. Its destination shows as{' '}
          <span className="text-body">not shown</span> rather than being listed: a webhook
          channel&rsquo;s address is a credential, and it is not this workspace&rsquo;s to read.
        </p>
      )}
    </section>
  )
}

// ── Policy ──────────────────────────────────────────────────────────────────

function PolicyForm({
  policy,
  policyError,
  quietNow,
  zoneNow,
  onSaved,
  onError,
}: {
  policy: PolicyView | null
  policyError: string
  quietNow: boolean
  zoneNow: string | null
  onSaved: (policy: PolicyView) => void
  onError: (message: string) => void
}) {
  const [minSeverity, setMinSeverity] = useState('')
  const [start, setStart] = useState('')
  const [end, setEnd] = useState('')
  const [zone, setZone] = useState('')
  const [cadence, setCadence] = useState('')
  const [sendAt, setSendAt] = useState('')
  const [kinds, setKinds] = useState<string[]>([])
  const [busy, setBusy] = useState(false)

  // The form is seeded from the resolved policy and then owned by the operator.
  useEffect(() => {
    if (!policy) return
    setMinSeverity(policy.min_severity)
    setStart(policy.quiet_hours_start?.slice(0, 5) ?? '')
    setEnd(policy.quiet_hours_end?.slice(0, 5) ?? '')
    setZone(policy.quiet_hours_tz)
    setCadence(policy.digest_cadence)
    setSendAt(policy.digest_send_at.slice(0, 5))
    setKinds([...policy.channels_enabled])
  }, [policy])

  if (policyError) {
    return (
      <section className="border-b border-stock-rule px-6 py-5">
        <Heading>Your routing</Heading>
        <p className="measure record mt-2 text-body-quiet">{policyError}</p>
        <p className="measure record mt-2 text-body-quiet">
          A policy belongs to a person. An API key has no quiet hours and no inbox, so this section
          is empty rather than inventing one.
        </p>
      </section>
    )
  }

  if (!policy) return <Loading what="your routing policy" />

  const save = async () => {
    // Both ends of a quiet-hours window move together. The API refuses a
    // half-open window, and it is refused here too so the operator gets the
    // sentence rather than a 422 about a time it did not type.
    if ((start === '') !== (end === '')) {
      onError('Set both ends of the quiet-hours window, or clear both. A half-open window never applies.')
      return
    }
    setBusy(true)
    try {
      const clearing = start === '' && end === ''
      const next = await apiSend<PolicyView>('PATCH', '/notification_policy', {
        min_severity: minSeverity,
        digest_cadence: cadence,
        // Omitted rather than sent empty: a patch that names nothing is a
        // no-op, which is what "leave the digest time alone" should mean.
        ...(sendAt === '' ? {} : { digest_send_at: `${sendAt}:00` }),
        channels_enabled: kinds,
        quiet_hours_tz: zone,
        ...(clearing
          ? { clear_quiet_hours: true }
          : { quiet_hours_start: `${start}:00`, quiet_hours_end: `${end}:00` }),
      })
      onSaved(next)
    } catch (cause) {
      onError(errorText(cause, 'Your policy was not saved.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="border-b border-stock-rule px-6 py-5">
      <Heading>Your routing</Heading>
      <p className="measure record mt-1 text-body-quiet">
        {policy.source === 'workspace_policy'
          ? 'Set here, for this workspace.'
          : policy.source === 'account_preference'
            ? 'Inherited from your account preferences — this workspace has no policy of its own yet. Saving below creates one.'
            : 'These are the defaults. Nothing has been set for you here or on your account; saving below creates a policy for this workspace.'}
      </p>

      <form
        className="mt-4 grid max-w-3xl gap-4 sm:grid-cols-2"
        onSubmit={(event) => {
          event.preventDefault()
          void save()
        }}
      >
        <div>
          <label htmlFor="policy-severity" className="record block text-body-quiet">
            Tell me about
          </label>
          <select
            id="policy-severity"
            value={minSeverity}
            onChange={(event) => setMinSeverity(event.target.value)}
            className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            {SEVERITIES.map((entry) => (
              <option key={entry} value={entry}>
                {entry} and above
              </option>
            ))}
          </select>
        </div>

        <fieldset>
          <legend className="record text-body-quiet">Through</legend>
          <div className="mt-1 flex gap-4">
            {PERSONAL_KINDS.map((entry) => (
              <label key={entry} className="record flex items-center gap-2 text-body">
                <input
                  type="checkbox"
                  checked={kinds.includes(entry)}
                  onChange={() =>
                    setKinds((prev) =>
                      prev.includes(entry)
                        ? prev.filter((value) => value !== entry)
                        : [...prev, entry],
                    )
                  }
                  className="accent-[var(--color-conformance)]"
                />
                {entry === 'in_app' ? 'in-app' : 'email'}
              </label>
            ))}
          </div>
        </fieldset>

        <div>
          <label htmlFor="policy-quiet-start" className="record block text-body-quiet">
            Quiet from
          </label>
          <input
            id="policy-quiet-start"
            type="time"
            value={start}
            onChange={(event) => setStart(event.target.value)}
            className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
          />
        </div>

        <div>
          <label htmlFor="policy-quiet-end" className="record block text-body-quiet">
            Quiet until
          </label>
          <input
            id="policy-quiet-end"
            type="time"
            value={end}
            onChange={(event) => setEnd(event.target.value)}
            className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body"
          />
        </div>

        <div>
          <label htmlFor="policy-zone" className="record block text-body-quiet">
            Read in
          </label>
          <input
            id="policy-zone"
            value={zone}
            onChange={(event) => setZone(event.target.value)}
            placeholder="Europe/Lisbon"
            className="record mt-1 w-full border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
          />
        </div>

        <div>
          <label htmlFor="policy-cadence" className="record block text-body-quiet">
            Digest
          </label>
          <div className="mt-1 flex gap-2">
            <select
              id="policy-cadence"
              value={cadence}
              onChange={(event) => setCadence(event.target.value)}
              className="record w-full border border-stock-rule bg-stock px-2 py-1 text-body"
            >
              {CADENCES.map((entry) => (
                <option key={entry} value={entry}>
                  {entry}
                </option>
              ))}
            </select>
            <label htmlFor="policy-send-at" className="sr-only">
              Daily digest send time
            </label>
            <input
              id="policy-send-at"
              type="time"
              value={sendAt}
              onChange={(event) => setSendAt(event.target.value)}
              className="record w-full border border-stock-rule bg-stock px-2 py-1 text-body"
            />
          </div>
        </div>

        <div className="sm:col-span-2">
          <button
            type="submit"
            disabled={busy}
            className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-60"
          >
            {busy ? 'Saving…' : 'Save routing'}
          </button>
        </div>
      </form>

      <div className="measure record mt-4 space-y-2 text-body-quiet">
        <p>
          Clearing both quiet-hours fields removes the window; setting one without the other is
          refused, because a half-open window silently stops applying.
        </p>
        <p>
          {policy.critical_ignores_quiet_hours
            ? 'Critical alerts ignore the quiet-hours window. Sending has stopped, or is about to — that is not a thing to hold until morning.'
            : 'Critical alerts respect the quiet-hours window on this build.'}
        </p>
        <p>
          Quiet hours hold email only. An in-app notification is a row, and a row wakes nobody up.
        </p>
        {zoneNow ? (
          <p>
            It is {zoneNow} in {policy.quiet_hours_tz} right now, which is{' '}
            <span className={quietNow ? 'text-conformance' : 'text-body'}>
              {quietNow ? 'inside' : 'outside'}
            </span>{' '}
            your window.
          </p>
        ) : (
          <p className="text-revision">
            This browser could not read the clock in {policy.quiet_hours_tz}, so whether you are
            inside the window right now is unknown. Check the zone name.
          </p>
        )}
      </div>
    </section>
  )
}

// ── The delivery log ────────────────────────────────────────────────────────

function DeliveryLog({ now }: { now: number }) {
  const [status, setStatus] = useState('')
  const [rows, setRows] = useState<DeliveryView[]>([])
  const [cursor, setCursor] = useState<string | null>(null)
  const [phase, setPhase] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [openId, setOpenId] = useState<string | null>(null)

  const load = useCallback(
    (which: string, after: string | null, signal?: AbortSignal) => {
      setPhase((prev) => (prev === 'ready' && after ? 'ready' : 'loading'))
      setError('')
      const params = new URLSearchParams({ limit: '50' })
      if (which) params.set('status', which)
      if (after) params.set('cursor', after)
      apiGet<Page<DeliveryView>>(`/notification_deliveries?${params.toString()}`, signal)
        .then((page) => {
          setRows((prev) => (after ? [...prev, ...(page.data ?? [])] : (page.data ?? [])))
          setCursor(page.next_cursor)
          setPhase('ready')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setError(errorText(cause, 'The delivery log could not be read.'))
          setPhase('error')
        })
    },
    [],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(status, null, controller.signal)
    return () => controller.abort()
  }, [load, status])

  const owed = rows.filter((row) => row.awaiting_digest).length

  return (
    <section className="px-6 py-5">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <Heading>Delivery log</Heading>
        <div>
          <label htmlFor="delivery-status" className="sr-only">
            Filter by status
          </label>
          <select
            id="delivery-status"
            value={status}
            onChange={(event) => setStatus(event.target.value)}
            className="record border border-stock-rule bg-stock px-2 py-1 text-body"
          >
            {DELIVERY_STATUSES.map((entry) => (
              <option key={entry.id || 'all'} value={entry.id}>
                {entry.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <p className="measure record mt-1 text-body-quiet">
        Every attempt this workspace made, with what it actually did. Nothing here is synthesised:
        there is no row because a notification <em>should</em> have gone out.
      </p>

      {phase === 'loading' && <Loading what="the delivery log" />}
      {phase === 'error' && (
        <Failed
          what="The delivery log did not load."
          detail={error}
          onRetry={() => load(status, null)}
        />
      )}

      {phase === 'ready' && rows.length === 0 && (
        <Empty headline="Nothing has been delivered or held">
          <p>
            {status
              ? 'No attempt matches this status.'
              : 'No notification has been attempted in this workspace. On a new instance that is expected; on one that has been sending for a while it means no incident has opened.'}
          </p>
          <p>
            A test through a channel is written here too, so this is also where to check whether a
            channel you just configured actually answered.
          </p>
        </Empty>
      )}

      {phase === 'ready' && rows.length > 0 && (
        <>
          {owed > 0 && (
            <p className="record mt-3 text-conformance">
              {owed} held {owed === 1 ? 'notification is' : 'notifications are'} still owed to
              their recipient by a digest.
            </p>
          )}
          <TableScroll>
            <table className="mt-3 w-full border-collapse text-left">
              <caption className="sr-only">
                Notification delivery attempts, newest first
              </caption>
              <thead>
                <tr>
                  <Th>Attempted</Th>
                  <Th>Subject</Th>
                  <Th>Kind</Th>
                  <Th>Severity</Th>
                  <Th>Status</Th>
                  <Th>Delivered</Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => {
                  const detail = evidence(row.error)
                  const isOpen = openId === row.id
                  return (
                    <Fragment key={row.id}>
                      <tr className="border-b border-stock-rule">
                        <td className="record py-2 text-body-quiet">
                          <span title={stamp(row.attempted_at)}>
                            {relative(row.attempted_at, now)}
                          </span>
                        </td>
                        <td className="record max-w-80 truncate py-2 text-body">
                          {detail ? (
                            <button
                              type="button"
                              onClick={() => setOpenId(isOpen ? null : row.id)}
                              aria-expanded={isOpen}
                              className="text-left underline decoration-stock-rule underline-offset-4"
                            >
                              {row.subject}
                            </button>
                          ) : (
                            row.subject
                          )}
                        </td>
                        <td className="record py-2 text-body-quiet">{row.kind}</td>
                        <td className="record py-2 text-body-quiet">{row.severity}</td>
                        <td className={`record py-2 ${deliveryInk(row.status)}`}>
                          {row.status}
                          {row.awaiting_digest ? ' · still owed' : ''}
                        </td>
                        <td className="record py-2 text-body-quiet">
                          {row.delivered_at ? relative(row.delivered_at, now) : 'never'}
                        </td>
                      </tr>
                      <tr>
                        <td colSpan={6} className="p-0">
                          <Disclosure open={isOpen}>
                            <div className="border-b border-stock-rule bg-stock-sunk px-4 py-3">
                              {detail ? (
                                <pre className="record overflow-x-auto whitespace-pre text-body">
                                  {detail}
                                </pre>
                              ) : null}
                            </div>
                          </Disclosure>
                        </td>
                      </tr>
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </TableScroll>
          <p className="measure record mt-3 text-body-quiet">
            A held row keeps its <span className="text-body">suppressed_quiet_hours</span> status
            even after a digest carried it, and gains a delivery instant instead. Rewriting the
            status to "sent" would destroy the only evidence that quiet hours ever applied.
          </p>
        </>
      )}

      {phase === 'ready' && cursor && (
        <button
          type="button"
          onClick={() => load(status, cursor)}
          className="record mt-4 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
        >
          Load more
        </button>
      )}
    </section>
  )
}
