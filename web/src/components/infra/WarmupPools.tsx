import { useWarmupPage } from './useWarmupPage'
import { useCallback, useEffect, useState } from 'react'
import { errorText, isAbort } from './api'
import { MEMBER_STATE, createPool, getPoolMembers, getPools, statusOf } from './warmupApi'
import type { WarmupPool } from './warmupApi'
import { Empty, Failed, Heading, Loading, count } from './ui'

/**
 * Warmup pools: what a mailbox actually warms against.
 *
 * The composition figures are the point. A pool of six mailboxes on one
 * provider and one domain produces a placement number that generalises to
 * essentially nothing, and the API says so with `concentrated`; the screen
 * prints that finding next to the count rather than under a help link.
 *
 * There is no network-size figure anywhere here because there is no network.
 */

/** One page of members. The API's maximum is 200. */
const MEMBER_PAGE = 200

export default function WarmupPools({
  selectedPoolId,
  onPools,
  onSelectPool,
}: {
  /** The pool the selected mailbox warms in, so it can be marked. */
  onPools?: (pools: WarmupPool[]) => void
  selectedPoolId?: string | null
  onSelectPool?: (id: string) => void
}) {
  const [pools, setPools] = useState<WarmupPool[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')

  const [openId, setOpenId] = useState<string | null>(null)
  const {
    rows: members,
    error: memberError,
    more: memberMore,
    busy: memberBusy,
    load: moreMembers,
  } = useWarmupPage(openId, MEMBER_PAGE, getPoolMembers)

  const [name, setName] = useState('')
  const [visibility, setVisibility] = useState('workspace')
  const [creating, setCreating] = useState(false)
  const [createError, setCreateError] = useState('')

  const load = useCallback(
    (signal?: AbortSignal) => {
      setState((prev) => (prev === 'ready' ? 'ready' : 'loading'))
      setError('')
      getPools(signal)
        .then((page) => {
          setPools(page.data ?? [])
          onPools?.(page.data ?? [])
          setState('ready')
        })
        .catch((cause: unknown) => {
          if (isAbort(cause)) return
          setError(errorText(cause, 'Pools could not be read.'))
          setState('error')
        })
    },
    [onPools],
  )

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [load])

  const submit = useCallback(
    (event: React.FormEvent) => {
      event.preventDefault()
      if (creating || name.trim().length === 0) return
      setCreating(true)
      setCreateError('')
      createPool(name.trim(), visibility)
        .then(() => {
          setName('')
          load()
        })
        .catch((cause: unknown) => {
          const status = statusOf(cause)
          setCreateError(
            status === 403
              ? errorText(cause, 'Creating a pool is an admin action.')
              : errorText(cause, 'The pool could not be created.'),
          )
        })
        .finally(() => setCreating(false))
    },
    [creating, load, name, visibility],
  )

  return (
    <section className="border-b border-stock-rule px-6 py-6">
      <Heading>Pools</Heading>
      <p className="measure record mt-1 text-body-quiet">
        A private pool only exchanges mail within your workspace. A shared pool can include other workspaces
        on this server.
      </p>

      {state === 'loading' && <Loading what="pools" />}
      {state === 'error' && <Failed what="Pools did not load." detail={error} onRetry={load} />}

      {state === 'ready' && pools.length === 0 && (
        <Empty headline="No pool exists yet">
          <p>Start warmup to create a private pool, or create one below.</p>
        </Empty>
      )}

      {state === 'ready' && pools.length > 0 && (
        <ul className="mt-4 border-t border-stock-rule">
          {pools.map((pool) => {
            const open = pool.id === openId
            return (
              <li key={pool.id} className="border-b border-stock-rule">
                <div className="flex flex-wrap items-baseline justify-between gap-x-4 py-2">
                  <button
                    type="button"
                    onClick={() => {
                      setOpenId(open ? null : pool.id)
                      onSelectPool?.(pool.id)
                    }}
                    aria-expanded={open}
                    className="record text-left text-body transition-colors duration-150 hover:text-ink"
                  >
                    {pool.name}
                    {pool.is_default ? ' · workspace default' : ''}
                    {pool.id === selectedPoolId ? ' · warms the selected mailbox' : ''}
                  </button>
                  <span className="record text-body-quiet">
                    {count(pool.participant_count)} mailboxes · {count(pool.provider_count)} providers ·{' '}
                    {count(pool.domain_count)} domains · {pool.visibility}
                  </span>
                </div>

                {pool.description ? (
                  <p className="measure record pb-2 text-body-quiet">{pool.description}</p>
                ) : null}

                {pool.concentrated ? (
                  <p className="measure record pb-2 text-conformance">
                    This pool is concentrated — one provider, or fewer than two domains. Mail exchanged
                    inside a single provider is very often not evaluated for SPF, DKIM or DMARC at all, so a
                    placement figure measured in this pool tells you about your own filters and very little
                    else.
                  </p>
                ) : null}

                {open && (
                  <div className="pb-3">
                    {!members && memberBusy && <Loading what="members" />}
                    {memberError && <p className="measure record text-revision">{memberError}</p>}
                    {members && members.length === 0 && (
                      <p className="measure record text-body-quiet">
                        No mailbox has joined this pool. Enable warmup on a mailbox to enrol it.
                      </p>
                    )}
                    {members && members.length > 0 && (
                      <>
                        <ul className="border-t border-stock-rule">
                          {members.map((member) => (
                            <li
                              key={member.id}
                              className="flex flex-wrap items-baseline justify-between gap-x-4 border-b border-stock-rule py-1"
                            >
                              <span className="record truncate text-body">
                                {member.email ?? 'Mailbox in another workspace'}
                              </span>
                              <span className="record text-body-quiet">
                                {member.esp ?? 'provider not recorded'}
                                {member.sending_domain ? ` · ${member.sending_domain}` : ''} ·{' '}
                                {MEMBER_STATE[member.state] ?? member.state} ·{' '}
                                {count(member.received_today)} of {count(member.receive_cap_per_day)}{' '}
                                received today, {count(member.receive_headroom)} left
                              </span>
                            </li>
                          ))}
                        </ul>
                        {memberMore && (
                          <div className="mail-controls mt-3">
                            <button
                              type="button"
                              className="mail-button"
                              onClick={moreMembers}
                              disabled={memberBusy}
                            >
                              Load more members
                            </button>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                )}
              </li>
            )
          })}
        </ul>
      )}

      <form onSubmit={submit} className="mt-5 flex flex-wrap items-end gap-x-4 gap-y-2">
        <label className="record flex flex-col text-body-quiet">
          New pool name
          <input
            value={name}
            onChange={(event) => setName(event.target.value)}
            maxLength={80}
            placeholder="Second brand"
            className="record mt-1 w-64 border-b border-stock-rule bg-transparent py-1 text-body outline-none focus:border-ink"
          />
        </label>
        <label className="record flex flex-col text-body-quiet">
          Visibility
          <select
            value={visibility}
            onChange={(event) => setVisibility(event.target.value)}
            className="record mt-1 border-b border-stock-rule bg-transparent py-1 text-body outline-none focus:border-ink"
          >
            <option value="workspace">Private to this workspace</option>
            <option value="instance">Shared on this server</option>
          </select>
        </label>
        <button
          type="submit"
          disabled={creating || name.trim().length === 0}
          className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-50"
        >
          {creating ? 'Creating…' : 'Create pool'}
        </button>
      </form>
      <p className="measure record mt-1 text-body-quiet">
        Only admins can create pools. Address details stay private in the member list for other workspaces.
      </p>
      {createError ? <p className="measure record mt-1 text-revision">{createError}</p> : null}
    </section>
  )
}
