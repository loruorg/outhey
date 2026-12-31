import { useEffect, useState, type FormEvent } from 'react'
import { ArrowRightLeft, Check, Copy, Search, ShieldCheck, UserPlus, X } from 'lucide-react'
import type { Session, Workspace } from '../../lib/session'
import { canManage, date, errorText, people, send, type Invite, type Member, type Perform } from './teamApi'

function Roles() {
  return (
    <>
      <option value="viewer">Viewer</option>
      <option value="editor">Editor</option>
      <option value="admin">Admin</option>
    </>
  )
}

function CopyLink({ value, clear }: { value: string; clear: () => void }) {
  const [status, setStatus] = useState<'copied' | 'manual'>()
  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setStatus('copied')
    } catch {
      setStatus('manual')
    }
  }
  return (
    <div className="team-section">
      <div className="team-flex">
        <h3>Invitation link</h3>
        <button type="button" className="team-icon" aria-label="Hide invitation link" onClick={clear}>
          <X size={17} />
        </button>
      </div>
      <p>Send this private link to the invited person. It appears here once.</p>
      <div className="team-inline">
        <input
          className="team-field"
          readOnly
          value={value}
          aria-label="Invitation link"
          onFocus={(event) => event.target.select()}
        />
        <button type="button" className="secondary" onClick={() => void copy()}>
          {status === 'copied' ? (
            <>
              <Check size={16} />
              Copied
            </>
          ) : (
            <>
              <Copy size={16} />
              Copy link
            </>
          )}
        </button>
      </div>
      {status === 'manual' && <p role="status">Select the link and copy it from the text field.</p>}
    </div>
  )
}

export default function Members({
  session,
  workspace,
  perform,
  revision,
}: {
  session: Session
  workspace: Workspace
  perform: Perform
  revision: number
}) {
  const [listing, setListing] = useState<Awaited<ReturnType<typeof people>>>()
  const [error, setError] = useState('')
  const [search, setSearch] = useState('')
  const [inviting, setInviting] = useState(false)
  const [link, setLink] = useState<string | null>(null)
  const manage = canManage(workspace)

  useEffect(() => {
    const controller = new AbortController()
    const timer = setTimeout(
      () => {
        void people(session, workspace, search, controller.signal)
          .then((result) => {
            if (!controller.signal.aborted) {
              setListing(result)
              setError('')
            }
          })
          .catch((reason: unknown) => {
            if (!controller.signal.aborted) setError(errorText(reason))
          })
      },
      search ? 200 : 0,
    )
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [session, workspace, revision, search])

  function invite(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = Object.fromEntries(new FormData(event.currentTarget))
    void perform(async () => {
      setLink(null)
      const invitation = await send<Invite>('invites', {
        email: data.email,
        role: data.role,
        expires_in_days: Number(data.days),
        message: data.message || undefined,
      })
      setLink(invitation.link)
      setInviting(false)
      return invitation.link ? 'Invitation created.' : 'Invitation sent.'
    })
  }

  function resend(row: Invite) {
    if (
      !window.confirm('Replace the invitation link for ' + row.email + '? The old link will stop working.')
    )
      return
    void perform(async () => {
      setLink(null)
      const fresh = await send<Invite>('invites/' + row.id + '/resend')
      setLink(fresh.link)
      return fresh.link ? 'New invitation created.' : 'Invitation sent again.'
    })
  }

  function revoke(row: Invite) {
    if (!window.confirm('Cancel the invitation for ' + row.email + '?')) return
    void perform(async () => {
      await send('invites/' + row.id, undefined, 'DELETE')
      setLink(null)
      return 'Invitation canceled.'
    })
  }

  function remove(row: Member) {
    if (
      !window.confirm(
        'Remove ' + row.name + '? This signs them out of this workspace and disables their API keys.',
      )
    )
      return
    void perform(async () => {
      await send('members/' + row.id, undefined, 'DELETE')
      return 'Member removed.'
    })
  }

  function transfer(row: Member) {
    if (
      !window.confirm(
        'Make ' + row.name + ' the owner of ' + workspace.name + '? You will lose owner access.',
      )
    )
      return
    void perform(async () => {
      await send('workspaces/' + workspace.id + '/transfer_ownership', { new_owner_user_id: row.user_id })
      location.reload()
    })
  }

  return (
    <div className="team-stack">
      <div className="team-flex">
        <h2>{workspace.name}</h2>
        {manage && (
          <button
            type="button"
            className={inviting ? 'secondary' : 'action'}
            onClick={() => setInviting(!inviting)}
            aria-expanded={inviting}
          >
            {inviting ? (
              <>
                <X size={16} />
                Cancel
              </>
            ) : (
              <>
                <UserPlus size={16} />
                Invite member
              </>
            )}
          </button>
        )}
      </div>
      {inviting && (
        <form className="team-section" method="post" onSubmit={invite}>
          <div className="team-grid">
            <label className="auth-field">
              Email
              <input required type="email" autoComplete="off" name="email" maxLength={254} />
            </label>
            <label className="auth-field">
              Role
              <select name="role" defaultValue="editor">
                <Roles />
              </select>
            </label>
            <label className="auth-field">
              Days until the link expires
              <input name="days" type="number" min="1" max="30" required defaultValue={7} />
            </label>
          </div>
          <label className="auth-field">
            Note (optional)
            <textarea name="message" rows={2} maxLength={500} />
          </label>
          <button className="action" type="submit">
            Create invitation
          </button>
        </form>
      )}
      {link && <CopyLink key={link} value={link} clear={() => setLink(null)} />}
      {error && <p role="alert">{error}</p>}
      <section className="team-section">
        <div className="team-flex">
          <h3>Members</h3>
          <label className="team-search">
            <Search size={16} aria-hidden="true" />
            <input
              className="team-field"
              type="search"
              placeholder="Find a member"
              aria-label="Find a member"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
            />
          </label>
        </div>
        {!listing && !error && <p role="status">Loading members…</p>}
        {listing?.members.length === 0 && <p>No matching members.</p>}
        {listing?.members.map((row) => {
          const current = row.user_id === listing.current
          const editable = manage && !current && row.role !== 'owner'
          return (
            <div className="team-row" key={row.id}>
              <div className="person">
                <span aria-hidden="true">{row.name.slice(0, 1).toUpperCase()}</span>
                <div>
                  <strong>
                    {row.name}
                    {current && ' (you)'}
                    {row.status === 'suspended' && ' (suspended)'}
                  </strong>
                  <p>{row.email}</p>
                </div>
              </div>
              <div className="team-inline">
                {row.mfa_enabled && (
                  <span title="Two-factor authentication is on">
                    <ShieldCheck
                      size={18}
                      aria-label="Two-factor authentication is on"
                      color="var(--good)"
                    />
                  </span>
                )}
                {editable ? (
                  <>
                    <select
                      className="team-field team-role"
                      aria-label={'Role for ' + row.name}
                      value={row.role}
                      onChange={(event) => {
                        const role = event.target.value
                        void perform(async () => {
                          await send('members/' + row.id, { role }, 'PATCH')
                          return 'Role changed.'
                        })
                      }}
                    >
                      <Roles />
                    </select>
                    {workspace.role === 'owner' && row.status === 'active' && (
                      <button
                        className="team-icon"
                        type="button"
                        onClick={() => transfer(row)}
                        aria-label={'Transfer ownership to ' + row.name}
                        title="Transfer ownership"
                      >
                        <ArrowRightLeft size={16} />
                      </button>
                    )}
                    <button
                      className="team-icon team-danger"
                      type="button"
                      onClick={() => remove(row)}
                      aria-label={'Remove ' + row.name}
                      title="Remove member"
                    >
                      <X size={17} />
                    </button>
                  </>
                ) : (
                  <span className="capitalize">{row.role}</span>
                )}
              </div>
            </div>
          )
        })}
        {listing?.members.length === 200 && (
          <p>Showing 200 members. Enter a name or email to narrow the search.</p>
        )}
      </section>
      {Boolean(listing?.invites.length) && (
        <section className="team-section">
          <h3>Pending invitations</h3>
          {listing?.invites.map((row) => (
            <div className="team-row" key={row.id}>
              <div>
                <strong>{row.email}</strong>
                <p>
                  <span className="capitalize">{row.role}</span> ·{' '}
                  {Date.parse(row.expires_at) > Date.now() ? 'Expires' : 'Expired'} {date(row.expires_at)}
                </p>
              </div>
              <div className="team-inline">
                <button type="button" className="secondary" onClick={() => resend(row)}>
                  New link
                </button>
                <button type="button" className="team-danger" onClick={() => revoke(row)}>
                  Cancel
                </button>
              </div>
            </div>
          ))}
        </section>
      )}
    </div>
  )
}
