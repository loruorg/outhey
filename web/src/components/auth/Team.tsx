import { useEffect, useState, type FormEvent } from 'react'
import { ArrowUpRight, Plus } from 'lucide-react'
import {
  RequestError,
  api,
  getSession,
  switchWorkspace,
  type Session,
  type Workspace,
} from '../../lib/session'
import Members from './Members'
import { Password } from './Access'
import {
  canManage,
  date,
  errorText,
  send,
  type Device,
  type WorkspaceDetails,
  type Perform,
} from './teamApi'

const sections = { members: 'Members', workspace: 'Workspace', account: 'My account' }
type Section = keyof typeof sections

function Timezone({ zone }: { zone: string }) {
  const zones = Array.from(new Set([zone, 'UTC', ...Intl.supportedValuesOf('timeZone')]))
  return (
    <label className="auth-field">
      Time zone
      <select name="timezone" defaultValue={zone}>
        {zones.map((value) => (
          <option key={value}>{value}</option>
        ))}
      </select>
    </label>
  )
}

function NewWorkspace({ perform }: { perform: Perform }) {
  function create(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const values = Object.fromEntries(new FormData(event.currentTarget))
    void perform(async () => {
      const result = await send<WorkspaceDetails>('workspaces', values)
      await switchWorkspace(result.id)
    })
  }
  return (
    <form method="post" className="team-section" onSubmit={create}>
      <h3>New workspace</h3>
      <div className="team-grid">
        <label className="auth-field">
          Workspace name
          <input required name="name" maxLength={120} />
        </label>
        <Timezone zone={Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'} />
      </div>
      <button className="action" type="submit">
        <Plus size={16} />
        Create workspace
      </button>
    </form>
  )
}

function WorkspaceSettings({
  workspace,
  session,
  perform,
  revision,
}: {
  workspace: Workspace
  session: Session
  perform: Perform
  revision: number
}) {
  const [details, setDetails] = useState<WorkspaceDetails>()
  const [error, setError] = useState('')
  const resource = 'workspaces/' + workspace.id
  useEffect(() => {
    const controller = new AbortController()
    void api<WorkspaceDetails>(resource, { signal: controller.signal })
      .then((result) => {
        setDetails(result)
        setError('')
      })
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) setError(errorText(reason))
      })
    return () => controller.abort()
  }, [resource, revision])

  function edit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = Object.fromEntries(new FormData(event.currentTarget))
    void perform(async () => {
      await send(resource, data, 'PATCH')
      location.reload()
    })
  }

  function remove(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const confirm_name = new FormData(event.currentTarget).get('name')
    void perform(async () => {
      await send(resource, { confirm_name, delete_after_days: 7 }, 'DELETE')
      return 'Workspace deletion scheduled.'
    })
  }

  return (
    <div className="team-stack">
      <h2>Workspaces</h2>
      {error && <p role="alert">{error}</p>}
      <section className="team-section">
        {session.workspaces.map((row) => (
          <div key={row.id} className="team-row">
            <div>
              <strong>{row.name}</strong>
              <p className="capitalize">{row.role}</p>
            </div>
            {row.id === workspace.id ? (
              <p>Current workspace</p>
            ) : (
              <button
                type="button"
                className="secondary"
                onClick={() => void perform(() => switchWorkspace(row.id))}
              >
                Open <ArrowUpRight size={16} />
              </button>
            )}
          </div>
        ))}
      </section>
      {details && canManage(workspace) && (
        <form method="post" className="team-section" onSubmit={edit}>
          <h3>Workspace settings</h3>
          <div className="team-grid">
            <label className="auth-field">
              Name
              <input required name="name" defaultValue={details.name} maxLength={120} />
            </label>
            <Timezone zone={details.timezone} />
          </div>
          <button className="action" type="submit">
            Save changes
          </button>
        </form>
      )}
      <NewWorkspace perform={perform} />
      {details && workspace.role === 'owner' && (
        <section className="team-section">
          {details.scheduled_deletion_at ? (
            <>
              <h3>Deletion scheduled</h3>
              <p>Outhey will delete this workspace on {date(details.scheduled_deletion_at)}.</p>
              <button
                type="button"
                className="secondary"
                onClick={() =>
                  void perform(async () => {
                    await send(resource + '/cancel_deletion')
                    return 'Deletion canceled.'
                  })
                }
              >
                Cancel deletion
              </button>
            </>
          ) : (
            <details>
              <summary className="team-danger">Delete workspace</summary>
              <form method="post" className="team-stack" onSubmit={remove}>
                <p>
                  Outhey will delete this workspace and its data in seven days. You can cancel the deletion
                  before then.
                </p>
                <label className="auth-field">
                  Enter {details.name} to confirm
                  <input name="name" required autoComplete="off" />
                </label>
                <button type="submit" className="secondary team-danger">
                  Schedule deletion
                </button>
              </form>
            </details>
          )}
        </section>
      )}
    </div>
  )
}

function Profile({ session, perform, revision }: { session: Session; perform: Perform; revision: number }) {
  const { user } = session
  const [devices, setDevices] = useState<Device[]>()
  const [error, setError] = useState('')
  const [minimum, setMinimum] = useState(12)

  useEffect(() => {
    const controller = new AbortController()
    const init = { signal: controller.signal }
    void Promise.all([
      api<{ data: Device[] }>('auth/sessions', init),
      api<{ minimum_password_length: number }>('auth/options', init),
    ])
      .then(([rows, methods]) => {
        setDevices(rows.data)
        setMinimum(methods.minimum_password_length)
        setError('')
      })
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) setError(errorText(reason))
      })
    return () => controller.abort()
  }, [revision])

  function edit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = Object.fromEntries(new FormData(event.currentTarget))
    void perform(async () => {
      await send('users/me', data, 'PATCH')
      location.reload()
    })
  }

  function password(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = Object.fromEntries(new FormData(form))
    void perform(async () => {
      await send('users/me/password', data)
      form.reset()
      return 'Password changed. Other devices are signed out.'
    })
  }

  return (
    <div className="team-stack">
      <h2>My account</h2>
      <form method="post" className="team-section" onSubmit={edit}>
        <div className="team-flex">
          <strong>{user.email}</strong>
          {!user.email_verified && (
            <a className="auth-link" href="/verify">
              Verify email
            </a>
          )}
        </div>
        <div className="team-grid">
          <label className="auth-field">
            Your name
            <input name="name" required maxLength={120} defaultValue={user.name} />
          </label>
          <Timezone zone={user.timezone} />
        </div>
        <button type="submit" className="action">
          Save changes
        </button>
      </form>
      <div className="team-section">
        <div className="team-flex">
          <h3>Two-factor authentication</h3>
          <a href="/app/settings/security" className="auth-link">
            {user.mfa_enabled ? 'Manage' : 'Set up'}
          </a>
        </div>
        {!session.user.sso_only && (
          <details>
            <summary>Change password</summary>
            <form method="post" className="team-stack" onSubmit={password}>
              <div className="team-grid">
                <Password name="current_password" label="Current password" />
                <Password name="new_password" label="New password" minimum={minimum} />
              </div>
              <p>Changing your password signs you out on all other devices.</p>
              <button className="action" type="submit">
                Change password
              </button>
            </form>
          </details>
        )}
      </div>
      <section className="team-section">
        <div className="team-flex">
          <h3>Signed-in devices</h3>
          {devices?.some((row) => !row.current) && (
            <button
              className="secondary"
              type="button"
              onClick={() =>
                void perform(async () => {
                  await send('auth/sessions/revoke_all', { keep_current: true })
                  return 'Other devices signed out.'
                })
              }
            >
              Sign out other devices
            </button>
          )}
        </div>
        {error && <p role="alert">{error}</p>}
        {devices?.map((row) => (
          <div key={row.id} className="team-row">
            <div>
              <strong>{row.current ? 'This device' : row.user_agent || 'Other device'}</strong>
              <p>
                {row.ip && row.ip + ' · '}Last active {date(row.last_seen_at)}
              </p>
            </div>
            {!row.current && (
              <button
                className="secondary"
                type="button"
                onClick={() =>
                  void perform(async () => {
                    await send('auth/sessions/' + row.id, undefined, 'DELETE')
                    return 'Device signed out.'
                  })
                }
              >
                Sign out
              </button>
            )}
          </div>
        ))}
      </section>
    </div>
  )
}

export default function Team() {
  const [section, setSection] = useState<Section>('members')
  const [session, setSession] = useState<Session | null>()
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')
  const [reauth, setReauth] = useState(false)
  const [busy, setBusy] = useState(false)
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    const hash = () => {
      setSection(
        location.hash === '#account' ? 'account' : location.hash === '#workspace' ? 'workspace' : 'members',
      )
      setError('')
      setMessage('')
    }
    hash()
    window.addEventListener('hashchange', hash)
    void getSession()
      .then(setSession)
      .catch((reason: unknown) => setError(errorText(reason)))
    return () => window.removeEventListener('hashchange', hash)
  }, [])

  const perform: Perform = async (action) => {
    if (busy) return
    setBusy(true)
    setMessage('')
    setError('')
    try {
      const note = await action()
      if (note) setMessage(note)
    } catch (reason) {
      if (reason instanceof RequestError && reason.code === 'mfa_reauth_required') {
        setReauth(true)
      } else setError(errorText(reason))
    } finally {
      setRevision((value) => value + 1)
      setBusy(false)
    }
  }

  function prove(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const code = new FormData(event.currentTarget).get('code')
    void perform(async () => {
      await send('auth/reauth', { code })
      setReauth(false)
      return 'Code verified. You can now make your change.'
    })
  }

  const workspace =
    session?.workspaces.find((row) => row.id === session.active_workspace_id) ?? session?.workspaces[0]
  return (
    <div className="team-page">
      <nav className="tabs" aria-label="Team settings">
        {Object.entries(sections).map(([key, text]) => (
          <a key={key} href={'#' + key} aria-current={section === key ? 'page' : undefined}>
            {text}
          </a>
        ))}
        <a href="/app/agency">Agency</a>
      </nav>
      {error && <p role="alert">{error}</p>}
      {message && <p role="status">{message}</p>}
      {session === undefined && !error && <p role="status">Loading your team…</p>}
      {reauth &&
        (session?.user.mfa_enabled ? (
          <form className="team-section" method="post" onSubmit={prove}>
            <label className="auth-field">
              Confirm your identity with an authenticator code
              <input
                name="code"
                required
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6}"
              />
            </label>
            <button className="action" type="submit" disabled={busy}>
              Verify code
            </button>
          </form>
        ) : (
          <a className="auth-link" href="/app/settings/security">
            Set up two-factor authentication to make this change.
          </a>
        ))}
      {session && (
        <fieldset disabled={busy} aria-busy={busy}>
          {section === 'account' ? (
            <Profile session={session} perform={perform} revision={revision} />
          ) : !workspace ? (
            <NewWorkspace perform={perform} />
          ) : section === 'workspace' ? (
            <WorkspaceSettings
              workspace={workspace}
              session={session}
              perform={perform}
              revision={revision}
            />
          ) : (
            <Members session={session} workspace={workspace} perform={perform} revision={revision} />
          )}
        </fieldset>
      )}
    </div>
  )
}
