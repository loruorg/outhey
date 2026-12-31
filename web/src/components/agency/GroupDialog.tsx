import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ArrowUpRight, X } from 'lucide-react'
import { change, loadTeam, message, teamLimit } from './api'
import { grantBody, person, staffRoles, type Directory, type Editor, type Grant, type Staff } from './model'

interface Props {
  directory: Directory
  staff?: Staff
  editor: Editor
  close: () => void
  saved: (note: string) => void
}

function available(staff: Staff, userId: string) {
  const assigned = new Set(staff.grants.map((item) => item.user_id))
  return staff.team.filter(
    (row) => row.status === 'active' && row.user_id !== userId && !assigned.has(row.user_id),
  )
}

function roleOnly(grant: Grant | undefined, directory: Directory) {
  return (
    grant &&
    !grant.all_workspaces &&
    grant.workspace_ids.some((id) => !directory.clients.some((row) => row.id === id))
  )
}

function GrantFields({ directory, staff, grant }: { directory: Directory; staff: Staff; grant?: Grant }) {
  const [all, setAll] = useState(grant?.all_workspaces ?? false)
  const people = available(staff, directory.session.user.id)
  return (
    <>
      {grant ? (
        <p>{person(grant, staff.team)}</p>
      ) : (
        <label>
          Team member
          <select required name="user" defaultValue="">
            <option value="" disabled>
              {people.length ? 'Choose a person' : 'No team member matches'}
            </option>
            {people.map((member) => (
              <option key={member.user_id} value={member.user_id}>
                {member.name} ({member.email})
              </option>
            ))}
          </select>
        </label>
      )}
      <label>
        Group role
        <select name="role" defaultValue={grant?.role ?? 'viewer'}>
          {staffRoles.map((role) => (
            <option value={role} key={role}>
              {role[0]?.toUpperCase()}
              {role.slice(1)}
            </option>
          ))}
        </select>
      </label>
      {roleOnly(grant, directory) ? (
        <p>This person has access to clients you cannot open. You can change their role here.</p>
      ) : (
        <fieldset className="ag-options">
          <legend>Client access</legend>
          <label>
            <input
              type="checkbox"
              name="all"
              checked={all}
              onChange={(event) => setAll(event.target.checked)}
            />
            All current and future clients
          </label>
          {!all &&
            directory.clients.map((client) => (
              <label key={client.id}>
                <input
                  type="checkbox"
                  value={client.id}
                  name="clients"
                  defaultChecked={grant?.workspace_ids.includes(client.id)}
                />
                {client.name}
              </label>
            ))}
        </fieldset>
      )}
      <p>
        A direct workspace role still applies if it gives more access. A suspended membership blocks access.
      </p>
    </>
  )
}

const headings = {
  create: 'Create a client group',
  rename: 'Rename group',
  delete: 'Delete group',
  link: 'Link a workspace',
  unlink: 'Unlink workspace',
  grant: 'Give staff access',
  revoke: 'Remove staff access',
}
const actions = {
  create: 'Create group',
  rename: 'Save name',
  delete: 'Delete group',
  link: 'Link workspace',
  unlink: 'Unlink workspace',
  grant: 'Save access',
  revoke: 'Remove access',
}

export default function GroupDialog({ directory, staff, editor, close, saved }: Props) {
  const { kind } = editor
  const { active, group, clients, linkable } = directory
  const ref = useRef<HTMLDialogElement>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const grant = kind === 'grant' ? editor.grant : undefined
  const [query, setQuery] = useState('')
  const [result, setResult] = useState<{ query: string; team: Staff['team'] }>()
  const search = kind === 'grant' && !grant && staff && staff.team.length === teamLimit
  const filter = search ? query.trim() : ''
  const pending = !!filter && result?.query !== filter
  const matches = staff && filter ? { ...staff, team: pending ? [] : (result?.team ?? []) } : staff
  const noPeople =
    kind === 'grant' && !grant && !search && (!staff || !available(staff, directory.session.user.id).length)
  const noLinks = kind === 'link' && !linkable.length
  const destructive = kind === 'delete' || kind === 'revoke' || kind === 'unlink'
  useEffect(() => {
    const modal = ref.current
    modal?.showModal()
    return () => modal?.close()
  }, [])
  useEffect(() => {
    if (!filter) return
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      loadTeam(active.id, controller.signal, filter)
        .then((team) => {
          if (!controller.signal.aborted) setResult({ query: filter, team })
        })
        .catch((reason: unknown) => {
          if (!controller.signal.aborted) setError(message(reason))
        })
    }, 250)
    return () => {
      clearTimeout(timer)
      controller.abort()
    }
  }, [active.id, filter])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || noPeople || noLinks || pending) return
    const form = new FormData(event.currentTarget)
    const value = (key: string) => String(form.get(key) ?? '').trim()
    setBusy(true)
    setError('')
    try {
      switch (editor.kind) {
        case 'create':
        case 'rename': {
          const name = value('name')
          if (!name) throw new Error('Enter a group name.')
          await change(directory, editor.kind === 'create' ? 'POST' : 'PATCH', '', { name })
          saved(editor.kind === 'create' ? 'Group created.' : 'Group renamed.')
          break
        }
        case 'delete':
          await change(directory, 'DELETE', '')
          saved('Group deleted. The workspaces are still available.')
          break
        case 'link': {
          const client = linkable.find((row) => row.id === value('client'))
          if (!client) throw new Error('Choose a workspace you own.')
          await change(directory, 'POST', '/workspaces', { workspace_id: client.id })
          saved(client.name + ' linked.')
          break
        }
        case 'unlink':
          await change(directory, 'DELETE', '/workspaces/' + encodeURIComponent(editor.client.id))
          saved(editor.client.name + ' unlinked.')
          break
        case 'grant': {
          const role = value('role')
          const body = roleOnly(grant, directory)
            ? { role }
            : grantBody(role, form.has('all'), form.getAll('clients').map(String), clients)
          if (grant) await change(directory, 'PATCH', '/members/' + encodeURIComponent(grant.id), body)
          else {
            const user =
              matches &&
              available(matches, directory.session.user.id).find((row) => row.user_id === value('user'))
            if (!user) throw new Error('Choose a member of your team.')
            await change(directory, 'POST', '/members', { user_id: user.user_id, ...body })
          }
          saved('Staff access saved.')
          break
        }
        case 'revoke':
          await change(directory, 'DELETE', '/members/' + encodeURIComponent(editor.grant.id))
          saved('Staff access removed.')
          break
      }
    } catch (reason) {
      setError(message(reason))
      setBusy(false)
    }
  }

  return (
    <dialog
      ref={ref}
      aria-labelledby="agency-dialog-title"
      className="ag-modal"
      onCancel={(event) => {
        event.preventDefault()
        if (!busy) close()
      }}
    >
      <form onSubmit={submit} method="post">
        <div className="ag-head">
          <h3 id="agency-dialog-title">{grant ? 'Edit staff access' : headings[kind]}</h3>
          <button className="ag-icon" type="button" aria-label="Close" disabled={busy} onClick={close}>
            <X size={18} />
          </button>
        </div>
        <fieldset disabled={busy}>
          {(kind === 'create' || kind === 'rename') && (
            <>
              <label>
                Group name
                <input
                  name="name"
                  required
                  maxLength={80}
                  defaultValue={group?.name}
                  placeholder="Client services"
                />
              </label>
              {kind === 'create' && (
                <p>
                  {active.name} will manage this group. You can link client workspaces after you create it.
                </p>
              )}
            </>
          )}
          {kind === 'delete' && (
            <p>
              Delete {group?.name} and remove group access for its staff? The client workspaces and their
              direct memberships will stay intact.
            </p>
          )}
          {kind === 'unlink' && (
            <p>
              Unlink {editor.client.name} from {group?.name}? Staff who rely on this group will lose access.
              Direct memberships will stay intact.
            </p>
          )}
          {kind === 'link' && (
            <>
              {noLinks ? (
                <p>You own no other workspaces available to link. You can create one in Team.</p>
              ) : (
                <>
                  <label>
                    Workspace
                    <select name="client" required>
                      {linkable.map((row) => (
                        <option key={row.id} value={row.id}>
                          {row.name}
                        </option>
                      ))}
                    </select>
                  </label>
                  <p>Staff with access to all clients will also get access to this workspace.</p>
                </>
              )}
              <a className="ag-link" href="/app/team#workspace">
                Create a workspace <ArrowUpRight size={15} />
              </a>
            </>
          )}
          {search && (
            <label>
              Search your team
              <input
                type="search"
                placeholder="Name or email"
                value={query}
                onChange={(event) => {
                  setQuery(event.target.value)
                  setError('')
                }}
              />
            </label>
          )}
          {kind === 'grant' &&
            (noPeople ? (
              <>
                <p>No team members are available to add. Invite someone to {active.name} first.</p>
                <a className="ag-link" href="/app/team">
                  Open Team <ArrowUpRight size={15} />
                </a>
              </>
            ) : (
              matches && <GrantFields directory={directory} grant={grant} staff={matches} />
            ))}
          {kind === 'revoke' && (
            <p>
              Remove group access for {person(editor.grant, staff?.team ?? [])}? Direct workspace
              memberships will still apply.
            </p>
          )}
          {error && <p role="alert">{error}</p>}
          <div className="ag-actions">
            <button className="secondary" type="button" onClick={close}>
              {noPeople || noLinks ? 'Close' : 'Cancel'}
            </button>
            {!noPeople && !noLinks && (
              <button
                type="submit"
                disabled={pending}
                className={'action' + (destructive ? ' ag-danger' : '')}
              >
                {busy ? 'Saving…' : pending && !error ? 'Searching…' : actions[kind]}
              </button>
            )}
          </div>
        </fieldset>
      </form>
    </dialog>
  )
}
