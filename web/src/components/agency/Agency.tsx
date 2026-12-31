import { useEffect, useState } from 'react'
import { ArrowUpRight, Link2, Pencil, Plus, RefreshCw, Trash2, UserPlus } from 'lucide-react'
import Clients from './Clients'
import GroupDialog from './GroupDialog'
import { loadDirectory, loadStaff, message } from './api'
import { coverage, owns, person, type Directory, type Editor, type Staff } from './model'

function People({
  directory,
  staff,
  edit,
}: {
  directory: Directory
  staff: Staff
  edit: (editor: Editor) => void
}) {
  return (
    <section className="ag-staff">
      {staff.grants.length ? (
        staff.grants.map((grant) => {
          const member = staff.team.find((row) => row.user_id === grant.user_id)
          const name = person(grant, staff.team)
          return (
            <div className="ag-person" key={grant.id}>
              <div>
                <strong>{name}</strong>
                {member && <small>{member.email}</small>}
              </div>
              <span className="ag-role">{grant.role}</span>
              <span>{coverage(grant, directory.clients)}</span>
              {directory.owner && (
                <div className="ag-actions">
                  <button
                    type="button"
                    className="ag-link"
                    aria-label={'Edit access for ' + name}
                    onClick={() => edit({ kind: 'grant', grant })}
                  >
                    Edit
                  </button>
                  <button
                    type="button"
                    className="ag-icon"
                    aria-label={'Remove access for ' + name}
                    title="Remove access"
                    onClick={() => edit({ kind: 'revoke', grant })}
                  >
                    <Trash2 size={16} />
                  </button>
                </div>
              )}
            </div>
          )
        })
      ) : (
        <div className="ag-empty">
          <h3>No group access yet</h3>
          <p>
            {directory.clients.length
              ? 'Give team members a role for specific clients or the whole group.'
              : 'Link a client before you assign staff.'}
          </p>
        </div>
      )}
      <p>
        Invite people in{' '}
        <a className="ag-link" href="/app/team">
          Team
        </a>
        . Group roles apply to client workspaces only.
      </p>
    </section>
  )
}

export default function Agency() {
  const [revision, refresh] = useState(0)
  const [directory, setDirectory] = useState<Directory>()
  const [staff, setStaff] = useState<Staff>()
  const [people, setPeople] = useState(false)
  const [editor, edit] = useState<Editor>()
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [staffError, setStaffError] = useState('')
  useEffect(() => {
    const controller = new AbortController()
    setDirectory(undefined)
    setStaff(undefined)
    setError('')
    loadDirectory(controller.signal)
      .then((result) => {
        if (controller.signal.aborted || !result) return
        setDirectory(result)
        if (!result.group) setPeople(false)
      })
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) setError(message(reason))
      })
    return () => controller.abort()
  }, [revision])

  useEffect(() => {
    if (!people || !directory?.group) return
    const controller = new AbortController()
    setStaffError('')
    loadStaff(directory, controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) setStaff(result)
      })
      .catch((reason: unknown) => {
        if (!controller.signal.aborted) setStaffError(message(reason))
      })
    return () => controller.abort()
  }, [directory, people])

  function reload(note = '') {
    edit(undefined)
    setNotice(note)
    refresh((value) => value + 1)
  }

  if (!directory)
    return (
      <div className="agency">
        {error ? (
          <>
            <p role="alert">{error}</p>
            <button type="button" className="ag-link" onClick={() => reload()}>
              Try again
            </button>
          </>
        ) : (
          <p role="status">Loading your workspaces…</p>
        )}
      </div>
    )
  const { group, active, owner, clients } = directory
  const canDelete =
    group &&
    group.workspaces.length === clients.length &&
    clients.every((client) => owns(client, directory.session))
  return (
    <div className="agency">
      <header className="ag-head">
        <div>
          <div className="ag-actions">
            <h2>{group?.name ?? 'Client workspaces'}</h2>
            {owner && group && (
              <>
                <button
                  className="ag-icon"
                  aria-label="Rename group"
                  title="Rename group"
                  onClick={() => edit({ kind: 'rename' })}
                >
                  <Pencil size={15} />
                </button>
                {canDelete && (
                  <button
                    className="ag-icon"
                    aria-label="Delete group"
                    title="Delete group"
                    onClick={() => edit({ kind: 'delete' })}
                  >
                    <Trash2 size={15} />
                  </button>
                )}
              </>
            )}
          </div>
          <p>
            {group
              ? 'Managed by ' + active.name
              : owner
                ? 'Create a group to manage client access from ' + active.name + '.'
                : 'Workspaces you can open from this account.'}
          </p>
        </div>
        <nav aria-label="Agency settings" className="ag-actions">
          <a href="/app/team" className="ag-link">
            Team <ArrowUpRight size={14} />
          </a>
          <a href="/app/integrations" className="ag-link">
            Integrations <ArrowUpRight size={14} />
          </a>
          <button
            type="button"
            className="ag-icon"
            title="Refresh data"
            aria-label="Refresh data"
            onClick={() => reload()}
          >
            <RefreshCw size={16} />
          </button>
        </nav>
      </header>
      <div className="ag-strip">
        {group ? (
          <div className="ag-tabs" role="group" aria-label="Group views">
            <button
              type="button"
              aria-pressed={!people}
              onClick={() => {
                setPeople(false)
                setNotice('')
              }}
            >
              Workspaces <span>{clients.length}</span>
            </button>
            <button
              type="button"
              aria-pressed={people}
              onClick={() => {
                setPeople(true)
                setNotice('')
              }}
            >
              Staff <span>{group.member_count}</span>
            </button>
          </div>
        ) : (
          <h3>
            {clients.length} {clients.length === 1 ? 'workspace' : 'workspaces'}
          </h3>
        )}
        {owner &&
          (!group ? (
            <button type="button" className="action" onClick={() => edit({ kind: 'create' })}>
              <Plus size={16} />
              Create group
            </button>
          ) : people ? (
            clients.length > 0 &&
            staff && (
              <button type="button" className="action" onClick={() => edit({ kind: 'grant' })}>
                <UserPlus size={16} />
                Add staff
              </button>
            )
          ) : (
            <button type="button" className="action" onClick={() => edit({ kind: 'link' })}>
              <Link2 size={16} />
              Link workspace
            </button>
          ))}
      </div>
      {notice && <p role="status">{notice}</p>}
      {group && group.workspaces.length > clients.length && <p>Only clients you can open appear here.</p>}
      {group && !owner && <p>The owner of {active.name} manages this group and staff access.</p>}
      {people && group ? (
        staffError ? (
          <p role="alert">{staffError}</p>
        ) : staff ? (
          <People directory={directory} staff={staff} edit={edit} />
        ) : (
          <p aria-live="polite">Loading staff…</p>
        )
      ) : (
        <Clients directory={directory} edit={edit} />
      )}
      {editor && (
        <GroupDialog
          directory={directory}
          staff={staff}
          editor={editor}
          close={() => edit(undefined)}
          saved={reload}
        />
      )}
    </div>
  )
}
