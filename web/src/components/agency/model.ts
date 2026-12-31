import type { Role, Session, Workspace } from '../../lib/session'
import type { Member } from '../auth/teamApi'
import type { Mailbox } from '../infra/api'

export interface Client extends Workspace {
  owner_user_id: string
  group_id: string | null
  scheduled_deletion_at: string | null
}

export interface Group {
  id: string
  name: string
  admin_workspace_id: string
  member_count: number
  workspaces: { workspace_id: string; name: string }[]
}

export const staffRoles = ['viewer', 'editor', 'admin'] as const satisfies readonly Role[]
export type StaffRole = (typeof staffRoles)[number]

export interface Grant {
  id: string
  user_id: string
  group_id: string
  role: StaffRole
  all_workspaces: boolean
  workspace_ids: string[]
}

export interface Directory {
  session: Session
  active: Client
  group?: Group
  clients: Client[]
  linkable: Client[]
  owner: boolean
}

export interface Staff {
  team: Member[]
  grants: Grant[]
}

export type Editor =
  | { kind: 'create' | 'rename' | 'delete' | 'link' }
  | { kind: 'unlink'; client: Client }
  | { kind: 'grant'; grant?: Grant }
  | { kind: 'revoke'; grant: Grant }

const rank: Record<Role, number> = { viewer: 0, editor: 1, admin: 2, owner: 3 }

export function directory(session: Session, rows: Client[], groups: Group[]): Directory {
  // A group's membership list can name workspaces the current user cannot enter.
  // Use only the signed-in user's workspace list for every client request.
  const roles = new Map(session.workspaces.map(({ id, role }) => [id, role]))
  const allowed = rows.flatMap((row) => {
    const role = roles.get(row.id)
    if (!role) return []
    // The page session can predate a role change in another tab.
    return rank[role] < rank[row.role] ? [{ ...row, role }] : [row]
  })
  const active = allowed.find((row) => row.id === session.active_workspace_id)
  if (!active) throw new Error('Select a workspace in the sidebar and open Agency again.')
  const owner = owns(active, session)
  const group =
    owner || active.role === 'admin' ? groups.find((g) => g.admin_workspace_id === active.id) : undefined
  const linked = new Set(group?.workspaces.map((row) => row.workspace_id))
  const clients = allowed.filter((row) => !group || (linked.has(row.id) && row.group_id === group.id))
  const linkable = allowed.filter(
    (row) =>
      owner &&
      row.id !== active.id &&
      !linked.has(row.id) &&
      !row.group_id &&
      !row.scheduled_deletion_at &&
      owns(row, session),
  )
  return { session, active, group, clients, linkable, owner }
}

export function owns(row: Client, session: Session) {
  return row.role === 'owner' && row.owner_user_id === session.user.id
}

export function coverage(grant: Grant, clients: Client[]) {
  if (grant.all_workspaces) return 'All current and future clients'
  const names = clients
    .filter((client) => grant.workspace_ids.includes(client.id))
    .map((client) => client.name)
  const missing = grant.workspace_ids.length - names.length
  if (missing) names.push(missing + (missing === 1 ? ' other workspace' : ' other workspaces'))
  return names.join(', ') || 'No clients assigned'
}

export function person(grant: Grant, team: Member[]) {
  return team.find((row) => row.user_id === grant.user_id)?.name ?? 'User ' + grant.user_id
}

export function grantBody(role: string, all: boolean, ids: string[], clients: Client[]) {
  if (!staffRoles.some((value) => value === role)) throw new Error('Select a group role.')
  const permitted = new Set(clients.map((client) => client.id))
  const selected = [...new Set(ids)]
  if (!all && (!selected.length || selected.some((id) => !permitted.has(id))))
    throw new Error('Select at least one client in this group.')
  return { role, all_workspaces: all, workspace_ids: all ? [] : selected }
}

export function mailboxStatus(row: Pick<Mailbox, 'status' | 'sending_blockers'>) {
  return row.status === 'active' && row.sending_blockers.length === 0
}

export async function pages<T>(
  read: (cursor?: string) => Promise<{ data: T[]; next_cursor?: string | null }>,
): Promise<T[]> {
  const result: T[] = []
  const seen = new Set<string>()
  let cursor: string | undefined
  do {
    const page = await read(cursor)
    result.push(...page.data)
    cursor = page.next_cursor ?? undefined
    if (cursor && seen.has(cursor)) throw new Error('The server repeated a page. Refresh the list.')
    if (cursor) seen.add(cursor)
  } while (cursor)
  return result
}
