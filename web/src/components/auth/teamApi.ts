import { api, RequestError, type Role, type Session, type Workspace } from '../../lib/session'

export interface Member {
  id: string
  user_id: string
  name: string
  email: string
  role: Role
  mfa_enabled: boolean
  status: 'active' | 'suspended'
}

export interface Invite {
  id: string
  email: string
  role: Exclude<Role, 'owner'>
  expires_at: string
  link: string | null
}

export interface Device {
  id: string
  current: boolean
  last_seen_at: string
  ip: string | null
  user_agent: string | null
}

export interface WorkspaceDetails {
  id: string
  name: string
  timezone: string
  scheduled_deletion_at: string | null
}

export type Perform = (action: () => Promise<string | void>) => Promise<void>

export function canManage(workspace: Workspace) {
  return workspace.role === 'owner' || workspace.role === 'admin'
}

export async function people(session: Session, workspace: Workspace, filter: string, signal: AbortSignal) {
  const query = new URLSearchParams({ limit: '200', q: filter.trim() })
  if (!filter.trim()) query.delete('q')
  const [members, invites] = await Promise.all([
    api<{ data: Member[] }>('members?' + query, { signal }),
    canManage(workspace) ? api<{ data: Invite[] }>('invites?status=pending&limit=200', { signal }) : null,
  ])
  return {
    members: members.data,
    invites: invites?.data ?? [],
    current: session.user.id,
  }
}

export function send<T = void>(path: string, body?: object, method = 'POST') {
  return api<T>(path, { method, body: body ? JSON.stringify(body) : undefined })
}

export function errorText(reason: unknown) {
  return reason instanceof RequestError
    ? reason.message
    : 'Could not connect to Outhey. Check your connection and try again.'
}

export function date(iso: string) {
  return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}
