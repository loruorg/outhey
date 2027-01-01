import { api, getSession } from '../../lib/session'
import type { Member } from '../auth/teamApi'
import type { Mailbox, MailboxHealth } from '../infra/api'
import type { Overview } from '../measure/types'
import { rangeQuery } from '../measure/api'
import { lastDays } from '../../lib/time'
import { directory, pages, type Client, type Directory, type Grant, type Group, type Staff } from './model'

function read<T>(path: string, workspace: string, signal: AbortSignal) {
  return api<T>(path, { headers: { 'x-workspace-id': workspace }, cache: 'no-store', signal })
}

export function message(reason: unknown) {
  return reason instanceof Error ? reason.message : 'Could not load the workspace. Please try again.'
}

export async function loadDirectory(signal: AbortSignal) {
  const session = await getSession()
  if (!session || session.verification_required) return null
  if (!session.active_workspace_id)
    throw new Error('Select a workspace in the sidebar and open Agency again.')
  const { data } = await read<{ data: Client[] }>('workspaces', session.active_workspace_id, signal)
  const base = directory(session, data, [])
  if (!base.owner && base.active.role !== 'admin') return base
  const groups = await read<{ data: Group[] }>('workspace_groups', base.active.id, signal)
  return directory(session, data, groups.data)
}

export const teamLimit = 200

export async function loadTeam(workspace: string, signal: AbortSignal, query = '') {
  const params = new URLSearchParams({ limit: String(teamLimit) })
  if (query) params.set('q', query)
  const { data } = await read<{ data: (Member & { workspace_id: string })[] }>(
    'members?' + params,
    workspace,
    signal,
  )
  return data.filter((member) => member.workspace_id === workspace)
}

export async function loadStaff({ active, group }: Directory, signal: AbortSignal): Promise<Staff> {
  if (!group) throw new Error('Create a group before you assign staff.')
  const [members, grants] = await Promise.all([
    loadTeam(active.id, signal),
    pages<Grant>((cursor) =>
      read(
        'workspace_groups/' +
          encodeURIComponent(group.id) +
          '/members?limit=200' +
          (cursor ? '&cursor=' + encodeURIComponent(cursor) : ''),
        active.id,
        signal,
      ),
    ),
  ])
  return {
    team: members,
    grants: grants.filter((row) => row.group_id === group.id),
  }
}

export async function change(
  directory: Directory,
  method: 'POST' | 'DELETE' | 'PATCH',
  suffix: string,
  body?: object,
) {
  if (!directory.owner) throw new Error('Only the workspace owner can change this group.')
  const path =
    'workspace_groups' + (directory.group ? '/' + encodeURIComponent(directory.group.id) : '') + suffix
  await api(path, {
    method,
    headers: { 'x-workspace-id': directory.active.id },
    body: body ? JSON.stringify(body) : undefined,
  })
}

export async function activity(client: Client, days: number, signal: AbortSignal) {
  const range = rangeQuery(lastDays(client.timezone, days))
  const [report, inbox, mailboxes] = await Promise.allSettled([
    read<{ data: Overview }>('analytics/overview?' + range, client.id, signal),
    read<{ needs_you: number; total: number }>('inbox/counts', client.id, signal),
    pages<Mailbox>(async (cursor) => {
      const { data } = await read<{ data: Mailbox[] }>(
        'mailboxes?limit=200' + (cursor ? '&after=' + encodeURIComponent(cursor) : ''),
        client.id,
        signal,
      )
      return { data, next_cursor: data.length === 200 ? data.at(-1)?.id : null }
    }),
  ])
  return {
    measures: report.status === 'fulfilled' ? report.value.data.measures : null,
    inbox: inbox.status === 'fulfilled' ? inbox.value : null,
    mailboxes: mailboxes.status === 'fulfilled' ? mailboxes.value : null,
  }
}
export type Activity = Awaited<ReturnType<typeof activity>>

interface Thread {
  id: string
  workspace_id: string
  subject: string | null
  needs_you: boolean
  unread_count: number
  message_count: number
}

export async function recent(client: Client, signal: AbortSignal) {
  const page = await read<{ data: Thread[] }>('threads?view=all&limit=5', client.id, signal)
  return page.data.filter((thread) => thread.workspace_id === client.id)
}

export function health(client: Client, id: string, signal: AbortSignal) {
  return read<MailboxHealth>('mailboxes/' + encodeURIComponent(id) + '/health', client.id, signal)
}

export async function openClient(client: Client, to: 'overview' | 'mailboxes' | 'inbox', thread?: string) {
  const destination = { overview: '/app', mailboxes: '/app/mailboxes', inbox: '/app/inbox' }[to]
  await api('auth/workspace/' + encodeURIComponent(client.id), { method: 'POST' })
  location.assign(destination + (thread && to === 'inbox' ? '?thread=' + encodeURIComponent(thread) : ''))
}
