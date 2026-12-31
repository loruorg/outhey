import { api } from '../../lib/session'

const root = '/api/v1/integrations/vicevox'

export interface Link {
  id: string
  method: 'oauth' | 'key'
  account_ids: string[]
}

export interface Status {
  can_manage: boolean
  can_publish: boolean
  connection: Link | null
}

export interface Account {
  id: string
  workspace_id: string
  platform: string
  display_name: string | null
  label: string | null
  handle: string | null
  status: string
}

export interface Media {
  id: string
  display_name: string
  media_type: string
}

export interface Post {
  id: string
  account_id: string
  status:
    | 'scheduled'
    | 'queued'
    | 'needs_approval'
    | 'running'
    | 'needs_input'
    | 'succeeded'
    | 'failed'
    | 'canceled'
  params: { text?: string | null; title?: string | null }
  run_at: string | null
  created_at: string
  result?: { url: string | null } | null
  error?: { code: string } | null
}

export interface Posts {
  actions: Post[]
  next_cursor: string | null
}

interface Library {
  items: Media[]
  next_cursor: string | null
}

function page(cursor?: string | null, scheduled = false) {
  const params = new URLSearchParams()
  if (cursor) params.set('cursor', cursor)
  if (scheduled) params.set('scheduled', 'true')
  return params.size ? '?' + params : ''
}

function post<T>(path: string, body?: unknown, key?: string) {
  return api<T>(root + path, {
    method: 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
    headers: key ? { 'idempotency-key': key } : {},
  })
}

export const social = {
  status: () => api<Status>(root),
  authorize: () => post<{ url: string }>('/authorize'),
  callback: (query: URLSearchParams) =>
    post<void>('/callback', {
      state: query.get('state'),
      iss: query.get('iss'),
      code: query.get('code'),
    }),
  key: (key: string) => post<void>('/key', { key }),
  disconnect: (id: string) => api<{ revoke_failed: boolean }>(root + '/' + id, { method: 'DELETE' }),
  accounts: () => api<Account[]>(root + '/accounts'),
  select: (link: Link, ids: string[]) =>
    post<void>('/accounts', { connection_id: link.id, account_ids: ids }),
  media: (cursor?: string | null) => api<Library>(root + '/media' + page(cursor)),
  posts: (scheduled: boolean, cursor?: string | null) =>
    api<Posts>(root + '/posts' + page(cursor, scheduled)),
  publish: (body: string, key: string) =>
    api<Posts>(root + '/posts', {
      method: 'POST',
      body,
      headers: { 'idempotency-key': key },
    }),
  cancel: (id: string) => post<Post>('/posts/' + id + '/cancel'),
}

export function message(error: unknown): string {
  return error instanceof Error ? error.message : 'Check the ViceVox connection and try again.'
}

export function toggle(ids: string[], id: string) {
  return ids.includes(id) ? ids.filter((item) => item !== id) : [...ids, id]
}

const names: Record<string, string> = {
  x: 'X',
  linkedin: 'LinkedIn',
  tiktok: 'TikTok',
  youtube: 'YouTube',
  hackernews: 'Hacker News',
  wordpress: 'WordPress',
  googlebusiness: 'Google Business',
  github: 'GitHub',
  devto: 'DEV',
}

export function network(account: Account) {
  return names[account.platform] ?? account.platform.charAt(0).toUpperCase() + account.platform.slice(1)
}

export function name(account: Account) {
  return account.handle || account.label || account.display_name || account.id.slice(-8)
}
