export type Role = 'owner' | 'admin' | 'editor' | 'viewer'

export interface Workspace {
  id: string
  name: string
  slug: string
  role: Role
  /** The days of its reports are days in this zone. */
  timezone: string
}

export interface Session {
  status: 'authenticated'
  verification_required?: boolean
  user: {
    id: string
    name: string
    email: string
    email_verified: boolean
    mfa_enabled: boolean
    sso_only?: boolean
    is_instance_admin: boolean
    timezone: string
  }
  workspaces: Workspace[]
  active_workspace_id: string | null
  /** This server sells plans, so a workspace needs one to send. */
  billing_enabled: boolean
}

interface Problem {
  code?: string
  title?: string
  detail?: string
  errors?: { detail?: string }[]
}

const guidance: Record<string, string> = {
  invalid_credentials: 'Check your email address and password.',
  invalid_token: 'This link or code is invalid. Request a new one.',
  token_expired: 'This link has expired. Request a new one.',
  signup_disabled: 'Ask a workspace administrator for an invitation.',
  setup_complete: 'This server already has an administrator. Sign in to continue.',
  csrf_failed: 'Your session changed. Reload the page and try again.',
  insufficient_role: 'Ask a workspace administrator to make this change.',
  email_taken: 'This email address has an account. Sign in to continue.',
  invite_pending: 'This person has an invitation. You can send it again below.',
  already_member: 'This person already belongs to the workspace.',
  rate_limited: 'Too many requests. Wait a few minutes and try again.',
}

export class RequestError extends Error {
  readonly code: string
  readonly status: number

  constructor(status: number, problem: Problem) {
    const details = problem.errors
      ?.map((entry) => entry.detail)
      .filter(Boolean)
      .join(' ')
    super(
      guidance[problem.code ?? ''] ||
        details ||
        problem.detail ||
        problem.title ||
        'Outhey could not complete the request. Check your connection and try again.',
    )
    this.code = problem.code ?? ''
    this.status = status
  }
}

// Each tab keeps its initial workspace. Switching in another tab must never
// send a change to a different workspace from the one on screen.
let pageSession: Promise<Session | null> | undefined
const root = '/api/v1/'

type Answered = (method: string, path: string, ok: boolean) => void
let answered: Answered | undefined
/** Tells the app shell how each request ended, so that it can answer with a sound or a movement. */
export function onAnswer(listener: Answered) {
  answered = listener
}

export async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const request = input instanceof Request ? input : undefined
  const url = new URL(request?.url ?? input.toString(), location.origin)
  if (url.origin !== location.origin || !url.pathname.startsWith(root)) return fetch(input, init)
  const headers = new Headers(init.headers ?? request?.headers)
  const method = (init.method ?? request?.method ?? 'GET').toUpperCase()
  const path = url.pathname.slice(root.length)
  if (
    !path.startsWith('auth/') &&
    !path.startsWith('system/') &&
    path !== 'invites/lookup' &&
    !headers.has('authorization') &&
    !headers.has('x-workspace-id')
  ) {
    const session = await getSession()
    if (session?.active_workspace_id) headers.set('x-workspace-id', session.active_workspace_id)
  }
  if (method !== 'GET' && method !== 'HEAD' && !headers.has('authorization')) {
    const csrf = document.cookie
      .split(/;\s*/)
      .find((pair) => pair.startsWith('tp_csrf='))
      ?.slice(8)
    if (csrf) headers.set('x-csrf-token', csrf)
    if (!headers.has('idempotency-key')) {
      const bytes = crypto.getRandomValues(new Uint8Array(16))
      headers.set('idempotency-key', Array.from(bytes, (n) => n.toString(16).padStart(2, '0')).join(''))
    }
  }
  const response = await fetch(input, { ...init, headers, credentials: 'same-origin', redirect: 'error' })
  answered?.(method, path, response.ok)
  return response
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const url = path.startsWith(root) ? path : root + path.replace(/^\//, '')
  const headers = new Headers(init.headers)
  headers.set('accept', 'application/json')
  if (typeof init.body === 'string') headers.set('content-type', 'application/json')
  const response = await apiFetch(url, { ...init, headers })
  if (!response.ok) {
    const problem = (await response.json().catch(() => null)) as Problem | null
    throw new RequestError(response.status, problem ?? {})
  }
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

export function getSession(): Promise<Session | null> {
  pageSession ??= api<Session>('auth/session', { cache: 'no-store' }).catch((error: unknown) => {
    if (error instanceof RequestError && error.status === 401) return null
    pageSession = undefined
    throw error
  })
  return pageSession
}

/** The time zone that the daily numbers of the open workspace use. */
export async function workspaceZone(): Promise<string> {
  const session = await getSession()
  return session?.workspaces.find((workspace) => workspace.id === session.active_workspace_id)?.timezone ?? 'UTC'
}

export async function requireSession(): Promise<Session | null> {
  const session = await getSession()
  if (session?.verification_required) {
    location.replace('/verify')
    return null
  }
  if (!session) location.replace('/login?next=' + encodeURIComponent(location.pathname + location.search))
  return session
}

export async function switchWorkspace(id: string): Promise<void> {
  await api<void>('auth/workspace/' + encodeURIComponent(id), { method: 'POST' })
  location.assign('/app')
}

export async function signOut(): Promise<void> {
  await api<void>('auth/logout', { method: 'POST' })
  location.replace('/login')
}
