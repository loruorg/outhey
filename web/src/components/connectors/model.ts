import { api, RequestError } from '../../lib/session'

export interface Endpoint {
  id: string
  url: string
  description: string | null
  event_types: string[]
  campaign_id: string | null
  enabled: boolean
  max_retries: number
  consecutive_failures: number
  disabled_reason: string | null
  last_success_at: string | null
}

export interface ApiKey {
  id: string
  name: string
  scopes: string[]
  ip_allowlist: string[]
  environment: string
  last_used_at: string | null
  disabled_at: string | null
  revoked_at: string | null
  expires_at: string | null
}

export interface Delivery {
  id: string
  event_id: string
  event_type: string
  response_status: number | null
  request_body: string | null
  response_body: string | null
  status: string
  latency_ms: number | null
  attempt: number
  created_at: string
  error: { code?: string } | null
}

export interface Page<T> {
  data: T[]
  next_cursor?: string | null
}

export interface EventInfo {
  name: string
  category: string
  description: string
  is_custom_label: boolean
  deprecated_at: string | null
}

export interface Scope {
  scope: string
  description: string
  is_dangerous: boolean
  implies: string[]
}

export interface Credential {
  secret: string
}

export interface Action {
  title: string
  warning: string
  button: string
  run: () => Promise<Credential | void>
}

export function request<T>(path: string, method: 'POST' | 'PATCH' | 'DELETE', body?: object) {
  return api<T>(path, { method, body: body ? JSON.stringify(body) : undefined })
}

export function errorText(cause: unknown) {
  if (cause instanceof RequestError) {
    if (cause.code === 'reauth_required') return 'Sign in again to confirm this change.'
    if (cause.status === 403) return 'Ask your workspace owner or administrator for access.'
    return cause.message
  }
  return 'Outhey could not reach the server. Check your connection and try again.'
}

export function time(value: string | null) {
  return value
    ? new Date(value).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
    : 'Never'
}

export function nameFor(endpoint: Endpoint) {
  return endpoint.description || endpoint.url
}

export function pretty(value: string) {
  const words = value.replaceAll('_', ' ')
  return words.charAt(0).toUpperCase() + words.slice(1)
}
