import { api } from '../../lib/session'

export interface Subscription {
  billing_enabled: boolean
  takes_crypto: boolean
  plan_key: string
  status: 'none' | 'active' | 'trialing' | 'past_due' | 'unpaid' | 'canceled' | 'paused' | 'self_hosted'
  read_only: boolean
  banner: 'payment_failed' | 'read_only' | 'dispute_suspended' | null
  /** Another workspace pays. */
  covered: boolean
  provider: 'stripe' | 'prepaid' | null
  current_period_end: string | null
  cancel_at_period_end: boolean
  next_plan_key: string | null
  grace_until: string | null
}

export interface Meter {
  used: number
  limit: number | null
}

export interface Usage {
  period_end: string
  emails: Meter
  contacts: Meter
  workspaces: Meter
}

export interface Payment {
  id: string
  method: 'card' | 'crypto'
  number: string | null
  status: string
  currency: string
  total_cents: number
  issued_at: string
  url: string | null
}

const post = <T>(path: string, body: object = {}) =>
  api<T>('billing/' + path, { method: 'POST', body: JSON.stringify(body) })

export const readSubscription = (signal?: AbortSignal) =>
  api<Subscription>('billing/subscription', { cache: 'no-store', signal })
export const readUsage = (signal?: AbortSignal) =>
  api<Usage>('billing/usage', { cache: 'no-store', signal })
export const readPayments = (signal?: AbortSignal) =>
  api<{ data: Payment[] }>('billing/payments', { cache: 'no-store', signal }).then((list) => list.data)
export const refresh = () => post<Subscription>('refresh')

interface Page {
  url: string | null
}
export const checkout = (plan_key: string) => post<Page>('checkout_sessions', { plan_key })
export const changePlan = (plan_key: string) => post<Page>('plan_changes', { plan_key })
export const buyMonths = (plan_key: string, months: number) =>
  post<Page>('crypto_orders', { plan_key, months })
export const openPortal = () => post<Page>('portal_sessions')

/** Only a page of a payment service, over HTTPS, may open. */
export function go({ url }: Page) {
  if (!url) return false
  const page = new URL(url)
  if (page.protocol !== 'https:') throw new Error('The payment page has a wrong address. Try again.')
  location.assign(page.href)
  return true
}
