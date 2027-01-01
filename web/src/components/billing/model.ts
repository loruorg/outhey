import { plans, type Plan } from '../../data/pricing.ts'
import type { Subscription } from './api'

export const months = [1, 3, 6, 12] as const
export type Method = 'card' | 'crypto'

const rank = (key: string | null) => plans.findIndex((plan) => plan.key === key)
export const planName = (key: string | null) => plans.find((plan) => plan.key === key)?.name ?? 'Your plan'

/** A plan that gives something now, or after a late payment. */
export const runs = ({ status }: Subscription) =>
  ['active', 'trialing', 'past_due', 'unpaid', 'paused'].includes(status)

export function day(iso: string | null) {
  return iso
    ? new Date(iso).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric' })
    : ''
}

export function title(state: Subscription): string {
  if (state.status === 'self_hosted') return 'No limits'
  return runs(state) || state.status === 'canceled' ? planName(state.plan_key) : 'Choose a plan'
}

/** What the plan does next, in one sentence. */
export function outlook(state: Subscription): string {
  const end = day(state.current_period_end)
  switch (state.status) {
    case 'none':
      return 'You need one to connect mailboxes and to send.'
    case 'self_hosted':
      return 'This workspace needs no plan.'
    case 'past_due':
      return state.read_only
        ? 'The last payment failed, so sending stopped. Update the card to continue.'
        : 'The last payment failed. Update the card before ' +
            day(state.grace_until) +
            ', or sending stops.'
    case 'unpaid':
      return 'The last payment failed, so sending stopped. Update the card to continue.'
    case 'paused':
      return 'A disputed payment stopped this workspace. Write to support@outhey.com.'
    case 'canceled':
      return 'The plan ended. You can read and export everything. Choose a plan to send again.'
    default:
      if (state.next_plan_key) return 'Changes to ' + planName(state.next_plan_key) + ' on ' + end + '.'
      if (state.provider === 'prepaid') return 'Paid until ' + end + '.'
      return (state.cancel_at_period_end ? 'Ends on ' : 'Renews on ') + end + '.'
  }
}

export interface Offer {
  label: string
  note?: string
  action?: 'checkout' | 'change' | 'keep' | 'months'
}

/** What a customer can do with one plan. */
export function offer(plan: Plan, state: Subscription, method: Method): Offer {
  const now = rank(state.plan_key)
  const next = rank(plan.key)
  const same = now === next
  if (!runs(state))
    return { label: 'Choose ' + plan.name, action: method === 'card' ? 'checkout' : 'months' }
  if (state.provider === 'prepaid') {
    if (method === 'card')
      return { label: 'Paid with crypto', note: 'You can pay by card when this time ends.' }
    if (same) return { label: 'Add months', action: 'months' }
    return next > now
      ? {
          label: 'Change to ' + plan.name,
          action: 'months',
          note: 'The end stays the same. You pay the difference for the months that are left.',
        }
      : { label: 'Not now', note: 'You can choose it when your time ends.' }
  }
  if (method === 'crypto')
    return {
      label: 'Paid by card',
      note: 'Cancel the card plan first. You can pay with crypto when it ends.',
    }
  if (same)
    return state.next_plan_key || state.cancel_at_period_end
      ? { label: 'Keep ' + plan.name, action: 'keep' }
      : { label: 'Your plan' }
  if (plan.key === state.next_plan_key) return { label: 'Starts ' + day(state.current_period_end) }
  return next > now
    ? {
        label: 'Change to ' + plan.name,
        action: 'change',
        note: 'Starts now. You pay the difference for this month.',
      }
    : { label: 'Change to ' + plan.name, action: 'change', note: 'Starts when this month ends.' }
}

/** The plan that a visitor chose on the site, until the first checkout. */
const chosen = 'outhey-plan'
export function rememberPlan(key: string | null) {
  try {
    if (key && rank(key) >= 0) localStorage.setItem(chosen, key)
  } catch {
    // Storage can be off. The billing page then asks again.
  }
}
export function rememberedPlan() {
  try {
    const key = localStorage.getItem(chosen)
    return rank(key) >= 0 ? key : null
  } catch {
    return null
  }
}
export function forgetPlan() {
  try {
    localStorage.removeItem(chosen)
  } catch {
    // The same.
  }
}
