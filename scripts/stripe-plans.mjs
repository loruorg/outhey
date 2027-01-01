#!/usr/bin/env node
/**
 * Makes the Stripe side of the plans in web/src/data/plans.json: a product and a monthly price for
 * each plan, the customer portal and the webhook endpoint.
 *
 *   STRIPE_SECRET_KEY=... node scripts/stripe-plans.mjs            says what it would do
 *   STRIPE_SECRET_KEY=... node scripts/stripe-plans.mjs --apply    does it
 *
 * Safe to run again. Stripe cannot change a price, so a new amount makes a new price and moves the
 * lookup key to it. Customers keep the price that they bought. A new webhook endpoint answers its
 * signing secret once, and the script writes it to the file that --webhook-secret-to names.
 */
import { readFileSync, writeFileSync } from 'node:fs'

const key = process.env.STRIPE_SECRET_KEY
const site = process.env.SITE_URL ?? 'https://outhey.com'
const apply = process.argv.includes('--apply')
const secretFile = process.argv.includes('--webhook-secret-to')
  ? process.argv[process.argv.indexOf('--webhook-secret-to') + 1]
  : undefined
const events = [
  'checkout.session.completed',
  'customer.subscription.created',
  'customer.subscription.updated',
  'customer.subscription.deleted',
  'customer.subscription.paused',
  'customer.subscription.resumed',
  'invoice.finalized',
  'invoice.paid',
  'invoice.payment_failed',
  'invoice.voided',
  'charge.dispute.created',
  'charge.dispute.closed',
]
// The server asks for the portal with this mark. See PORTAL_MARK in the billing service.
const mark = 'outhey_plans'

if (!key) {
  console.error('Set STRIPE_SECRET_KEY to a key that can write products, prices, the portal and webhooks.')
  process.exit(1)
}
const plans = JSON.parse(readFileSync(new URL('../web/src/data/plans.json', import.meta.url), 'utf8'))

/** Stripe's form encoding, with nested keys in brackets. */
function form(value, name = '', into = new URLSearchParams()) {
  if (value === undefined || value === null) return into
  if (typeof value !== 'object') into.append(name, String(value))
  else for (const [k, v] of Object.entries(value)) form(v, name ? `${name}[${k}]` : k, into)
  return into
}

async function stripe(method, path, fields = {}) {
  const body = form(fields)
  const get = method === 'GET'
  const response = await fetch(`https://api.stripe.com/v1/${path}${get && body.size ? `?${body}` : ''}`, {
    method,
    headers: { authorization: `Bearer ${key}`, 'stripe-version': '2025-08-27.basil' },
    body: get ? undefined : body,
  })
  const answer = await response.json()
  if (!response.ok) throw new Error(`${method} ${path}: ${answer.error?.message ?? response.status}`)
  return answer
}

async function write(what, path, fields) {
  if (!apply) {
    console.log(`would ${what}`)
    return { id: '(new)' }
  }
  const made = await stripe('POST', path, fields)
  console.log(`${what}: ${made.id}`)
  return made
}

const list = async (path, fields) => (await stripe('GET', path, { limit: 100, ...fields })).data
const count = (number) => number.toLocaleString('en-US')

const products = await list('products', { active: true })
const prices = await list('prices', {
  active: true,
  lookup_keys: plans.map((plan) => `${plan.key}_monthly_usd`),
})

const sold = []
for (const plan of plans) {
  const fields = {
    name: `Outhey ${plan.name}`,
    description: `${count(plan.emails)} emails a month, ${count(plan.contacts)} contacts in each workspace, ${plan.workspaces} ${plan.workspaces === 1 ? 'workspace' : 'workspaces'}`,
    images: [`${site}/app-512.png`],
    url: `${site}/pricing`,
    statement_descriptor: 'OUTHEY.COM',
    metadata: { plan_key: plan.key },
  }
  const held = products.find((product) => product.metadata.plan_key === plan.key)
  const product = held
    ? await write(`set the product ${plan.name}`, `products/${held.id}`, fields)
    : await write(`make the product ${plan.name}`, 'products', fields)

  const old = prices.find((price) => price.lookup_key === `${plan.key}_monthly_usd`)
  const price =
    old?.unit_amount === plan.monthlyCents
      ? old
      : await write(`price ${plan.name} at ${plan.monthlyCents} cents a month`, 'prices', {
          product: product.id,
          currency: 'usd',
          unit_amount: plan.monthlyCents,
          recurring: { interval: 'month' },
          lookup_key: `${plan.key}_monthly_usd`,
          transfer_lookup_key: true,
          nickname: `${plan.name}, a month`,
          metadata: { plan_key: plan.key },
        })
  sold.push({ product: product.id, prices: [price.id] })
}

const portal = {
  business_profile: {
    privacy_policy_url: `${site}/privacy`,
    terms_of_service_url: `${site}/terms`,
  },
  default_return_url: `${site}/app/billing`,
  metadata: { [mark]: '1' },
  features: {
    customer_update: { enabled: true, allowed_updates: ['email', 'name', 'address', 'tax_id'] },
    invoice_history: { enabled: true },
    payment_method_update: { enabled: true },
    subscription_cancel: { enabled: true, mode: 'at_period_end' },
    subscription_update: {
      enabled: true,
      default_allowed_updates: ['price'],
      products: sold,
      // A larger plan is paid for and starts at once. A smaller one waits for the end of the period.
      proration_behavior: 'always_invoice',
      schedule_at_period_end: { conditions: [{ type: 'decreasing_item_amount' }] },
    },
  },
}
if (sold.some((plan) => plan.product === '(new)' || plan.prices[0] === '(new)')) {
  console.log('would set the customer portal')
} else {
  const held = (await list('billing_portal/configurations', { active: true })).find((entry) => entry.metadata[mark])
  if (held) await write('set the customer portal', `billing_portal/configurations/${held.id}`, portal)
  else await write('make the customer portal', 'billing_portal/configurations', portal)
}

const url = `${site}/webhooks/stripe`
const endpoint = (await list('webhook_endpoints')).find((entry) => entry.url === url)
if (endpoint) {
  await write('set the webhook events', `webhook_endpoints/${endpoint.id}`, { enabled_events: events, disabled: false })
} else if (apply && !secretFile) {
  throw new Error('Name a file for the signing secret of the new webhook endpoint with --webhook-secret-to.')
} else {
  const made = await write('make the webhook endpoint', 'webhook_endpoints', { url, enabled_events: events })
  if (made.secret) writeFileSync(secretFile, made.secret, { mode: 0o600 })
}
