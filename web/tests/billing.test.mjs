import { test } from 'node:test'
import assert from 'node:assert/strict'
import { contents, dollars, plans, pricing, pricingMarkdown } from '../src/data/pricing.ts'
import { offer, outlook, runs } from '../src/components/billing/model.ts'

const [starter, growth, scale] = plans
const state = (over = {}) => ({
  billing_enabled: true,
  takes_crypto: true,
  plan_key: 'growth',
  status: 'active',
  read_only: false,
  banner: null,
  covered: false,
  provider: 'stripe',
  current_period_end: '2027-02-10T08:00:00Z',
  cancel_at_period_end: false,
  next_plan_key: null,
  grace_until: null,
  ...over,
})

test('the page and its Markdown copy state each price and limit', () => {
  const copy = pricingMarkdown()
  for (const plan of plans) {
    assert.ok(copy.includes(plan.name) && copy.includes(dollars(plan.monthlyCents)))
    assert.ok(pricing.description.includes(dollars(plan.monthlyCents)))
    assert.equal(contents(plan).length, 4)
  }
  assert.equal(dollars(4500), '$45')
  assert.equal(dollars(4550), '$45.50')
})
test('a workspace without a plan can choose each one', () => {
  for (const status of ['none', 'canceled']) {
    const none = state({
      plan_key: 'none',
      status,
      provider: null,
      current_period_end: null,
      read_only: true,
    })
    assert.ok(!runs(none))
    for (const plan of plans) {
      assert.equal(offer(plan, none, 'card').action, 'checkout')
      assert.equal(offer(plan, none, 'crypto').action, 'months')
    }
  }
})
test('a card plan changes in Stripe and never with crypto', () => {
  assert.equal(offer(growth, state(), 'card').action, undefined)
  assert.equal(offer(scale, state(), 'card').action, 'change')
  assert.match(offer(starter, state(), 'card').note, /month ends/)
  for (const plan of plans) assert.equal(offer(plan, state(), 'crypto').action, undefined)
  assert.equal(offer(growth, state({ cancel_at_period_end: true }), 'card').action, 'keep')
  const waits = state({ next_plan_key: 'starter' })
  assert.equal(offer(growth, waits, 'card').action, 'keep')
  assert.equal(offer(starter, waits, 'card').action, undefined)
  assert.equal(outlook(waits), 'Changes to Starter on February 10, 2027.')
})
test('prepaid time grows and never shrinks', () => {
  const prepaid = state({ provider: 'prepaid', cancel_at_period_end: true })
  assert.equal(offer(growth, prepaid, 'crypto').label, 'Add months')
  assert.equal(offer(scale, prepaid, 'crypto').action, 'months')
  assert.equal(offer(starter, prepaid, 'crypto').action, undefined)
  for (const plan of plans) assert.equal(offer(plan, prepaid, 'card').action, undefined)
  assert.equal(outlook(prepaid), 'Paid until February 10, 2027.')
})
test('each state says what to do next', () => {
  assert.equal(outlook(state()), 'Renews on February 10, 2027.')
  assert.equal(outlook(state({ cancel_at_period_end: true })), 'Ends on February 10, 2027.')
  const late = state({ status: 'past_due', grace_until: '2027-02-17T08:00:00Z' })
  assert.match(outlook(late), /before February 17, 2027/)
  assert.match(outlook({ ...late, read_only: true }), /sending stopped/)
  for (const status of ['none', 'unpaid', 'paused', 'canceled', 'self_hosted'])
    assert.ok(outlook(state({ status })).endsWith('.'))
})
