import { test } from 'node:test'
import assert from 'node:assert/strict'
import { calendarDays, calendarFile, dayOf, localValue } from '../src/components/crm/agenda.ts'
import { parseMoney } from '../src/components/crm/amount.ts'
import { replyRecipient, replyText } from '../src/components/inbox/message.ts'

test('the reply recipient follows the latest inbound Reply-To header', () => {
  const messages = [
    { direction: 'inbound', from_email: 'earlier@example.org' },
    { direction: 'inbound', from_email: 'shared@example.org', reply_to_email: 'latest@example.org' },
    { direction: 'outbound', from_email: 'self@example.org', to_emails: ['sent@example.org'] },
  ]
  assert.equal(replyRecipient(messages, 'lead@example.org'), 'latest@example.org')
  assert.equal(replyRecipient(messages.slice(-1)), 'sent@example.org')
  assert.equal(replyRecipient([]), '')
  assert.equal(messages[0].from_email, 'earlier@example.org')
})

test('the reply body preserves plain text and escapes HTML before delivery', () => {
  const body = 'A & B\r\n<img src=x>\nyes'
  assert.deepEqual(replyText(body), { body_text: body, body_html: 'A &amp; B<br>&lt;img src=x&gt;<br>yes' })
})

test('deal amounts convert to minor units without rounding', () => {
  assert.equal(parseMoney('1.15', 'usd'), 115)
  assert.equal(parseMoney('23.012', 'kwd'), 23012)
  assert.equal(parseMoney('23', 'jpy'), 23)
  for (const amount of ['10.5', '-1', '1e7', '10000000000000000'])
    assert.throws(() => parseMoney(amount, 'jpy'))
})

test('calendar weeks include local dates, leap days and dates without times', () => {
  const days = calendarDays(new Date(2024, 1, 13))
  assert.equal(days.length, 42)
  assert.equal(days[0].getDay(), 1)
  assert.ok(days.some((date) => localValue(date) === '2024-02-29T12:00'))
  assert.equal(dayOf({ due_at: null, due_on: '2024-02-29' }), '2024-02-29')
  assert.equal(dayOf({ due_at: new Date(2024, 1, 29, 0, 10).toISOString() }), '2024-02-29')
})

test('calendar exports use UTC, escape field text and fold long Unicode lines', () => {
  const event = {
    id: '1',
    due_at: '2024-02-29T22:40:00-01:00',
    duration_minutes: 30,
    title: 'Review, plan; costs\r\nATTENDEE:a@example.org',
    location: 'Lyon',
    body: 'É'.repeat(120),
  }
  const file = calendarFile(event, 0)
  assert.match(file, /DTSTART:20240229T234000Z\r\nDTEND:20240301T001000Z/)
  assert.ok(file.includes('Review\\, plan\\; costs\\nATTENDEE:'))
  assert.ok(!file.includes('\r\nATTENDEE:'))
  assert.ok(file.split('\r\n').every((line) => Buffer.byteLength(line) <= 75))
  assert.ok(file.replaceAll('\r\n ', '').includes(event.body))
  assert.throws(() => calendarFile({ ...event, due_at: null }))
})
