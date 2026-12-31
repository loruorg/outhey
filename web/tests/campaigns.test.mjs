import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  blankDelay,
  delayName,
  localInput,
  missingCopy,
  percentage,
  timePercent,
} from '../src/components/campaigns/compose.ts'

test('the first email is ready when the window opens and follow-ups have an explicit wait', () => {
  assert.equal(delayName(blankDelay(true)), 'Next available time')
  assert.equal(delayName(blankDelay(false)), 'Wait 3 sending days')
  assert.equal(
    delayName({ delay_days: 1, delay_hours: 2, delay_minutes: 30, delay_day_basis: 'calendar_days' }),
    'Wait 1 calendar day 2h 30m',
  )
})

test('disabled, paused and zero-weight variants cannot satisfy the launch checks', () => {
  const valid = { subject: 'Subject', body_text: 'Message', enabled: true, paused_at: null, weight: 60 }
  const invalid = { ...valid, body_text: '    ' }
  assert.equal(missingCopy({ variants: [] }), true)
  assert.equal(
    missingCopy({
      variants: [
        { ...valid, weight: 0 },
        { ...valid, enabled: false },
        { ...valid, paused_at: 'paused' },
      ],
    }),
    true,
  )
  assert.equal(missingCopy({ variants: [valid, invalid] }), true)
  assert.equal(missingCopy({ variants: [valid, { ...invalid, enabled: false }] }), false)
  assert.equal(percentage(20, 60), '25%')
  assert.equal(percentage(0, 0), '0%')
})

test('date fields retain the selected local time across different UTC offsets', () => {
  for (const iso of ['2028-01-11T10:10:00Z', '2028-07-11T10:10:00Z']) {
    assert.equal(new Date(localInput(iso)).getTime(), Date.parse(iso))
  }
  assert.equal(localInput(null), '')
  assert.equal(timePercent('12:00:00'), 50)
  assert.equal(timePercent('09:00:00'), 37.5)
  assert.equal(timePercent(''), 0)
})
