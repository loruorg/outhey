import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  blankDelay,
  delayName,
  localInput,
  missingCopy,
  percentage,
  timePercent,
  variantPayload,
} from '../src/components/campaigns/compose.ts'
import { safeHtmlPreview, textToHtml } from '../src/components/campaigns/htmlPreview.ts'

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

test('the editor stores multipart messages and removes only the part the user cleared', () => {
  const both = { subject: 'Hello', weight: 50, body_text: 'Hello', body_html: '<p>Hello</p>' }
  assert.deepEqual(variantPayload(both), both)
  const plain = { ...both, body_html: '' }
  const html = { ...both, body_text: '' }
  assert.equal(variantPayload(plain).body_html, undefined)
  assert.equal(variantPayload(html).body_text, undefined)
  assert.equal(variantPayload(plain, both).body_html, '')
  assert.equal(variantPayload(html, both).body_text, '')
  assert.equal(missingCopy({ variants: [{ ...html, enabled: true }] }), false)
  assert.equal(
    textToHtml('Hi {{first_name}}\nA & B\n\n<hello>'),
    '<p>Hi {{first_name}}<br>A &amp; B</p>\n<p>&lt;hello&gt;</p>',
  )
})

test('HTML preview keeps text structure and drops all source attributes and active content', () => {
  const page = safeHtmlPreview(
    '<head><base href="https://images.test/"><style>@import "/load";</style></head><p style="color:#336699; background-image:url(remote);font-size:14px" onclick="wrong()"><b>Hi!</b> &amp; welcome.</p><img src="https://images.test/track" onerror="wrong()"><script>wrong()</script><iframe src="bad"></iframe><a href="https://images.test/">Read</a><form action="/"><input autofocus></form><svg onload="wrong()"></svg>',
  )
  assert.match(page, /default-src 'none'/)
  assert.match(page, /<p style="color:#336699;font-size:14px"><b>Hi!<\/b> &amp; welcome.<\/p>/)
  assert.match(page, /Read/)
  assert.doesNotMatch(
    page,
    /images\.test|@import|url\(|wrong|onerror|onclick|onload|<(?:img|script|a |iframe|form|svg|input|base)\b/i,
  )
})
