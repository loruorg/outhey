import assert from 'node:assert/strict'
import { createHmac, timingSafeEqual } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { runInNewContext } from 'node:vm'
import { destinationError, hubspot, isSample, provider } from '../src/components/connectors/destinations.ts'

test('the destination determines which provider can receive a credential', () => {
  assert.equal(provider(hubspot), 'hubspot')
  assert.equal(provider('https://hooks.slack.com'), 'slack')
  assert.equal(provider('https://hooks.slack-gov.com'), 'slack')
  assert.equal(provider('https://hook.us2.make.com'), 'make')
  assert.equal(provider('https://example.n8n.cloud'), 'n8n')
  assert.equal(provider('https://hooks.zapier.com'), 'zapier')
  assert.equal(provider('https://hooks.slack.com.example.test'), 'webhook')
  assert.equal(destinationError('https://workflow.example.test/webhook', 'n8n'), '')
  assert.ok(destinationError(hubspot, 'webhook'))
  assert.ok(destinationError('https://hooks.slack.com.example.test', 'slack'))
  for (const value of [
    'http://example.test',
    'https://name@example.test/',
    'https://example.test/#fragment',
    'bad',
  ]) {
    assert.ok(destinationError(value, 'webhook'))
  }
})

test('only samples are hidden from the delivery replay action', () => {
  assert.equal(isSample('{"livemode":false}'), true)
  assert.equal(isSample('{"text":"Outhey test: lead created."}'), true)
  assert.equal(isSample('{"livemode":true}'), false)
  assert.equal(isSample(null), false)
  assert.equal(isSample('truncated'), false)
})

function guide(name, symbol, context) {
  const markdown = readFileSync(new URL('../src/pages/docs/' + name + '.md', import.meta.url), 'utf8')
  const sample = markdown
    .split('```js')[1]
    .split('```')[0]
    .replace(/^import .*$/m, '')
  return runInNewContext(sample + '\n' + symbol, context)
}

test('the API guide follows each cursor on the configured origin', async () => {
  let calls = 0
  const count = guide('api', 'countLeads', {
    URL,
    fetch: async (url, init) => {
      assert.equal(url.origin, 'https://example.test')
      assert.equal(url.pathname, '/api/v1/leads')
      assert.equal(init.headers.Authorization, 'Bearer sample')
      assert.equal(init.redirect, 'error')
      assert.equal(url.searchParams.get('cursor'), calls === 0 ? null : 'next')
      return Response.json({ data: [{}], next_cursor: ++calls === 2 ? null : 'next' })
    },
  })
  assert.equal(await count('https://example.test', 'sample'), 2)
})

test('the documented receiver handles rotation and rejects altered or old messages', () => {
  const verify = guide('integrations', 'verify', { Buffer, createHmac, timingSafeEqual })
  const body = Buffer.from('{ "id": "fixture" }')
  const now = Math.floor(Date.now() / 1000)
  const headers = (timestamp) => {
    const signature = createHmac('sha256', 'example')
      .update(timestamp + '.')
      .update(body)
      .digest('hex')
    return new Headers({
      'Outhey-Timestamp': String(timestamp),
      'Outhey-Signature': 'v1=' + '0'.repeat(64) + ', v1=' + signature,
    })
  }
  assert.equal(verify(headers(now), body, 'example'), true)
  assert.equal(verify(headers(now), Buffer.from('{}'), 'example'), false)
  assert.equal(verify(headers(now - 301), body, 'example'), false)
  assert.equal(verify(headers(now), body, 'other'), false)
})
