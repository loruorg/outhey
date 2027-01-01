import { test } from 'node:test'
import assert from 'node:assert/strict'
import { soundFor } from '../src/lib/sound.ts'

test('reads and background traffic stay silent', () => {
  for (const [method, path] of [
    ['GET', 'campaigns'],
    ['HEAD', 'messages'],
    ['POST', 'presence'],
    ['POST', 'auth/login'],
    ['POST', 'threads/42/read'],
    ['POST', 'discover/search'],
    ['POST', 'leads/import/preview'],
    ['POST', 'campaigns/42/sequence/coverage/refresh'],
  ]) {
    assert.equal(soundFor(method, path, true), null, path)
    assert.equal(soundFor(method, path, false), null, path)
  }
})
test('mail and posts that leave sound different from a saved change', () => {
  for (const path of [
    'messages',
    'threads/42/reply',
    'threads/42/forward',
    'campaigns/42/activate',
    'campaigns/42/resume',
    'integrations/vicevox/posts',
  ]) {
    assert.equal(soundFor('POST', path, true), 'send', path)
    assert.equal(soundFor('POST', path, false), 'fail', path)
  }
  for (const [method, path] of [
    ['POST', 'campaigns'],
    ['POST', 'campaigns/42/pause'],
    ['PATCH', 'scheduled_messages/42'],
    ['DELETE', 'leads/42'],
    ['POST', 'integrations/vicevox/posts/42/cancel'],
  ])
    assert.equal(soundFor(method, path, true), 'done', path)
})
