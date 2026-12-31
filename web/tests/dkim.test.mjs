import assert from 'node:assert/strict'
import test from 'node:test'
import { readSelectors, suggestions } from '../src/components/infra/dkim.ts'

const domain = 'sending.example.org'

test('common selectors are editable suggestions, never saved defaults', () => {
  assert.deepEqual(
    suggestions('google_workspace').map((entry) => entry.selectors),
    ['google'],
  )
  assert.deepEqual(
    suggestions('microsoft_365').map((entry) => entry.selectors),
    ['selector1, selector2'],
  )
  assert.equal(suggestions('other').length, 2)
  assert.deepEqual(readSelectors('', domain), { selectors: [], error: '' })
  assert.deepEqual(readSelectors(' Studio , kp2.sel_A ', domain), {
    selectors: ['studio', 'kp2.sel_a'],
    error: '',
  })
})

test('selector input rejects full DNS names, key records, duplicates and bad labels', () => {
  for (const value of [
    'studio._domainkey.sending.example.org',
    'v=DKIM1; p=',
    'one, ONE',
    'foo..bar',
    '.bar',
    '-a',
    'foo.-a',
    'a-,b',
    'foo, ,bar',
    'a'.repeat(64),
    'a,b,c,d,e,f,g,h,i',
  ]) {
    assert.ok(readSelectors(value, domain).error, value)
  }
})
