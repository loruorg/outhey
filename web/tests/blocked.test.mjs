import { test } from 'node:test'
import assert from 'node:assert/strict'
import { parseBlocked } from '../src/components/leads/blockList.ts'

test('a pasted list becomes addresses and domains, each one time', () => {
  const list = parseBlocked(
    'email,name\n"Ana@Shop.example",Ana\n<leo@post.example>;\n@old.example\nana@shop.example\n\n',
    'unsubscribe',
  )
  assert.deepEqual(
    list.map(({ entry_type, value }) => [entry_type, value]),
    [
      ['email', 'ana@shop.example'],
      ['email', 'leo@post.example'],
      ['domain', 'old.example'],
    ],
  )
  assert.ok(list.every(({ reason }) => reason === 'unsubscribe'))
  assert.deepEqual(parseBlocked(' \n, name', 'manual'), [])
})
