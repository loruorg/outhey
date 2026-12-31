import assert from 'node:assert/strict'
import { test } from 'node:test'
import { displayName, selectedLeads } from '../src/components/discover/contacts.ts'

const contact = {
  id: 'p1',
  email: ' Sky@Example.com ',
  first_name: 'Sky',
  last_name: 'Chen',
  title: 'Designer',
  organization: { name: 'Acme' },
  email_status: 'verified',
}

test('imports only selected revealed contacts and omits provider IDs, status and unknown fields', () => {
  const found = new Map([
    ['p1', contact],
    ['p2', null],
    ['p3', { ...contact, id: 'p3', email: 'other@example.com' }],
  ])
  assert.deepEqual(selectedLeads(found, new Set(['sky@example.com']), 'list'), [
    {
      first_name: 'Sky',
      last_name: 'Chen',
      title: 'Designer',
      email: 'sky@example.com',
      company_name: 'Acme',
      list_ids: ['list'],
    },
  ])
  assert.deepEqual(selectedLeads(found, new Set(), ''), [])
})

test('two profiles with the same address create one lead without a list', () => {
  const found = new Map([
    ['p1', contact],
    ['p4', { ...contact, email: 'sky@EXAMPLE.com' }],
  ])
  const leads = selectedLeads(found, new Set(['sky@example.com']), '')
  assert.equal(leads.length, 1)
  assert.deepEqual(leads[0].list_ids, [])
})

test('search names remain masked until the user reveals a contact', () => {
  assert.equal(displayName({ first_name: 'Sky', last_name_obfuscated: 'Ch***' }), 'Sky Ch***')
  assert.equal(displayName(contact), 'Sky Chen')
})
