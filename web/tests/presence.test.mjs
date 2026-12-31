import { test } from 'node:test'
import assert from 'node:assert/strict'
import { initials, sectionFor, pageLabel } from '../src/components/presenceModel.ts'

test('activity shares only a fixed workspace section', () => {
  assert.equal(sectionFor('/app'), 'overview')
  assert.equal(sectionFor('/app/leads/record-id'), 'leads')
  assert.equal(sectionFor('/app/settings/security'), 'settings')
  for (const value of ['/login', '/app/no-such-page', '/app/toString', '/app/__proto__']) {
    assert.equal(sectionFor(value), undefined)
  }
  assert.equal(pageLabel('settings/security'), 'Workspace')
  assert.equal(pageLabel('inbox'), 'Inbox')
})

test('the team bar uses the first and last initials', () => {
  assert.equal(initials('  lee  van park '), 'LP')
  assert.equal(initials('李'), '李')
  assert.equal(initials('   '), '?')
})
