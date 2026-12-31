import test from 'node:test'
import assert from 'node:assert/strict'
import { pending, result } from '../src/components/infra/PlacementStatus.ts'

test('placement stays pending until the receiver can identify a folder', () => {
  const sent = { status: 'sent', placement: null, folder: null, failure: null }
  assert.equal(pending(sent), true)
  assert.equal(result(sent), 'Checking folders')
  const spam = { ...sent, placement: 'spam', folder: 'Junk Email' }
  assert.equal(pending(spam), false)
  assert.equal(result(spam), 'Junk Email')
  assert.equal(result({ ...sent, placement: 'undelivered' }), 'Message not found')
})

test('authentication errors and uncertain SMTP outcomes never count as placement results', () => {
  const failed = { status: 'sent', failure: 'placement_imap' }
  assert.equal(pending(failed), false)
  assert.match(result(failed), /IMAP/)
  assert.match(result({ status: 'unknown' }), /Check Sent/)
  assert.match(result({ status: 'skipped', failure: 'suppressed' }), /suppression list/)
})
