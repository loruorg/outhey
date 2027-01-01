import { test } from 'node:test'
import assert from 'node:assert/strict'

test('the day and the time of a stamp come from the same clock', async () => {
  process.env.TZ = 'America/Los_Angeles'
  const { localDay, localStamp } = await import('../src/lib/time.ts')
  const at = new Date('2027-01-01T00:03:09Z')
  assert.equal(localDay(at), '2026-12-31')
  assert.equal(localStamp(at), '2026-12-31 16:03')
  assert.equal(localStamp(at, true), '2026-12-31 16:03:09')
})
