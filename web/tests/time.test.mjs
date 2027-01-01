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

test('a report covers the days of the workspace, on any computer', async () => {
  process.env.TZ = 'Asia/Yerevan'
  const { lastDays } = await import('../src/lib/time.ts')
  const now = new Date('2027-01-01T02:37:00Z')
  const west = lastDays('America/Los_Angeles', 7, now)
  assert.deepEqual(west, { from: '2026-12-25', to: '2026-12-31', timezone: 'America/Los_Angeles' })
  assert.deepEqual(lastDays('UTC', 28, now), { from: '2026-12-05', to: '2027-01-01', timezone: 'UTC' })
})
