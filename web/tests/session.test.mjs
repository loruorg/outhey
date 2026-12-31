import test from 'node:test'
import assert from 'node:assert/strict'
import { api, apiFetch, RequestError } from '../src/lib/session.ts'

const origin = 'https://app.example.org'
globalThis.location = { origin }
globalThis.document = { cookie: 'other=x; tp_csrf=tab-token; pref=dark' }

test('scope reads and writes to the workspace in this tab', async (t) => {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    calls.push({ path, ...init })
    if (path === '/api/v1/auth/session') return Response.json({ active_workspace_id: 'north' })
    return new Response(null, { status: 204 })
  })
  await Promise.all([
    api('members'),
    api('invites', { method: 'POST' }),
    api('invites/42', { method: 'DELETE' }),
  ])
  assert.equal(calls.filter(({ path }) => path === '/api/v1/auth/session').length, 1)
  const mutations = calls.filter(({ method }) => method === 'POST' || method === 'DELETE')
  for (const { headers, credentials, redirect } of mutations) {
    assert.equal(headers.get('x-workspace-id'), 'north')
    assert.equal(headers.get('x-csrf-token'), 'tab-token')
    assert.match(headers.get('idempotency-key'), /^[0-9a-f]{32}$/)
    assert.equal(credentials, 'same-origin')
    assert.equal(redirect, 'error')
  }
  assert.notEqual(mutations[0].headers.get('idempotency-key'), mutations[1].headers.get('idempotency-key'))
  const read = calls.find(({ path }) => path === '/api/v1/members')
  assert.equal(read.headers.get('x-workspace-id'), 'north')
  assert.equal(read.headers.has('x-csrf-token'), false)
})

test('preserve explicit request scope and never copy cookies to another origin', async (t) => {
  const calls = []
  t.mock.method(globalThis, 'fetch', async (_, init) => {
    calls.push(new Headers(init.headers))
    return new Response(null, { status: 204 })
  })
  const headers = { 'x-workspace-id': 'south', 'idempotency-key': 'replay' }
  await apiFetch('/api/v1/invites', { method: 'POST', headers })
  await apiFetch('https://other.example.org/api/v1/invites', { method: 'POST' })
  await apiFetch('/api/v1/auth/login', { method: 'POST' })
  assert.equal(calls[0].get('x-workspace-id'), 'south')
  assert.equal(calls[0].get('idempotency-key'), 'replay')
  assert.equal(Array.from(calls[1]).length, 0)
  assert.equal(calls[2].has('x-workspace-id'), false)
})

test('show corrective messages for structured API errors', async (t) => {
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ code: 'invalid_credentials' }, { status: 401 }),
  )
  await assert.rejects(
    api('auth/login', { method: 'POST' }),
    (error) => error instanceof RequestError && error.status === 401 && error.message.includes('password'),
  )
})

test('a pending account must verify its address before it can open a workspace', async (t) => {
  const { requireSession } = await import('../src/lib/session.ts?pending')
  t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ verification_required: true, active_workspace_id: null }),
  )
  const previous = globalThis.location
  const redirects = []
  try {
    globalThis.location = { origin, replace: (path) => redirects.push(path) }
    assert.equal(await requireSession(), null)
    assert.deepEqual(redirects, ['/verify'])
  } finally {
    globalThis.location = previous
  }
})
