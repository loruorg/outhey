import assert from 'node:assert/strict'
import test from 'node:test'
import { blank, choose, read, submit } from '../src/components/forms/public.ts'

const id = '6471186b-ea30-4da0-80b6-27ad28441a13'

test('a hidden field can never remain required', () => {
  const initial = blank()
  const required = choose(initial, 'phone', 'required')
  assert.deepEqual(required.required, ['first_name', 'phone'])
  const hidden = choose(required, 'first_name', 'hidden')
  assert.deepEqual(hidden.required, ['phone'])
  assert.deepEqual(hidden.fields, ['company_name', 'phone'])
  assert.deepEqual(choose(hidden, 'phone', 'optional').required, [])
  assert.deepEqual(initial.fields, ['first_name', 'company_name'])
})

test('public forms omit account credentials, workspace selection and extra fields', async (t) => {
  const requests = []
  t.mock.method(globalThis, 'fetch', async (path, init) => {
    requests.push({ path, ...init })
    return init.body
      ? new Response(null, { status: 204 })
      : Response.json({ revision: 7, content: blank() })
  })
  const form = await read(id)
  const data = new FormData()
  data.set('email', ' test@example.org ')
  data.set('first_name', 'Guest')
  data.set('consent', 'on')
  data.set('workspace_id', 'different')
  data.set('phone', 'ignored')
  await submit(id, form, data)
  assert.equal(requests.length, 2)
  for (const request of requests) {
    assert.equal(request.path, '/api/v1/public/forms/' + id)
    assert.equal(request.credentials, 'omit')
    assert.equal(request.redirect, 'error')
    assert.equal(request.referrerPolicy, 'no-referrer')
    assert.equal(request.cache, 'no-store')
    assert.equal(new Headers(request.headers).get('x-workspace-id'), null)
  }
  assert.equal(requests[1].method, 'POST')
  assert.deepEqual(JSON.parse(requests[1].body), {
    revision: 7,
    email: 'test@example.org',
    consent: true,
    website: '',
    first_name: 'Guest',
    company_name: '',
  })
})

test('bad links are refused locally and errors never repeat the submitted data', async (t) => {
  let status = 412
  const request = t.mock.method(globalThis, 'fetch', async () =>
    Response.json({ detail: 'private content' }, { status }),
  )
  await assert.rejects(read('../../auth/session'), /Check the form link/)
  assert.equal(request.mock.callCount(), 0)
  await assert.rejects(read(id), /Reload the page/)
  status = 404
  await assert.rejects(read(id), /closed/)
  status = 429
  await assert.rejects(read(id), /Wait a minute/)
  status = 422
  await assert.rejects(read(id), (error) => !error.message.includes('private content'))
})
