import test from 'node:test'
import assert from 'node:assert/strict'
import { readFile, readdir, stat } from 'node:fs/promises'
import { join } from 'node:path'
import { tools, catalog, requestFor } from '../src/catalog.mjs'
import { fixture, token, id, account } from './fixtures.mjs'

test('every operation has an OpenAPI route and a registered scope', async () => {
  const dir = new URL('../../backend/crates/tp-api/src/v1/', import.meta.url)
  const sources = (await readdir(dir, { recursive: true })).filter((file) => file.endsWith('.rs'))
  const files = await Promise.all(sources.map((file) => readFile(new URL(file, dir), 'utf8')))
  const paths = /#\[utoipa::path\(\s*(get|patch|post|put|delete),\s*path\s*=\s*"([^"]+)"/g
  const routes = new Set(
    [...files.join('\n').matchAll(paths)].map(([, method, path]) => method.toUpperCase() + ' ' + path),
  )
  const scopes = await readFile(
    new URL('../../backend/crates/tp-domain/src/auth/scope.rs', import.meta.url),
    'utf8',
  )
  const registry = new Set([...scopes.matchAll(/scope!\(\s*"([^"]+)"/g)].map((match) => match[1]))
  assert.equal(catalog.size, tools.length)
  for (const op of tools) {
    assert.ok(routes.has(op.method + ' ' + op.path), op.name)
    assert.ok(registry.has(op.scope), op.name)
    assert.throws(() => requestFor(op, { top_k: 1 }), /Use only these fields/, op.name)
    assert.equal(op.inputSchema.additionalProperties, false)
  }
  for (const route of [
    'GET /auth/options',
    'POST /auth/setup',
    'POST /api_keys',
    'POST /auth/logout',
    'GET /api_keys/scopes',
  ])
    assert.ok(routes.has(route), route)
})

test('the instructions command prints the guide and each example produces its documented page', async (t) => {
  const { run, seen } = await fixture(t, ({ path }) => {
    if (path === '/api/v1/campaigns?limit=5') return { body: { object: 'list', data: [], has_more: false } }
    if (path === '/api/v1/mailboxes?limit=5') return { body: { object: 'list', data: [] } }
    return { status: 404, body: {} }
  })
  const guide = await readFile(new URL('../agents.md', import.meta.url), 'utf8')
  assert.equal((await run(['instructions'])).stdout, guide)
  const blocks = [
    ...guide.matchAll(/```sh\nnode cli\/outhey\.mjs ([^\n]+)\n```[\s\S]*?```json\n([\s\S]*?)\n```/g),
  ]
  assert.equal(blocks.length, 2)
  for (const [, command, output] of blocks) {
    const { code, stdout, stderr } = await run(command.split(' '))
    assert.equal(code, 0, stderr)
    assert.deepEqual(JSON.parse(stdout), JSON.parse(output))
  }
  assert.equal(seen.length, 2)
  assert.ok(seen.every((req) => req.headers.authorization === 'Bearer ' + token))
})

test('check reports missing setup, rejects insecure origins and hides keys in API errors', async (t) => {
  const { run, url, seen } = await fixture(t, () => ({
    status: 403,
    body: {
      detail: 'No access ' + token,
      code: 'forbidden',
      request_id: id,
      errors: [{ message: token }],
    },
  }))
  const empty = await run(['check'], { env: { OUTHEY_API_KEY: undefined } })
  assert.equal(empty.code, 1)
  const report = JSON.parse(empty.stdout)
  assert.equal(report.server, url)
  assert.match(report.next, /init --key -/)
  assert.ok(report.required_scopes['campaigns:launch'].includes('social_publish'))
  const unsafe = await run(['check'], {
    env: { OUTHEY_URL: 'http://example.invalid' },
  })
  assert.match(unsafe.stderr, /HTTPS origin/)
  const mismatch = await run(['check', '--url', 'https://example.invalid'])
  assert.match(mismatch.stderr, /owns OUTHEY_API_KEY/)
  assert.equal(seen.length, 0)
  const denied = await run(['campaigns', 'list'])
  assert.equal(denied.code, 1)
  assert.equal(denied.stdout, '')
  assert.ok(!denied.stderr.includes(token))
  assert.match(denied.stderr, /campaigns:read/)
  assert.equal(JSON.parse(denied.stderr).request_id, id)
})

test('init keeps credentials private, installs the skill and binds the saved key to its origin', async (t) => {
  const { run, home, seen } = await fixture(t, () => ({
    body: { object: 'list', data: [] },
  }))
  const env = { OUTHEY_API_KEY: undefined }
  const result = await run(['init', '--key', '-', '--workspace', id], {
    input: token + '\n',
    env,
  })
  assert.equal(result.code, 0, result.stderr)
  assert.ok(!result.stdout.includes(token))
  const { credentials, skill } = JSON.parse(result.stdout)
  assert.equal(credentials, join(home, '.config', 'outhey', 'credentials.json'))
  assert.equal(skill, join(home, '.agents', 'skills', 'outhey', 'SKILL.md'))
  if (process.platform !== 'win32') assert.equal((await stat(credentials)).mode & 0o777, 0o600)
  assert.equal(
    await readFile(skill, 'utf8'),
    await readFile(new URL('../SKILL.md', import.meta.url), 'utf8'),
  )
  assert.equal((await run(['check'], { env })).code, 0)
  assert.equal(seen.at(-1).headers.authorization, 'Bearer ' + token)
  assert.equal(seen.at(-1).headers['x-workspace-id'], id)
  const refused = await run(['check', '--url', 'https://example.invalid'], {
    env,
  })
  assert.match(refused.stderr, /another server/)
  assert.equal(seen.length, 2)
})

test('signup creates the first self-hosted administrator and signs out after issuing a key', async (t) => {
  const { run, seen } = await fixture(t, ({ path, body }) => {
    switch (path) {
      case '/api/v1/auth/options':
        return { body: { setup: 'token', minimum_password_length: 16 } }
      case '/api/v1/auth/setup':
        if (body.token !== 'fixture-setup') return { status: 422, body: { detail: 'Wrong setup token' } }
        return {
          status: 201,
          headers: {
            'set-cookie': ['tp_session=fixture-session; Path=/; HttpOnly', 'tp_csrf=fixture-csrf; Path=/'],
          },
          body: { active_workspace_id: id },
        }
      case '/api/v1/api_keys':
        return { status: 201, body: { secret: token } }
      case '/api/v1/auth/logout':
        return { status: 204 }
      case '/api/v1/api_keys/scopes':
        return { body: { data: [] } }
      default:
        return { status: 404, body: {} }
    }
  })
  const env = { OUTHEY_API_KEY: undefined }
  const args = ['signup', '--email', 'owner@example.invalid', '--token', '-']
  const hosted = await run(args, {
    input: 'fixture-setup',
    env: { ...env, OUTHEY_URL: undefined },
  })
  assert.match(hosted.stderr, /workspace invitation/)
  assert.equal(seen.length, 0)
  const failed = await run(args, { env, input: 'wrong' })
  assert.equal(failed.code, 1)
  const result = await run(args, { env, input: 'fixture-setup' })
  assert.equal(result.code, 0, result.stderr)
  const setup = seen.at(-3)
  const key = seen.at(-2)
  const logout = seen.at(-1)
  const { password_file, credentials, scopes } = JSON.parse(result.stdout)
  assert.equal(setup.headers.authorization, undefined)
  assert.equal(setup.body.password, (await readFile(password_file, 'utf8')).trim())
  assert.ok(
    ![token, 'fixture-setup', setup.body.password, 'fixture-session'].some(
      (secret) => result.stdout.includes(secret) || result.stderr.includes(secret),
    ),
  )
  for (const path of [password_file, credentials])
    if (process.platform !== 'win32') assert.equal((await stat(path)).mode & 0o777, 0o600)
  assert.deepEqual(scopes, ['mailboxes:read', 'warmup:read', 'campaigns:read'])
  assert.deepEqual(key.body, { name: 'Outhey CLI', scopes })
  assert.equal(logout.path, '/api/v1/auth/logout')
  for (const req of [key, logout]) {
    assert.equal(req.headers.authorization, undefined)
    assert.equal(req.headers['x-csrf-token'], 'fixture-csrf')
    assert.match(req.headers.cookie, /tp_session=fixture-session/)
  }
  assert.equal((await run(['check'], { env })).code, 0)
  assert.equal(seen.at(-1).headers['x-workspace-id'], id)
})

test('strict JSON and flag validation blocks errors before a request', async (t) => {
  const { run, seen } = await fixture(t, () => ({ body: { ok: true } }))
  for (const args of [
    ['campaigns', 'list', '--input', '{"limit":1,"top_k":7}'],
    ['campaigns', 'list', '--input', '{"limit":3}', '--limit', '1'],
    ['campaigns', 'list', '--limit', '201'],
    ['warmup', 'update', '--id', id],
    ['leads', 'get', '--id', '../auth/setup'],
    [
      'social',
      'publish',
      '--connection-id',
      id,
      '--account-ids',
      account + ',' + account,
      '--text',
      'test',
    ],
    ['inbox', 'list', '--cursor-id', id],
    ['inbox', 'reply', '--input', '-', '--key', '-'],
    ['reports', 'overview', '--from', '2024-02-31'],
  ]) {
    const result = await run(args)
    assert.equal(result.code, 1, args.join(' '))
    assert.ok(JSON.parse(result.stderr).message)
  }
  assert.equal(seen.length, 0)
  const result = await run(['warmup', 'update', '--id', id, '--no-weekdays-only', '--input', '-'], {
    input: '{"daily_limit":25}',
  })
  assert.equal(result.code, 0, result.stderr)
  assert.equal(seen[0].path, '/api/v1/mailboxes/' + id + '/warmup')
  assert.equal(seen[0].method, 'PATCH')
  assert.deepEqual(seen[0].body, { daily_limit: 25, weekdays_only: false })
})

test('the DKIM command sets or removes selectors without starting a check', async (t) => {
  const { run, seen } = await fixture(t, ({ body }) => ({
    body: { provider_dkim_selectors: body.selectors },
  }))
  for (const selectors of [['studio', 'other'], []]) {
    const result = await run(['domains', 'dkim', '--id', id, '--input', '-'], {
      input: JSON.stringify({ selectors }),
    })
    assert.equal(result.code, 0, result.stderr)
    assert.equal(seen.at(-1).path, '/api/v1/domains/' + id + '/dkim')
    assert.equal(seen.at(-1).method, 'PATCH')
    assert.deepEqual(seen.at(-1).body, { selectors })
  }
  assert.equal(seen.length, 2)
})

test('publish keeps retry keys out of the body and waits only for pending actions', async (t) => {
  const { run, seen } = await fixture(t, ({ method }) =>
    method === 'POST'
      ? {
          body: {
            actions: [
              { id, status: 'queued' },
              { id: account, status: 'needs_approval' },
            ],
            next_cursor: null,
          },
        }
      : { body: { id, status: 'succeeded' } },
  )
  const data = {
    connection_id: id,
    account_ids: [account],
    text: 'Test fixture',
  }
  const result = await run(
    ['social', 'publish', '--wait', '--idempotency-key', 'fixture-id', '--input', '-'],
    { input: JSON.stringify(data) },
  )
  assert.equal(result.code, 0, result.stderr)
  assert.equal(seen.length, 2)
  assert.deepEqual(seen[0].body, data)
  assert.equal(seen[0].headers['idempotency-key'], 'fixture-id')
  assert.equal(seen[1].path, '/api/v1/integrations/vicevox/posts/' + id)
  assert.deepEqual(
    JSON.parse(result.stdout).actions.map((post) => post.status),
    ['succeeded', 'needs_approval'],
  )
})
