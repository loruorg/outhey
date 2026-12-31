#!/bin/sh
# Build outhey on the host before running this check.
set +x
set -eu
# Node can print the complete child environment when diagnostics are active.
unset NODE_OPTIONS NODE_DEBUG NODE_DEBUG_NATIVE
cd "$(dirname "$0")/.." || exit 1
binary=${CARGO_TARGET_DIR:-backend/target}/debug/outhey
if [ ! -x "$binary" ]; then
  echo 'Build the host binary first. Run cargo build --locked --bin outhey in backend.' >&2
  exit 1
fi
if ! node -e 'process.exit(Number(process.versions.node.split(".")[0]) < 22 ? 1 : 0)' 2>/dev/null; then
  echo 'Install Node.js 22 or later to run the smoke check.' >&2
  exit 1
fi
. ./scripts/isolated-database.sh
node --input-type=module - "$binary" <<'NODE'
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { writeFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { dirname, resolve } from 'node:path'
import { setTimeout as pause } from 'node:timers/promises'

const binary = resolve(process.argv[2])
const scratch = dirname(process.env.TP_DATA_DIR)
const canceled = new AbortController()
for (const event of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(event, () => canceled.abort())
}

let step = 'port selection'
let httpStatus
let api
function check(ok) {
  if (!ok) throw new Error()
}

async function run() {
  const port = createServer().listen(0, '127.0.0.1')
  await once(port, 'listening')
  const bind = '127.0.0.1:' + port.address().port
  const origin = 'http://' + bind
  port.close()
  await once(port, 'close')

  // Never inherit mail, social, payment or authentication settings from the host.
  const env = { TP_MODE: 'serve', TP_BIND_ADDR: bind, TP_PUBLIC_URL: origin }
  for (const key of ['DATABASE_URL', 'DATABASE_MIGRATION_URL', 'TP_DATA_DIR',
                     'TP_ENCRYPTION_KEY', 'TP_INTERNAL_TOKEN', 'TP_OFFLINE_MODE']) {
    env[key] = process.env[key]
  }
  const options = { env, cwd: scratch, stdio: 'ignore' }
  step = 'migration'
  check(spawnSync(binary, ['migrate'], { ...options, timeout: 120000 }).status === 0)
  step = 'API startup'
  api = spawn(binary, ['serve'], options)
  await once(api, 'spawn')
  writeFileSync(resolve(scratch, 'api.pid'), String(api.pid))
  const request = (path, init = {}) => fetch(origin + path, {
    redirect: 'error',
    signal: AbortSignal.any([canceled.signal, AbortSignal.timeout(15000)]),
    ...init,
  })
  const deadline = Date.now() + 60000
  while (true) {
    check(api.exitCode === null && api.signalCode === null && Date.now() < deadline)
    const ready = await request('/readyz').catch(() => null)
    await ready?.body?.cancel()
    if (ready?.ok) break
    await pause(200, undefined, {signal: canceled.signal})
  }

  const headers = { origin, accept: 'application/json' }
  async function call(path, body, expected = 200) {
    // Keep the original cookies so the last request tests server-side revocation.
    step = path.split('?')[0].split('/').slice(0, 2).join('/')
    httpStatus = undefined
    const res = await request('/api/v1/' + path, {
      method: body ? 'POST' : 'GET',
      headers: body ? {...headers, 'idempotency-key': randomUUID(), 'content-type': 'application/json'} : headers,
      body: body ? JSON.stringify(body) : undefined,
    })
    if (res.status !== expected) {
      httpStatus = res.status
      throw new Error()
    }
    if (path === 'auth/setup' && res.status === 201) {
      const cookies = res.headers.getSetCookie().map(row => row.split(';', 1)[0])
      headers.cookie = cookies.join('; ')
      headers['x-csrf-token'] = cookies.find(row => row.startsWith('tp_csrf='))?.slice(8)
      check(headers['x-csrf-token'] && cookies.some(row => row.startsWith('tp_session=')))
    }
    if (res.ok && res.status !== 204) return res.json()
    await res.body?.cancel()
  }

  check((await call('auth/options')).setup === 'local')
  const account = { email: 'owner@example.org', password: 'Z7!' + randomBytes(32).toString('hex') }
  const setup = await call('auth/setup', { ...account, name: 'Local owner', workspace_name: 'Local' }, 201)
  check(setup.status === 'authenticated')
  try {
    check((await call('auth/options')).setup === 'complete')
    step = 'sample data'
    const seeded = spawnSync(process.execPath, ['scripts/seed-demo.mjs', origin], {
      input: JSON.stringify(account), env: {}, encoding: 'utf8', timeout: 120000,
    })
    if (seeded.status !== 0) {
      // Report only a known resource and a numeric status. Child output can contain credentials.
      const error = seeded.stderr?.match(/^The (auth|workspaces|lead_lists|leads|campaigns|crm|system)\S* request returned HTTP (\d{3})\./)
      if (error) {
        step += ' (' + error[1] + ')'
        httpStatus = Number(error[2])
      }
      throw new Error()
    }
    const session = await call('auth/session')
    const studio = session.workspaces.find(w => w.name === 'Northline Studio')
    check(studio?.role === 'owner')
    headers['x-workspace-id'] = setup.workspaces[0].id
    check((await call('search?q=Avery')).length === 0)
    await call('auth/workspace/' + studio.id, {}, 204)
    check((await call('auth/session')).active_workspace_id === studio.id)
    headers['x-workspace-id'] = studio.id
    const overview = await call('analytics/overview')
    check(overview.object === 'analytics_overview' && overview.data.measures.attempted === 0)
    check((await call('integrations/vicevox')).connection === null)
    check((await call('mailboxes')).data.length === 0)
    check((await call('threads')).data.length === 0)
    check((await call('inbox/counts')).total === 0)
    const leads = (await call('leads?limit=100')).data
    check(leads.length === 16)
    const avery = leads.find(lead => lead.first_name === 'Avery')
    check(avery && (await call('search?q=Avery')).some(hit => hit.kind === 'Lead' && hit.id === avery.id))
    check((await call('crm/deals?limit=100')).data.length === 10)
    const drafts = (await call('campaigns')).data
    check(drafts.length === 1 && drafts[0].status === 'draft' && drafts[0].start_mode === 'manual')

    const form = await call('forms', { published: true, content: {
      title: 'Product inquiries', description: '', fields: ['first_name'], required: ['first_name'],
      consent: 'I agree to a reply.', button: 'Submit', confirmation: 'Thank you.',
    } }, 201)
    const publicPath = '/api/v1/public/forms/' + form.public_id
    // Send no session. A forged workspace header must not redirect the lead.
    const anonymous = async (body, expected) => {
      step = 'anonymous forms'
      const res = await request(publicPath, {
        method: body ? 'POST' : 'GET',
        headers: {'content-type': 'application/json', 'x-workspace-id': setup.workspaces[0].id},
        body: body ? JSON.stringify(body) : undefined,
      })
      httpStatus = res.status
      check(res.status === expected)
      if (res.status === 200) return res.json()
      await res.body?.cancel()
    }
    const page = await anonymous(undefined, 200)
    check(page.content.title === form.content.title && !page.workspace_id && !page.id && !page.lead_count)
    const visitor = { revision: page.revision, email: 'visitor@example.org', first_name: 'Guest', consent: true }
    await anonymous({ ...visitor, consent: false }, 422)
    await anonymous({ ...visitor, workspace_id: setup.workspaces[0].id }, 422)
    await anonymous({ ...visitor, website: 'bot' }, 204)
    check((await call('forms')).forms[0].lead_count === 0)
    await anonymous(visitor, 204)
    await anonymous({ ...visitor, first_name: 'Changed' }, 204)
    check((await call('forms')).forms[0].lead_count === 1)
    const captured = (await call('leads?q=visitor')).data
    check(captured.length === 1 && captured[0].first_name === 'Guest' && captured[0].workspace_id === studio.id)
    check(captured[0].list_ids.length === 0)
    headers['x-workspace-id'] = setup.workspaces[0].id
    check((await call('forms')).forms.length === 0 && (await call('leads?q=visitor')).data.length === 0)
    headers['x-workspace-id'] = studio.id
    step = 'pause form'
    const paused = await request('/api/v1/forms/' + form.id, {
      method: 'PUT', headers: { ...headers, 'content-type': 'application/json' },
      body: JSON.stringify({ revision: form.revision, content: form.content, published: false }),
    })
    httpStatus = paused.status
    check(paused.ok && !(await paused.json()).published)
    await anonymous(undefined, 404)
    await anonymous(visitor, 404)
  } finally {
    const previousStep = step
    const previousStatus = httpStatus
    await call('auth/logout', {}, 204)
    await call('auth/session', undefined, 401)
    step = previousStep
    httpStatus = previousStatus
  }
}

try {
  await run()
  console.log('Setup, sample data, workspace search, overview, ViceVox status, mailboxes, inbox and logout passed.')
} catch {
  const status = httpStatus ? ' (HTTP ' + httpStatus + ')' : ''
  console.error('Smoke check failed during ' + step + status + '. Check the host build and run it again.')
  process.exitCode = 1
} finally {
  if (api?.pid && api.exitCode === null && api.signalCode === null) {
    const exit = once(api, 'exit')
    api.kill('SIGTERM')
    const force = setTimeout(() => api.kill('SIGKILL'), 10000)
    await exit
    clearTimeout(force)
  }
}
NODE
