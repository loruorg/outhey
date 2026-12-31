import test from 'node:test'
import assert from 'node:assert/strict'
import {
  coverage,
  directory,
  grantBody,
  mailboxStatus,
  pages,
  staffRoles,
} from '../src/components/agency/model.ts'

const workspace = (id, group_id = null, owner = 'owner') => ({
  id,
  name: id.toUpperCase(),
  role: owner === 'owner' ? 'owner' : 'viewer',
  owner_user_id: owner,
  group_id,
  scheduled_deletion_at: null,
})
const admin = workspace('agency')
const client = workspace('client', 'group')
const available = workspace('available')
const outsider = workspace('outside', 'group')
const session = {
  active_workspace_id: 'agency',
  user: { id: 'owner' },
  workspaces: [admin, client, available],
}
const group = {
  id: 'group',
  admin_workspace_id: 'agency',
  workspaces: [{ workspace_id: 'client' }, { workspace_id: 'outside' }],
}

test('only fetch client activity for workspaces present in both authorized lists and this group', () => {
  const model = directory(session, [admin, client, available, outsider], [group])
  assert.deepEqual(model.clients, [client])
  assert.deepEqual(model.linkable, [available])
  assert.deepEqual(directory(session, [admin, available], [group]).clients, [])
  assert.deepEqual(directory(session, [admin, { ...client, group_id: 'other' }], [group]).clients, [])
  assert.equal(
    directory(session, [admin, client], [{ ...group, admin_workspace_id: 'elsewhere' }]).group,
    undefined,
  )
  assert.throws(() => directory(session, [client], [group]), /Select a workspace/)
})

test('owners can link only their own ungrouped workspaces', () => {
  const rows = [
    admin,
    available,
    workspace('linked', 'other'),
    workspace('foreign', null, 'someone'),
    { ...workspace('closed'), scheduled_deletion_at: 'pending' },
  ]
  const model = directory({ ...session, workspaces: rows }, rows, [group])
  assert.deepEqual(model.linkable, [available])
  const readOnly = directory(
    { ...session, user: { id: 'other' }, workspaces: [{ ...admin, role: 'admin' }, client] },
    [admin, client],
    [group],
  )
  assert.equal(readOnly.owner, false)
  assert.equal(readOnly.group.id, group.id)
  assert.deepEqual(readOnly.linkable, [])
  assert.equal(
    directory({ ...session, workspaces: [{ ...admin, role: 'editor' }] }, [admin], [group]).group,
    undefined,
  )
})

test('group grants accept only real roles and covered workspaces', () => {
  assert.deepEqual(staffRoles, ['viewer', 'editor', 'admin'])
  assert.throws(() => grantBody('owner', true, [], [client]), /group role/)
  assert.throws(() => grantBody('admin', false, [], [client]), /Select at least one/)
  assert.throws(() => grantBody('admin', false, ['outside'], [client]), /Select at least one/)
  const grant = grantBody('editor', false, ['client', 'client'], [client])
  assert.deepEqual(grant, { role: 'editor', all_workspaces: false, workspace_ids: ['client'] })
  assert.equal(coverage(grant, [client]), 'CLIENT')
  assert.equal(coverage(grant, []), '1 other workspace')
  assert.deepEqual(grantBody('viewer', true, ['client'], [client]), {
    role: 'viewer',
    all_workspaces: true,
    workspace_ids: [],
  })
})

test('a stale session cannot restore access after a workspace role change', () => {
  const remapped = directory(session, [{ ...admin, role: 'viewer' }, client], [group])
  assert.equal(remapped.active.role, 'viewer')
  assert.equal(remapped.owner, false)
  assert.equal(remapped.group, undefined)
  assert.deepEqual(remapped.linkable, [])
  const switched = directory(session, [admin, { ...available, role: 'admin' }], [group])
  assert.deepEqual(switched.linkable, [])
})

test('the count of ready mailboxes excludes blocked or inactive senders', () => {
  assert.equal(mailboxStatus({ status: 'active', sending_blockers: [] }), true)
  assert.equal(mailboxStatus({ status: 'paused', sending_blockers: [] }), false)
  assert.equal(mailboxStatus({ status: 'active', sending_blockers: ['cooling'] }), false)
})

test('read all grant pages and stop if the server repeats a cursor', async () => {
  const all = await pages(async (cursor) => (cursor ? { data: [2] } : { data: [1], next_cursor: 'next' }))
  assert.deepEqual(all, [1, 2])
  await assert.rejects(
    pages(async () => ({ data: [1], next_cursor: 'repeat' })),
    /repeated a page/,
  )
})
