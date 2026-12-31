import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { project } from '../src/lib/plane.ts'

test('each flight starts and ends on the same four folded faces', () => {
  const shape = (t) => t.map((face) => [face.id, face.path])
  const initial = shape(project())
  for (const motion of ['bank', 'launch', 'turn', 'brake', 'glide']) {
    assert.deepEqual(shape(project(0, motion)), initial)
    assert.deepEqual(shape(project(1, motion)), initial)
    assert.notDeepEqual(shape(project(0.33, motion)), initial)
    for (let i = 0; i <= 100; i++) {
      const faces = project(i / 100, motion)
      assert.equal(new Set(faces.map((f) => f.id)).size, 4)
      assert.equal(new Set(faces.map((f) => f.path.split('L')[0])).size, 1)
      assert.ok(faces.every((f) => Number.isFinite(f.depth) && !f.path.includes('NaN')))
    }
  }
})
test('the static icon matches the 3D model', () => {
  const mark = readFileSync(new URL('../public/mark.svg', import.meta.url), 'utf8')
  for (const { path } of project()) assert.ok(mark.includes(path))
})
