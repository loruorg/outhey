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
test('the downloadable model has four material groups and a valid binary chunk', () => {
  const bytes = readFileSync(new URL('../public/outhey.glb', import.meta.url))
  assert.equal(bytes.readUInt32LE(0), 0x46546c67)
  assert.equal(bytes.readUInt32LE(4), 2)
  assert.equal(bytes.readUInt32LE(8), bytes.length)
  const end = 20 + bytes.readUInt32LE(12)
  const model = JSON.parse(bytes.toString('utf8', 20, end))
  assert.equal(model.meshes[0].primitives.length, 4)
  assert.equal(bytes.readUInt32LE(end), model.buffers[0].byteLength)
  assert.equal(bytes.readUInt32LE(end + 4), 0x004e4942)
  assert.equal(end + 8 + model.buffers[0].byteLength, bytes.length)
})
