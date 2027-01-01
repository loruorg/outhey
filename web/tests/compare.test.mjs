import { test } from 'node:test'
import assert from 'node:assert/strict'
import { hubMarkdown, markdown, outhey, path, rivals, topics } from '../src/data/compare.ts'
import { isPublic } from '../worker/routes.ts'

test('each comparison is complete and public', () => {
  for (const rival of rivals) {
    assert.ok(isPublic(path(rival)))
    assert.deepEqual(Object.keys(rival.facts).sort(), Object.keys(topics).sort())
    for (const facts of [rival.facts, outhey])
      for (const { text, source } of Object.values(facts)) {
        assert.ok(text)
        if (source) assert.match(source, /^(?:https:\/\/|\/docs\/|\/pricing$)/)
      }
    assert.ok(hubMarkdown().includes(path(rival)))
  }
})
test('a comparison states no price and no figure of another product', () => {
  for (const rival of rivals) {
    const copy = markdown(rival).replace(/\([^)]*\)/g, '')
    assert.doesNotMatch(copy, /[$€£]|\d[\d,.]*\s?(?:[MK]\b|\+|%|million|emails|contacts)/)
    assert.doesNotMatch(copy, /—/)
  }
})
