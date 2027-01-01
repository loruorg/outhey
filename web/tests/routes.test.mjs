import { test } from 'node:test'
import assert from 'node:assert/strict'
import { assetFor, atApi, isPublic, prefersMarkdown } from '../worker/routes.ts'
test('private routes stay outside the public content and analytics paths', () => {
  for (const path of [
    '/auth/oidc/callback',
    '/u/xyz',
    '/api/v1/auth/session',
    '/c/123',
    '/webhooks/stripe',
    '/s/123',
    '/healthz',
    '/readyz',
  ]) {
    assert.ok(atApi(path))
    assert.ok(!isPublic(path))
  }
  for (const path of [
    '/login',
    '/app',
    '/app/social',
    '/setup',
    '/invite',
    '/metrics',
    '/authentic',
    '/apidocs',
    '//other.org',
  ]) {
    assert.ok(!atApi(path))
    assert.ok(!isPublic(path))
    assert.equal(assetFor(path, 'text/markdown').markdown, false)
  }
})
test('the browser and agents receive the format they request', () => {
  assert.ok(prefersMarkdown('text/markdown, text/html;q=0.3'))
  assert.ok(!prefersMarkdown('text/html,text/markdown;q=0.1'))
  assert.ok(!prefersMarkdown('text/markdown;q=0'))
  for (const [url, accept, expected] of [
    ['/', '*/*', '/index.html'],
    ['/', 'text/markdown', '/index.md'],
    ['/docs', 'text/html', '/docs.html'],
    ['/docs/self-host', 'text/markdown', '/docs/self-host.md'],
    ['/about.md', 'text/html', '/about.md'],
    ['/compare', '*/*', '/compare.html'],
    ['/pricing', 'text/markdown', '/pricing.md'],
    ['/compare/instantly', 'text/markdown', '/compare/instantly.md'],
    ['/app', 'text/html', '/app.html'],
    ['/app/settings/privacy', '*/*', '/app/settings/privacy.html'],
    ['/_astro/site.js', '*/*', '/_astro/site.js'],
  ])
    assert.equal(assetFor(url, accept).asset, expected)
})
