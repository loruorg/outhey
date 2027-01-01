import { copyFileSync, readFileSync, writeFileSync, readdirSync } from 'node:fs'
import { parse } from 'ultrahtml'
import { querySelector, querySelectorAll } from 'ultrahtml/selector'
import { product } from '../src/data/product.ts'
import {
  hub,
  hubMarkdown,
  markdown,
  path as versusPath,
  rivals,
  title as versus,
} from '../src/data/compare.ts'
import { pricing, pricingMarkdown } from '../src/data/pricing.ts'

const origin = new URL(process.env.PUBLIC_SITE_URL ?? 'https://outhey.com').origin
// The hosted blog needs a stable URL across asset hash changes.
copyFileSync(
  'node_modules/@fontsource-variable/geist/files/geist-latin-wght-normal.woff2',
  'dist/geist.woff2',
)
const read = (path) => readFileSync(path, 'utf8')
const save = (path, content) => writeFileSync('dist/' + path, content.trim() + '\n')
const withoutIndex = (path) => path.replace(/(^|\/)index$/, '').replace(/\/$/, '')
const pages = new Map()
for (const file of readdirSync('src/pages', { recursive: true }).sort()) {
  if (!file.endsWith('.md')) continue
  const [, meta, body] = read('src/pages/' + file).split(/^---\s*$/m, 3)
  pages.set('/' + withoutIndex(file.slice(0, -3)), { title: meta.match(/^title: (.+)/m)[1], body })
}
const home = parse(read('dist/index.html'))
const content = (node) =>
  (node?.children ?? [])
    .map((child) => (child.name === 'br' ? ' ' : (child.value ?? content(child))))
    .join('')
    .trim()
const fromHome = (selector) => content(querySelector(home, selector))
const questions = querySelectorAll(home, 'details')
  .filter((d) => querySelector(d, 'p'))
  .map((d) => '## ' + content(querySelector(d, 'summary')) + '\n\n' + content(querySelector(d, 'p')))
pages.set('/', {
  title: 'Outhey',
  body: [
    '# Outhey',
    fromHome('h1'),
    fromHome('main p'),
    '[Pricing](/pricing) · [Install](/docs/self-host) · [Guides](/docs) · [Compare](/compare) · [Source](' + product.source + ')',
    ...querySelectorAll(home, 'article').map(
      (reason) =>
        '## ' +
        content(querySelector(reason, 'h3')) +
        '\n\n' +
        content(reason.children.findLast((c) => c.name === 'p')),
    ),
    ...questions,
  ].join('\n\n'),
})
pages.set('/pricing', { title: pricing.title, body: pricingMarkdown() })
pages.set('/compare', { title: hub.title, body: hubMarkdown() })
for (const rival of rivals) pages.set(versusPath(rival), { title: versus(rival), body: markdown(rival) })
const md = (path) => (path === '/' ? '/index' : path) + '.md'
const index = []
const all = []
for (const [path, { title, body }] of pages) {
  const html = read('dist/' + (path === '/' ? 'index' : path.slice(1)) + '.html')
  if (!html.includes('<h1')) throw new Error('Missing page heading at ' + path)
  const copy = body
    .replace(/\]\((\/[^) ]*)\)/g, (_, href) => {
      const url = new URL(href, origin)
      if (pages.has(url.pathname)) {
        url.pathname = md(url.pathname)
        url.hash = ''
      }
      return '](' + url.href + ')'
    })
    .trim()
  if (!copy.startsWith('# ') || Buffer.byteLength(copy) > 50000)
    throw new Error('Check the Markdown copy of ' + path)
  save(md(path).slice(1), copy)
  index.push('- [' + title + '](' + origin + md(path) + ')')
  all.push(copy)
}
const head = '# Outhey\n\n> ' + product.description + '\n\n'
save(
  'llms.txt',
  head +
    index.join('\n') +
    '\n- [Full text](' +
    origin +
    '/llms-full.txt)\n- [OpenAPI](' +
    origin +
    '/api/v1/openapi.json)\n- [Source code](' +
    product.source +
    ')',
)
save('llms-full.txt', all.join('\n\n---\n\n'))
save(
  'sitemap.xml',
  '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
    Array.from(pages.keys(), (path) => '  <url><loc>' + origin + path + '</loc></url>').join('\n') +
    '\n</urlset>',
)
save(
  'robots.txt',
  'User-agent: *\nAllow: /\nDisallow: /app/\nDisallow: /setup\nDisallow: /invite\nDisallow: /reset\nDisallow: /verify\nSitemap: ' +
    origin +
    '/sitemap.xml',
)
console.log('Wrote ' + pages.size + ' public pages in Markdown and the sitemap.')
