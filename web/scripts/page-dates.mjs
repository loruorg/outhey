import { readFileSync, writeFileSync } from 'node:fs'
import { createHash } from 'node:crypto'
const previous = JSON.parse(readFileSync(process.argv[2], 'utf8'))
const current = {}
const date = new Date().toISOString().slice(0, 10)
const sitemap = readFileSync('dist/sitemap.xml', 'utf8').replace(
  /<loc>([^<]+)<\/loc>/g,
  (match, address) => {
    const url = new URL(address)
    if (url.origin !== 'https://outhey.com')
      throw new Error('Use the production site URL to publish the sitemap.')
    const path = url.pathname === '/' ? '/index' : url.pathname
    const hash = createHash('sha256')
      .update(readFileSync('dist' + path + '.md'))
      .digest('hex')
    const lastmod = previous[address]?.hash === hash ? previous[address].lastmod : date
    current[address] = { hash, lastmod }
    return match + '<lastmod>' + lastmod + '</lastmod>'
  },
)
if (!Object.keys(current).length) throw new Error('The sitemap has no public pages. Check the web build.')
writeFileSync('dist/page-dates.json', JSON.stringify(current) + '\n')
writeFileSync('dist/sitemap.xml', sitemap)
