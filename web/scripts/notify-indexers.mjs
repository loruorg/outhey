import { readFileSync, readdirSync } from 'node:fs'
const read = (path) => JSON.parse(readFileSync(path, 'utf8'))
const before = read(process.argv[2])
const after = read('dist/page-dates.json')
const urls = [...new Set([...Object.keys(after), ...Object.keys(before)])]
const changed = urls.filter((url) => after[url]?.hash !== before[url]?.hash)
const added = urls.filter((url) => !(url in before))
if (!changed.length) process.exit(0)
if (!urls.every((url) => new URL(url).origin === 'https://outhey.com'))
  throw new Error('Check origin in page record.')
const keyFile = readdirSync('public').find((f) => /^[a-f0-9]{32}\.txt$/.test(f))
const key = readFileSync('public/' + keyFile, 'utf8').trim()
const response = await fetch('https://api.indexnow.org/indexnow', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json; charset=utf-8' },
  body: JSON.stringify({
    host: 'outhey.com',
    key,
    keyLocation: 'https://outhey.com/' + keyFile,
    urlList: changed,
  }),
  signal: AbortSignal.timeout(30000),
})
if (!response.ok)
  throw new Error('IndexNow returned HTTP ' + response.status + '. Check the public key file.')
console.log('IndexNow accepted ' + changed.length + ' URLs.')
if (added.length) {
  const apiKey = process.env.RAPID_INDEXER_API_KEY
  if (!apiKey) throw new Error('Use acct rapid-indexer for new URLs.')
  const batch = await fetch('https://rapid-indexer.com/api/v1/index.php?action=create_task', {
    method: 'POST',
    headers: { 'X-API-Key': apiKey, 'Content-Type': 'application/json', 'User-Agent': 'curl/8.7.1' },
    body: JSON.stringify({
      urls: added,
      type: 'indexer',
      engine: 'google',
      title: 'outhey.com',
      vip: true,
      enable_google_indexing: true,
      enable_brave_indexing: true,
    }),
    signal: AbortSignal.timeout(30000),
  })
  const data = await batch.json()
  const id = data.task_id ?? data.data?.task_id
  if (!batch.ok || !id)
    throw new Error('Rapid Indexer did not confirm the task. Check the task list before you retry.')
  console.log('Rapid Indexer task ' + id + ' includes ' + added.length + ' URLs.')
}
