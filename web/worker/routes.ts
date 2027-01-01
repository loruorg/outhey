export const atApi = (path: string) =>
  /^\/(?:api|auth|oauth|o|c|u|s|d|webhooks|problems)(?:\/|$)|^\/(?:healthz?|readyz|version)$/.test(path)
export const isPublic = (path: string) =>
  /^\/(?:(?:docs|compare)(?:\/[a-z0-9-]+)?|pricing|about|terms|privacy)?$/.test(path)
export function prefersMarkdown(accept: string) {
  let html = 0
  let markdown = 0
  for (const field of accept.toLowerCase().split(',')) {
    const [type, ...params] = field.trim().split(';')
    const q = Number(params.find((v) => v.trim().startsWith('q='))?.split('=')[1] ?? 1)
    if (type === 'text/markdown') markdown = q
    if (type === 'text/html') html = q
  }
  return markdown > 0 && markdown >= html
}
export function assetFor(pathname: string, accept: string) {
  const direct = pathname.endsWith('.md')
  const path = (direct ? pathname.slice(0, -3) : pathname).replace(/^\/index$/, '/')
  const markdown = direct || (isPublic(path) && prefersMarkdown(accept))
  const base = path === '/' ? '/index' : path
  const asset = markdown ? base + '.md' : /\.[^/]+$/.test(base) ? base : base + '.html'
  return { path, asset, markdown }
}
