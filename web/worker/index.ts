import { isAgent, Micaforge } from '@micaforge/sdk-server'
import { assetFor, atApi, isPublic } from './routes.ts'

interface Env {
  ASSETS: Fetcher
  MICAFORGE_INGEST_KEY?: string
}
const analytics = 'https://api.micaforge.com'
const tag =
  '<script defer src="' +
  analytics +
  '/mf.js" data-site="65" data-strip-query="true" data-spa="false" data-outbound="false" data-downloads="false"></script>'
function protect(response: Response) {
  const result = new Response(response.body, response)
  result.headers.set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
  result.headers.set('X-Content-Type-Options', 'nosniff')
  result.headers.set('Referrer-Policy', 'no-referrer')
  result.headers.set('X-Frame-Options', 'DENY')
  result.headers.set('Permissions-Policy', 'camera=(), microphone=(), geolocation=()')
  return result
}

export default {
  async fetch(request, env, context) {
    const start = Date.now()
    const url = new URL(request.url)
    const { pathname } = url
    if (atApi(pathname)) {
      url.host = 'api.outhey.com'
      url.protocol = 'https:'
      url.port = ''
      const upstream = new Request(url, request)
      upstream.headers.delete('x-forwarded-for')
      upstream.headers.delete('forwarded')
      upstream.headers.set('x-forwarded-host', 'outhey.com')
      upstream.headers.set('x-forwarded-proto', 'https')
      try {
        const response = protect(await fetch(upstream, { redirect: 'manual' }))
        if (pathname.startsWith('/api/')) response.headers.set('cache-control', 'private, no-store')
        return response
      } catch {
        return protect(
          Response.json(
            { title: 'Outhey could not reach the mail service. Try again shortly.' },
            { status: 503, headers: { 'retry-after': '30' } },
          ),
        )
      }
    }
    if (!['GET', 'HEAD'].includes(request.method))
      return new Response(null, { status: 405, headers: { allow: 'GET, HEAD' } })
    if (pathname.startsWith('//') || /%2f|%5c/i.test(pathname)) return new Response(null, { status: 400 })
    const canonical =
      pathname
        .replace(/\.html$/, '')
        .replace(/\/index$/, '/')
        .replace(/\/+$/, '') || '/'
    if (canonical !== pathname) {
      url.pathname = canonical
      return Response.redirect(url.href, 308)
    }
    const { asset, path, markdown } = assetFor(pathname, request.headers.get('accept') ?? '')
    const source = new URL(url.origin)
    source.pathname = asset
    let response = protect(await env.ASSETS.fetch(new Request(source, { method: request.method })))
    if (response.status === 404 || path === '/404') {
      const fallback = await env.ASSETS.fetch(new URL('/404.html', source))
      return protect(
        new Response(request.method === 'HEAD' ? null : fallback.body, {
          status: 404,
          headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' },
        }),
      )
    }
    const publicPage = isPublic(path)
    const html = asset.endsWith('.html')
    if (publicPage) {
      response.headers.append('Vary', 'Accept')
      response.headers.set(
        'Link',
        '<' +
          url.origin +
          path +
          '>; rel="canonical", <' +
          url.origin +
          (path === '/' ? '/index' : path) +
          '.md>; rel="alternate"; type="text/markdown"',
      )
    }
    if (markdown || path.endsWith('.txt'))
      response.headers.set('Content-Type', (markdown ? 'text/markdown' : 'text/plain') + '; charset=utf-8')
    if (asset.startsWith('/_astro/'))
      response.headers.set('Cache-Control', 'public,max-age=31536000,immutable')
    if (asset === '/geist.woff2') {
      response.headers.set('Access-Control-Allow-Origin', 'https://blog.outhey.com')
      response.headers.set('Cache-Control', 'public,max-age=86400')
    }
    const measured =
      publicPage && request.headers.get('sec-gpc') !== '1' && request.headers.get('dnt') !== '1'
    if (html) {
      const nonce = crypto.randomUUID().replaceAll('-', '')
      const script = "script-src 'self' 'nonce-" + nonce + "'" + (publicPage ? ' ' + analytics : '')
      response.headers.set(
        'Content-Security-Policy',
        [
          "default-src 'self'",
          script,
          "connect-src 'self' " + analytics,
          "style-src 'self' 'unsafe-inline'",
          "img-src 'self' data: blob: https:",
          "font-src 'self' data:",
          "media-src 'self' blob: https:",
          "frame-ancestors 'none'",
          "form-action 'self'",
          "object-src 'none'",
          "base-uri 'none'",
        ].join('; '),
      )
      response.headers.set('Cache-Control', 'private, no-store')
      response.headers.delete('etag')
      if (request.method === 'GET') {
        const rewriter = new HTMLRewriter().on('script', {
          element(el) {
            el.setAttribute('nonce', nonce)
          },
        })
        if (measured)
          rewriter.on('head', {
            element(el) {
              el.append(tag, { html: true })
            },
          })
        response = rewriter.transform(response)
      }
    }
    const userAgent = request.headers.get('user-agent') ?? ''
    if (measured && isAgent(userAgent) && env.MICAFORGE_INGEST_KEY) {
      const client = new Micaforge({
        siteId: 65,
        host: analytics,
        ingestKey: env.MICAFORGE_INGEST_KEY,
        fetch: (...args) => fetch(...args),
      })
      client.agentHit({
        userAgent,
        url: url.origin + pathname,
        method: request.method,
        status: response.status,
        contentType: response.headers.get('content-type') ?? undefined,
        ip: request.headers.get('cf-connecting-ip') ?? undefined,
        durationMs: Date.now() - start,
      })
      context.waitUntil(client.flush())
    }
    return response
  },
} satisfies ExportedHandler<Env>
