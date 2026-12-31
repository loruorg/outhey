import { ELEMENT_NODE, TEXT_NODE, parse, type ElementNode } from 'ultrahtml'

// Parse as data. A browser document can request external resources while parsing,
// even if the user never opens the preview.
const allowed = new Set(
  'p div span b strong small u s i em h1 h2 h3 h4 h5 h6 pre code blockquote ul ol li hr br sub sup center table thead tbody tfoot tr td th caption'.split(
    ' ',
  ),
)
const omitted = new Set(
  'head title script style noscript template iframe object embed svg math video audio form canvas'.split(
    ' ',
  ),
)
const css = new Set(
  'color background-color text-align font-size font-weight font-style font-family line-height text-decoration width max-width border border-color border-width border-style border-collapse border-radius padding margin letter-spacing'.split(
    ' ',
  ),
)

function styleAttribute(value: string | undefined) {
  if (typeof value !== 'string') return ''
  const safe: string[] = []
  for (const part of value.split(';')) {
    const index = part.indexOf(':')
    if (index < 0) continue
    const key = part.slice(0, index).trim().toLowerCase()
    const setting = part.slice(index + 1).trim()
    if (css.has(key) && /^(?:[-a-z0-9.#%, ]+|(?:rgba?|hsla?)\([0-9.,% ]+\))$/i.test(setting))
      safe.push(key + ':' + setting)
  }
  return safe.length ? ' style="' + safe.join(';') + '"' : ''
}

function body(nodes: ElementNode['children'], depth: number): string {
  if (depth > 50) return ''
  return nodes
    .map((node) => {
      if (node.type === TEXT_NODE) return node.value.replaceAll('<', '&lt;').replaceAll('>', '&gt;')
      if (node.type !== ELEMENT_NODE) return ''
      const tag = node.name.toLowerCase()
      if (omitted.has(tag)) return ''
      if (tag === 'img') return '<span class="image">[Image hidden]</span>'
      const inner = body(node.children, depth + 1)
      if (tag === 'a') return '<span class="link">' + inner + '</span>'
      if (!allowed.has(tag)) return inner
      const open = '<' + tag + styleAttribute(node.attributes.style) + '>'
      return tag === 'br' || tag === 'hr' ? open : open + inner + '</' + tag + '>'
    })
    .join('')
}

export function safeHtmlPreview(source: string): string {
  const tree = parse(source)
  return `<!doctype html><html><head>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<style>
  :root { color-scheme: light dark; }
  body { font: 14px/1.55 system-ui, sans-serif; overflow-wrap: anywhere; margin: 16px; }
  table { max-width: 100%; }
  pre { white-space: pre-wrap; }
  .image { font-size: 12px; font-style: italic; }
  .link { text-decoration: underline; }
</style></head><body>${body(tree.children, 0)}</body></html>`
}

export function textToHtml(text: string): string {
  const escaped = text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
  return escaped
    .replaceAll('\r\n', '\n')
    .split(/\n{2,}/)
    .map((paragraph) => '<p>' + paragraph.replaceAll('\n', '<br>') + '</p>')
    .join('\n')
}
