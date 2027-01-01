// Moves the pill of a `.tabs` row from the old view to the new one. The pill is a pseudo-element of the current tab, so
// React keeps full control of the row.
const current = (tab: Element) =>
  tab.getAttribute('aria-pressed') === 'true' || !['false', null].includes(tab.getAttribute('aria-current'))

const last = new WeakMap<Element, Element>()

function slide(row: Element, to: HTMLElement) {
  const from = last.get(row)
  last.set(row, to)
  if (!from || from === to || !from.isConnected) return
  const a = from.getBoundingClientRect()
  const b = to.getBoundingClientRect()
  if (!a.width || !b.width || Math.abs(a.top - b.top) > 2) return
  to.animate(
    [
      { left: a.left - b.left + 'px', right: b.right - a.right + 'px' },
      { left: '0px', right: '0px' },
    ],
    { pseudoElement: '::before', duration: 220, easing: 'cubic-bezier(0.23, 1, 0.32, 1)' },
  )
}

export function glideTabs(root: ParentNode & Node = document) {
  const reduced = matchMedia('(prefers-reduced-motion: reduce)')
  const remember = () => {
    for (const row of root.querySelectorAll('.tabs')) {
      const tab = Array.from(row.children).find(current)
      if (tab && !last.has(row)) last.set(row, tab)
    }
  }
  remember()
  new MutationObserver((records) => {
    if (records.some(({ type }) => type === 'childList')) remember()
    for (const { type, target } of records) {
      if (type === 'childList') continue
      const row = (target as Element).parentElement
      if (!row?.classList.contains('tabs') || !current(target as Element)) continue
      if (reduced.matches) last.set(row, target as Element)
      else slide(row, target as HTMLElement)
    }
  }).observe(root, {
    subtree: true,
    childList: true,
    attributes: true,
    attributeFilter: ['aria-current', 'aria-pressed'],
  })
}
