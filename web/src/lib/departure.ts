import { paints, project } from './plane'

const svg = 'http://www.w3.org/2000/svg'
const size = 54
let pressed: { x: number; y: number } | undefined

/** Remembers where the person pressed. A sent message leaves from there. */
export function trackPress() {
  document.addEventListener(
    'click',
    (event) => {
      const button = event.target instanceof Element ? event.target.closest('button, a') : null
      if (!button) return
      const box = button.getBoundingClientRect()
      pressed = { x: box.left + box.width / 2, y: box.top + box.height / 2 }
    },
    { capture: true },
  )
}

/** Flies the paper plane from the pressed button out of the top right corner of the window. */
export function depart(from = pressed) {
  if (!from || matchMedia('(prefers-reduced-motion: reduce)').matches) return
  const plane = document.createElementNS(svg, 'svg')
  plane.setAttribute('viewBox', '-4 -4 118 118')
  plane.setAttribute('aria-hidden', 'true')
  Object.assign(plane.style, {
    position: 'absolute',
    left: -size / 2 + 'px',
    top: -size / 2 + 'px',
    width: size + 'px',
    height: size + 'px',
    overflow: 'visible',
  })
  const faces = new Map(
    project().map(({ id }) => {
      const face = document.createElementNS(svg, 'path')
      face.setAttribute('fill', paints[id]![0])
      plane.append(face)
      return [id, face] as const
    }),
  )
  // A popover is above an open dialog, and stays when that dialog closes.
  const sky = document.createElement('div')
  sky.popover = 'manual'
  Object.assign(sky.style, {
    position: 'fixed',
    inset: '0',
    width: '100vw',
    height: '100vh',
    maxWidth: 'none',
    maxHeight: 'none',
    margin: '0',
    padding: '0',
    border: '0',
    background: 'none',
    overflow: 'hidden',
    pointerEvents: 'none',
  })
  sky.append(plane)
  document.body.append(sky)
  sky.showPopover()
  const end = { x: innerWidth + size, y: -size * 2 }
  const bend = { x: from.x + (end.x - from.x) * 0.45, y: from.y + 46 }
  const length = 1050
  const start = performance.now()
  const frame = (now: number) => {
    const t = Math.min(1, Math.max(0, (now - start) / length))
    const u = t * t * (2.2 - 1.2 * t)
    const x = (1 - u) ** 2 * from.x + 2 * u * (1 - u) * bend.x + u * u * end.x
    const y = (1 - u) ** 2 * from.y + 2 * u * (1 - u) * bend.y + u * u * end.y
    const dx = (1 - u) * (bend.x - from.x) + u * (end.x - bend.x)
    const dy = (1 - u) * (bend.y - from.y) + u * (end.y - bend.y)
    // The nose of the drawing points 41 degrees up.
    const turn = (Math.atan2(dy, dx) * 180) / Math.PI + 41
    const grow = 0.45 + 0.55 * Math.min(1, t * 5)
    plane.style.transform = `translate(${x}px, ${y}px) rotate(${turn}deg) scale(${grow})`
    for (const [i, { id, path }] of project(t, 'launch').entries()) {
      const face = faces.get(id)!
      face.setAttribute('d', path)
      if (plane.children[i] !== face) plane.insertBefore(face, plane.children[i] ?? null)
    }
    if (t < 1) requestAnimationFrame(frame)
    else sky.remove()
  }
  requestAnimationFrame(frame)
}
