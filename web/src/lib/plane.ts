type Vertex = readonly [number, number, number]
type Pose = { bank: number; pitch: number; sweep: number; fold: number; travel: number }
export type Motion = 'bank' | 'launch' | 'glide' | 'turn' | 'brake'

const rad = Math.PI / 180
function spin(a: number, b: number, angle: number) {
  const s = Math.sin(angle * rad)
  const c = Math.cos(angle * rad)
  return [a * c - b * s, a * s + b * c] as const
}
function pulse(t: number, start: number, peak: number, end: number) {
  if (t <= start || t >= end) return 0
  const u = t < peak ? (t - start) / (peak - start) : (end - t) / (end - peak)
  return u * u * (3 - 2 * u)
}

function pose(t: number, motion: Motion): Pose {
  const up = pulse(t, 0, 0.32, 0.78)
  const down = pulse(t, 0.36, 0.63, 1)
  const wave = Math.sin(2 * Math.PI * t) * Math.sin(Math.PI * t) ** 2
  switch (motion) {
    case 'turn':
      return { bank: 18 * wave, pitch: 3 * (up - down), sweep: 6 * (down - up), fold: 6 * up, travel: 0 }
    case 'launch':
      return {
        bank: 20 * wave,
        pitch: 8 * down - 7 * up,
        sweep: -6 * up,
        fold: 32 * up - 7 * down,
        travel: 11 * down - 6 * up,
      }
    case 'brake':
      return {
        bank: -21 * wave,
        pitch: 10 * up,
        sweep: 6 * wave,
        fold: -12 * up + 13 * down,
        travel: -8 * up + 3 * down,
      }
    case 'glide':
      return { bank: 18 * wave, pitch: 8 * wave, sweep: 4 * wave, fold: 7 * wave, travel: 5 * (up - down) }
    case 'bank':
      return {
        bank: 32 * wave,
        pitch: 4 * (up - down),
        sweep: -13 * up + 9 * down,
        fold: 10 * down,
        travel: 3 * down,
      }
  }
}

// Both wings hinge on the spine. The camera stays above the sheet as the nose banks.
export function mesh(t = 0, motion: Motion = 'turn') {
  const p = pose(t, motion)
  const view = ([x, y, z]: Vertex): Vertex => {
    const [side, height] = spin(y, z, p.bank)
    const [ahead, elevation] = spin(x + p.travel, height, p.pitch)
    const [width, depth] = spin(ahead, side, -4 + p.sweep)
    const [vertical, distance] = spin(depth, elevation, 38)
    const [sx, sy] = spin(width, vertical, -37)
    return [+(56 + sx).toFixed(2), +(52 + sy).toFixed(2), distance]
  }
  const nose = view([63, 0, 0])
  const tail = view([-39, 0, -22])
  const faces = [-1, 1].flatMap((sign) => {
    const [span, rise] = spin(39, 0, 9 + p.fold)
    const outer = view([-40, sign * (span + 6), rise])
    const inner = view([-22, sign * 6, 0])
    return [
      { id: sign < 0 ? 'left' : 'right', v: [nose, inner, outer] },
      { id: sign < 0 ? 'inside' : 'keel', v: [nose, tail, inner] },
    ]
  })
  return faces.sort((a, b) => a.v.reduce((s, v) => s + v[2], 0) - b.v.reduce((s, v) => s + v[2], 0))
}

export function project(t = 0, motion: Motion = 'turn') {
  return mesh(t, motion).map((face) => ({
    id: face.id,
    path: 'M' + face.v.map(([x, y]) => x + ' ' + y).join('L') + 'Z',
    depth: face.v.reduce((sum, v) => sum + v[2], 0),
  }))
}
export const paints: Record<string, readonly [string, string]> = {
  left: ['#7145f2', '#aa90ff'],
  right: ['#4823c3', '#8158fc'],
  inside: ['#341987', '#5d36d9'],
  keel: ['#967aff', '#d6c7ff'],
}
