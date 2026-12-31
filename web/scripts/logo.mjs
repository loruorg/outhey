import { writeFileSync } from 'node:fs'
import { mesh, paints, project } from '../src/lib/plane.ts'
import { Resvg } from '@resvg/resvg-js'

const faces = mesh()
const flat = []
const views = []
const accessors = []
const materials = []
const primitives = []
for (const face of faces) {
  const vertices = face.v.map(([x, y, z]) => [(x - 56) / 50, (52 - y) / 50, z / 50].map(Math.fround))
  const min = [0, 1, 2].map((i) => Math.min(...vertices.map((v) => v[i])))
  const max = [0, 1, 2].map((i) => Math.max(...vertices.map((v) => v[i])))
  const index = views.length
  views.push({ buffer: 0, byteLength: 36, byteOffset: flat.length * 4, target: 34962 })
  flat.push(...vertices.flat())
  accessors.push({ bufferView: index, componentType: 5126, count: 3, type: 'VEC3', min, max })
  const color = paints[face.id][0]
    .slice(1)
    .match(/../g)
    .map((n) => Number.parseInt(n, 16) / 255)
    .map((x) => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4))
  materials.push({
    name: face.id,
    doubleSided: true,
    pbrMetallicRoughness: { baseColorFactor: [...color, 1], metallicFactor: 0, roughnessFactor: 0.65 },
  })
  primitives.push({ attributes: { POSITION: index }, material: index })
}
const bin = Buffer.from(Float32Array.from(flat).buffer)
const model = {
  asset: { version: '2.0', generator: 'Outhey' },
  scene: 0,
  scenes: [{ nodes: [0] }],
  nodes: [{ mesh: 0, name: 'Outhey' }],
  meshes: [{ primitives }],
  materials,
  buffers: [{ byteLength: bin.length }],
  bufferViews: views,
  accessors,
}
const json = Buffer.from(JSON.stringify(model))
const padded = Buffer.alloc(Math.ceil(json.length / 4) * 4, 32)
json.copy(padded)
const u32 = (...values) => {
  const b = Buffer.alloc(values.length * 4)
  values.forEach((n, i) => b.writeUInt32LE(n, i * 4))
  return b
}
writeFileSync(
  'public/outhey.glb',
  Buffer.concat([
    u32(0x46546c67, 2, 28 + padded.length + bin.length, padded.length, 0x4e4f534a),
    padded,
    u32(bin.length, 0x004e4942),
    bin,
  ]),
)

const defs = Object.entries(paints)
  .map(
    ([id, [start, end]]) =>
      '<linearGradient id="' +
      id +
      '" x1="0" y1="1" x2=".8" y2="0"><stop stop-color="' +
      start +
      '"/><stop offset="1" stop-color="' +
      end +
      '"/></linearGradient>',
  )
  .join('')
const svg = (body) =>
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="-12 -15 136 136" width="1024" height="1024" role="img" aria-label="Outhey"><defs>' +
  defs +
  '</defs>' +
  body +
  '</svg>'
const path = (part, d, animation = '') =>
  '<path d="' +
  d +
  '" fill="url(#' +
  part +
  ')" stroke="url(#' +
  part +
  ')" stroke-width=".6" stroke-linejoin="round">' +
  animation +
  '</path>'
const still = project()
  .map((face) => path(face.id, face.path))
  .join('')
writeFileSync('public/outhey.png', new Resvg(svg(still)).render().asPng())
for (const motion of ['launch', 'bank', 'brake', 'glide', 'turn']) {
  const samples = Array.from({ length: 73 }, (_, i) => project(i / 72, motion))
  const moving = faces
    .map((_, layer) => {
      const frames = samples.map((frame) => frame[layer])
      const paths = frames.map((face) => face.path).join(';')
      const colors = frames.map((face) => 'url(#' + face.id + ')').join(';')
      const animate = (key, values) =>
        '<animate attributeName="' +
        key +
        '" values="' +
        values +
        '" dur="2.4s" calcMode="discrete" repeatCount="indefinite"/>'
      return path(
        frames[0].id,
        frames[0].path,
        animate('d', paths) + animate('fill', colors) + animate('stroke', colors),
      )
    })
    .join('')
  writeFileSync(
    'public/outhey-' + motion + '.svg',
    svg(
      '<style>.still{display:none}@media(prefers-reduced-motion:reduce){.still{display:block}.moving{display:none}}</style><g class="still">' +
        still +
        '</g><g class="moving">' +
        moving +
        '</g>',
    ) + '\n',
  )
}

// Keep the tip of the plane inside the circular launcher crop.
for (const [suffix, size, mask] of [
  ['192', 192, false],
  ['512', 512, false],
  ['mask', 512, true],
  ['touch', 180, true],
]) {
  const art =
    '<svg xmlns="http://www.w3.org/2000/svg" width="' +
    size +
    '" height="' +
    size +
    '" viewBox="0 0 160 160"><defs>' +
    defs +
    '</defs><rect width="160" height="160" rx="' +
    (mask ? 0 : 34) +
    '" fill="#f5f2ff"/><g transform="translate(24 26)">' +
    still +
    '</g></svg>'
  writeFileSync('public/app-' + suffix + '.png', new Resvg(art).render().asPng())
}
