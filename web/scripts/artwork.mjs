import { writeFileSync } from 'node:fs'
import { Resvg } from '@resvg/resvg-js'
import { openSync } from 'fontkit'
import { paints, project } from '../src/lib/plane.ts'

const font = openSync('node_modules/@fontsource-variable/geist/files/geist-latin-wght-normal.woff2')
function title(value, x, y, size, color, weight = 680) {
  const face = font.getVariation({ wght: weight })
  const { glyphs, positions } = face.layout(value)
  let cursor = 0
  const paths = glyphs.map((g, index) => {
    const position = positions[index]
    const path =
      '<path transform="translate(' +
      (cursor + position.xOffset) +
      ' ' +
      position.yOffset +
      ')" d="' +
      g.path.toSVG() +
      '"/>'
    cursor += position.xAdvance - 26
    return path
  })
  return (
    '<g fill="' +
    color +
    '" transform="translate(' +
    x +
    ' ' +
    y +
    ') scale(' +
    size / font.unitsPerEm +
    ' ' +
    -size / font.unitsPerEm +
    ')">' +
    paths.join('') +
    '</g>'
  )
}
const definitions =
  '<defs>' +
  Object.entries(paints)
    .map(
      ([name, [a, b]]) =>
        '<linearGradient id="' +
        name +
        '" x1="0" y1="1" x2=".8" y2="0"><stop stop-color="' +
        a +
        '"/><stop offset="1" stop-color="' +
        b +
        '"/></linearGradient>',
    )
    .join('') +
  '</defs>'
const faces = project()
  .map(
    ({ id, path }) =>
      '<path fill="url(#' +
      id +
      ')" stroke="url(#' +
      id +
      ')" stroke-width=".6" stroke-linejoin="round" d="' +
      path +
      '"/>',
  )
  .join('')
const icon =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="-4 -4 118 118">' + definitions + faces + '</svg>'
writeFileSync('public/mark.svg', icon + '\n')
const card =
  '<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630">' +
  definitions +
  '<rect width="1200" height="630" fill="#f8f7ff"/>' +
  '<path d="M1200 516C932 604 732 399 811 355C900 306 877 509 771 460C697 426 773 290 898 249" fill="none" stroke="#b29bff" stroke-width="4" stroke-linecap="round" stroke-dasharray="8 14"/>' +
  '<g transform="translate(788 75) scale(3.15)">' +
  faces +
  '</g><g transform="translate(70 68) scale(.55)">' +
  faces +
  '</g>' +
  title('Outhey', 142, 115, 48, '#191821', 740) +
  title('Cold outreach.', 72, 316, 96, '#191821') +
  title('Warm inboxes.', 72, 420, 96, '#623ee7') +
  title('outhey.com', 74, 548, 32, '#625f74', 510) +
  '</svg>'
writeFileSync('public/share.png', new Resvg(card).render().asPng())

await import('./logo.mjs')
