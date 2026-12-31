/**
 * A QR encoder, in this repository, on purpose.
 *
 * # Why this is not a dependency and never an image service
 *
 * The thing being encoded is a TOTP seed. Every hosted QR generator —
 * `api.qrserver.com`, Google's chart API, all of them — works by putting the
 * payload in a URL and fetching an image, which hands the second factor of
 * every account on this instance to a third party in the query string of a
 * request the operator never configured. PRODUCT.md's "bring your own
 * everything" forbids a phone-home for a *feature*; doing it with the seed
 * would be indefensible. The seed is generated server-side, sent once over the
 * session that asked for it, and drawn here in the browser. Nothing else sees
 * it.
 *
 * A library would have been fine, and `node_modules` has none: the build
 * resolves offline, so adding one is not a thing this change can do.
 *
 * # Scope
 *
 * Byte mode, error level M, versions 1–10. That is 213 characters, against the
 * ~150 an `otpauth://` URI runs to with a long address — comfortable, and short
 * of the point where the matrix gets too dense to scan off a screen. Anything
 * longer throws rather than silently truncating: a QR that encodes a *prefix*
 * of a secret is the worst possible outcome, because it scans.
 *
 * # How this is known to be right
 *
 * `scripts/check-qr.mjs` is the gate, and it does not merely re-run this code.
 * It cross-checks the block table against matrix geometry (the codeword count
 * implied by the table must equal the free modules the placement actually
 * leaves), checks the computed format and version bit strings against the
 * values published in ISO/IEC 18004, and round-trips a payload back out of the
 * finished matrix with an independently written reader.
 */

/**
 * An indexed read whose bounds the surrounding code has already established.
 *
 * `noUncheckedIndexedAccess` is on for this project, so every `a[i]` is
 * `T | undefined`. In an encoder the indices are derived from the version's own
 * geometry rather than from anything a caller passes, so those `undefined`s are
 * unreachable — but "unreachable" is a claim, and the honest way to state it is
 * a throw rather than a `!` that erases the question. If one ever fires it is a
 * bug in the tables or the placement, and a `RangeError` naming the index is
 * what you would want to see; a silent `undefined` propagating into the matrix
 * would produce a QR that scans and is wrong, which is the outcome this whole
 * module is arranged to avoid.
 *
 * The one deliberate out-of-range read in this file — the remainder bits past
 * the end of the codewords in `placeData` — does not use this, and keeps its
 * explicit `undefined` check.
 */
function nth<T>(list: ArrayLike<T>, index: number): T {
  const value = list[index]
  if (value === undefined) {
    throw new RangeError(`qr: index ${index} is outside a list of ${list.length}`)
  }
  return value
}

/** Error-correction level M — 15% recovery. Enough for a screen a phone photographs. */
const EC_LEVEL_BITS = 0b00

/**
 * Per version: total codewords, EC codewords per block, and the block split.
 *
 * From ISO/IEC 18004 table 9. Every row satisfies
 * `total === (g1 * (g1Data + ec)) + (g2 * (g2Data + ec))`, which
 * `check-qr.mjs` asserts against the geometry rather than trusting this table.
 */
interface VersionSpec {
  readonly total: number
  readonly ec: number
  readonly g1: number
  readonly g1Data: number
  readonly g2: number
  readonly g2Data: number
}

const VERSIONS: readonly VersionSpec[] = [
  { total: 26, ec: 10, g1: 1, g1Data: 16, g2: 0, g2Data: 0 }, // 1
  { total: 44, ec: 16, g1: 1, g1Data: 28, g2: 0, g2Data: 0 }, // 2
  { total: 70, ec: 26, g1: 1, g1Data: 44, g2: 0, g2Data: 0 }, // 3
  { total: 100, ec: 18, g1: 2, g1Data: 32, g2: 0, g2Data: 0 }, // 4
  { total: 134, ec: 24, g1: 2, g1Data: 43, g2: 0, g2Data: 0 }, // 5
  { total: 172, ec: 16, g1: 4, g1Data: 27, g2: 0, g2Data: 0 }, // 6
  { total: 196, ec: 18, g1: 4, g1Data: 31, g2: 0, g2Data: 0 }, // 7
  { total: 242, ec: 22, g1: 2, g1Data: 38, g2: 2, g2Data: 39 }, // 8
  { total: 292, ec: 22, g1: 3, g1Data: 36, g2: 2, g2Data: 37 }, // 9
  { total: 346, ec: 26, g1: 4, g1Data: 43, g2: 1, g2Data: 44 }, // 10
]

/** Alignment-pattern centre coordinates, indexed by version. Version 1 has none. */
const ALIGNMENT: readonly (readonly number[])[] = [
  [],
  [],
  [6, 18],
  [6, 22],
  [6, 26],
  [6, 30],
  [6, 34],
  [6, 22, 38],
  [6, 24, 42],
  [6, 26, 46],
  [6, 28, 50],
]

// ── GF(256) ─────────────────────────────────────────────────────────────────

const EXP = new Uint8Array(512)
const LOG = new Uint8Array(256)
{
  let x = 1
  for (let i = 0; i < 255; i += 1) {
    EXP[i] = x
    LOG[x] = i
    // Primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 = 0x11d.
    x <<= 1
    if (x & 0x100) x ^= 0x11d
  }
  for (let i = 255; i < 512; i += 1) EXP[i] = nth(EXP, i - 255)
}

const mul = (a: number, b: number): number =>
  a === 0 || b === 0 ? 0 : nth(EXP, nth(LOG, a) + nth(LOG, b))

/** The generator polynomial for `degree` error-correction codewords. */
function generator(degree: number): Uint8Array {
  let poly = new Uint8Array([1])
  for (let i = 0; i < degree; i += 1) {
    const next = new Uint8Array(poly.length + 1)
    for (let j = 0; j < poly.length; j += 1) {
      next[j] = nth(next, j) ^ nth(poly, j)
      next[j + 1] = nth(next, j + 1) ^ mul(nth(poly, j), nth(EXP, i))
    }
    poly = next
  }
  return poly
}

/** The Reed-Solomon remainder — the EC codewords for one block. */
function remainder(data: Uint8Array, degree: number): Uint8Array {
  const gen = generator(degree)
  const out = new Uint8Array(degree)
  for (const byte of data) {
    const factor = byte ^ nth(out, 0)
    out.copyWithin(0, 1)
    out[degree - 1] = 0
    if (factor !== 0) {
      for (let i = 0; i < degree; i += 1) out[i] = nth(out, i) ^ mul(nth(gen, i + 1), factor)
    }
  }
  return out
}

// ── Bit stream ──────────────────────────────────────────────────────────────

class Bits {
  private readonly bits: number[] = []

  push(value: number, length: number): void {
    for (let i = length - 1; i >= 0; i -= 1) this.bits.push((value >>> i) & 1)
  }

  get length(): number {
    return this.bits.length
  }

  /** Pad to a whole number of codewords and fill to capacity. */
  toCodewords(capacity: number): Uint8Array {
    const bits = [...this.bits]
    // Terminator: up to four zero bits, but never past capacity.
    for (let i = 0; i < 4 && bits.length < capacity * 8; i += 1) bits.push(0)
    while (bits.length % 8 !== 0) bits.push(0)

    const out = new Uint8Array(capacity)
    for (let i = 0; i < bits.length / 8; i += 1) {
      let byte = 0
      for (let j = 0; j < 8; j += 1) byte = (byte << 1) | nth(bits, i * 8 + j)
      out[i] = byte
    }
    // Alternating pad codewords, per the standard.
    for (let i = Math.ceil(bits.length / 8); i < capacity; i += 1) {
      out[i] = (i - Math.ceil(bits.length / 8)) % 2 === 0 ? 0xec : 0x11
    }
    return out
  }
}

// ── Format and version information ──────────────────────────────────────────

/** BCH(15,5) format information, masked with 0x5412 per the standard. */
export function formatBits(mask: number): number {
  const data = (EC_LEVEL_BITS << 3) | mask
  let value = data << 10
  for (let i = 4; i >= 0; i -= 1) {
    if ((value >>> (10 + i)) & 1) value ^= 0x537 << i
  }
  return ((data << 10) | value) ^ 0x5412
}

/** BCH(18,6) version information. Only present from version 7. */
export function versionBits(version: number): number {
  let value = version << 12
  for (let i = 5; i >= 0; i -= 1) {
    if ((value >>> (12 + i)) & 1) value ^= 0x1f25 << i
  }
  return (version << 12) | value
}

// ── Matrix ──────────────────────────────────────────────────────────────────

/** `null` marks a module no data may be written to. */
type Grid = (boolean | null)[][]

const sizeFor = (version: number): number => version * 4 + 17

/** Finder patterns, separators, timing, alignment, the dark module, and the reserved areas. */
function functionPatterns(version: number): Grid {
  const size = sizeFor(version)
  const grid: Grid = Array.from({ length: size }, () => Array<boolean | null>(size).fill(null))

  const set = (row: number, column: number, value: boolean) => {
    if (row >= 0 && row < size && column >= 0 && column < size) nth(grid, row)[column] = value
  }

  // Three finder patterns with their separators. Typed as tuples so the
  // destructuring below yields two numbers rather than two `number | undefined`.
  const finders: readonly (readonly [number, number])[] = [
    [0, 0],
    [0, size - 7],
    [size - 7, 0],
  ]
  for (const [top, left] of finders) {
    for (let r = -1; r <= 7; r += 1) {
      for (let c = -1; c <= 7; c += 1) {
        const onRing = r === 0 || r === 6 || c === 0 || c === 6
        const inCore = r >= 2 && r <= 4 && c >= 2 && c <= 4
        const outside = r === -1 || r === 7 || c === -1 || c === 7
        set(top + r, left + c, !outside && (onRing || inCore))
      }
    }
  }

  // Alignment patterns, except where they would collide with a finder.
  // Versions past the table would have thrown in `encodeQr` long before here;
  // the fallback keeps that a fact about the caller rather than a crash here.
  const centres = ALIGNMENT[version] ?? []
  for (const row of centres) {
    for (const column of centres) {
      const nearFinder =
        (row <= 8 && column <= 8) ||
        (row <= 8 && column >= size - 9) ||
        (row >= size - 9 && column <= 8)
      if (nearFinder) continue
      for (let r = -2; r <= 2; r += 1) {
        for (let c = -2; c <= 2; c += 1) {
          set(row + r, column + c, Math.max(Math.abs(r), Math.abs(c)) !== 1)
        }
      }
    }
  }

  // Timing patterns.
  for (let i = 8; i < size - 8; i += 1) {
    const on = i % 2 === 0
    set(6, i, on)
    set(i, 6, on)
  }

  // The dark module, and the format areas reserved as `false` for now.
  set(size - 8, 8, true)
  for (let i = 0; i < 9; i += 1) {
    if (nth(grid, 8)[i] === null) set(8, i, false)
    if (nth(grid, i)[8] === null) set(i, 8, false)
  }
  for (let i = 0; i < 8; i += 1) {
    if (nth(grid, 8)[size - 1 - i] === null) set(8, size - 1 - i, false)
    if (nth(grid, size - 1 - i)[8] === null) set(size - 1 - i, 8, false)
  }

  // Version information blocks, reserved from version 7.
  if (version >= 7) {
    for (let i = 0; i < 18; i += 1) {
      const a = Math.floor(i / 3)
      const b = (i % 3) + size - 11
      set(a, b, false)
      set(b, a, false)
    }
  }

  return grid
}

/** True where a module is part of a function pattern and must not carry data. */
function reservedMask(version: number): boolean[][] {
  const grid = functionPatterns(version)
  return grid.map((row) => row.map((cell) => cell !== null))
}

/** The zigzag data path: right-to-left in two-module columns, skipping the timing column. */
function placeData(grid: Grid, reserved: boolean[][], codewords: Uint8Array): void {
  const size = grid.length
  let bit = 0
  let upward = true

  for (let right = size - 1; right >= 1; right -= 2) {
    const column = right === 6 ? 5 : right // column 6 is the timing pattern
    for (let step = 0; step < size; step += 1) {
      const row = upward ? size - 1 - step : step
      for (const c of [column, column - 1]) {
        if (nth(reserved, row)[c]) continue
        const byte = codewords[bit >>> 3]
        // Past the end of the data, remainder bits are light. This is the one
        // intentionally out-of-range read in the file, so it checks rather than
        // going through `nth`.
        const value = byte === undefined ? false : ((byte >>> (7 - (bit & 7))) & 1) === 1
        nth(grid, row)[c] = value
        bit += 1
      }
    }
    upward = !upward
  }
}

const maskFn = (mask: number, row: number, column: number): boolean => {
  switch (mask) {
    case 0:
      return (row + column) % 2 === 0
    case 1:
      return row % 2 === 0
    case 2:
      return column % 3 === 0
    case 3:
      return (row + column) % 3 === 0
    case 4:
      return (Math.floor(row / 2) + Math.floor(column / 3)) % 2 === 0
    case 5:
      return ((row * column) % 2) + ((row * column) % 3) === 0
    case 6:
      return (((row * column) % 2) + ((row * column) % 3)) % 2 === 0
    default:
      return (((row + column) % 2) + ((row * column) % 3)) % 2 === 0
  }
}

/** The four penalty rules of ISO/IEC 18004 §8.8.2. Lower is better. */
function penalty(grid: boolean[][]): number {
  const size = grid.length
  let score = 0

  // Rule 1: runs of five or more.
  for (let i = 0; i < size; i += 1) {
    for (const line of [nth(grid, i), grid.map((row) => nth(row, i))]) {
      let run = 1
      for (let j = 1; j < size; j += 1) {
        if (line[j] === line[j - 1]) {
          run += 1
        } else {
          if (run >= 5) score += run - 2
          run = 1
        }
      }
      if (run >= 5) score += run - 2
    }
  }

  // Rule 2: 2x2 blocks of one colour.
  for (let r = 0; r < size - 1; r += 1) {
    const here = nth(grid, r)
    const below = nth(grid, r + 1)
    for (let c = 0; c < size - 1; c += 1) {
      const v = here[c]
      if (v === here[c + 1] && v === below[c] && v === below[c + 1]) score += 3
    }
  }

  // Rule 3: the finder-like 1:1:3:1:1 pattern with four light modules beside it.
  const a = [true, false, true, true, true, false, true, false, false, false, false]
  const b = [false, false, false, false, true, false, true, true, true, false, true]
  const matches = (line: boolean[], start: number, pattern: boolean[]) =>
    pattern.every((want, k) => line[start + k] === want)
  for (let i = 0; i < size; i += 1) {
    const row = nth(grid, i)
    const column = grid.map((r) => nth(r, i))
    for (let j = 0; j + 11 <= size; j += 1) {
      for (const line of [row, column]) {
        if (matches(line, j, a) || matches(line, j, b)) score += 40
      }
    }
  }

  // Rule 4: deviation from an even split of dark and light.
  const dark = grid.flat().filter(Boolean).length
  const percent = (dark * 100) / (size * size)
  score += Math.floor(Math.abs(percent - 50) / 5) * 10

  return score
}

/** Write the format bits for `mask` into both of their copies. */
function applyFormat(grid: boolean[][], mask: number): void {
  const size = grid.length
  const bits = formatBits(mask)
  const at = (i: number) => ((bits >>> i) & 1) === 1

  const row8 = nth(grid, 8)
  for (let i = 0; i <= 5; i += 1) row8[i] = at(i)
  row8[7] = at(6)
  row8[8] = at(7)
  nth(grid, 7)[8] = at(8)
  for (let i = 9; i <= 14; i += 1) nth(grid, 14 - i)[8] = at(i)

  for (let i = 0; i <= 7; i += 1) nth(grid, size - 1 - i)[8] = at(i)
  for (let i = 8; i <= 14; i += 1) row8[size - 15 + i] = at(i)
  nth(grid, size - 8)[8] = true // the dark module is fixed
}

function applyVersion(grid: boolean[][], version: number): void {
  if (version < 7) return
  const size = grid.length
  const bits = versionBits(version)
  for (let i = 0; i < 18; i += 1) {
    const on = ((bits >>> i) & 1) === 1
    const a = Math.floor(i / 3)
    const b = (i % 3) + size - 11
    nth(grid, a)[b] = on
    nth(grid, b)[a] = on
  }
}

// ── The entry point ─────────────────────────────────────────────────────────

/** The largest payload this encoder will take, in bytes. */
const LARGEST = nth(VERSIONS, 9)
export const MAX_BYTES = LARGEST.g1 * LARGEST.g1Data + LARGEST.g2 * LARGEST.g2Data - 3

/**
 * Encode `text` as a QR matrix. `true` is a dark module.
 *
 * Throws when the payload will not fit rather than truncating it, because a
 * truncated `otpauth://` URI still scans and enrols a secret that is wrong.
 */
export function encodeQr(text: string): boolean[][] {
  const bytes = new TextEncoder().encode(text)

  const index = VERSIONS.findIndex((spec, i) => {
    const dataCodewords = spec.g1 * spec.g1Data + spec.g2 * spec.g2Data
    const countBits = i + 1 >= 10 ? 16 : 8
    return bytes.length * 8 + 4 + countBits <= dataCodewords * 8
  })
  if (index === -1) {
    throw new Error(
      `This QR encoder handles up to ${MAX_BYTES} bytes and was given ${bytes.length}.`,
    )
  }
  const version = index + 1
  const spec = nth(VERSIONS, index)

  // Mode indicator, length, payload.
  const stream = new Bits()
  stream.push(0b0100, 4)
  stream.push(bytes.length, version >= 10 ? 16 : 8)
  for (const byte of bytes) stream.push(byte, 8)
  const data = stream.toCodewords(spec.g1 * spec.g1Data + spec.g2 * spec.g2Data)

  // Split into blocks, and compute each block's EC codewords.
  const blocks: Uint8Array[] = []
  const ecBlocks: Uint8Array[] = []
  let offset = 0
  for (let i = 0; i < spec.g1 + spec.g2; i += 1) {
    const length = i < spec.g1 ? spec.g1Data : spec.g2Data
    const block = data.slice(offset, offset + length)
    offset += length
    blocks.push(block)
    ecBlocks.push(remainder(block, spec.ec))
  }

  // Interleave: one codeword from each block in turn, data first then EC.
  const interleaved: number[] = []
  const widest = Math.max(...blocks.map((b) => b.length))
  for (let i = 0; i < widest; i += 1) {
    for (const block of blocks) if (i < block.length) interleaved.push(nth(block, i))
  }
  for (let i = 0; i < spec.ec; i += 1) {
    for (const block of ecBlocks) interleaved.push(nth(block, i))
  }

  const reserved = reservedMask(version)
  const base = functionPatterns(version)
  placeData(base, reserved, Uint8Array.from(interleaved))
  const plain = base.map((row) => row.map((cell) => cell === true))

  // Try all eight masks and keep the least penalised, which is what the
  // standard requires and what makes a matrix scannable at an angle.
  let best: boolean[][] | null = null
  let bestScore = Number.POSITIVE_INFINITY
  for (let mask = 0; mask < 8; mask += 1) {
    const candidate = plain.map((row, r) =>
      row.map((cell, c) => (nth(reserved, r)[c] ? cell : cell !== maskFn(mask, r, c))),
    )
    applyFormat(candidate, mask)
    applyVersion(candidate, version)
    const score = penalty(candidate)
    if (score < bestScore) {
      bestScore = score
      best = candidate
    }
  }
  if (best === null) throw new Error('no mask was selected')
  return best
}

/** The encoder's internals, exported for `scripts/check-qr.mjs` only. */
export const __testing = { VERSIONS, ALIGNMENT, sizeFor, reservedMask, formatBits, versionBits }
