/**
 * A line diff between two immutable prompt versions.
 *
 * Versions cannot be edited — a template that produced ten thousand lines has
 * to stay readable exactly as it was — so the only way to answer "what changed"
 * is to compare two of them. That question is asked at exactly the moment it is
 * expensive to get wrong: after a run went badly and before the next one.
 *
 * Longest-common-subsequence over whole lines. Templates are prose with
 * placeholders, so a line is the unit an operator reasons in; a character diff
 * of a rewritten sentence is noise. The API caps a template at 100,000
 * characters, and the table is O(n·m), so `MAX_LINES` falls back to a plain
 * "these differ" rather than allocating a table nobody can read anyway.
 */

export type DiffKind = 'same' | 'added' | 'removed'

export interface DiffLine {
  kind: DiffKind
  /** 1-based line number in the older version, when the line exists there. */
  left: number | null
  /** 1-based line number in the newer version, when the line exists there. */
  right: number | null
  text: string
}

export interface DiffResult {
  lines: DiffLine[]
  added: number
  removed: number
  /** True when the inputs were too large to diff and only equality is known. */
  truncated: boolean
}

/** Beyond this the LCS table costs more than the answer is worth. */
const MAX_LINES = 2000

function splitLines(text: string): string[] {
  // A trailing newline is not a final empty line anybody wants to see marked.
  const normalised = text.replace(/\r\n/g, '\n')
  const lines = normalised.split('\n')
  if (lines.length > 1 && lines[lines.length - 1] === '') lines.pop()
  return lines
}

export function diffLines(before: string, after: string): DiffResult {
  const a = splitLines(before)
  const b = splitLines(after)

  if (a.length > MAX_LINES || b.length > MAX_LINES) {
    return { lines: [], added: 0, removed: 0, truncated: true }
  }

  // table[i][j] = LCS length of a[i..] and b[j..].
  const table: number[][] = Array.from({ length: a.length + 1 }, () =>
    new Array<number>(b.length + 1).fill(0),
  )
  for (let i = a.length - 1; i >= 0; i -= 1) {
    const row = table[i]
    const next = table[i + 1]
    if (!row || !next) continue
    for (let j = b.length - 1; j >= 0; j -= 1) {
      row[j] = a[i] === b[j] ? (next[j + 1] ?? 0) + 1 : Math.max(next[j] ?? 0, row[j + 1] ?? 0)
    }
  }

  const lines: DiffLine[] = []
  let added = 0
  let removed = 0
  let i = 0
  let j = 0
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      lines.push({ kind: 'same', left: i + 1, right: j + 1, text: a[i] ?? '' })
      i += 1
      j += 1
      continue
    }
    const down = table[i + 1]?.[j] ?? 0
    const right = table[i]?.[j + 1] ?? 0
    if (down >= right) {
      lines.push({ kind: 'removed', left: i + 1, right: null, text: a[i] ?? '' })
      removed += 1
      i += 1
    } else {
      lines.push({ kind: 'added', left: null, right: j + 1, text: b[j] ?? '' })
      added += 1
      j += 1
    }
  }
  while (i < a.length) {
    lines.push({ kind: 'removed', left: i + 1, right: null, text: a[i] ?? '' })
    removed += 1
    i += 1
  }
  while (j < b.length) {
    lines.push({ kind: 'added', left: null, right: j + 1, text: b[j] ?? '' })
    added += 1
    j += 1
  }

  return { lines, added, removed, truncated: false }
}
