export interface NewBlock {
  entry_type: 'email' | 'domain'
  value: string
  reason: string
}

/** Reads a pasted list: one address or domain per line, or a column of a CSV file. */
export function parseBlocked(text: string, reason: string): NewBlock[] {
  const seen = new Set<string>()
  for (const part of text.split(/[\s,;]+/)) {
    const value = part.replace(/^["'<@]+|["'>.]+$/g, '').toLowerCase()
    if (value.includes('.') || value.includes('@')) seen.add(value)
  }
  return Array.from(seen, (value) => ({
    entry_type: value.includes('@') ? 'email' : 'domain',
    value,
    reason,
  }))
}
