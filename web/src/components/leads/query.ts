/**
 * The grid's query, and the saved segments that are just named copies of it.
 *
 * Every field here maps onto a `GET /leads` parameter, so filtering, searching
 * and sorting all happen in Postgres against an index. Nothing on this surface
 * filters a loaded array — a client-side filter is a lie at the hundredth row,
 * because it can only narrow what one page happened to contain.
 */

export type SortColumn = 'created_at' | 'email' | 'company_name' | 'last_contacted_at'
export type SortOrder = 'asc' | 'desc'

export interface GridQuery {
  /** Substring across email, name and company. Server-side. */
  q: string
  /** `''` means every list. */
  listId: string
  /** Verification statuses to include. `[]` means all of them. */
  statuses: string[]
  /** `''` any · `'true'` suppressed only · `'false'` not suppressed. */
  suppressed: '' | 'true' | 'false'
  sort: SortColumn
  order: SortOrder
}

export const DEFAULT_QUERY: GridQuery = {
  q: '',
  listId: '',
  statuses: [],
  suppressed: '',
  sort: 'created_at',
  order: 'desc',
}

/**
 * Build the query string.
 *
 * `cursor` is deliberately a separate argument rather than part of `GridQuery`:
 * the backend mints an opaque keyset cursor **for the sort it was served
 * under** and answers `400 cursor_mismatch` if it is replayed against another
 * one. Keeping it out of the query object makes it structurally impossible to
 * save a segment that carries a stale page boundary.
 */
export function toSearchParams(
  query: GridQuery,
  options: { cursor?: string | undefined; limit: number; includeTotal: boolean },
): string {
  const params = new URLSearchParams()
  if (query.q.trim() !== '') params.set('q', query.q.trim())
  if (query.listId !== '') params.set('list_id', query.listId)
  if (query.statuses.length > 0) params.set('email_status', query.statuses.join(','))
  if (query.suppressed !== '') params.set('suppressed', query.suppressed)
  params.set('sort', query.sort)
  params.set('order', query.order)
  params.set('limit', String(options.limit))
  if (options.includeTotal) params.set('include_total', 'true')
  if (options.cursor !== undefined && options.cursor !== '') params.set('cursor', options.cursor)
  return params.toString()
}

export function isDefaultQuery(query: GridQuery): boolean {
  return (
    query.q.trim() === '' &&
    query.listId === '' &&
    query.statuses.length === 0 &&
    query.suppressed === '' &&
    query.sort === DEFAULT_QUERY.sort &&
    query.order === DEFAULT_QUERY.order
  )
}

export function describeQuery(query: GridQuery, listName: string | undefined): string {
  const parts: string[] = []
  if (query.q.trim() !== '') parts.push(`matching “${query.q.trim()}”`)
  if (listName !== undefined) parts.push(`on ${listName}`)
  if (query.statuses.length > 0) parts.push(query.statuses.join(', '))
  if (query.suppressed === 'true') parts.push('suppressed')
  if (query.suppressed === 'false') parts.push('not suppressed')
  return parts.length === 0 ? 'all leads' : parts.join(' · ')
}

// ── Saved segments ───────────────────────────────────────────────────────────

export interface Segment {
  id: string
  name: string
  query: GridQuery
}

const STORAGE_KEY = 'outhey.leads.segments.v1'

export function loadSegments(scope: string): Segment[] {
  if (typeof window === 'undefined') return []
  try {
    const raw = window.localStorage.getItem(STORAGE_KEY + '.' + scope)
    if (raw === null) return []
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    return parsed.flatMap((entry) => {
      if (typeof entry !== 'object' || entry === null) return []
      const candidate = entry as Partial<Segment>
      if (typeof candidate.id !== 'string' || typeof candidate.name !== 'string') return []
      if (typeof candidate.query !== 'object' || candidate.query === null) return []
      // Merge over the default so a segment saved by an older build, missing a
      // field this one reads, applies as a filter rather than as `undefined`.
      return [{ id: candidate.id, name: candidate.name, query: { ...DEFAULT_QUERY, ...candidate.query } }]
    })
  } catch {
    return []
  }
}

export function saveSegments(scope: string, segments: Segment[]): boolean {
  try {
    window.localStorage.setItem(STORAGE_KEY + '.' + scope, JSON.stringify(segments))
    return true
  } catch {
    return false
  }
}
