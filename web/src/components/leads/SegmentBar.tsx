import { useCallback, useState } from 'react'
import { Trash2 } from 'lucide-react'
import type { GridQuery, Segment } from './query'
import { isDefaultQuery } from './query'

interface Props {
  segments: Segment[]
  query: GridQuery
  activeId: string | null
  onApply: (segment: Segment | null) => void
  onSave: (name: string) => void
  onDelete: (id: string) => void
}

/**
 * Saved segments: named filters, applied in one keystroke-free click.
 *
 * "All leads" is first and is not a segment — it is the absence of one, so
 * clearing a filter is never a thing you have to hunt for.
 */
export default function SegmentBar({ segments, query, activeId, onApply, onSave, onDelete }: Props) {
  const [naming, setNaming] = useState(false)
  const [draft, setDraft] = useState('')

  const commit = useCallback(() => {
    const name = draft.trim()
    if (name !== '') onSave(name)
    setDraft('')
    setNaming(false)
  }, [draft, onSave])

  const savable = !isDefaultQuery(query) && activeId === null

  return (
    <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-b border-stock-rule px-6 py-2">
      <button
        type="button"
        onClick={() => onApply(null)}
        aria-current={activeId === null ? 'true' : undefined}
        className={`record transition-colors duration-150 ${
          activeId === null
            ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
            : 'text-body-quiet hover:text-body'
        }`}
      >
        All leads
      </button>

      {segments.map((segment) => (
        <span key={segment.id} className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => onApply(segment)}
            aria-current={activeId === segment.id ? 'true' : undefined}
            className={`record transition-colors duration-150 ${
              activeId === segment.id
                ? 'text-body underline decoration-conformance decoration-2 underline-offset-4'
                : 'text-body-quiet hover:text-body'
            }`}
          >
            {segment.name}
          </button>
          {activeId === segment.id && (
            <button
              type="button"
              onClick={() => onDelete(segment.id)}
              aria-label={`Delete the segment ${segment.name}`}
              className="text-body-quiet transition-colors duration-150 hover:text-revision"
            >
              <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
            </button>
          )}
        </span>
      ))}

      {naming ? (
        <span className="flex items-center gap-2">
          <input
            autoFocus
            value={draft}
            onChange={(event) => setDraft(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === 'Enter') commit()
              if (event.key === 'Escape') {
                setDraft('')
                setNaming(false)
              }
            }}
            placeholder="Name this view"
            aria-label="Name this view"
            className="record border border-stock-rule bg-stock px-2 py-1 text-body placeholder:text-body-quiet"
          />
          <button type="button" onClick={commit} className="record text-conformance hover:text-body">
            Save
          </button>
        </span>
      ) : (
        savable && (
          <button
            type="button"
            onClick={() => setNaming(true)}
            className="record text-body-quiet transition-colors duration-150 hover:text-body"
          >
            Save this view
          </button>
        )
      )}

      {segments.length > 0 && (
        <span className="record ml-auto text-body-quiet">Views saved in this browser</span>
      )}
    </div>
  )
}
