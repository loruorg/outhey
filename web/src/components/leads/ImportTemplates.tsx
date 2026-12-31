import { useCallback, useEffect, useState } from 'react'
import { Trash2 } from 'lucide-react'
import { count, del, get, messageOf, patch } from './api'
import { day } from './quality'
import type { MappingTemplate, TemplateList } from './quality'
import { Announce, Empty, Failed, Loading } from './QualityUi'

/**
 * Saved column mappings.
 *
 * The second import of the same CSV format should be one click. Sales exports
 * are stable — the same tool produces the same header row every month — so
 * re-mapping seventeen columns by hand each time is work the software should
 * have remembered.
 *
 * Deleting one is soft on the server, and deliberately: `import_batch` points
 * at the mapping that produced it, and a hard delete would blank part of the
 * answer to "why is this lead not here" for every batch that used it.
 */

interface Props {
  onChanged: () => void
}

export default function ImportTemplates({ onChanged }: Props) {
  const [templates, setTemplates] = useState<MappingTemplate[]>([])
  const [state, setState] = useState<'loading' | 'ready' | 'error'>('loading')
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<string | null>(null)
  const [draftName, setDraftName] = useState('')
  const [notice, setNotice] = useState('')

  const load = useCallback(async () => {
    setState('loading')
    try {
      const page = await get<TemplateList>('/import_templates?limit=200')
      setTemplates(page.data)
      setState('ready')
    } catch (cause) {
      setError(messageOf(cause, 'The saved mappings could not be read.'))
      setState('error')
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const rename = useCallback(
    async (template: MappingTemplate) => {
      const name = draftName.trim()
      if (name === '' || name === template.name) {
        setEditing(null)
        return
      }
      try {
        await patch<MappingTemplate>(`/import_templates/${template.id}`, { name })
        setNotice(`Renamed to ${name}.`)
        setEditing(null)
        await load()
        onChanged()
      } catch (cause) {
        setNotice(messageOf(cause, 'That mapping was not renamed.'))
      }
    },
    [draftName, load, onChanged],
  )

  const remove = useCallback(
    async (template: MappingTemplate) => {
      try {
        await del<void>(`/import_templates/${template.id}`)
        setNotice(`${template.name} deleted. Imports that used it still name it.`)
        await load()
        onChanged()
      } catch (cause) {
        setNotice(messageOf(cause, 'That mapping was not deleted.'))
      }
    },
    [load, onChanged],
  )

  if (state === 'loading') return <Loading what="the saved mappings" />
  if (state === 'error') {
    return (
      <Failed
        what="The saved mappings could not be read."
        detail={error}
        onRetry={() => void load()}
      />
    )
  }

  return (
    <div>
      <Announce message={notice} />

      {templates.length === 0 ? (
        <Empty headline="No mapping has been saved yet">
          <p>
            Map a file's columns once on the Grid's import screen and save the mapping there; it
            appears here, and the next file with the same header row is one click.
          </p>
        </Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full border-collapse text-left">
            <thead>
              <tr className="record text-body-quiet">
                <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                  Name
                </th>
                <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                  Columns it maps
                </th>
                <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                  Saved
                </th>
                <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {templates.map((template) => {
                const pairs = Object.entries(template.mapping)
                return (
                  <tr key={template.id} className="align-top">
                    <th
                      scope="row"
                      className="border-b border-stock-rule py-2 pr-4 text-left font-normal"
                    >
                      {editing === template.id ? (
                        <input
                          value={draftName}
                          autoFocus
                          onChange={(event) => setDraftName(event.target.value)}
                          onKeyDown={(event) => {
                            if (event.key === 'Enter') void rename(template)
                            if (event.key === 'Escape') setEditing(null)
                          }}
                          onBlur={() => void rename(template)}
                          aria-label={`Rename ${template.name}`}
                          className="record border border-stock-rule bg-stock px-2 py-1 text-body"
                        />
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            setEditing(template.id)
                            setDraftName(template.name)
                          }}
                          className="record text-body transition-colors duration-150 hover:text-conformance"
                        >
                          {template.name}
                        </button>
                      )}
                    </th>
                    <td className="border-b border-stock-rule py-2 pr-4">
                      <p className="record text-body-quiet">
                        {count(pairs.length)} column{pairs.length === 1 ? '' : 's'}
                      </p>
                      <p className="measure record mt-1 text-body-quiet">
                        {pairs
                          .slice(0, 6)
                          .map(([column, target]) => `${column} → ${target}`)
                          .join(' · ')}
                        {pairs.length > 6 && ` · and ${count(pairs.length - 6)} more`}
                      </p>
                    </td>
                    <td className="record border-b border-stock-rule py-2 pr-4 whitespace-nowrap text-body-quiet">
                      {day(template.created_at)}
                      {template.updated_at.slice(0, 10) !== template.created_at.slice(0, 10) &&
                        ` · edited ${day(template.updated_at)}`}
                    </td>
                    <td className="border-b border-stock-rule py-2">
                      <button
                        type="button"
                        onClick={() => void remove(template)}
                        className="record inline-flex items-center gap-1.5 text-body-quiet transition-colors duration-150 hover:text-revision"
                      >
                        <Trash2 aria-hidden="true" className="h-3.5 w-3.5" />
                        Delete
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      <p className="measure record mt-4 text-body-quiet">
        Deleting a mapping is soft. Imports that used it keep naming it, because which mapping
        produced a batch is part of the answer to why a lead is or is not here.
      </p>
    </div>
  )
}
