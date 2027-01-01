import { localDay } from '../../lib/time'
import { contactBasis } from './basis'
import { ListEditor } from './LeadEditor'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { ArrowLeft, RotateCcw } from 'lucide-react'
import { count, get, idempotencyKey, messageOf, post } from './api'
import type {
  BucketFlip,
  LeadListsResponse,
  LeadList,
  ImportBatch,
  ImportPreview,
  ImportRevert,
  ReconciliationResponse,
} from './types'
import type { MappingTemplate, TemplateList } from './quality'
import Reconciliation from './Reconciliation'

/**
 * Import: Source · Map · Rules · Review, all on one page.
 *
 * Not a forward-only wizard. The operator will want to change the mapping the
 * moment they read the balance sheet, and a wizard makes that a restart.
 *
 * # The thing this screen exists to prevent
 *
 * The competitor imports 25 leads, writes them, and then reports 20. The five
 * that vanished are a difference between two numbers with no names attached and
 * no way back. Here `POST /leads/import` **writes nothing** — it stages the
 * file and returns the balance sheet — and `POST /leads/imports/{id}/confirm`
 * is the only path to a write. So the shortfall is readable, row by row, with
 * its reason and its recovery, *before* the operator commits.
 */

/** Lead fields a column can map onto, matching the backend's own synonyms. */
const TARGETS = [
  'email',
  'first_name',
  'last_name',
  'full_name',
  'title',
  'seniority',
  'department',
  'phone',
  'linkedin_url',
  'company_name',
  'company_domain',
  'website',
  'industry',
  'employee_count',
  'city',
  'state',
  'country',
  'timezone',
] as const

const CUSTOM_PREFIX = 'custom_fields.'

/** The backend's `slug()`, so a custom key we send is one it will accept. */
function slug(header: string): string {
  let out = ''
  for (const ch of header.trim()) {
    if (/[a-z0-9]/i.test(ch)) out += ch.toLowerCase()
    else if (!out.endsWith('_')) out += '_'
  }
  const trimmed = out.replace(/^_+|_+$/g, '')
  const withLetter = /^[a-z]/.test(trimmed) ? trimmed : `f_${trimmed}`
  return withLetter.slice(0, 64)
}

const DEDUPE_MODES = [
  {
    id: 'fill_empty',
    label: 'Fill empty fields only',
    note: 'Your values stay as they are.',
  },
  { id: 'skip', label: 'Skip duplicates', note: 'Existing leads stay as they are.' },
  {
    id: 'overwrite_mapped',
    label: 'Overwrite mapped fields',
    note: 'Mapped columns replace existing values.',
  },
  { id: 'allow_duplicate', label: 'Create anyway', note: 'This can make duplicates.' },
] as const

const DEDUPE_SCOPES = ['workspace', 'list', 'campaign', 'workspace_and_active_campaigns'] as const

interface Props {
  onClose: () => void
}

interface Rules {
  dedupeMode: string
  dedupeScope: string
  lawfulBasis: string
  excludeRole: boolean
  excludeDisposable: boolean
  recencyDays: string
}

const DEFAULT_RULES: Rules = {
  dedupeMode: 'fill_empty',
  dedupeScope: 'workspace',
  lawfulBasis: 'unknown',
  excludeRole: true,
  excludeDisposable: true,
  recencyDays: '',
}

export default function Import({ onClose }: Props) {
  const [csv, setCsv] = useState('')
  const [newList, setNewList] = useState(false)
  const [listId, setListId] = useState('')
  const [lists, setLists] = useState<LeadList[]>([])
  useEffect(() => {
    void get<LeadListsResponse>('/lead_lists?limit=200')
      .then((rows) => setLists(rows.data))
      .catch((e) => setError(messageOf(e, 'Could not load the destination lists.')))
  }, [])
  const [fileName, setFileName] = useState('')
  const [preview, setPreview] = useState<ImportPreview | null>(null)
  const [previewState, setPreviewState] = useState<'idle' | 'reading' | 'ready' | 'error'>('idle')
  const [mapping, setMapping] = useState<Record<string, string>>({})
  const [rules, setRules] = useState<Rules>(DEFAULT_RULES)

  const [batch, setBatch] = useState<ImportBatch | null>(null)
  const [recon, setRecon] = useState<ReconciliationResponse | null>(null)
  const [flipping, setFlipping] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [revert, setRevert] = useState<ImportRevert | null>(null)

  // Saved column mappings. The second import of the same CSV format should be
  // one click: sales exports are stable, and re-mapping seventeen columns by
  // hand every month is work the software should have remembered.
  const [templates, setTemplates] = useState<MappingTemplate[]>([])
  const [templateId, setTemplateId] = useState('')
  const [templateName, setTemplateName] = useState('')
  const [templateNotice, setTemplateNotice] = useState('')
  const [savingTemplate, setSavingTemplate] = useState(false)

  const stageKeyRef = useRef<string | null>(null)
  const confirmKeyRef = useRef<string | null>(null)

  const rulesSignature = JSON.stringify(rules)
  const mappingSignature = JSON.stringify(mapping)

  // An Idempotency-Key claims one request body. Changing anything on the page
  // makes the next attempt a different request, so the key must not be reused
  // — the API answers 409 for a key used on another body, which would read as
  // a mysterious failure rather than as the safety net it is.
  useEffect(() => {
    stageKeyRef.current = null
    confirmKeyRef.current = null
    setBatch(null)
    setRecon(null)
    setRevert(null)
  }, [csv, fileName, listId, mappingSignature, rulesSignature])

  const loadTemplates = useCallback(async () => {
    try {
      const page = await get<TemplateList>('/import_templates?limit=200')
      setTemplates(page.data)
    } catch {
      // A missing template list costs the one-click path, not the import. The
      // mapping table below still works column by column.
    }
  }, [])

  useEffect(() => {
    void loadTemplates()
  }, [loadTemplates])

  /**
   * Apply a saved mapping to the file on screen.
   *
   * Only columns this file actually has are taken. A template written for a
   * wider export would otherwise map headers that are not here, and the
   * operator would read a mapping the staged file cannot honour.
   */
  const applyTemplate = useCallback(
    (id: string) => {
      setTemplateId(id)
      const current = preview
      if (current === null) return

      // Choosing the empty option puts the file back on its own header-row
      // detection, rather than leaving a mapping nobody has selected in place.
      if (id === '') {
        setMapping(current.suggested_mapping)
        setTemplateNotice('Back to the mapping detected from this file’s header row.')
        return
      }

      const template = templates.find((entry) => entry.id === id)
      if (template === undefined) return

      const next: Record<string, string> = {}
      let matched = 0
      for (const column of current.columns) {
        const target = template.mapping[column]
        if (target !== undefined) {
          next[column] = target
          matched += 1
        } else {
          next[column] = current.suggested_mapping[column] ?? ''
        }
      }
      setMapping(next)

      // A saved mapping carries the two policy rules that were in force when it
      // was saved. Applying the columns and silently dropping the rules would
      // make the second import of the same file behave differently from the
      // first for reasons nothing on screen explains.
      const savedRules = template.rules
      const role = savedRules['exclude_role_addresses']
      const disposable = savedRules['exclude_disposable']
      const carried = typeof role === 'boolean' || typeof disposable === 'boolean'
      if (carried) {
        setRules((prev) => ({
          ...prev,
          excludeRole: typeof role === 'boolean' ? role : prev.excludeRole,
          excludeDisposable: typeof disposable === 'boolean' ? disposable : prev.excludeDisposable,
        }))
      }

      setTemplateNotice(
        `${matched === current.columns.length ? `“${template.name}” matched all columns.` : `“${template.name}” matched ${count(matched)} of ${count(current.columns.length)} columns. Check the others below.`}${carried ? ' Its rules for role and disposable addresses are in Rules.' : ''}`,
      )
    },
    [preview, templates],
  )

  const saveTemplate = useCallback(async () => {
    const name = templateName.trim()
    if (name === '') return
    setSavingTemplate(true)
    try {
      const saved = await post<MappingTemplate>('/import_templates', {
        name,
        mapping,
        rules: {
          exclude_role_addresses: rules.excludeRole,
          exclude_disposable: rules.excludeDisposable,
        },
      })
      setTemplateName('')
      setTemplateId(saved.id)
      setTemplateNotice(`Saved as “${saved.name}”. It is on the Imports screen from now on.`)
      await loadTemplates()
    } catch (cause) {
      setTemplateNotice(messageOf(cause, 'That mapping was not saved.'))
    } finally {
      setSavingTemplate(false)
    }
  }, [loadTemplates, mapping, rules.excludeDisposable, rules.excludeRole, templateName])

  const readFile = useCallback(async (file: File) => {
    setPreview(null)
    setMapping({})
    setCsv('')
    setFileName('')
    setPreviewState('reading')
    setError('')
    try {
      const text = await file.text()
      setCsv(text)
      setFileName(file.name)
      const result = await post<ImportPreview>('/leads/import/preview', {
        csv: text,
        sample_rows: 5,
      })
      setPreview(result)
      setMapping(result.suggested_mapping)
      setPreviewState('ready')
    } catch (cause) {
      setError(messageOf(cause, 'That file could not be read.'))
      setPreviewState('error')
    }
  }, [])

  const loadReconciliation = useCallback(async (id: string) => {
    const response = await get<ReconciliationResponse>(`/leads/imports/${id}/reconciliation`)
    setRecon(response)
  }, [])

  const stage = useCallback(async () => {
    if (csv === '') return
    if (rules.dedupeScope === 'list' && !listId) {
      setError('Choose a destination list for the duplicate check.')
      return
    }
    setRecon(null)
    setBusy(true)
    setError('')
    if (stageKeyRef.current === null) stageKeyRef.current = idempotencyKey()
    try {
      const body: Record<string, unknown> = {
        csv,
        file_name: fileName === '' ? null : fileName,
        mapping,
        dedupe_mode: rules.dedupeMode,
        dedupe_scope: rules.dedupeScope,
        lawful_basis: rules.lawfulBasis,
        list_id: listId || undefined,
        rules: {
          exclude_role_addresses: rules.excludeRole,
          exclude_disposable: rules.excludeDisposable,
          ...(rules.recencyDays.trim() === '' ? {} : { recency_window_days: Number(rules.recencyDays) }),
        },
      }
      const staged = await post<ImportBatch>('/leads/import', body, stageKeyRef.current)
      setBatch(staged)
      confirmKeyRef.current = null
      await loadReconciliation(staged.id)
    } catch (cause) {
      setError(messageOf(cause, 'The file could not be read.'))
    } finally {
      setBusy(false)
    }
  }, [csv, fileName, listId, loadReconciliation, mapping, rules])

  const flip = useCallback(
    (reasonCode: string, included: boolean) => {
      const current = batch
      if (current === null) return
      setFlipping(reasonCode)
      void (async () => {
        try {
          const result = await post<BucketFlip>(
            `/leads/imports/${current.id}/buckets/${encodeURIComponent(reasonCode)}`,
            { included },
          )
          await loadReconciliation(current.id)
          const refreshed = await get<ImportBatch>(`/leads/imports/${current.id}`)
          setBatch(refreshed)
          if (result.rows_restored === 0 && included) {
            setError(
              `No rows came back from ${reasonCode}. Download the rejects file and import them again.`,
            )
          }
        } catch (cause) {
          setError(messageOf(cause, 'That bucket could not be flipped.'))
        } finally {
          setFlipping(null)
        }
      })()
    },
    [batch, loadReconciliation],
  )

  const confirm = useCallback(async () => {
    const current = batch
    if (current === null) return
    setBusy(true)
    setError('')
    if (confirmKeyRef.current === null) confirmKeyRef.current = idempotencyKey()
    try {
      const applied = await post<ImportBatch>(
        `/leads/imports/${current.id}/confirm`,
        undefined,
        confirmKeyRef.current,
      )
      setBatch(applied)
      await loadReconciliation(applied.id)
    } catch (cause) {
      setError(messageOf(cause, 'The import was not confirmed. Nothing was written.'))
    } finally {
      setBusy(false)
    }
  }, [batch, loadReconciliation])

  const undo = useCallback(async () => {
    const current = batch
    if (current === null) return
    setBusy(true)
    try {
      const result = await post<ImportRevert>(`/leads/imports/${current.id}/revert`)
      setRevert(result)
      const refreshed = await get<ImportBatch>(`/leads/imports/${current.id}`)
      setBatch(refreshed)
    } catch (cause) {
      setError(messageOf(cause, 'The revert did not run.'))
    } finally {
      setBusy(false)
    }
  }, [batch])

  const emailMapped = useMemo(() => Object.values(mapping).includes('email'), [mapping])

  const applied = batch !== null && batch.has_written_leads

  /**
   * How many leads the confirm button will write.
   *
   * Read off the projected balance sheet rather than off the batch row, so the
   * number on the button is literally the number the operator just read. Two
   * sources for one figure is how they drift.
   */
  const willWrite = useMemo(() => {
    if (recon === null) return 0
    return recon.data
      .filter(
        (line) => line.phase === 'projected' && (line.section === 'created' || line.section === 'updated'),
      )
      .reduce((total, line) => total + line.row_count, 0)
  }, [recon])

  return (
    <div className="leads-view min-h-0 flex-1 overflow-y-auto">
      <div className="flex items-center gap-4 px-5 py-2.5">
        <button type="button" onClick={onClose} className="plain inline-flex items-center gap-2">
          <ArrowLeft aria-hidden="true" className="h-3.5 w-3.5" />
          Back to leads
        </button>
        <span className="record ml-auto text-body-quiet">
          {batch === null
            ? ''
            : applied
              ? `Import #${count(batch.sequence_number)} · saved`
              : `Import #${count(batch.sequence_number)} · not saved yet`}
        </span>
      </div>

      {error !== '' && <p className="record px-5 py-2.5 text-revision">{error}</p>}

      {/* ── 1. Source ───────────────────────────────────────────────────── */}
      <section className="px-5 py-5">
        <h2 className="heading">File</h2>
        <p className="measure record mt-2 text-body-quiet">
          Choose a CSV file. Review the rows before you add them to the workspace.
        </p>

        <div className="mt-4 flex flex-wrap items-center gap-4">
          <label className="action cursor-pointer">
            Choose a file
            <input
              type="file"
              disabled={busy || previewState === 'reading'}
              accept=".csv,text/csv,text/plain"
              onChange={(event) => {
                const file = event.target.files?.[0]
                if (file !== undefined) void readFile(file)
              }}
              className="sr-only"
            />
          </label>
          {fileName !== '' && <span className="record text-body">{fileName}</span>}
          {previewState === 'reading' && <span className="record text-body-quiet">Reading…</span>}
        </div>

        {preview !== null && (
          <dl className="record mt-5 grid max-w-2xl grid-cols-[12rem_1fr] gap-y-1.5">
            <dt className="text-body-quiet">Separator</dt>
            <dd className="text-body">
              {preview.detected_delimiter === '\t' ? 'tab' : preview.detected_delimiter}
            </dd>
            <dt className="text-body-quiet">Columns</dt>
            <dd className="text-body">{count(preview.columns.length)}</dd>
            <dt className="text-body-quiet">Rows read</dt>
            <dd className="text-body">{count(preview.rows_seen)}</dd>
            <dt className="text-body-quiet">Rows that could not be read</dt>
            <dd className={preview.unparseable_rows > 0 ? 'text-revision' : 'text-body'}>
              {count(preview.unparseable_rows)}
              {preview.unparseable_rows > 0 && ', kept in the rejects file'}
            </dd>
          </dl>
        )}
      </section>

      {/* ── 2. Map ──────────────────────────────────────────────────────── */}
      {preview !== null && (
        <section className="px-5 py-5">
          <h2 className="heading">Columns</h2>
          <p className="measure record mt-2 text-body-quiet">
            Outhey matched the columns by their names. Check each one. A column without a match becomes a
            custom field.
          </p>

          {/* One click for the second file of the same shape. */}
          <div className="mt-4 flex flex-wrap items-end gap-4">
            <label className="record grid gap-1 text-body-quiet">
              Use a saved mapping
              <select
                value={templateId}
                onChange={(event) => applyTemplate(event.target.value)}
                disabled={templates.length === 0}
                className="field min-w-56 disabled:opacity-40"
              >
                <option value="">
                  {templates.length === 0 ? 'None saved yet' : 'Mapped from the header row'}
                </option>
                {templates.map((template) => (
                  <option key={template.id} value={template.id}>
                    {template.name}
                  </option>
                ))}
              </select>
            </label>

            <label className="record grid gap-1 text-body-quiet">
              Save this mapping as
              <input
                value={templateName}
                onChange={(event) => setTemplateName(event.target.value)}
                placeholder="Apollo export"
                className="field min-w-48"
              />
            </label>

            <button
              type="button"
              onClick={() => void saveTemplate()}
              disabled={savingTemplate || templateName.trim() === ''}
              className="secondary"
            >
              {savingTemplate ? 'Saving…' : 'Save'}
            </button>
          </div>

          {templateNotice !== '' && (
            <p aria-live="polite" className="measure record mt-2 text-body-quiet">
              {templateNotice}
            </p>
          )}

          <table className="mt-4 w-full border-collapse text-left">
            <thead>
              <tr className="record text-body-quiet">
                <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                  Column
                </th>
                <th scope="col" className="border-b border-stock-rule py-1.5 pr-4 font-normal">
                  First values
                </th>
                <th scope="col" className="border-b border-stock-rule py-1.5 font-normal">
                  Maps to
                </th>
              </tr>
            </thead>
            <tbody>
              {preview.columns.map((column) => {
                const target = mapping[column] ?? ''
                const isCustom = target.startsWith(CUSTOM_PREFIX)
                const samples = preview.sample_rows
                  .map((row) => row[column])
                  .filter((value): value is string => value !== undefined && value.trim() !== '')
                  .slice(0, 3)
                return (
                  <tr key={column} className="align-top">
                    <td className="record border-b border-stock-rule py-2 pr-4 text-body">{column}</td>
                    <td className="record border-b border-stock-rule py-2 pr-4 text-body-quiet">
                      {samples.length === 0 ? 'N/A' : samples.join(' · ')}
                    </td>
                    <td className="border-b border-stock-rule py-2">
                      <select
                        value={isCustom ? CUSTOM_PREFIX : target}
                        onChange={(event) => {
                          const value = event.target.value
                          setMapping((prev) => ({
                            ...prev,
                            [column]: value === CUSTOM_PREFIX ? `${CUSTOM_PREFIX}${slug(column)}` : value,
                          }))
                        }}
                        aria-label={`Target for ${column}`}
                        className="field"
                      >
                        <option value="">Ignore this column</option>
                        {TARGETS.map((field) => (
                          <option key={field} value={field}>
                            {field}
                          </option>
                        ))}
                        <option value={CUSTOM_PREFIX}>Custom field…</option>
                      </select>
                      {isCustom && (
                        <input
                          value={target.slice(CUSTOM_PREFIX.length)}
                          onChange={(event) =>
                            setMapping((prev) => ({
                              ...prev,
                              [column]: `${CUSTOM_PREFIX}${slug(event.target.value)}`,
                            }))
                          }
                          aria-label={`Custom field key for ${column}`}
                          className="field ml-2"
                        />
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>

          {!emailMapped && (
            <p className="revised record mt-4 ml-5 text-revision">
              Map a column to Email. The import skips rows without an address.
            </p>
          )}
        </section>
      )}

      {/* ── 3. Rules ────────────────────────────────────────────────────── */}
      {preview !== null && (
        <section className="px-5 py-5">
          <h2 className="heading">Rules</h2>
          <div className="work-line mt-3">
            <label className="work-line">
              Destination list
              <select value={listId} disabled={busy} onChange={(e) => setListId(e.target.value)}>
                <option value="">No list</option>
                {lists.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.name}
                  </option>
                ))}
              </select>
            </label>
            <button type="button" disabled={busy} className="work-button" onClick={() => setNewList(true)}>
              New list
            </button>
          </div>
          {newList && (
            <ListEditor
              onClose={() => setNewList(false)}
              onCreate={(list) => {
                setLists((items) => [list, ...items])
                setListId(list.id)
              }}
            />
          )}

          <div className="mt-4 grid max-w-4xl gap-5 md:grid-cols-2">
            <div>
              <span className="record text-body-quiet">When a lead already exists</span>
              <ul className="mt-2">
                {DEDUPE_MODES.map((mode) => (
                  <li key={mode.id} className="py-1">
                    <label className="flex items-baseline gap-2">
                      <input
                        type="radio"
                        name="dedupe-mode"
                        checked={rules.dedupeMode === mode.id}
                        onChange={() => setRules((prev) => ({ ...prev, dedupeMode: mode.id }))}
                        className="accent-[var(--color-conformance)]"
                      />
                      <span>
                        <span className="record text-body">{mode.label}</span>
                        <span className="record ml-2 text-body-quiet">{mode.note}</span>
                      </span>
                    </label>
                  </li>
                ))}
              </ul>
            </div>

            <div className="grid gap-4">
              <label className="record grid gap-1 text-body-quiet">
                Match against
                <select
                  value={rules.dedupeScope}
                  onChange={(event) => setRules((prev) => ({ ...prev, dedupeScope: event.target.value }))}
                  className="field"
                >
                  {DEDUPE_SCOPES.map((scope) => (
                    <option key={scope} value={scope}>
                      {scope.replace(/_/g, ' ')}
                    </option>
                  ))}
                </select>
              </label>

              <label className="record grid gap-1 text-body-quiet">
                Legal basis for this import
                <select
                  value={rules.lawfulBasis}
                  onChange={(event) => setRules((prev) => ({ ...prev, lawfulBasis: event.target.value }))}
                  className="field"
                >
                  {Object.entries(contactBasis).map(([basis, label]) => (
                    <option key={basis} value={basis}>
                      {label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="record flex items-baseline gap-2 text-body">
                <input
                  type="checkbox"
                  checked={rules.excludeRole}
                  onChange={(event) => setRules((prev) => ({ ...prev, excludeRole: event.target.checked }))}
                />{' '}
                Skip role addresses <span className="text-body-quiet">such as info@ and sales@</span>
              </label>

              <label className="record flex items-baseline gap-2 text-body">
                <input
                  type="checkbox"
                  checked={rules.excludeDisposable}
                  onChange={(event) =>
                    setRules((prev) => ({ ...prev, excludeDisposable: event.target.checked }))
                  }
                  className="accent-[var(--color-conformance)]"
                />
                Skip disposable domains
              </label>

              <label className="record grid gap-1 text-body-quiet">
                Skip new leads contacted in the last N days (leave blank for none)
                <input
                  inputMode="numeric"
                  value={rules.recencyDays}
                  onChange={(event) =>
                    setRules((prev) => ({
                      ...prev,
                      recencyDays: event.target.value.replace(/[^0-9]/g, ''),
                    }))
                  }
                  placeholder="90"
                  className="field max-w-24"
                />
                <span>Applies to new leads only. Existing leads still get their updates.</span>
              </label>
            </div>
          </div>

          <p className="measure record mt-5 text-body-quiet">
            The import excludes blocked addresses, unsubscribes, hard bounces and complaints. Review shows
            why each row was skipped.
          </p>

          <button
            type="button"
            onClick={() => void stage()}
            disabled={busy || csv === '' || !emailMapped}
            className="action mt-6"
          >
            {busy ? 'Reading…' : batch === null ? 'Review import' : 'Review again'}
          </button>
          <span className="record ml-3 text-body-quiet">You review the rows before they are saved.</span>
        </section>
      )}

      {/* ── 4. Review ───────────────────────────────────────────────────── */}
      {batch !== null && recon !== null && (
        <section className="px-5 py-5">
          <h2 className="heading">Review</h2>

          <div className="mt-4">
            <Reconciliation
              batch={batch}
              lines={recon.data}
              balances={recon.balances}
              onFlip={flip}
              flipping={flipping}
            />
          </div>

          {!applied ? (
            <div className="mt-6">
              <button
                type="button"
                onClick={() => void confirm()}
                disabled={busy || !recon.balances}
                className="action"
              >
                {busy ? 'Saving…' : `Save ${count(willWrite)} leads`}
              </button>
              <span className="record ml-3 text-body-quiet">This saves the leads.</span>
            </div>
          ) : (
            <div className="mt-6">
              <p className="text-body">
                Done. {count(batch.rows_created)} created, {count(batch.rows_updated)} updated,{' '}
                {count(batch.rows_dropped)} skipped.
              </p>
              {batch.revertible_until !== null && (
                <p className="record mt-1 text-body-quiet">
                  You can undo this until {localDay(new Date(batch.revertible_until))}.
                </p>
              )}
              <div className="mt-4 flex flex-wrap items-center gap-4">
                <button type="button" onClick={() => void undo()} disabled={busy} className="secondary">
                  <RotateCcw aria-hidden="true" className="h-3.5 w-3.5" />
                  Undo this import
                </button>
                <button type="button" onClick={onClose} className="action">
                  Back to leads
                </button>
              </div>
              {revert !== null && (
                <p className="measure record mt-4 text-body-quiet">
                  {count(revert.leads_recycled)} leads recycled. {revert.note}
                </p>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  )
}
