import { useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { diffLines } from './diff'
import type { Prompt, PromptVersion } from './types'
import { Empty, Field, Secondary, stamp } from './ui'

/**
 * Version history for one prompt.
 *
 * Versions are **immutable by construction**: `PATCH /ai/prompts/{id}` changes
 * the name, the destination column, the fallback and the review requirement and
 * refuses to touch the template, the model or the params. Editing any of those
 * mints a new version instead. That is the whole reason this panel can promise
 * what it promises — a template that produced ten thousand lines is readable
 * here exactly as it was, including after it has been retired, because every
 * generation cites the version id that made it.
 *
 * Rolling back is therefore free and lossless: activating an older version
 * loses nothing, because nothing was ever overwritten.
 *
 * The diff exists because immutability makes "what changed" un-answerable any
 * other way, and that question gets asked at the worst possible moment — after
 * a run went badly, before the next one.
 */

function versionLabel(version: PromptVersion): string {
  return `v${version.version}`
}

/** Render a JSON blob the API stores verbatim, without pretending to parse it. */
function Json({ value }: { value: unknown }): ReactNode {
  if (value === null || value === undefined) return <span className="text-body-quiet">none</span>
  if (Array.isArray(value) && value.length === 0)
    return <span className="text-body-quiet">none</span>
  if (typeof value === 'object' && !Array.isArray(value) && Object.keys(value).length === 0)
    return <span className="text-body-quiet">none</span>
  return (
    <pre className="record overflow-x-auto whitespace-pre-wrap text-body">
      {JSON.stringify(value, null, 2)}
    </pre>
  )
}

export default function Versions({
  prompt,
  versions,
  selected,
  onSelect,
  onActivate,
  onRetire,
  busy,
}: {
  prompt: Prompt
  versions: PromptVersion[]
  /** The version number the operator is reading. */
  selected: number
  onSelect: (version: number) => void
  onActivate: (version: number) => void
  onRetire: (version: number) => void
  busy: boolean
}): ReactNode {
  const [compareTo, setCompareTo] = useState<number | null>(null)

  const current = useMemo(
    () => versions.find((version) => version.version === selected) ?? versions[0],
    [versions, selected],
  )
  const other = useMemo(
    () => (compareTo === null ? null : (versions.find((v) => v.version === compareTo) ?? null)),
    [versions, compareTo],
  )

  // Diff older → newer regardless of which the operator picked first, so
  // "added" always means "added by the later version".
  const pair = useMemo(() => {
    if (!current || !other) return null
    const [before, after] =
      other.version < current.version ? [other, current] : [current, other]
    return { before, after, result: diffLines(before.template, after.template) }
  }, [current, other])

  if (versions.length === 0) {
    return (
      <Empty title="No versions">
        <p>
          This prompt has no version yet, so there is nothing to run and nothing to read. Add one
          below.
        </p>
      </Empty>
    )
  }

  if (!current) return null

  const isActive = current.id === prompt.current_version_id

  return (
    <div className="grid gap-8 lg:grid-cols-[16rem_1fr]">
      {/* The history. Newest first, because that is what is being changed. */}
      <div className="min-w-0">
        <h3 className="record text-body-quiet">History</h3>
        <ul className="mt-2 border-t border-stock-rule">
          {versions.map((version) => {
            const active = version.id === prompt.current_version_id
            const reading = version.version === current.version
            return (
              <li key={version.id} className="border-b border-stock-rule">
                <button
                  type="button"
                  onClick={() => onSelect(version.version)}
                  aria-current={reading ? 'true' : undefined}
                  className={`record w-full px-2 py-2 text-left transition-colors duration-150 ${
                    reading ? 'bg-stock-sunk text-body' : 'text-body-quiet hover:bg-stock-sunk/60'
                  }`}
                >
                  <span className="flex items-baseline justify-between gap-2">
                    <span className="font-semibold text-body">{versionLabel(version)}</span>
                    {active && <span className="keyword">ACTIVE</span>}
                    {version.retired_at !== null && (
                      <span className="keyword text-body-quiet">RETIRED</span>
                    )}
                  </span>
                  <span className="block truncate">{version.model_id}</span>
                  <span className="block">{stamp(version.created_at)}</span>
                </button>
              </li>
            )
          })}
        </ul>
        <p className="measure record mt-3 text-body-quiet">
          A version is never edited. Changing the template, the model or the params mints a new one,
          so every line ever produced stays traceable to the exact text that produced it.
        </p>
      </div>

      {/* The version, exactly as it is stored. */}
      <div className="min-w-0">
        <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
          <h3 className="font-display text-base font-semibold text-body">
            {versionLabel(current)}
            {isActive && <span className="keyword ml-2">ACTIVE</span>}
            {current.retired_at !== null && (
              <span className="keyword ml-2 text-body-quiet">
                RETIRED {stamp(current.retired_at)}
              </span>
            )}
          </h3>
          <div className="flex flex-wrap gap-2">
            {!isActive && current.retired_at === null && (
              <Secondary
                disabled={busy}
                onClick={() => onActivate(current.version)}
                title="Runs that name no version will use this one. Nothing is overwritten."
              >
                Make active
              </Secondary>
            )}
            {current.retired_at === null && !isActive && (
              <Secondary
                disabled={busy}
                onClick={() => onRetire(current.version)}
                title="Stops it being offered for new runs. It stays readable and stays cited by every generation it produced."
              >
                Retire
              </Secondary>
            )}
          </div>
        </div>

        <pre className="record mt-4 overflow-x-auto border border-stock-rule bg-stock-sunk px-4 py-3 whitespace-pre-wrap text-body">
          {current.template}
        </pre>

        <dl className="mt-6 border-t border-stock-rule">
          <Field label="Model">{current.model_id}</Field>
          <Field label="Placeholders">
            {current.placeholders.length === 0 ? (
              <span className="text-body-quiet">
                none — this template renders the same text for every lead
              </span>
            ) : (
              current.placeholders.map((name) => (
                <span key={name} className="keyword mr-2">
                  {name}
                </span>
              ))
            )}
          </Field>
          <Field label="Required inputs">
            {current.input_fields.length === 0 ? (
              <span className="text-body-quiet">
                none declared — every lead is sent to the model, blanks included
              </span>
            ) : (
              current.input_fields.join(', ')
            )}
          </Field>
          <Field label="Max output tokens">
            {current.max_output_tokens ?? <span className="text-body-quiet">provider default</span>}
          </Field>
          <Field label="Validators">
            <Json value={current.validators} />
          </Field>
          <Field label="Preconditions">
            <Json value={current.preconditions} />
          </Field>
          <Field label="Params">
            <Json value={current.params} />
          </Field>
          <Field label="Created">{stamp(current.created_at)}</Field>
        </dl>

        {/* Diff. */}
        {versions.length > 1 && (
          <div className="mt-8">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-2">
              <label htmlFor="tp-compare" className="record text-body-quiet">
                Compare {versionLabel(current)} with
              </label>
              <select
                id="tp-compare"
                value={compareTo ?? ''}
                onChange={(event) =>
                  setCompareTo(event.target.value === '' ? null : Number(event.target.value))
                }
                className="record border border-stock-rule bg-stock px-2 py-1 text-body"
              >
                <option value="">nothing</option>
                {versions
                  .filter((version) => version.version !== current.version)
                  .map((version) => (
                    <option key={version.id} value={version.version}>
                      {versionLabel(version)} · {stamp(version.created_at)}
                    </option>
                  ))}
              </select>
            </div>

            {pair && (
              <div className="tp-settle mt-4">
                <p className="record text-body-quiet">
                  {versionLabel(pair.before)} → {versionLabel(pair.after)} ·{' '}
                  {pair.result.truncated ? (
                    'too long to diff line by line'
                  ) : (
                    <>
                      <span className="text-verified">+{pair.result.added}</span>{' '}
                      <span className="text-revision">−{pair.result.removed}</span> lines
                    </>
                  )}
                  {pair.before.model_id !== pair.after.model_id && (
                    <>
                      {' · model '}
                      {pair.before.model_id} → {pair.after.model_id}
                    </>
                  )}
                </p>

                {pair.result.truncated ? (
                  <p className="measure record mt-2 text-body-quiet">
                    Both templates are longer than this diff will render. They are shown in full
                    above; compare them there rather than being given a summary that could be wrong.
                  </p>
                ) : pair.result.added === 0 && pair.result.removed === 0 ? (
                  <p className="record mt-2 text-body-quiet">
                    The templates are identical. Something else changed — the model, the params or
                    the validators above.
                  </p>
                ) : (
                  <table className="mt-2 w-full border-collapse text-left">
                    <caption className="sr-only">
                      Line differences between {versionLabel(pair.before)} and{' '}
                      {versionLabel(pair.after)}
                    </caption>
                    <thead>
                      <tr className="border-b border-stock-rule">
                        <th scope="col" className="record w-12 py-1 text-right font-normal text-body-quiet">
                          {versionLabel(pair.before)}
                        </th>
                        <th scope="col" className="record w-12 py-1 text-right font-normal text-body-quiet">
                          {versionLabel(pair.after)}
                        </th>
                        <th scope="col" className="record py-1 pl-3 font-normal text-body-quiet">
                          Line
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {pair.result.lines.map((line, index) => (
                        <tr
                          key={`${line.kind}-${index}`}
                          className={
                            line.kind === 'added'
                              ? 'bg-verified/10'
                              : line.kind === 'removed'
                                ? 'bg-revision/10'
                                : ''
                          }
                        >
                          <td className="record py-0.5 text-right align-top text-body-quiet tabular-nums">
                            {line.left ?? ''}
                          </td>
                          <td className="record py-0.5 text-right align-top text-body-quiet tabular-nums">
                            {line.right ?? ''}
                          </td>
                          <td className="record py-0.5 pl-3 align-top break-words whitespace-pre-wrap text-body">
                            <span
                              aria-hidden="true"
                              className={
                                line.kind === 'added'
                                  ? 'text-verified'
                                  : line.kind === 'removed'
                                    ? 'text-revision'
                                    : 'text-body-quiet'
                              }
                            >
                              {line.kind === 'added' ? '+' : line.kind === 'removed' ? '−' : ' '}
                            </span>
                            <span className="sr-only">
                              {line.kind === 'added'
                                ? 'Added: '
                                : line.kind === 'removed'
                                  ? 'Removed: '
                                  : 'Unchanged: '}
                            </span>
                            {line.text === '' ? ' ' : line.text}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  )
}
