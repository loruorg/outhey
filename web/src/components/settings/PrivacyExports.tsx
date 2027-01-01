import { useCallback, useEffect, useState } from 'react'
import {
  bytes,
  errorText,
  expired,
  getExport,
  isAbort,
  listExports,
  requestExport,
  settled,
  stamp,
  type ExportView,
} from './privacy'
import { CopyButton, Failed, Loading, relative, useCopy } from '../infra/ui'
import { Warning } from '../infra/opsUi'

/**
 * Export: asking for the archive, watching the walk, and fetching the bytes
 * before the link dies.
 *
 * Two things on this surface are stated rather than implied, and both are here
 * because getting them wrong costs somebody real data.
 *
 * **The link is the credential.** The download URL carries no session and no
 * API key; the signed token in it is the whole authorisation, it is checked
 * before any database access, and it is good for seven days. That is what makes
 * it usable from a script — and it means anyone the link reaches can fetch the
 * workspace. It is said next to the link, in the row, not in a tooltip and not
 * in a help page nobody opens.
 *
 * **The archive is not a subject bundle.** `docs/self-host/privacy.md` grades
 * portability *Partial — machine-readable, not subject-scoped*, and a screen
 * that offered "export your data" over a workspace-wide dump would be quietly
 * upgrading that grade. Handing this archive to a person who asked for their
 * own data discloses every other lead in it, so the panel says what the file is
 * and what it is not, above the button rather than after it.
 */
export default function PrivacyExports() {
  const [rows, setRows] = useState<ExportView[] | null>(null)
  const [loadError, setLoadError] = useState('')
  const [reloads, setReloads] = useState(0)
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [refused, setRefused] = useState('')
  const [now, setNow] = useState(() => Date.now())
  const copy = useCopy()

  useEffect(() => {
    const controller = new AbortController()
    listExports(controller.signal)
      .then((page) => {
        setRows(page.data)
        setLoadError('')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setLoadError(errorText(cause, 'The list of exports did not load.'))
      })
    return () => controller.abort()
  }, [reloads])

  // An expiry is only useful if the page notices it passing. Half a minute is
  // fine for a seven-day window and costs one render.
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 30_000)
    return () => window.clearInterval(timer)
  }, [])

  /**
   * Watch the one walk that is still moving.
   *
   * Keyed on the id rather than on the row, so a progress update does not tear
   * the interval down and start it again. When it settles the whole list is
   * refetched once — the finished row gains a URL, a size and a digest that the
   * running row never had.
   */
  const activeId = rows?.find((row) => !settled(row.status))?.id ?? null
  useEffect(() => {
    if (activeId === null) return undefined
    const controller = new AbortController()
    const timer = window.setInterval(() => {
      getExport(activeId, controller.signal)
        .then((fresh) => {
          setRows((prev) => prev?.map((row) => (row.id === fresh.id ? fresh : row)) ?? prev)
          if (settled(fresh.status)) setReloads((n) => n + 1)
        })
        .catch(() => {
          // A dropped poll is not a finding. The row keeps the last state that
          // was read, and the next tick — or the reload button — corrects it.
        })
    }, 3000)
    return () => {
      controller.abort()
      window.clearInterval(timer)
    }
  }, [activeId])

  const reload = useCallback(() => setReloads((n) => n + 1), [])

  /** Whether any archive exists on disk — which is what makes the notice below true. */
  const anyArchive = rows?.some((row) => row.status === 'succeeded') ?? false

  const start = async () => {
    setBusy(true)
    setNotice('')
    setRefused('')
    try {
      const started = await requestExport()
      setNotice(
        started.status === 'queued' || started.status === 'running'
          ? 'Export started. This list shows its progress.'
          : `Export accepted, and the queue reports it as ${started.status}.`,
      )
      reload()
    } catch (cause) {
      setRefused(errorText(cause, 'The export was not started.'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section aria-labelledby="exports" className="mt-12">
      <h2 id="exports" className="heading">
        Export this workspace
      </h2>

      <p className="measure record mt-2 text-body-quiet">
        A ZIP file with one JSONL file for each table and a <code className="text-body">manifest.json</code>{' '}
        with the row counts.
      </p>

      <div className="mt-4 sunk">
        <p className="measure record text-body">
          <span className="keyword mr-2">All people</span> The export has the leads and messages of the
          whole workspace. Do not send it to one person who asks for their data.
        </p>
        <p className="measure record mt-3 text-body-quiet">
          It leaves out passwords, access tokens, API keys, attachments, members and reports.
        </p>
      </div>

      <p className="measure record mt-4 text-body-quiet">
        To export some groups only, use <code className="text-body">POST /api/v1/exports</code> with{' '}
        <code className="text-body">include[]</code>.
      </p>

      <div className="mt-6 flex flex-wrap items-center gap-x-4 gap-y-2">
        <button type="button" onClick={() => void start()} disabled={busy} className="action">
          {busy ? 'Requesting…' : 'Request an export'}
        </button>
        <button type="button" onClick={reload} className="plain">
          Reload
        </button>
      </div>

      <p role="status" aria-live="polite" className="record mt-2 text-body">
        {notice || ' '}
      </p>
      {refused !== '' && <p className="measure record mt-1 text-revision">{refused}</p>}
      <p className="measure record mt-1 text-body-quiet">One export runs at a time.</p>

      <h3 className="record mt-8 text-body">Archives</h3>

      {/*
        Conditional, and the condition is the point. `opsUi.Warning` carries the
        note that a warning block which is always on is a warning block nobody
        reads, so this one appears the moment an archive exists and stays
        invisible on a workspace that has never run one. When it does appear it
        sits directly above the list holding the download controls, which is
        where the sentence has to be — a fact of this size does not belong in a
        title attribute or behind a disclosure.
      */}
      {anyArchive && (
        <div className="mt-3">
          <Warning tone="attention" headline="Keep the download link private">
            <p>
              Anyone with the download link can get the file without signing in. The link works for seven
              days.
            </p>
            <p>
              The file stays on your server after the link ends. Delete it there when you do not need it.
            </p>
          </Warning>
        </div>
      )}

      {loadError !== '' && rows === null && (
        <Failed what="The list of exports did not load." detail={loadError} onRetry={reload} />
      )}
      {loadError === '' && rows === null && <Loading what="this workspace’s exports" />}

      {rows !== null && rows.length === 0 && (
        <p className="measure record mt-4 text-body-quiet">No exports yet.</p>
      )}

      {rows !== null && rows.length > 0 && (
        <ul className="mt-4">
          {rows.map((row) => (
            <li key={row.id} className="py-4">
              <Archive row={row} now={now} copy={copy} />
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

/** The ink an export's status is written in. Amber is "moving", not "wrong". */
function statusInk(status: string): string {
  switch (status) {
    case 'succeeded':
      return 'text-verified'
    case 'running':
    case 'queued':
      return 'text-conformance'
    case 'failed':
    case 'dead_lettered':
    case 'expired':
      return 'text-revision'
    default:
      return 'text-body-quiet'
  }
}

function Archive({
  row,
  now,
  copy,
}: {
  row: ExportView
  now: number
  copy: { copied: string | null; failed: boolean; copy: (key: string, text: string) => void }
}) {
  const gone = expired(row.expires_at, now)
  const downloadable = row.download_url !== null && !gone

  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p className="record text-body">Requested {stamp(row.created_at)}</p>
        <p className={`record ${statusInk(row.status)}`}>{row.status}</p>
      </div>

      {row.progress !== null && !settled(row.status) && (
        <p className="record mt-1 text-body-quiet">
          {row.progress.stage}: {row.progress.tables_done} of {row.progress.tables_total} tables,{' '}
          {row.progress.rows_written.toLocaleString()} rows
        </p>
      )}
      {row.progress === null && !settled(row.status) && (
        <p className="record mt-1 text-body-quiet">
          Waiting. If it stays here, check the workers in Operations.
        </p>
      )}

      {settled(row.status) && row.status !== 'succeeded' && (
        <p className="measure record mt-1 text-body-quiet">
          The export failed. See the reason in{' '}
          <a className="underline" href="/app/operations">
            Operations
          </a>
          .
        </p>
      )}

      {row.status === 'succeeded' && (
        <div className="mt-2">
          <dl className="record grid grid-cols-[7rem_1fr] gap-x-4 gap-y-1">
            <dt className="text-body-quiet">Finished</dt>
            <dd className="text-body">{stamp(row.finished_at)}</dd>
            <dt className="text-body-quiet">Size</dt>
            <dd className="text-body">{row.byte_size === null ? 'N/A' : bytes(row.byte_size)}</dd>
            <dt className="text-body-quiet">sha256</dt>
            <dd className="flex min-w-0 items-start gap-2">
              {row.sha256 === null ? (
                <span className="text-body-quiet">None</span>
              ) : (
                <>
                  <code className="min-w-0 break-all text-body">{row.sha256}</code>
                  <CopyButton
                    value={row.sha256}
                    label="Copy the archive digest"
                    copyKey={`sha-${row.id}`}
                    state={copy}
                    onCopy={copy.copy}
                  />
                </>
              )}
            </dd>
            <dt className="text-body-quiet">Link expires</dt>
            <dd className={gone ? 'text-revision' : 'text-body'}>
              {stamp(row.expires_at)}
              {row.expires_at !== null && ` · ${relative(row.expires_at, now)}`}
            </dd>
          </dl>

          <div className="mt-3">
            {downloadable && row.download_url !== null ? (
              <>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
                  <a href={row.download_url} className="action">
                    Download archive
                  </a>
                  <button
                    type="button"
                    onClick={() => copy.copy(`url-${row.id}`, row.download_url ?? '')}
                    className="plain"
                  >
                    {copy.copied === `url-${row.id}` ? 'Link copied' : 'Copy the signed link'}
                  </button>
                </div>
                <p className="measure record mt-2 text-conformance">
                  Anyone with this link can download the file until {stamp(row.expires_at)}.
                </p>
                {copy.failed && (
                  <p className="record mt-1 text-revision">
                    The browser blocked the copy. Select the link and copy it.
                  </p>
                )}
              </>
            ) : (
              <p className="measure record text-body-quiet">
                {row.download_url === null
                  ? 'This export finished without recording a download URL.'
                  : 'This link has ended. Start a new export.'}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
