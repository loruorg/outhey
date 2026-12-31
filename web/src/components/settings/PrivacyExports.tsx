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
          ? 'Export queued. The walk happens in the queue worker; this list follows it.'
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
      <h2 id="exports" className="font-display text-lg font-semibold text-body">
        Export this workspace
      </h2>

      <p className="measure record mt-2 text-body-quiet">
        A zip of JSONL — one file per table, one JSON object per line — with a{' '}
        <code className="text-body">manifest.json</code> that records the product version, the
        migration count it was dumped at, and every file with its row count. Structured, commonly
        used and machine-readable: that is the Art. 20 test, and this passes it.
      </p>

      <div className="mt-4 border-l-2 border-l-stock-rule pl-4">
        <p className="measure record text-body">
          <span className="keyword mr-2">Workspace, not subject</span>
          This is an export of the whole workspace. It is not a per-subject bundle, and no part of
          this panel makes it one. It holds every lead, both bodies of every message, your
          suppression list and your own operational configuration — so handing it whole to somebody
          who asked for <em>their</em> data would disclose other people’s, which is a breach rather
          than a response. Scoping it to one subject is real work and nothing here has done it for
          you.
        </p>
        <p className="measure record mt-3 text-body-quiet">
          It also holds less than a copy of your database. No mailbox password, OAuth token, DKIM
          private key or API key hash: an export exists to make leaving possible, not to make a
          stolen archive into a working copy of somebody’s mail. Raw MIME, attachment bytes,
          analytics rollups, users, members and API keys are outside the walk entirely.{' '}
          <code className="text-body">manifest.json</code> is the authoritative statement of what
          your archive holds, and its row counts are what the archive <em>got</em> — compare them
          against your own <code className="text-body">select count(*)</code> before an archive
          matters to you.
        </p>
      </div>

      <p className="measure record mt-4 text-body-quiet">
        Narrowing an archive to named groups is an API-only option. <code className="text-body">POST /api/v1/exports</code>{' '}
        takes an <code className="text-body">include[]</code> array, and a group name this build
        cannot honour earns a 422 listing the ones it can — a more reliable answer than any list
        restated here.
      </p>

      <div className="mt-6 flex flex-wrap items-center gap-x-4 gap-y-2">
        <button
          type="button"
          onClick={() => void start()}
          disabled={busy}
          className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised disabled:opacity-60"
        >
          {busy ? 'Requesting…' : 'Request an export'}
        </button>
        <button
          type="button"
          onClick={reload}
          className="record text-body-quiet transition-colors duration-150 hover:text-body"
        >
          Reload
        </button>
      </div>

      <p role="status" aria-live="polite" className="record mt-2 text-body">
        {notice || ' '}
      </p>
      {refused !== '' && <p className="measure record mt-1 text-revision">{refused}</p>}
      <p className="measure record mt-1 text-body-quiet">
        One export runs per workspace at a time. A second request while one is queued is absorbed
        and answers with the job already in flight, rather than walking the same tables twice.
      </p>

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
          <Warning tone="attention" headline="A download link is a credential">
            <p>
              The archive is personal data — leads, message bodies, your suppression list — and its
              download URL is signed rather than authenticated. Anyone the link reaches can fetch
              the whole workspace with no session and no API key, until the signature expires seven
              days after the export finished. Treat the link exactly as you would treat the file.
            </p>
            <p>
              Nothing in this build deletes the archive. The URL stops working; the file stays where
              the export wrote it, holding every lead and every message as of the day it ran, and an
              erasure performed afterwards does not reach it. Pruning that directory is yours.
            </p>
          </Warning>
        </div>
      )}

      {loadError !== '' && rows === null && (
        <Failed what="The list of exports did not load." detail={loadError} onRetry={reload} />
      )}
      {loadError === '' && rows === null && <Loading what="this workspace’s exports" />}

      {rows !== null && rows.length === 0 && (
        <p className="measure record mt-4 text-body-quiet">
          No export has been run in this workspace. The first one will appear here while it walks.
        </p>
      )}

      {rows !== null && rows.length > 0 && (
        <ul className="mt-4 border-t border-stock-rule">
          {rows.map((row) => (
            <li key={row.id} className="border-b border-stock-rule py-4">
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
          {row.progress.stage} — {row.progress.tables_done} of {row.progress.tables_total} tables,{' '}
          {row.progress.rows_written.toLocaleString()} rows written
        </p>
      )}
      {row.progress === null && !settled(row.status) && (
        <p className="record mt-1 text-body-quiet">
          Queued. Progress appears once the worker claims it; if it never does, the queue worker is
          not running.
        </p>
      )}

      {settled(row.status) && row.status !== 'succeeded' && (
        <p className="measure record mt-1 text-body-quiet">
          No archive was written. This export is a queue job — its failure detail, attempts and
          dead-letter state are on <a className="underline" href="/app/operations">Operations</a>.
        </p>
      )}

      {row.status === 'succeeded' && (
        <div className="mt-2">
          <dl className="record grid grid-cols-[7rem_1fr] gap-x-4 gap-y-1">
            <dt className="text-body-quiet">Finished</dt>
            <dd className="text-body">{stamp(row.finished_at)}</dd>
            <dt className="text-body-quiet">Size</dt>
            <dd className="text-body">{row.byte_size === null ? '—' : bytes(row.byte_size)}</dd>
            <dt className="text-body-quiet">sha256</dt>
            <dd className="flex min-w-0 items-start gap-2">
              {row.sha256 === null ? (
                <span className="text-body-quiet">—</span>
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
                  <a
                    href={row.download_url}
                    className="record bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
                  >
                    Download archive
                  </a>
                  <button
                    type="button"
                    onClick={() => copy.copy(`url-${row.id}`, row.download_url ?? '')}
                    className="record text-body-quiet transition-colors duration-150 hover:text-body"
                  >
                    {copy.copied === `url-${row.id}` ? 'Link copied' : 'Copy the signed link'}
                  </button>
                </div>
                <p className="measure record mt-2 text-conformance">
                  This link is the credential. It carries no session and no key — anyone who has it
                  can download the whole archive until {stamp(row.expires_at)}. Copying it puts a
                  copy of this workspace on your clipboard.
                </p>
                {copy.failed && (
                  <p className="record mt-1 text-revision">
                    The clipboard refused. On a plain-HTTP install the browser blocks it — select
                    the link and copy it by hand.
                  </p>
                )}
              </>
            ) : (
              <p className="measure record text-body-quiet">
                {row.download_url === null
                  ? 'This export finished without recording a download URL.'
                  : 'The signature on this link has expired, so the endpoint answers 410. Request a new export; the file itself is still on disk where this one wrote it.'}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
