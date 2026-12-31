import { useCallback, useEffect, useState } from 'react'
import {
  errorText,
  getCertificate,
  isAbort,
  listSubjectRequests,
  requestErasure,
  settled,
  stamp,
  type CertificateView,
  type SubjectRequestView,
} from './privacy'
import { CopyButton, Failed, Loading, useCopy } from '../infra/ui'

/**
 * Erasure: lodging the request, following the job, and reading the proof.
 *
 * The register on this screen carries **no address**, anywhere. The subject is
 * a `sha256` of the normalised address and the certificate names the same
 * digest, which is what stops a list of everyone who asked to be forgotten from
 * being a list of people. The form is the only place an address is typed, and
 * it is hashed server-side and never stored on the request.
 *
 * Erasure is irreversible and it runs in a worker, so the two moments that
 * matter are separated: the address is restated in a confirm step *before* the
 * request is lodged, and the certificate is only offered once the job has
 * actually succeeded. A `202` means the job was accepted, not performed.
 */
export default function PrivacyErasure() {
  const [rows, setRows] = useState<SubjectRequestView[] | null>(null)
  const [loadError, setLoadError] = useState('')
  const [reloads, setReloads] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    listSubjectRequests(controller.signal)
      .then((page) => {
        setRows(page.data)
        setLoadError('')
      })
      .catch((cause: unknown) => {
        if (isAbort(cause)) return
        setLoadError(errorText(cause, 'The register of subject requests did not load.'))
      })
    return () => controller.abort()
  }, [reloads])

  const reload = useCallback(() => setReloads((n) => n + 1), [])

  return (
    <section aria-labelledby="erasure" className="mt-14">
      <h2 id="erasure" className="font-display text-lg font-semibold text-body">
        Erase a person
      </h2>

      <p className="measure record mt-2 text-body-quiet">
        The most complete mechanism here, and the only subject-request type this build executes. The
        job suppresses first — a hash-only entry written <em>before</em> anything is erased, so a
        worker that dies halfway leaves somebody protected rather than erased and contactable again
        — then clears every personal column on the lead, writes a tombstone so a re-import cannot
        resurrect them, clears the messages and threads, redacts the event log, and redacts rather
        than deletes the audit chain, because deleting a row from a hash chain would destroy the
        tamper-evidence of every row after it.
      </p>

      <p className="measure record mt-3 text-body-quiet">
        It is irreversible, it covers this instance’s tables and nothing else, and it does not reach
        a database snapshot you took last week or an export archive you have already produced. Both
        are files, and the job never opens one.
      </p>

      <p className="measure record mt-3 text-body-quiet">
        Requester identity is not verified anywhere in this software. Every route behind this panel
        is authenticated as you, the operator; the subject never touches it. Checking that the
        person asking is the person the data is about happens in your intake process, before you
        fill this in.
      </p>

      <ErasureForm onLodged={reload} />

      <h3 className="record mt-8 text-body">Register</h3>
      <p className="measure record mt-1 text-body-quiet">
        Requests, newest first, identified by job. No address appears here or in the certificate.
      </p>

      {loadError !== '' && rows === null && (
        <Failed
          what="The register of subject requests did not load."
          detail={loadError}
          onRetry={reload}
        />
      )}
      {loadError === '' && rows === null && <Loading what="the register" />}

      {rows !== null && rows.length === 0 && (
        <p className="measure record mt-4 text-body-quiet">
          No erasure has been requested in this workspace.
        </p>
      )}

      {rows !== null && rows.length > 0 && (
        <ul className="mt-4 border-t border-stock-rule">
          {rows.map((row) => (
            <li key={row.id} className="border-b border-stock-rule py-4">
              <SubjectRequest row={row} />
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

// ── the form ────────────────────────────────────────────────────────────────

/**
 * Two steps, because the second one cannot be undone.
 *
 * The confirm step restates the address as typed. That is the only moment in
 * this panel where an address is shown back to somebody, and it is worth it: an
 * erasure lodged against a mistyped address erases the wrong person and issues
 * a certificate saying so.
 */
function ErasureForm({ onLodged }: { onLodged: () => void }) {
  const [email, setEmail] = useState('')
  const [note, setNote] = useState('')
  const [confirming, setConfirming] = useState(false)
  const [busy, setBusy] = useState(false)
  const [refused, setRefused] = useState('')
  const [notice, setNotice] = useState('')

  const lodge = async () => {
    setBusy(true)
    setRefused('')
    try {
      const lodged = await requestErasure(email, note)
      setNotice(
        `Erasure accepted and queued as ${lodged.id}. Accepted is not performed — watch it reach ` +
          'succeeded below, then read the certificate, before you tell anybody the request was honoured.',
      )
      setEmail('')
      setNote('')
      setConfirming(false)
      onLodged()
    } catch (cause) {
      setRefused(errorText(cause, 'The erasure was not lodged.'))
      setConfirming(false)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="mt-6 border-t border-stock-rule pt-6">
      <form
        onSubmit={(event) => {
          event.preventDefault()
          setNotice('')
          setRefused('')
          setConfirming(true)
        }}
      >
        <div className="flex flex-col gap-4 sm:max-w-md">
          <label className="record block">
            <span className="text-body-quiet">Subject’s email address</span>
            <input
              type="email"
              required
              value={email}
              onChange={(event) => {
                setEmail(event.target.value)
                setConfirming(false)
              }}
              className="record mt-1 w-full border border-stock-rule bg-stock px-3 py-2 text-body"
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="record block">
            <span className="text-body-quiet">Intake note, for the audit trail (optional)</span>
            <input
              type="text"
              value={note}
              onChange={(event) => setNote(event.target.value)}
              className="record mt-1 w-full border border-stock-rule bg-stock px-3 py-2 text-body"
            />
          </label>
        </div>

        {!confirming && (
          <button
            type="submit"
            className="record mt-4 bg-ink px-4 py-2 text-reverse transition-colors duration-150 hover:bg-ink-raised"
          >
            Request erasure
          </button>
        )}
      </form>

      {confirming && (
        <div className="mt-4 border-l-2 border-l-revision bg-stock-sunk px-5 py-4">
          <p className="measure record text-body">
            This erases <strong className="text-revision">{email}</strong> from this workspace and
            cannot be undone. Their lead row is cleared and kept, their messages and threads are
            stripped, the event and audit logs are redacted, and a suppression entry is written that
            no operator here can remove.
          </p>
          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
            <button
              type="button"
              onClick={() => void lodge()}
              disabled={busy}
              className="record bg-revision px-4 py-2 text-reverse transition-opacity duration-150 hover:opacity-90 disabled:opacity-60"
            >
              {busy ? 'Lodging…' : 'Erase this person'}
            </button>
            <button
              type="button"
              onClick={() => setConfirming(false)}
              className="record text-body-quiet transition-colors duration-150 hover:text-body"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      <p role="status" aria-live="polite" className="measure record mt-3 text-body">
        {notice || ' '}
      </p>
      {refused !== '' && <p className="measure record mt-1 text-revision">{refused}</p>}

      <p className="measure record mt-3 text-body-quiet">
        Access and rectification are the other two subject-request types, and this build refuses
        both with a 422 rather than accepting them and doing nothing — an access request that
        silently disappears leaves you believing an obligation was met that was not. There is no
        control for either above because there is nothing behind one. A subject access request is
        served here by scoping the export yourself; a rectification, by editing the lead, which
        cannot change its address.
      </p>
    </div>
  )
}

// ── one request, and its certificate ────────────────────────────────────────

function SubjectRequest({ row }: { row: SubjectRequestView }) {
  const [certificate, setCertificate] = useState<CertificateView | null>(null)
  const [refused, setRefused] = useState('')
  const [busy, setBusy] = useState(false)
  const copy = useCopy()

  const fetchCertificate = async () => {
    setBusy(true)
    setRefused('')
    try {
      setCertificate(await getCertificate(row.id))
    } catch (cause) {
      setRefused(errorText(cause, 'The certificate did not load.'))
    } finally {
      setBusy(false)
    }
  }

  const save = () => {
    if (certificate === null) return
    // Written from the response already in hand rather than fetched again: the
    // bytes a person keeps are the bytes this screen showed them.
    const blob = new Blob([JSON.stringify(certificate, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `erasure-certificate-${row.id}.json`
    link.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div>
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <p className="record text-body">Requested {stamp(row.created_at)}</p>
        <p
          className={`record ${
            row.status === 'succeeded'
              ? 'text-verified'
              : settled(row.status)
                ? 'text-revision'
                : 'text-conformance'
          }`}
        >
          {row.status}
        </p>
      </div>

      {!settled(row.status) && (
        <p className="record mt-1 text-body-quiet">
          Accepted, not yet performed. If it stays queued, the queue worker is not running.
        </p>
      )}
      {settled(row.status) && row.status !== 'succeeded' && (
        <p className="measure record mt-1 text-body-quiet">
          This erasure did not complete, so nothing certifies it. Treat the request as outstanding.
        </p>
      )}

      {row.certificate_available && certificate === null && (
        <div className="mt-2">
          <button
            type="button"
            onClick={() => void fetchCertificate()}
            disabled={busy}
            className="record text-body-quiet underline transition-colors duration-150 hover:text-body disabled:opacity-60"
          >
            {busy ? 'Fetching…' : 'Fetch the signed certificate'}
          </button>
        </div>
      )}
      {refused !== '' && <p className="measure record mt-1 text-revision">{refused}</p>}

      {certificate !== null && (
        <Certificate certificate={certificate} copy={copy} onSave={save} />
      )}
    </div>
  )
}

function Certificate({
  certificate,
  copy,
  onSave,
}: {
  certificate: CertificateView
  copy: { copied: string | null; failed: boolean; copy: (key: string, text: string) => void }
  onSave: () => void
}) {
  return (
    <div className="mt-3 border-l-2 border-l-stock-rule pl-4">
      <dl className="record grid grid-cols-[9rem_1fr] gap-x-4 gap-y-1">
        <dt className="text-body-quiet">Completed</dt>
        <dd className="text-body">{stamp(certificate.completed_at)}</dd>
        <dt className="text-body-quiet">Subject</dt>
        <dd className="flex min-w-0 items-start gap-2">
          <code className="min-w-0 break-all text-body">{certificate.subject_sha256}</code>
          <CopyButton
            value={certificate.subject_sha256}
            label="Copy the subject digest"
            copyKey={`subject-${certificate.id}`}
            state={copy}
            onCopy={copy.copy}
          />
        </dd>
        <dt className="text-body-quiet">Rows deleted</dt>
        <dd className="text-body">{certificate.rows_deleted.toLocaleString()}</dd>
        <dt className="text-body-quiet">Rows anonymised</dt>
        <dd className="text-body">{certificate.rows_anonymized.toLocaleString()}</dd>
        <dt className="text-body-quiet">Suppression kept</dt>
        <dd className={certificate.suppression_hash_retained ? 'text-verified' : 'text-revision'}>
          {certificate.suppression_hash_retained ? 'Yes' : 'No'}
        </dd>
        <dt className="text-body-quiet">Signature</dt>
        <dd className={certificate.signature_valid ? 'text-verified' : 'text-revision'}>
          {certificate.signature_valid ? 'Verifies against this instance' : 'Does not verify'}
        </dd>
      </dl>

      {!certificate.signature_valid && (
        <p className="measure record mt-2 text-revision">
          The signature no longer verifies. Either the row was edited, or the key that signed it is
          not loaded on this instance. A certificate that does not verify proves nothing, and it is
          the thing a controller most needs to know about.
        </p>
      )}

      <h4 className="record mt-4 text-body">Coverage</h4>
      <p className="measure record mt-1 text-body-quiet">
        Every table the job touched, with counts and nothing else. A zero line means the table was
        examined and had nothing to erase — recorded so the document says “we looked” rather than
        being silent about a table an auditor will ask about.
      </p>
      <div className="mt-2 overflow-x-auto">
        <table className="record w-full">
          <thead>
            <tr>
              <th scope="col" className="border-b border-stock-rule py-1 text-left font-normal text-body-quiet">
                Table
              </th>
              <th scope="col" className="border-b border-stock-rule py-1 text-right font-normal text-body-quiet">
                Deleted
              </th>
              <th scope="col" className="border-b border-stock-rule py-1 text-right font-normal text-body-quiet">
                Anonymised
              </th>
            </tr>
          </thead>
          <tbody>
            {certificate.tables_touched.map((line) => (
              <tr key={line.table}>
                <td className="border-b border-stock-rule py-1 text-body">{line.table}</td>
                <td className="border-b border-stock-rule py-1 text-right text-body">
                  {line.rows_deleted.toLocaleString()}
                </td>
                <td className="border-b border-stock-rule py-1 text-right text-body">
                  {line.rows_anonymized.toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-2">
        <button
          type="button"
          onClick={onSave}
          className="record text-body-quiet underline transition-colors duration-150 hover:text-body"
        >
          Save this certificate as JSON
        </button>
        <CopyButton
          value={certificate.signature}
          label="Copy the certificate signature"
          copyKey={`sig-${certificate.id}`}
          state={copy}
          onCopy={copy.copy}
        />
      </div>
      <p className="measure record mt-2 text-body-quiet">
        The saved file is the response as it arrived, signature included. It names no address, so it
        is a document you can hand to a regulator without disclosing who was erased.
      </p>
    </div>
  )
}
