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
      <h2 id="erasure" className="heading">
        Erase a person
      </h2>

      <p className="measure record mt-2 text-body-quiet">
        Outhey blocks the address first. Then it removes the personal data from the lead, the messages and
        the event log. A later import cannot bring the person back.
      </p>

      <p className="measure record mt-3 text-body-quiet">
        You cannot undo an erasure. It does not change your database backups or the exports that you
        downloaded.
      </p>

      <p className="measure record mt-3 text-body-quiet">
        Check that the request comes from the person. Outhey cannot check this.
      </p>

      <ErasureForm onLodged={reload} />

      <h3 className="record mt-8 text-body">Register</h3>
      <p className="measure record mt-1 text-body-quiet">
        Newest first. This list and the certificate show no address.
      </p>

      {loadError !== '' && rows === null && (
        <Failed what="The register of subject requests did not load." detail={loadError} onRetry={reload} />
      )}
      {loadError === '' && rows === null && <Loading what="the register" />}

      {rows !== null && rows.length === 0 && (
        <p className="measure record mt-4 text-body-quiet">No requests yet.</p>
      )}

      {rows !== null && rows.length > 0 && (
        <ul className="mt-4">
          {rows.map((row) => (
            <li key={row.id} className="py-4">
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
        `Erasure accepted as ${lodged.id}. Wait until it shows ` +
          'succeeded below before you tell the person.',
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
    <div className="mt-5">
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
            <span className="text-body-quiet">Email address</span>
            <input
              type="email"
              required
              value={email}
              onChange={(event) => {
                setEmail(event.target.value)
                setConfirming(false)
              }}
              className="field mt-1 w-full"
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="record block">
            <span className="text-body-quiet">Note (optional)</span>
            <input
              type="text"
              value={note}
              onChange={(event) => setNote(event.target.value)}
              className="field mt-1 w-full"
            />
          </label>
        </div>

        {!confirming && (
          <button type="submit" className="action mt-4">
            Request erasure
          </button>
        )}
      </form>

      {confirming && (
        <div className="mt-4 sunk">
          <p className="measure record text-body">
            This erases <strong className="text-revision">{email}</strong> from this workspace. You cannot
            undo it. The address stays blocked, and nobody can unblock it.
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
            <button type="button" onClick={() => setConfirming(false)} className="plain">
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
        For a request to see the data, make an export and take out the data of other people. To correct
        data, edit the lead.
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
          Waiting. If it stays here, check the workers in Operations.
        </p>
      )}
      {settled(row.status) && row.status !== 'succeeded' && (
        <p className="measure record mt-1 text-body-quiet">This erasure did not finish. Start it again.</p>
      )}

      {row.certificate_available && certificate === null && (
        <div className="mt-2">
          <button
            type="button"
            onClick={() => void fetchCertificate()}
            disabled={busy}
            className="plain underline"
          >
            {busy ? 'Fetching…' : 'Fetch the signed certificate'}
          </button>
        </div>
      )}
      {refused !== '' && <p className="measure record mt-1 text-revision">{refused}</p>}

      {certificate !== null && <Certificate certificate={certificate} copy={copy} onSave={save} />}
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
    <div className="mt-3 sunk">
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
        <dt className="text-body-quiet">Rows without personal data now</dt>
        <dd className="text-body">{certificate.rows_anonymized.toLocaleString()}</dd>
        <dt className="text-body-quiet">Address blocked</dt>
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
          The signature of this certificate is not valid. The record was changed, or the server does not
          have the signing key.
        </p>
      )}

      <h4 className="record mt-4 text-body">Coverage</h4>
      <p className="measure record mt-1 text-body-quiet">
        Each table and the number of rows changed. Zero means that the table had no data about the person.
      </p>
      <div className="mt-2 overflow-x-auto">
        <table className="record w-full">
          <thead>
            <tr>
              <th
                scope="col"
                className="border-b border-stock-rule py-1 text-left font-normal text-body-quiet"
              >
                Table
              </th>
              <th
                scope="col"
                className="border-b border-stock-rule py-1 text-right font-normal text-body-quiet"
              >
                Deleted
              </th>
              <th
                scope="col"
                className="border-b border-stock-rule py-1 text-right font-normal text-body-quiet"
              >
                Anonymized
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
        <button type="button" onClick={onSave} className="plain underline">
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
        The file contains no address, so you can give it to an authority.
      </p>
    </div>
  )
}
