import { useEffect, useState, type FormEvent } from 'react'
import { ArrowUpRight, Check, FolderInput, LoaderCircle, Mail, Search } from 'lucide-react'
import { api, apiFetch } from '../../lib/session'
import { authorize, ProbeReport, type Probe } from './MailboxConnection'
import './MailboxControls.css'

type Source = 'manual' | 'batch'
type Protocol = 'imap' | 'smtp'
interface Host {
  host: string
  port: number
  security: 'tls' | 'starttls'
}
type Settings = Record<Protocol, Host>
/** Providers whose sign-in this server has an app for. */
type SignIn = Record<'google' | 'microsoft', boolean>
const gmail: Settings = {
  imap: { host: 'imap.gmail.com', port: 993, security: 'tls' },
  smtp: { host: 'smtp.gmail.com', port: 465, security: 'tls' },
}
interface Batch {
  dry_run: boolean
  rows: { line: number; email: string; status: string; error_code: string | null; imap: Host; smtp: Host }[]
  rejected: { line: number; detail: string }[]
  failed: number
  connected: number
  probes_queued: number
}

function Endpoint({ protocol, endpoint, shared }: { protocol: Protocol; endpoint: Host; shared: boolean }) {
  const label = protocol.toUpperCase()
  return (
    <fieldset>
      <legend>
        {protocol === 'imap' ? 'Incoming mail' : 'Outgoing mail'} · {label}
      </legend>
      <div className="mail-host">
        <label>
          Server
          <input
            type="text"
            name={protocol + 'Host'}
            defaultValue={endpoint.host}
            autoComplete="off"
            required
            spellCheck={false}
          />
        </label>
        <label>
          Port
          <input
            type="number"
            name={protocol + 'Port'}
            min={1}
            max={65535}
            defaultValue={endpoint.port}
            required
          />
        </label>
        <label>
          Security
          <select name={protocol + 'Security'} defaultValue={endpoint.security}>
            <option value="tls">TLS</option>
            <option value="starttls">STARTTLS</option>
          </select>
        </label>
      </div>
      <div className="mail-fields">
        <label>
          Username
          <input
            name={protocol + 'User'}
            autoComplete="off"
            spellCheck={false}
            placeholder="Use email address"
          />
        </label>
        {!shared && (
          <label>
            {label} password
            <input name={protocol + 'Pass'} type="password" autoComplete="new-password" required />
          </label>
        )}
      </div>
    </fieldset>
  )
}
function server(data: FormData, protocol: Protocol) {
  return {
    host: data.get(protocol + 'Host'),
    port: Number(data.get(protocol + 'Port')),
    security: data.get(protocol + 'Security'),
    username: data.get(protocol + 'User') || undefined,
    password: data.get(protocol + 'Pass') || undefined,
  }
}

export default function ConnectMailboxes({
  existingAddresses,
  onConnected,
}: {
  existingAddresses: ReadonlySet<string>
  onConnected: () => void
}) {
  const [busy, setBusy] = useState('')
  const [failure, setFailure] = useState('')
  const [notice, setNotice] = useState('')
  const [source, setSource] = useState<Source>('manual')
  const [shared, setShared] = useState(true)
  const [probe, setProbe] = useState<Probe | null>(null)
  const [batch, setBatch] = useState<Batch | null>(null)
  const [paste, setPaste] = useState('')
  const [format, setFormat] = useState<'paste' | 'csv'>('paste')
  const [email, setEmail] = useState('')
  const [candidates, setCandidates] = useState<Settings[]>([])
  const [choice, setChoice] = useState(0)
  const [revision, setRevision] = useState(0)
  const [signIn, setSignIn] = useState<SignIn>()
  const [appPassword, setAppPassword] = useState(false)
  useEffect(() => {
    const controller = new AbortController()
    api<{ providers_configured: { google_oauth: boolean; microsoft_oauth: boolean } }>('system/info', {
      signal: controller.signal,
    })
      .then(({ providers_configured: apps }) =>
        setSignIn({ google: apps.google_oauth, microsoft: apps.microsoft_oauth }),
      )
      // Without the answer, the form for server settings still works for each mailbox.
      .catch(() => undefined)
    return () => controller.abort()
  }, [])
  const chosen = candidates[choice]

  async function run(name: string, work: () => Promise<void>) {
    if (busy) return
    setBusy(name)
    setNotice('')
    setFailure('')
    setProbe(null)
    try {
      await work()
    } catch (error) {
      setFailure(error instanceof Error ? error.message : 'Check your connection and try again.')
    } finally {
      setBusy('')
    }
  }

  function downloadTemplate() {
    void run('Preparing the CSV template', async () => {
      const response = await apiFetch('/api/v1/mailboxes/bulk_connect/template')
      if (!response.ok)
        throw new Error('Could not download the template. Check your workspace and try again.')
      const link = document.createElement('a')
      link.href = URL.createObjectURL(await response.blob())
      link.download = 'mailboxes.csv'
      link.click()
      window.setTimeout(() => URL.revokeObjectURL(link.href), 1000)
    })
  }

  function discover() {
    void run('Checking the mail servers', async () => {
      const found = await api<{ candidates: Settings[] }>('/api/v1/mailboxes/imap/discover', {
        method: 'POST',
        body: JSON.stringify({ email }),
      })
      setCandidates(found.candidates)
      setChoice(0)
      setRevision((n) => n + 1)
      setNotice('Check both server names before you enter a password.')
    })
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const data = new FormData(form)
    void run('Checking IMAP and SMTP', async () => {
      const response = await api<{
        mailbox: { status: string }
        connection_test: Probe | null
        connection_test_skipped?: string | null
      }>('/api/v1/mailboxes/imap', {
        method: 'POST',
        body: JSON.stringify({
          email,
          imap: server(data, 'imap'),
          smtp: server(data, 'smtp'),
          use_same_password: shared,
          daily_campaign_limit: Number(data.get('limit')),
        }),
      })
      form.reset()
      setEmail('')
      setCandidates(appPassword ? [gmail] : [])
      setRevision((n) => n + 1)
      setShared(true)
      setProbe(response.connection_test)
      setNotice(
        response.mailbox.status === 'active'
          ? 'Mailbox connected. Warmup is off.'
          : (response.connection_test_skipped ??
              'Mailbox saved. Open the mailbox to check its connection.'),
      )
      onConnected()
    })
  }

  function importBatch() {
    const preview = !batch?.dry_run
    void run(preview ? 'Checking addresses' : 'Connecting mailboxes', async () => {
      const report = await api<Batch>('/api/v1/mailboxes/bulk_connect', {
        method: 'POST',
        body: JSON.stringify({ [format]: paste, dry_run: preview }),
      })
      setBatch(report)
      if (!preview) {
        setPaste('')
        setNotice(
          report.connected +
            ' connected, ' +
            report.probes_queued +
            (report.probes_queued === 1 ? ' check queued, ' : ' checks queued, ') +
            report.failed +
            ' failed.',
        )
        onConnected()
      }
    })
  }
  const duplicate = existingAddresses.has(email.trim().toLowerCase())
  const locked = Boolean(busy)
  return (
    <section className="mail-controls mail-connect">
      <h2>Connect a mailbox</h2>
      <p>Choose where the mailbox is. You can start warmup after the connection check.</p>
      <div className="mail-providers">
        {signIn && (
          <button
            type="button"
            className="mail-button"
            disabled={locked}
            aria-pressed={signIn.google ? undefined : source === 'manual' && appPassword}
            onClick={() => {
              if (signIn.google) return void run('Opening Google', () => authorize('google_oauth'))
              setSource('manual')
              setAppPassword(true)
              setCandidates([gmail])
              setChoice(0)
              setRevision((n) => n + 1)
            }}
          >
            Google
            {signIn.google && <ArrowUpRight size={16} aria-hidden="true" />}
          </button>
        )}
        {signIn?.microsoft && (
          <button
            type="button"
            className="mail-button"
            disabled={locked}
            onClick={() => void run('Opening Microsoft', () => authorize('microsoft_oauth'))}
          >
            Microsoft 365
            <ArrowUpRight size={16} aria-hidden="true" />
          </button>
        )}
        <button
          type="button"
          className="mail-button"
          disabled={locked}
          aria-pressed={source === 'manual' && !appPassword}
          onClick={() => {
            setSource('manual')
            if (appPassword) setCandidates([])
            setAppPassword(false)
            setRevision((n) => n + 1)
          }}
        >
          <Mail size={16} aria-hidden="true" />
          IMAP and SMTP
        </button>
        <button
          type="button"
          className="mail-button"
          disabled={locked}
          aria-pressed={source === 'batch'}
          onClick={() => setSource('batch')}
        >
          <FolderInput size={16} aria-hidden="true" />
          Import in bulk
        </button>
      </div>
      {busy && (
        <p className="mail-status" role="status">
          <LoaderCircle size={17} className="mail-spin" aria-hidden="true" />
          {busy}
        </p>
      )}
      {failure && <p role="alert">{failure}</p>}
      {notice && (
        <p className="mail-status" role="status">
          {notice}
        </p>
      )}
      {probe && <ProbeReport probe={probe} />}
      {source === 'manual' ? (
        <form onSubmit={submit}>
          <fieldset disabled={locked}>
            {appPassword && (
              <p>
                Google needs an app password here, not the password of the account. Turn on 2-Step
                Verification, then{' '}
                <a href="https://myaccount.google.com/apppasswords" target="_blank" rel="noreferrer">
                  create an app password
                </a>{' '}
                and enter its 16 letters below.
              </p>
            )}
            <div className="mail-inline">
              <label>
                Email address
                <input
                  required
                  type="email"
                  autoComplete="off"
                  placeholder="you@example.com"
                  value={email}
                  onChange={(event) => {
                    setEmail(event.target.value)
                    if (candidates.length && !appPassword) {
                      setCandidates([])
                      setChoice(0)
                      setRevision((n) => n + 1)
                    }
                  }}
                />
              </label>
              {!appPassword && (
                <button
                  type="button"
                  className="mail-button"
                  disabled={!email.includes('@') || duplicate}
                  onClick={discover}
                >
                  <Search size={16} aria-hidden="true" />
                  Find servers
                </button>
              )}
            </div>
            {duplicate && <p role="alert">This address is already connected. Select it in Mailboxes.</p>}
            <div key={revision}>
              {candidates.length > 1 && (
                <label>
                  Suggested settings
                  <select value={choice} onChange={(event) => setChoice(Number(event.target.value))}>
                    {candidates.map((c, i) => (
                      <option key={c.imap.host + c.smtp.host} value={i}>
                        {c.imap.host} / {c.smtp.host}
                      </option>
                    ))}
                  </select>
                </label>
              )}
              <Endpoint
                key={'imap' + choice}
                protocol="imap"
                endpoint={chosen?.imap ?? { host: '', port: 993, security: 'tls' }}
                shared={false}
              />
              <label className="mail-check">
                <input
                  type="checkbox"
                  checked={shared}
                  onChange={(event) => setShared(event.target.checked)}
                />
                Use the IMAP password for SMTP
              </label>
              <Endpoint
                key={'smtp' + choice}
                protocol="smtp"
                endpoint={chosen?.smtp ?? { host: '', port: 587, security: 'starttls' }}
                shared={shared}
              />
            </div>
            <div className="mail-inline">
              <label>
                Campaign emails per day
                <input type="number" name="limit" min={0} max={2000} defaultValue={20} required />
              </label>
              <button type="submit" className="mail-button mail-submit" disabled={duplicate}>
                <Check size={16} aria-hidden="true" />
                Connect and check
              </button>
            </div>
          </fieldset>
        </form>
      ) : (
        <div>
          <label>
            Import format
            <select
              value={format}
              disabled={locked}
              onChange={(event) => {
                setFormat(event.target.value === 'csv' ? 'csv' : 'paste')
                setBatch(null)
                setPaste('')
              }}
            >
              <option value="paste">One address and password per line</option>
              <option value="csv">CSV with column names</option>
            </select>
          </label>
          {format === 'csv' && (
            <>
              <label>
                CSV file
                <input
                  type="file"
                  accept=".csv,text/csv"
                  disabled={locked}
                  onChange={(event) => {
                    const file = event.target.files?.item(0)
                    if (!file) return
                    setBatch(null)
                    setPaste('')
                    void run('Reading the file', async () => {
                      const body = await file.text()
                      setPaste(body)
                    })
                  }}
                />
              </label>
              <button type="button" className="mail-button" onClick={downloadTemplate} disabled={locked}>
                Download the CSV template
              </button>
            </>
          )}
          <p className="mt-3">
            Check the server names before you connect. Imports accept up to 5,000 rows.
          </p>
          <label>
            Mailbox details
            <textarea
              rows={5}
              spellCheck={false}
              autoComplete="off"
              disabled={locked}
              value={paste}
              placeholder={format === 'paste' ? 'address:password' : 'Paste the CSV here.'}
              onChange={(event) => {
                setPaste(event.target.value)
                setBatch(null)
              }}
            />
          </label>
          <button
            type="button"
            className="mail-button mail-submit"
            onClick={importBatch}
            disabled={
              locked ||
              !paste.trim() ||
              Boolean(batch?.dry_run && (!batch.rows.length || batch.rejected.length))
            }
          >
            {batch?.dry_run ? 'Connect ' + batch.rows.length + ' mailboxes' : 'Check before import'}
          </button>
          {batch && (
            <div className="mt-4">
              {batch.rejected.map((row) => (
                <p role="alert" key={row.line}>
                  Line {row.line}. Check the address, password and column order.
                </p>
              ))}
              {batch.rows.map((row) => (
                <p key={row.line}>
                  {row.line}. {row.email} · {row.imap.host} / {row.smtp.host} ·{' '}
                  {row.error_code?.replaceAll('_', ' ') ?? row.status}
                </p>
              ))}
            </div>
          )}
        </div>
      )}
    </section>
  )
}
