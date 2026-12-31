import { useEffect, useState, type FormEvent } from 'react'
import { BriefcaseBusiness, Cloud, Link2, Plus } from 'lucide-react'
import { api } from '../../lib/session'
import { Panel } from './Controls'
import { errorText, pretty, time, type Page } from './model'

const destinations = {
  pipedrive: { label: 'Pipedrive', Icon: BriefcaseBusiness, host: 'https://team.pipedrive.com' },
  salesforce: { label: 'Salesforce', Icon: Cloud, host: 'https://team.my.salesforce.com' },
}
type Vendor = keyof typeof destinations
type Provider = { slug: string; enabled: boolean; base_url: string; has_key: boolean }
type Candidate = { id: string; label: string; external_id: string | null; synced_at: string | null }
type Review = {
  revision: string
  remote_label: string
  note: string | null
  applied: boolean
  changes: { field: string; current: string | null; proposed: string }[]
}
type Kind = 'contact' | 'deal'
type Mode = 'setup' | 'choose' | 'preview' | 'remove' | 'unlink'

export default function CrmConnections() {
  const [sources, setSources] = useState<Provider[]>()
  const [vendor, select] = useState<Vendor>()
  const [problem, setProblem] = useState('')
  const [version, refresh] = useState(0)
  useEffect(() => {
    const controller = new AbortController()
    setProblem('')
    void api<Page<Provider>>('providers?kind=crm', { signal: controller.signal })
      .then((page) => setSources(page.data))
      .catch((cause: unknown) => {
        if (!controller.signal.aborted) setProblem(errorText(cause))
      })
    return () => controller.abort()
  }, [version])
  const source = (key: Vendor) => sources?.find((row) => row.slug === key)
  return (
    <>
      {(Object.keys(destinations) as Vendor[]).map((key) => {
        const { label, Icon } = destinations[key]
        const linked = source(key)?.has_key
        return (
          <button key={key} className="connect-link" onClick={() => select(key)}>
            <Icon size={21} />
            <span>
              {label}
              <small>{linked ? 'Review and sync a record.' : 'Connect contacts and deals.'}</small>
            </span>
            {linked ? <Link2 size={16} /> : <Plus size={16} />}
          </button>
        )
      })}
      {vendor &&
        (problem ? (
          <Panel title={destinations[vendor].label} close={() => select(undefined)} busy={false}>
            <p role="alert">{problem}</p>
            <button className="secondary" onClick={() => refresh((n) => n + 1)}>
              Retry
            </button>
          </Panel>
        ) : !sources ? (
          <Panel title={destinations[vendor].label} close={() => select(undefined)} busy={false}>
            <p role="status">Loading connection…</p>
          </Panel>
        ) : (
          <Connection
            key={vendor}
            vendor={vendor}
            provider={source(vendor)}
            close={() => select(undefined)}
            onChanged={() => refresh((n) => n + 1)}
          />
        ))}
    </>
  )
}

function Connection({
  vendor,
  provider,
  close,
  onChanged,
}: {
  vendor: Vendor
  provider?: Provider
  close: () => void
  onChanged: () => void
}) {
  const { label, host } = destinations[vendor]
  const [mode, show] = useState<Mode>(provider?.has_key ? 'choose' : 'setup')
  const [kind, setKind] = useState<Kind>('contact')
  const [direction, setDirection] = useState<'pull' | 'push'>('pull')
  const [query, search] = useState('')
  const [rows, setRows] = useState<Candidate[]>()
  const [choice, select] = useState<Candidate>()
  const [external, setExternal] = useState('')
  const [review, setReview] = useState<Review>()
  const [version, refresh] = useState(0)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const [notice, setNotice] = useState('')
  const path = 'providers/crm/' + vendor
  const push = direction === 'push'
  const action = push ? 'Push to ' + label : 'Pull into Outhey'
  const remoteType =
    kind === 'deal'
      ? vendor === 'salesforce'
        ? 'Opportunity'
        : 'Deal'
      : vendor === 'salesforce'
        ? 'Contact'
        : 'Person'

  useEffect(() => {
    if (mode !== 'choose') return
    const controller = new AbortController()
    const timer = window.setTimeout(() => {
      const params = new URLSearchParams({ provider: vendor, kind, q: query })
      void api<Candidate[]>('crm_sync?' + params.toString(), { signal: controller.signal })
        .then((data) => {
          if (!controller.signal.aborted) setRows(data)
        })
        .catch((cause: unknown) => {
          if (!controller.signal.aborted) setProblem(errorText(cause))
        })
    }, 180)
    return () => {
      window.clearTimeout(timer)
      controller.abort()
    }
  }, [version, mode, vendor, query, kind])

  function reset() {
    setProblem('')
    setRows(undefined)
    select(undefined)
    setExternal('')
    setReview(undefined)
  }
  function go(next: Mode) {
    setProblem('')
    setNotice('')
    show(next)
  }
  async function run(op: () => Promise<void>) {
    if (busy) return
    setBusy(true)
    setProblem('')
    setNotice('')
    try {
      await op()
    } catch (cause) {
      setProblem(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  function connect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    void run(async () => {
      await api(path, {
        method: 'PUT',
        body: JSON.stringify({
          display_name: label,
          enabled: true,
          api_key: String(data.get('token')).trim(),
          base_url: String(data.get('origin')).trim(),
        }),
      })
      onChanged()
      reset()
      show('choose')
      setNotice('Connection saved. Preview a record to check access.')
    })
  }
  function selection() {
    return { provider: vendor, kind, direction, local_id: choice?.id, external_id: external.trim() }
  }
  async function preview() {
    const result = await api<Review>('crm_sync', { method: 'POST', body: JSON.stringify(selection()) })
    setReview(result)
    show('preview')
  }
  async function apply() {
    if (!review) return
    const result = await api<Review>('crm_sync', {
      method: 'POST',
      body: JSON.stringify({ ...selection(), confirm_revision: review.revision }),
    })
    if (!result.applied) {
      setProblem('Preview the record again.')
      return
    }
    setNotice(
      'Records linked. Fields changed in ' + (push ? label : 'Outhey') + ' · ' + result.changes.length,
    )
    reset()
    show('choose')
    refresh((n) => n + 1)
  }
  return (
    <Panel title={label} close={close} busy={busy} error={problem}>
      {notice && <p role="status">{notice}</p>}
      {mode === 'setup' && (
        <form className="connect-form" onSubmit={connect}>
          <p>
            Use an OAuth access token with read and update access to the records you want to sync. Replace
            the token here when it expires.
          </p>
          <label>
            Account URL
            <input name="origin" type="url" placeholder={host} defaultValue={provider?.base_url} required />
          </label>
          <label>
            Access token
            <input name="token" type="password" autoComplete="new-password" maxLength={8192} required />
          </label>
          <div className="connect-actions">
            {provider && (
              <button type="button" className="secondary" disabled={busy} onClick={() => go('choose')}>
                Cancel
              </button>
            )}
            <button className="action" disabled={busy}>
              {busy ? 'Saving…' : 'Save connection'}
            </button>
          </div>
        </form>
      )}
      {mode === 'choose' && (
        <>
          <div>
            <p>{provider?.base_url}</p>
            <div className="connect-line">
              <button className="connect-button" disabled={busy} onClick={() => go('setup')}>
                Replace token
              </button>
              <button className="connect-button" disabled={busy} onClick={() => go('remove')}>
                Disconnect
              </button>
            </div>
          </div>
          <form
            className="connect-form"
            onSubmit={(event) => {
              event.preventDefault()
              void run(preview)
            }}
          >
            <p>
              Sync one existing record. Preview reads the record from {label}. No changes occur until you
              confirm.
            </p>
            <div className="connect-fields">
              <label>
                Record type
                <select
                  value={kind}
                  disabled={busy}
                  onChange={(event) => {
                    reset()
                    search('')
                    setKind(event.target.value === 'deal' ? 'deal' : 'contact')
                  }}
                >
                  <option value="contact">Contact</option>
                  <option value="deal">Deal</option>
                </select>
              </label>
              <label>
                Direction
                <select
                  value={direction}
                  disabled={busy}
                  onChange={(event) => setDirection(event.target.value === 'push' ? 'push' : 'pull')}
                >
                  <option value="pull">Pull into Outhey</option>
                  <option value="push">Push to {label}</option>
                </select>
              </label>
            </div>
            <label>
              Search Outhey
              <input
                type="search"
                placeholder={kind === 'contact' ? 'Lead email' : 'Deal title'}
                value={query}
                disabled={busy}
                onChange={(event) => {
                  reset()
                  search(event.target.value)
                }}
              />
            </label>
            <label>
              Outhey record
              <select
                required
                value={choice?.id ?? ''}
                disabled={busy || !rows?.length}
                onChange={(event) => {
                  const selected = rows?.find((item) => item.id === event.target.value)
                  select(selected)
                  setExternal(selected?.external_id ?? '')
                }}
              >
                <option value="">
                  {!rows ? 'Loading…' : rows.length ? 'Select a record' : 'No matching records'}
                </option>
                {rows?.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.label} · {item.id.slice(-6)}
                    {item.external_id ? ' · Linked' : ''}
                  </option>
                ))}
              </select>
            </label>
            <label>
              {label} {remoteType} ID
              <input
                required
                value={external}
                readOnly={Boolean(choice?.external_id)}
                disabled={busy}
                onChange={(event) => setExternal(event.target.value)}
                placeholder={vendor === 'salesforce' ? '15 or 18 characters' : 'Numeric ID'}
              />
            </label>
            {choice?.external_id && (
              <div className="connect-head">
                <small>Last sync · {time(choice.synced_at)}</small>
                <button
                  className="connect-button"
                  type="button"
                  disabled={busy}
                  onClick={() => go('unlink')}
                >
                  Remove link
                </button>
              </div>
            )}
            {kind === 'contact' && <small>The primary email must match the Outhey lead.</small>}
            <div className="connect-actions">
              <button className="action" disabled={busy || !choice || !external.trim()}>
                {busy ? 'Reading…' : 'Preview changes'}
              </button>
            </div>
          </form>
        </>
      )}
      {mode === 'preview' && review && (
        <>
          <div>
            <h3>{action}</h3>
            <p>Outhey · {choice?.label}</p>
            <p>
              {label} · {review.remote_label} · {external}
            </p>
          </div>
          {review.changes.length ? (
            <div className="connect-choices">
              {review.changes.map((change) => (
                <div key={change.field} className="connect-detail">
                  <h3>{pretty(change.field)}</h3>
                  <p>
                    {change.current || 'Empty'} → {change.proposed}
                  </p>
                </div>
              ))}
            </div>
          ) : (
            <p>No field changes. Save the ID link for the next sync.</p>
          )}
          {review.note && <p>{review.note}</p>}
          <p>Only the fields above will change. Both records stay in place.</p>
          <div className="connect-actions">
            <button className="secondary" disabled={busy} onClick={() => go('choose')}>
              Back
            </button>
            <button className="action" disabled={busy} onClick={() => void run(apply)}>
              {busy ? 'Saving…' : review.changes.length ? action : 'Save link'}
            </button>
          </div>
        </>
      )}
      {(mode === 'unlink' || mode === 'remove') && (
        <>
          <p>
            {mode === 'remove'
              ? 'Disconnect this account for everyone in the workspace?'
              : 'Remove the link to ' + external + '?'}{' '}
            Both records stay in place.
          </p>
          <div className="connect-actions">
            <button className="secondary" disabled={busy} onClick={() => go('choose')}>
              Cancel
            </button>
            <button
              className="action"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  if (mode === 'remove') {
                    await api(path, { method: 'DELETE' })
                    onChanged()
                    close()
                  } else {
                    await api('crm_sync/unlink', { method: 'POST', body: JSON.stringify(selection()) })
                    reset()
                    show('choose')
                    setNotice('Link removed.')
                  }
                })
              }
            >
              {mode === 'remove' ? 'Disconnect' : 'Remove link'}
            </button>
          </div>
        </>
      )}
    </Panel>
  )
}
