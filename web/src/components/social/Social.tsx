import { useEffect, useRef, useState } from 'react'
import {
  ArrowUpRight,
  Check,
  ChevronDown,
  KeyRound,
  LoaderCircle,
  Radio,
  RefreshCw,
  Settings2,
  Unplug,
} from 'lucide-react'
import { message, name, network, social, toggle } from './api'
import type { Account, Link, Status } from './api'
import Compose from './Compose'
import History from './History'

function Connect({ onConnected, manage }: { onConnected: () => Promise<void>; manage: boolean }) {
  const [keyOpen, setKeyOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function connect(key?: string) {
    if (busy) return
    setBusy(true)
    setError('')
    try {
      if (key === undefined) {
        const { url } = await social.authorize()
        location.assign(url)
        return
      }
      await social.key(key)
      await onConnected()
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <section className="social-panel social-connect" aria-busy={busy}>
      <Radio size={58} strokeWidth={1.4} className="social-radio" aria-hidden="true" />
      <h2>Post now or schedule ahead</h2>
      <p>
        Choose which accounts your team can use. ViceVox publishes scheduled posts even when your Outhey
        server is offline.
      </p>
      {manage ? (
        <>
          <div className="social-row">
            <button className="action" disabled={busy} onClick={() => void connect()}>
              Connect ViceVox <ArrowUpRight size={16} />
            </button>
            <button className="social-text" aria-expanded={keyOpen} onClick={() => setKeyOpen(!keyOpen)}>
              <KeyRound size={15} /> Use an API key
            </button>
          </div>
          {keyOpen && (
            <form
              className="social-stack"
              onSubmit={(event) => {
                event.preventDefault()
                const form = event.currentTarget
                const key = String(new FormData(form).get('key') ?? '').trim()
                form.reset()
                if (key) void connect(key)
              }}
            >
              <label>
                ViceVox API key
                <input autoComplete="off" type="password" name="key" required maxLength={2048} />
              </label>
              <p>
                In ViceVox, give the key <code>content_read</code> and <code>content_publish</code> access
                to one workspace.
              </p>
              <button className="secondary" disabled={busy}>
                Connect with this key
              </button>
            </form>
          )}
          <a className="social-text" href="https://vicevox.com/app" target="_blank" rel="noreferrer">
            Open ViceVox <ArrowUpRight size={14} />
          </a>
        </>
      ) : (
        <p>A workspace owner or admin can connect ViceVox.</p>
      )}
      {error && <p role="alert">{error}</p>}
    </section>
  )
}

function Access({
  link,
  accounts,
  reload,
}: {
  link: Link
  accounts: Account[]
  reload: (note: string) => Promise<void>
}) {
  const [ids, setIds] = useState(link.account_ids)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const group = accounts.find((item) => ids.includes(item.id))?.workspace_id
  const unavailable = ids.filter((id) => !accounts.some((item) => item.id === id))

  async function save() {
    setSaving(true)
    setError('')
    try {
      await social.select(link, ids)
      await reload('Account access saved.')
    } catch (cause) {
      setError(message(cause))
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="social-stack">
      <h3>Team access</h3>
      {accounts.length > 0 ? (
        <p>
          Choose accounts from one ViceVox workspace. Editors can use its media library and manage posts on
          these accounts.
        </p>
      ) : (
        <p>Connect a social account in ViceVox, then refresh this page.</p>
      )}
      <div className="social-options">
        {accounts.map((item) => (
          <label key={item.id}>
            <input
              type="checkbox"
              checked={ids.includes(item.id)}
              disabled={saving || Boolean(group && group !== item.workspace_id)}
              onChange={() => setIds(toggle(ids, item.id))}
            />
            <span>
              {network(item)} <small>{name(item)}</small>
            </span>
            {item.status !== 'active' && <small>{item.status.replaceAll('_', ' ')}</small>}
          </label>
        ))}
        {unavailable.map((id) => (
          <label key={id}>
            <input type="checkbox" checked onChange={() => setIds(toggle(ids, id))} disabled={saving} />
            Unavailable account {id.slice(-8)}
          </label>
        ))}
      </div>
      {accounts.length + unavailable.length > 0 && (
        <div className="social-row">
          <button
            className="action"
            disabled={saving || unavailable.length > 0}
            onClick={() => void save()}
          >
            Save accounts
          </button>
          {ids.length > 0 && (
            <button className="social-text" disabled={saving} onClick={() => setIds([])}>
              Clear selection
            </button>
          )}
        </div>
      )}
      {error && <p role="alert">{error}</p>}
    </section>
  )
}

function Manage({
  link,
  accounts,
  reload,
}: {
  link: Link
  accounts: Account[] | null
  reload: (note: string) => Promise<void>
}) {
  const [open, setOpen] = useState(!link.account_ids.length || !accounts)
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function disconnect() {
    setBusy(true)
    setError('')
    try {
      const result = await social.disconnect(link.id)
      await reload(
        result.revoke_failed
          ? 'Outhey deleted the connection. Revoke the remaining grant in ViceVox.'
          : 'ViceVox disconnected.',
      )
    } catch (cause) {
      setError(message(cause))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="social-access social-stack">
      <div className="social-spread">
        <span className="social-row">
          <Check size={16} /> ViceVox · {link.method === 'key' ? 'API key' : 'OAuth'}
        </span>
        <button className="social-text" aria-expanded={open} onClick={() => setOpen(!open)}>
          <Settings2 size={15} /> Accounts <ChevronDown size={14} />
        </button>
      </div>
      {open && (
        <>
          {accounts && <Access link={link} accounts={accounts} reload={reload} />}
          <div className="social-row">
            <a className="social-text" href="https://vicevox.com/app" target="_blank" rel="noreferrer">
              Open ViceVox <ArrowUpRight size={14} />
            </a>
            <button
              className="social-text social-danger"
              onClick={() => setConfirm(!confirm)}
              aria-expanded={confirm}
            >
              <Unplug size={15} /> Disconnect
            </button>
          </div>
          {confirm && (
            <div className="social-stack">
              <p>Disconnect this workspace? Scheduled posts will still go out through ViceVox.</p>
              <div className="social-row">
                <button
                  className="secondary social-danger"
                  disabled={busy}
                  onClick={() => void disconnect()}
                >
                  Disconnect ViceVox
                </button>
                <button className="social-text" disabled={busy} onClick={() => setConfirm(false)}>
                  Keep connection
                </button>
              </div>
              {error && <p role="alert">{error}</p>}
            </div>
          )}
        </>
      )}
    </div>
  )
}

export default function Social() {
  const [state, setState] = useState<Status | null>(null)
  const [accounts, setAccounts] = useState<Account[] | null>(null)
  const [revision, setRevision] = useState(0)
  const [error, setError] = useState('')
  const [note, setNote] = useState('')
  const [loading, setLoading] = useState(true)
  const started = useRef(false)

  async function load(notice = '', callback?: URLSearchParams) {
    setLoading(true)
    setError('')
    setNote(notice)
    try {
      if (callback) {
        try {
          if (callback.has('error'))
            throw new Error('ViceVox did not grant access. Connect again when ready.')
          await social.callback(callback)
          setNote('ViceVox connected. Choose the accounts your team can use.')
        } catch (cause) {
          setError(message(cause))
        }
      }
      const status = await social.status()
      setState(status)
      setAccounts(null)
      if (status.connection) setAccounts(await social.accounts())
    } catch (cause) {
      setError(message(cause))
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    if (started.current) return
    started.current = true
    const query = new URLSearchParams(location.search)
    const callback = query.has('state') && (query.has('code') || query.has('error'))
    if (callback) history.replaceState(null, '', location.pathname)
    void load('', callback ? query : undefined)
  }, [])

  const link = state?.connection
  const enabled = accounts?.filter((account) => link?.account_ids.includes(account.id)) ?? []
  return (
    <div className="social-view">
      {loading && (
        <p className="social-row" role="status">
          <LoaderCircle size={16} className="social-spin" /> Checking the ViceVox connection
        </p>
      )}
      {note && <p role="status">{note}</p>}
      {error && (
        <div className="social-row">
          <p role="alert">{error}</p>
          <button className="social-text" disabled={loading} onClick={() => void load()}>
            <RefreshCw size={15} /> Retry
          </button>
        </div>
      )}
      {state && !link && (
        <Connect
          manage={state.can_manage}
          onConnected={() => load('ViceVox connected. Choose the accounts your team can use.')}
        />
      )}
      {link && state?.can_manage && !loading && (
        <Manage key={link.id} link={link} accounts={accounts} reload={load} />
      )}
      {link && !state?.can_manage && accounts && !enabled.length && (
        <p>Ask a workspace admin to select accounts in Social.</p>
      )}
      {link && enabled.length > 0 && (
        <div className="social-grid">
          {state?.can_publish && (
            <Compose link={link} accounts={enabled} onPublished={() => setRevision((n) => n + 1)} />
          )}
          <History revision={revision} accounts={enabled} canPublish={Boolean(state?.can_publish)} />
        </div>
      )}
    </div>
  )
}
