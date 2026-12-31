import CrmConnections from './CrmConnections'
import { ContactConnections } from './ContactTools'
import { destinations, provider, type Destination } from './destinations'
import {
  ArrowUpRight,
  BellRing,
  Check,
  CirclePause,
  Code2,
  History as HistoryIcon,
  KeyRound,
  Link2,
  MessagesSquare,
  Pencil,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  Send,
  Trash2,
  Webhook,
  Workflow,
  Zap,
  type LucideIcon,
} from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../../lib/session'
import { Panel, OneTime } from './Controls'
import { EndpointForm, KeyForm } from './Forms'
import { History } from './History'
import {
  errorText,
  nameFor,
  pretty,
  request,
  time,
  type Endpoint,
  type ApiKey,
  type Page,
  type Action,
  type Credential,
} from './model'

type Overlay =
  | { type: 'connection'; kind: Destination; item?: Endpoint }
  | { type: 'key'; item?: ApiKey }
  | { type: 'history'; item: Endpoint }
  | { type: 'confirm'; action: Action }
  | { type: 'secret'; value: string; title: string }

const icons: Record<Destination, LucideIcon> = {
  slack: MessagesSquare,
  zapier: Zap,
  make: Link2,
  n8n: Workflow,
  hubspot: BellRing,
  webhook: Webhook,
}
const directory = Object.keys(destinations) as Destination[]

function titleFor(overlay: Overlay) {
  switch (overlay.type) {
    case 'key':
      return overlay.item ? 'Edit API key' : 'New API key'
    case 'connection':
      return overlay.item ? 'Edit connection' : 'Connect ' + destinations[overlay.kind].name
    case 'secret':
      return overlay.title
    case 'history':
      return nameFor(overlay.item) + ' deliveries'
    case 'confirm':
      return overlay.action.title
  }
}

function stateFor(key: ApiKey) {
  if (key.revoked_at) return 'Revoked'
  if (key.disabled_at) return 'Disabled'
  if (key.expires_at && Date.parse(key.expires_at) < Date.now()) return 'Expired'
  return 'Active'
}

interface TestResult {
  ok: boolean
  status: string
  status_code: number | null
  latency_ms: number
}

function testAction(item: Endpoint): Action {
  return {
    title: 'Test ' + nameFor(item),
    warning: 'This sends a sample to the destination. It can start a workflow or send a channel message.',
    button: 'Send test',
    run: async () => {
      const test = await request<TestResult>('webhooks/' + item.id + '/test', 'POST', {
        event_type: item.event_types.includes('all_events') ? 'reply_received' : item.event_types[0],
      })
      if (!test.ok)
        throw new Error(
          'Test failed (' + (test.status_code ?? pretty(test.status)) + '). Check the delivery log.',
        )
    },
  }
}

function rotation(name: string, path: string, key: boolean): Action {
  return {
    title: 'Rotate ' + name + '?',
    warning: key
      ? 'The old key will work for one more hour. Replace it in your app before then.'
      : 'Outhey will sign requests with both secrets for 24 hours. Update your receiver before then.',
    button: 'Rotate',
    run: () =>
      request<Credential>(path + (key ? '/roll' : '/rotate_secret'), 'POST', {
        grace_seconds: key ? 3600 : 86400,
      }),
  }
}

export default function Integrations() {
  const [keys, showKeys] = useState(false)
  const [endpoints, setEndpoints] = useState<Endpoint[]>()
  const [credentials, setCredentials] = useState<ApiKey[]>()
  const [revoked, setRevoked] = useState(false)
  const [version, refresh] = useState(0)
  const [loadError, setLoadError] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [overlay, setOverlay] = useState<Overlay>()
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    setLoadError('')
    async function read() {
      if (keys) {
        const page = await api<Page<ApiKey>>('api_keys?limit=200&include_revoked=' + revoked, { signal })
        if (!signal.aborted) setCredentials(page.data)
      } else {
        const results: Endpoint[] = []
        let next: string | undefined | null
        do {
          const page: Page<Endpoint> = await api<Page<Endpoint>>(
            'webhooks?limit=200' + (next ? '&cursor=' + encodeURIComponent(next) : ''),
            { signal },
          )
          results.push(...page.data)
          next = page.next_cursor
        } while (next && !signal.aborted)
        if (!signal.aborted) setEndpoints(results)
      }
    }
    void read().catch((cause: unknown) => {
      if (!signal.aborted) setLoadError(errorText(cause))
    })
    return () => controller.abort()
  }, [version, keys, revoked])

  function open(next?: Overlay) {
    setError('')
    setNotice('')
    setOverlay(next)
  }
  function confirm(action: Action) {
    open({ type: 'confirm', action })
  }
  async function save(operation: () => Promise<Credential | void>, confirmation: string) {
    if (busy) return
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const result = await operation()
      if (result?.secret) {
        setOverlay({
          type: 'secret',
          value: result.secret,
          title: keys ? 'Your API key' : 'Your signing secret',
        })
      } else {
        setOverlay(undefined)
        setNotice(confirmation)
      }
      refresh((value) => value + 1)
    } catch (cause) {
      setError(
        cause instanceof Error && cause.message.startsWith('Test failed')
          ? cause.message
          : errorText(cause),
      )
    } finally {
      setBusy(false)
    }
  }
  const close = () => open()
  const loading = keys ? !credentials : !endpoints
  return (
    <section className="connect-page">
      <div className="connect-head">
        <div className="connect-line">
          <button
            className="connect-tab"
            aria-pressed={!keys}
            onClick={() => {
              showKeys(false)
              close()
            }}
            disabled={busy}
          >
            <Webhook size={17} />
            Connections
          </button>
          <button
            className="connect-tab"
            aria-pressed={keys}
            onClick={() => {
              showKeys(true)
              close()
            }}
            disabled={busy}
          >
            <KeyRound size={17} />
            API keys
          </button>
        </div>
        <button
          className="connect-button"
          aria-label="Refresh"
          title="Refresh"
          disabled={busy}
          onClick={() => refresh((value) => value + 1)}
        >
          <RefreshCw size={16} />
        </button>
      </div>
      {loadError ? (
        <p className="connect-alert" role="alert">
          {loadError}
        </p>
      ) : (
        loading && <p role="status">Loading workspace…</p>
      )}
      {notice && (
        <p className="connect-good connect-line" role="status">
          <Check size={15} />
          {notice}
        </p>
      )}
      {error && !overlay && (
        <p className="connect-alert" role="alert">
          {error}
        </p>
      )}
      {!keys ? (
        <>
          {endpoints && endpoints.length > 0 && (
            <div className="connect-list">
              <h2>Connected apps</h2>
              {endpoints.map((item) => {
                const kind = provider(item.url)
                const Icon = icons[kind]
                const name = nameFor(item)
                const path = 'webhooks/' + item.id
                return (
                  <article className="connect-row" key={item.id}>
                    <Icon size={20} />
                    <div className="connect-info">
                      <h3>{name}</h3>
                      <p>
                        {item.url} ·{' '}
                        {item.event_types.length === 1
                          ? pretty(item.event_types[0] ?? '')
                          : item.event_types.length + ' events'}
                      </p>
                      {item.disabled_reason && (
                        <small className="connect-alert">{item.disabled_reason}</small>
                      )}
                    </div>
                    <div className="connect-info">
                      <span
                        className={
                          !item.enabled
                            ? 'connect-warn'
                            : item.consecutive_failures
                              ? 'connect-alert'
                              : 'connect-good'
                        }
                      >
                        {!item.enabled
                          ? 'Paused'
                          : item.consecutive_failures
                            ? 'Delivery failed'
                            : 'Enabled'}
                      </span>
                      <small>Last success · {time(item.last_success_at)}</small>
                    </div>
                    <div className="connect-actions" aria-label={name} role="group">
                      <button className="connect-button" onClick={() => open({ type: 'history', item })}>
                        <HistoryIcon size={15} />
                        History
                      </button>
                      {kind !== 'hubspot' && (
                        <button className="connect-button" onClick={() => confirm(testAction(item))}>
                          <Send size={15} />
                          Test
                        </button>
                      )}
                      <button
                        className="connect-button"
                        onClick={() => open({ type: 'connection', kind, item })}
                        aria-label={'Edit ' + name}
                        title="Edit"
                      >
                        <Pencil size={15} />
                      </button>
                      <button
                        className="connect-button"
                        disabled={busy}
                        title={item.enabled ? 'Pause' : 'Resume'}
                        aria-label={(item.enabled ? 'Pause ' : 'Resume ') + name}
                        onClick={() =>
                          void save(
                            () => request<void>(path, 'PATCH', { enabled: !item.enabled }),
                            item.enabled ? 'Connection paused.' : 'Connection enabled.',
                          )
                        }
                      >
                        {item.enabled ? <CirclePause size={16} /> : <Play size={16} />}
                      </button>
                      {kind !== 'hubspot' && kind !== 'slack' && (
                        <button
                          className="connect-button"
                          aria-label={'Rotate ' + name + ' signing secret'}
                          title="Rotate signing secret"
                          onClick={() => confirm(rotation(name, path, false))}
                        >
                          <RotateCw size={15} />
                        </button>
                      )}
                      <button
                        className="connect-button"
                        aria-label={'Remove ' + name}
                        title="Remove"
                        onClick={() =>
                          confirm({
                            title: 'Remove ' + name + '?',
                            warning: 'Outhey will stop sending events to this destination.',
                            button: 'Remove',
                            run: () => request<void>(path, 'DELETE'),
                          })
                        }
                      >
                        <Trash2 size={15} />
                      </button>
                    </div>
                  </article>
                )
              })}
            </div>
          )}
          <h2>Add a connection</h2>
          <div className="connect-directory">
            {directory.map((kind) => {
              const Icon = icons[kind]
              const entry = destinations[kind]
              return (
                <button
                  className="connect-link"
                  key={kind}
                  onClick={() => open({ type: 'connection', kind })}
                >
                  <Icon size={21} />
                  <span>
                    {entry.name}
                    <small>{entry.hint}</small>
                  </span>
                  <Plus size={16} />
                </button>
              )
            })}
            <CrmConnections />
            <ContactConnections />
            <a href="/app/social" className="connect-link">
              <Send size={21} />
              <span>
                ViceVox<small>Publish or schedule social posts.</small>
              </span>
              <ArrowUpRight size={16} />
            </a>
          </div>
          <details className="connect-docs">
            <summary>Verify a signed webhook</summary>
            <p>
              Read the raw request body. Join the Outhey-Timestamp header, a period and the body. Use your
              signing secret to calculate the HMAC-SHA256 digest.
            </p>
            <p>
              Use a constant-time comparison with each hexadecimal v1 value in Outhey-Signature. Reject
              timestamps more than five minutes from your clock. Process each Outhey-Event-Id once.
            </p>
          </details>
        </>
      ) : (
        <>
          <div className="connect-head">
            <div>
              <h2>Workspace keys</h2>
              <p>Give each app its own key. Select only the permissions it needs.</p>
            </div>
            <button className="action" onClick={() => open({ type: 'key' })}>
              <Plus size={16} />
              New API key
            </button>
          </div>
          <label className="connect-choice">
            <input
              type="checkbox"
              checked={revoked}
              onChange={(event) => setRevoked(event.target.checked)}
            />
            Show revoked keys
          </label>
          {credentials?.length === 0 && <p>No API keys in this workspace.</p>}
          <div className="connect-list">
            {credentials?.map((item) => {
              const state = stateFor(item)
              const path = 'api_keys/' + item.id
              return (
                <article className="connect-row" key={item.id}>
                  <KeyRound size={19} />
                  <div className="connect-info">
                    <h3>{item.name}</h3>
                    <small>
                      {pretty(item.environment)} · {item.scopes.length} permissions
                    </small>
                    <small>Expires · {time(item.expires_at)}</small>
                  </div>
                  <div className="connect-info">
                    <span className={state === 'Active' ? 'connect-good' : 'connect-warn'}>{state}</span>
                    <small>Last used · {time(item.last_used_at)}</small>
                  </div>
                  {!item.revoked_at && (
                    <div className="connect-actions">
                      <button className="connect-button" onClick={() => open({ type: 'key', item })}>
                        <Pencil size={14} />
                        Edit
                      </button>
                      {state === 'Active' && (
                        <button
                          className="connect-button"
                          onClick={() => confirm(rotation(item.name, path, true))}
                        >
                          <RotateCw size={14} />
                          Rotate
                        </button>
                      )}
                      <button
                        className="connect-button connect-alert"
                        onClick={() =>
                          confirm({
                            title: 'Revoke ' + item.name + '?',
                            button: 'Revoke',
                            warning: 'Apps that use this key will lose access immediately.',
                            run: () => request<void>(path, 'DELETE'),
                          })
                        }
                      >
                        <Trash2 size={14} />
                        Revoke
                      </button>
                    </div>
                  )}
                </article>
              )
            })}
          </div>
          <a href="/api/v1/openapi.json" className="connect-button">
            <Code2 size={16} />
            OpenAPI reference <ArrowUpRight size={15} />
          </a>
        </>
      )}
      {overlay && (
        <Panel key={overlay.type} title={titleFor(overlay)} close={close} busy={busy} error={error}>
          {overlay.type === 'secret' && <OneTime value={overlay.value} close={close} />}
          {overlay.type === 'connection' && (
            <EndpointForm kind={overlay.kind} item={overlay.item} busy={busy} save={save} />
          )}
          {overlay.type === 'history' && <History item={overlay.item} />}
          {overlay.type === 'key' && <KeyForm item={overlay.item} busy={busy} save={save} />}
          {overlay.type === 'confirm' && (
            <>
              <p>{overlay.action.warning}</p>
              <div className="connect-actions">
                <button className="secondary" disabled={busy} onClick={close}>
                  Cancel
                </button>
                <button
                  className="action"
                  disabled={busy}
                  onClick={() =>
                    void save(
                      overlay.action.run,
                      overlay.action.button === 'Send test'
                        ? 'The destination accepted the test.'
                        : 'Access removed.',
                    )
                  }
                >
                  {busy ? 'Working…' : overlay.action.button}
                </button>
              </div>
            </>
          )}
        </Panel>
      )}
    </section>
  )
}
