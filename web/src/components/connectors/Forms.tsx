import { destinationError, destinations, hubspot, type Destination } from './destinations'
import { useEffect, useState, type FormEvent } from 'react'
import { api } from '../../lib/session'
import { Choices } from './Controls'
import {
  errorText,
  pretty,
  request,
  type ApiKey,
  type Credential,
  type Endpoint,
  type EventInfo,
  type Page,
  type Scope,
} from './model'

interface FormProps {
  busy: boolean
  save: (operation: () => Promise<Credential | void>, confirmation: string) => void
}

function useOptions<T>(path: string) {
  const [state, setState] = useState<{ items: T[]; error?: string }>()
  useEffect(() => {
    const controller = new AbortController()
    void api<Page<T>>(path, { signal: controller.signal })
      .then((result) => setState({ items: result.data }))
      .catch((cause: unknown) => {
        if (!controller.signal.aborted) setState({ items: [], error: errorText(cause) })
      })
    return () => controller.abort()
  }, [path])
  return state
}

export function EndpointForm({
  busy,
  save,
  item,
  kind,
}: FormProps & { item?: Endpoint; kind: Destination }) {
  const events = useOptions<EventInfo>('webhooks/event_types')
  const campaigns = useOptions<{ id: string; name: string }>('campaigns?limit=100')
  const [selected, setSelected] = useState(item?.event_types ?? ['reply_received'])
  const [problem, setProblem] = useState('')
  const target = destinations[kind]
  const crm = kind === 'hubspot'
  const all = selected.includes('all_events')
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const url = String(fields.get('url') ?? '').trim()
    const token = String(fields.get('access') ?? '').trim()
    const description = String(fields.get('description') ?? '').trim()
    if (!description) return setProblem('Enter a name for this connection.')
    if (!item && !(crm ? token : url)) return setProblem('Enter the connection details.')
    const invalid = url && destinationError(url, kind)
    if (invalid) return setProblem(invalid)
    setProblem('')
    const data = {
      description,
      ...(crm
        ? { hubspot_token: token || undefined, url: item ? undefined : hubspot }
        : { url: url || undefined }),
      event_types: crm ? ['lead_created', 'lead_updated'] : selected,
      max_retries: Number(fields.get('retries')),
      campaign_id: item ? undefined : fields.get('campaign') || null,
    }
    save(
      async () => {
        if (item) return await request<void>('webhooks/' + item.id, 'PATCH', data)
        const created = await request<Credential>('webhooks', 'POST', data)
        if (!crm && kind !== 'slack') return created
      },
      item ? 'Connection saved.' : 'Connection added.',
    )
  }
  return (
    <form className="connect-form" onSubmit={submit}>
      <p>{target.help}</p>
      <label>
        Name
        <input
          name="description"
          required
          maxLength={200}
          placeholder="Sales team"
          defaultValue={item?.description ?? (kind === 'webhook' ? '' : target.name)}
        />
      </label>
      <label>
        {crm ? 'Private app access token' : 'Webhook URL'}
        {item && ' (replace only)'}
        <input
          name={crm ? 'access' : 'url'}
          type="password"
          autoComplete="new-password"
          required={!item}
          maxLength={2048}
          spellCheck={false}
          placeholder={item ? 'Leave blank to keep the current value' : crm ? '' : 'https://'}
        />
      </label>
      <div className="connect-fields">
        {!crm && !item && (
          <label>
            Campaign
            <select name="campaign" defaultValue="">
              <option value="">All campaigns</option>
              {campaigns?.items.map((campaign) => (
                <option key={campaign.id} value={campaign.id}>
                  {campaign.name}
                </option>
              ))}
            </select>
          </label>
        )}
        <label>
          Retries
          <input
            type="number"
            min="0"
            max="10"
            step="1"
            required
            name="retries"
            defaultValue={item?.max_retries ?? 8}
          />
        </label>
      </div>
      {!crm && !item && campaigns?.error && <p role="alert">{campaigns.error}</p>}
      {!crm && (
        <>
          <label className="connect-choice">
            <input type="checkbox" checked={all} onChange={() => setSelected(all ? [] : ['all_events'])} />
            All events, including new event types
          </label>
          {!all &&
            (events?.error ? (
              <p role="alert">{events.error}</p>
            ) : !events ? (
              <p role="status">Loading events…</p>
            ) : (
              <Choices
                label="Events"
                values={selected}
                setValues={setSelected}
                items={events.items
                  .filter((item) => !item.deprecated_at || selected.includes(item.name))
                  .map((item) => ({
                    id: item.name,
                    name: pretty(item.name),
                    hint: item.description,
                  }))}
              />
            ))}
        </>
      )}
      {problem && (
        <p className="connect-alert" role="alert">
          {problem}
        </p>
      )}
      <div className="connect-actions">
        <button className="action" disabled={busy || (!crm && !selected.length)}>
          {busy ? 'Saving…' : item ? 'Save changes' : 'Add connection'}
        </button>
      </div>
    </form>
  )
}

function localTime(value: string | null | undefined) {
  if (!value) return ''
  const when = new Date(value)
  return new Date(when.getTime() - when.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
}

export function KeyForm({ busy, save, item }: FormProps & { item?: ApiKey }) {
  const scopes = useOptions<Scope>('api_keys/scopes')
  const [selected, setSelected] = useState(item?.scopes ?? [])
  const [problem, setProblem] = useState('')
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const name = String(fields.get('name')).trim()
    const expiry = fields.get('expires')
    if (!name) return setProblem('Enter a name for the key.')
    if (expiry && Date.parse(String(expiry)) <= Date.now())
      return setProblem('Select an expiration time in the future.')
    const allow = String(fields.get('ips') ?? '')
      .split(/[\s,]+/)
      .filter(Boolean)
    if (allow.length > 20) return setProblem('Use up to 20 addresses or ranges.')
    setProblem('')
    const data = {
      name,
      scopes: selected,
      ip_allowlist: allow,
      expires_at: expiry ? new Date(String(expiry)).toISOString() : null,
      environment: item ? undefined : fields.get('environment'),
    }
    save(
      () =>
        item
          ? request<void>('api_keys/' + item.id, 'PATCH', data)
          : request<Credential>('api_keys', 'POST', data),
      item ? 'Key saved.' : 'Key created.',
    )
  }
  return (
    <form className="connect-form" onSubmit={submit}>
      <label>
        Name
        <input
          required
          name="name"
          maxLength={80}
          defaultValue={item?.name}
          placeholder="Reporting server"
        />
      </label>
      <div className="connect-fields">
        {!item && (
          <label>
            Environment
            <select name="environment">
              <option value="live">Live</option>
              <option value="test">Test</option>
            </select>
          </label>
        )}
        <label>
          Expires (local time)
          <input type="datetime-local" name="expires" defaultValue={localTime(item?.expires_at)} />
        </label>
      </div>
      {!item && <p>Both key types use this workspace. Use a separate workspace to test changes.</p>}
      <label>
        Allowed IP addresses or CIDR ranges
        <input
          name="ips"
          placeholder="Leave blank to allow all addresses"
          defaultValue={item?.ip_allowlist.join(', ')}
        />
      </label>
      {scopes?.error ? (
        <p role="alert">{scopes.error}</p>
      ) : !scopes ? (
        <p role="status">Loading permissions…</p>
      ) : (
        <Choices
          label="Permissions"
          values={selected}
          setValues={setSelected}
          limit={60}
          items={scopes.items.map((scope) => ({
            id: scope.scope,
            name: scope.scope,
            hint:
              scope.description +
              (scope.implies.length ? ' Includes ' + scope.implies.join(', ') + '.' : ''),
            review: scope.is_dangerous,
          }))}
        />
      )}
      {problem && (
        <p className="connect-alert" role="alert">
          {problem}
        </p>
      )}
      <div className="connect-actions">
        <button className="action" disabled={busy || !selected.length || !scopes?.items.length}>
          {busy ? 'Saving…' : item ? 'Save changes' : 'Create key'}
        </button>
      </div>
    </form>
  )
}
