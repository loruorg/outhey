import { isSample } from './destinations'
import { RefreshCw, RotateCcw } from 'lucide-react'
import { useEffect, useState } from 'react'
import { api } from '../../lib/session'
import { errorText, pretty, request, time, type Delivery, type Endpoint, type Page } from './model'

const statuses = [
  'succeeded',
  'failed_status',
  'timeout',
  'connect_error',
  'blocked_ssrf',
  'skipped_disabled',
]

export function History({ item }: { item: Endpoint }) {
  const [result, setResult] = useState<Page<Delivery>>()
  const [status, setStatus] = useState('')
  const [page, setPage] = useState('')
  const [version, setVersion] = useState(0)
  const [notice, setNotice] = useState('')
  const [retry, setRetry] = useState<string>()
  const [busy, setBusy] = useState(false)
  const path = 'webhooks/' + item.id + '/deliveries'
  useEffect(() => {
    const controller = new AbortController()
    const query = new URLSearchParams({ limit: '20' })
    if (status) query.set('status', status)
    if (page) query.set('cursor', page)
    setResult(undefined)
    setNotice('')
    void api<Page<Delivery>>(path + '?' + query.toString(), { signal: controller.signal })
      .then(setResult)
      .catch((cause: unknown) => {
        if (!controller.signal.aborted) setNotice(errorText(cause))
      })
    return () => controller.abort()
  }, [status, page, path, version])
  async function replay(row: Delivery) {
    setBusy(true)
    try {
      await request(path + '/' + row.id + '/redeliver', 'POST')
      setNotice('Delivery queued. Refresh to see the result.')
      setRetry(undefined)
    } catch (cause) {
      setNotice(errorText(cause))
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="connect-form">
      <div className="connect-line">
        <select
          aria-label="Delivery status"
          value={status}
          onChange={(event) => {
            setStatus(event.target.value)
            setPage('')
          }}
        >
          <option value="">All deliveries</option>
          {statuses.map((value) => (
            <option key={value} value={value}>
              {pretty(value)}
            </option>
          ))}
        </select>
        <button
          className="secondary"
          onClick={() => {
            setPage('')
            setVersion((value) => value + 1)
          }}
        >
          <RefreshCw size={15} />
          Refresh
        </button>
      </div>
      {notice && <p role="status">{notice}</p>}
      {!result && !notice && <p role="status">Loading deliveries…</p>}
      {result?.data.length === 0 && <p>No deliveries match this view.</p>}
      {result?.data.map((row) => {
        const sample = isSample(row.request_body)
        return (
          <details key={row.id} className="connect-detail">
            <summary>
              <span>
                {sample && 'Test · '}
                {pretty(row.event_type)}
                <small>
                  {time(row.created_at)} · Attempt {row.attempt}
                </small>
              </span>
              <span className={row.status === 'succeeded' ? 'connect-good' : 'connect-alert'}>
                {row.response_status ?? pretty(row.status)}
                <small>{row.latency_ms !== null && row.latency_ms + ' ms'}</small>
              </span>
            </summary>
            <p>
              Event ID <code>{row.event_id}</code>
            </p>
            {row.error?.code && <p>{pretty(row.error.code)}</p>}
            {row.request_body && (
              <>
                <h3>Request</h3>
                <pre>{row.request_body}</pre>
              </>
            )}
            {row.response_body && (
              <>
                <h3>Response</h3>
                <pre>{row.response_body}</pre>
              </>
            )}
            {item.enabled &&
              !sample &&
              row.status !== 'succeeded' &&
              (retry === row.id ? (
                <div className="connect-line">
                  <button className="action" disabled={busy} onClick={() => void replay(row)}>
                    Send again
                  </button>
                  <button className="secondary" disabled={busy} onClick={() => setRetry(undefined)}>
                    Cancel
                  </button>
                </div>
              ) : (
                <button className="secondary" disabled={busy} onClick={() => setRetry(row.id)}>
                  <RotateCcw size={14} />
                  Retry delivery
                </button>
              ))}
          </details>
        )
      })}
      <div className="connect-line">
        {page && (
          <button className="secondary" onClick={() => setPage('')}>
            Newest
          </button>
        )}
        {result?.next_cursor && (
          <button className="secondary" onClick={() => setPage(result.next_cursor ?? '')}>
            Older deliveries
          </button>
        )}
      </div>
    </div>
  )
}
