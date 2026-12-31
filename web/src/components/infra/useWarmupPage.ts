import { useCallback, useEffect, useRef, useState } from 'react'
import type { Page } from './warmupApi'
import { errorText } from './api'

type ReadPage<T> = (id: string, limit: number, signal?: AbortSignal, cursor?: string) => Promise<Page<T>>

export function useWarmupPage<T>(id: string | null, limit: number, read: ReadPage<T>) {
  const [rows, setRows] = useState<T[] | null>(null)
  const [error, setError] = useState('')
  const [cursor, setCursor] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const active = useRef<AbortController | null>(null)
  const request = useCallback(
    async (after?: string) => {
      if (!id || active.current) return
      const controller = new AbortController()
      active.current = controller
      setBusy(true)
      setError('')
      try {
        const page = await read(id, limit, controller.signal, after)
        if (controller.signal.aborted) return
        setRows((prev) => (after ? [...(prev ?? []), ...page.data] : page.data))
        setCursor(page.has_more ? (page.next_cursor ?? null) : null)
      } catch (cause) {
        if (!controller.signal.aborted) setError(errorText(cause, 'Could not load this page. Try again.'))
      } finally {
        if (active.current === controller) {
          active.current = null
          setBusy(false)
        }
      }
    },
    [id, limit, read],
  )
  useEffect(() => {
    setRows(null)
    setCursor(null)
    setError('')
    void request()
    return () => {
      active.current?.abort()
      active.current = null
    }
  }, [request])
  return { rows, error, busy, more: cursor !== null, load: () => void request(cursor ?? undefined) }
}
