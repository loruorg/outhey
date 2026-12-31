import { useEffect, useState } from 'react'
import { apiFetch } from '../../lib/session'

// Revalidate on focus and after a quiet minute, including when a worker
// finished a message while this tab was disconnected.
export function useInboxChanges(enabled: boolean) {
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    if (!enabled) return
    let timer: number | undefined
    let request: AbortController | undefined
    let refreshed = Date.now()
    function changed() {
      refreshed = Date.now()
      setRevision((previous) => previous + 1)
    }
    function stop() {
      window.clearTimeout(timer)
      request?.abort()
    }
    function visible() {
      stop()
      if (!document.hidden) {
        changed()
        void listen()
      }
    }
    async function listen() {
      const controller = new AbortController()
      request = controller
      let delay = 800
      try {
        const response = await apiFetch('/api/v1/inbox/changes', {
          signal: controller.signal,
          cache: 'no-store',
        })
        if (controller.signal.aborted) return
        if ([401, 403, 404].includes(response.status)) return
        if (response.status === 200 || Date.now() - refreshed > 55000) changed()
        if (!response.ok) delay = 15000
      } catch {
        delay = 15000
      }
      if (!controller.signal.aborted) timer = window.setTimeout(() => void listen(), delay)
    }
    document.addEventListener('visibilitychange', visible)
    if (!document.hidden) void listen()
    return () => {
      stop()
      document.removeEventListener('visibilitychange', visible)
    }
  }, [enabled])
  return revision
}
