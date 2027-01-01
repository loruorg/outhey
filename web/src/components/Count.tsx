import { useEffect, useRef } from 'react'

/** A figure that counts to its new value when the value changes. The first value is there at once. */
export default function Count({ value }: { value: number }) {
  const node = useRef<HTMLSpanElement>(null)
  const shown = useRef(value)
  useEffect(() => {
    const element = node.current
    const from = shown.current
    if (!element || from === value) return
    const write = (n: number) => {
      shown.current = n
      element.textContent = n.toLocaleString('en-US')
    }
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) {
      write(value)
      return
    }
    const start = performance.now()
    let request = 0
    const frame = (now: number) => {
      const t = Math.min(1, Math.max(0, (now - start) / 420))
      write(Math.round(from + (value - from) * (1 - (1 - t) ** 4)))
      if (t < 1) request = requestAnimationFrame(frame)
    }
    request = requestAnimationFrame(frame)
    return () => cancelAnimationFrame(request)
  }, [value])
  // React writes the first value only. The effect owns the text after that.
  const first = useRef(value)
  return <span ref={node}>{first.current.toLocaleString('en-US')}</span>
}
