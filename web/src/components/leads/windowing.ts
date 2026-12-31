import { useCallback, useEffect, useRef, useState } from 'react'

/**
 * Fixed-height row windowing, for the lists on this surface that reach
 * millions.
 *
 * PRODUCT.md's third principle is "design for the hundredth row", and the two
 * lists this serves — an import's row ledger and a verification run's units —
 * are the two longest things in the product: one row per line of every file
 * ever uploaded, one row per lead in every run. Rendering them whole is a page
 * that is pleasant at five rows and unusable at five hundred thousand.
 *
 * Deliberately small: it computes which slice to draw and when to ask for more.
 * It does not own the data, the request or the scroll container's markup, so a
 * caller keeps a real `<table>` with a real `<thead>` and loses no semantics to
 * the optimisation.
 */

export interface Windowed {
  /** Attach to the scrolling element. */
  scrollRef: React.RefObject<HTMLDivElement | null>
  onScroll: () => void
  /** The slice to render, as `[first, last)`. */
  first: number
  last: number
  /** Spacer heights that stand in for the rows above and below the slice. */
  topPad: number
  bottomPad: number
  /** Put the viewport back at the top — after a filter change, say. */
  reset: () => void
  /** Bring one row into view. The keyboard cursor is useless without it. */
  scrollToRow: (index: number) => void
}

export function useWindowed({
  rowCount,
  rowHeight,
  /** Height of a sticky header inside the same scroller, if there is one. */
  offset = 0,
  overscan = 12,
  /** Called when the viewport comes within `margin` rows of the end. */
  onNearEnd,
  margin = 30,
}: {
  rowCount: number
  rowHeight: number
  offset?: number
  overscan?: number
  onNearEnd?: (() => void) | undefined
  margin?: number
}): Windowed {
  const scrollRef = useRef<HTMLDivElement | null>(null)
  const [scrollTop, setScrollTop] = useState(0)
  const [viewport, setViewport] = useState(480)

  // The viewport is measured, never assumed: this surface sits inside a flex
  // column whose height depends on how many toolbars are showing.
  useEffect(() => {
    const node = scrollRef.current
    if (node === null) return
    const measure = () => setViewport(node.clientHeight)
    measure()
    const observer = new ResizeObserver(measure)
    observer.observe(node)
    return () => observer.disconnect()
  }, [])

  const onScroll = useCallback(() => {
    const node = scrollRef.current
    if (node === null) return
    setScrollTop(node.scrollTop)
    if (onNearEnd !== undefined) {
      const reached = Math.ceil((node.scrollTop - offset + node.clientHeight) / rowHeight)
      if (reached > rowCount - margin) onNearEnd()
    }
  }, [margin, offset, onNearEnd, rowCount, rowHeight])

  const reset = useCallback(() => {
    const node = scrollRef.current
    if (node !== null) node.scrollTop = 0
    setScrollTop(0)
  }, [])

  const scrollToRow = useCallback(
    (index: number) => {
      const node = scrollRef.current
      if (node === null) return
      const rowTop = offset + index * rowHeight
      if (rowTop < node.scrollTop + offset) {
        node.scrollTop = Math.max(0, rowTop - offset)
      } else if (rowTop + rowHeight > node.scrollTop + node.clientHeight) {
        node.scrollTop = rowTop + rowHeight - node.clientHeight
      }
      setScrollTop(node.scrollTop)
    },
    [offset, rowHeight],
  )

  const top = Math.max(0, scrollTop - offset)
  const first = Math.max(0, Math.floor(top / rowHeight) - overscan)
  const last = Math.min(rowCount, Math.ceil((top + viewport) / rowHeight) + overscan)

  return {
    scrollRef,
    onScroll,
    first,
    last,
    topPad: first * rowHeight,
    bottomPad: Math.max(0, (rowCount - last) * rowHeight),
    reset,
    scrollToRow,
  }
}

/**
 * Measure an element's height and keep it current.
 *
 * Used for a sticky `<thead>`, whose height the window arithmetic has to
 * subtract. Reading it once on mount is wrong — the header wraps at narrow
 * widths and the rows would then be drawn a row and a half out of place.
 */
export function useMeasuredHeight<T extends HTMLElement>(): [(node: T | null) => void, number] {
  const [height, setHeight] = useState(0)
  const observerRef = useRef<ResizeObserver | null>(null)

  // A callback ref rather than an effect over `ref.current`: the header this
  // measures is inside a conditional branch, so it mounts after the first
  // render and an effect with an empty dependency list would never see it.
  const ref = useCallback((node: T | null) => {
    observerRef.current?.disconnect()
    observerRef.current = null
    if (node === null) return
    setHeight(node.offsetHeight)
    const observer = new ResizeObserver(() => setHeight(node.offsetHeight))
    observer.observe(node)
    observerRef.current = observer
  }, [])

  useEffect(() => () => observerRef.current?.disconnect(), [])

  return [ref, height]
}
