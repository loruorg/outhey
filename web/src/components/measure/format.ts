/**
 * Formatting the client is allowed to do.
 *
 * Deliberately small. Anything that constitutes a *judgement* — the verdict,
 * the reason, the baseline sentence, the reconciliation note — arrives worded
 * from the service and is rendered verbatim. What is left here is arithmetic
 * presentation: grouping digits, rendering a signed percentage-point change,
 * and turning a duration into words.
 */

const GROUPED = new Intl.NumberFormat('en-US')

/** `4,180`. */
export function count(value: number): string {
  return GROUPED.format(value)
}

/** `3.40%`, or an em dash when there is nothing to render. */
export function percent(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—'
  return `${(value * 100).toFixed(digits)}%`
}

/** `+0.42 pp` / `−0.42 pp`. A rate delta is points, never "percent". */
export function points(value: number, digits = 2): string {
  const pp = value * 100
  const sign = pp > 0 ? '+' : pp < 0 ? '−' : ''
  return `${sign}${Math.abs(pp).toFixed(digits)} pp`
}

/** Minor currency units as a plain amount. No currency symbol is invented. */
export function cents(value: number): string {
  return (value / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })
}

/** `1h 4m behind`, `up to date`. */
export function lag(seconds: number): string {
  if (seconds < 90) return 'up to date'
  const mins = Math.round(seconds / 60)
  if (mins < 60) return `${mins} min behind`
  const hours = Math.floor(mins / 60)
  const rest = mins % 60
  return rest === 0 ? `${hours}h behind` : `${hours}h ${rest}m behind`
}

/** An ISO instant as a fixed, sortable local stamp. Never "3 days ago". */
export function stamp(iso: string | null | undefined): string {
  if (!iso) return '—'
  const at = new Date(iso)
  if (Number.isNaN(at.getTime())) return '—'
  const pad = (n: number): string => `${n}`.padStart(2, '0')
  return (
    `${at.getFullYear()}-${pad(at.getMonth() + 1)}-${pad(at.getDate())} ` +
    `${pad(at.getHours())}:${pad(at.getMinutes())}:${pad(at.getSeconds())}`
  )
}

/** `+1284 ms`. */
export function millis(value: number): string {
  return `${GROUPED.format(value)} ms`
}

/** A machine token as words: `hard_bounce` → `Hard bounce`. */
export function humanise(token: string): string {
  const spaced = token.replace(/[_-]+/g, ' ').trim()
  if (spaced.length === 0) return token
  return spaced.charAt(0).toUpperCase() + spaced.slice(1)
}

/** The value of a metric, in its own unit. */
export function metricValue(
  unit: string,
  value: number | null,
  numerator: number,
): string {
  if (unit === 'count') return count(numerator)
  if (unit === 'currency_cents') return cents(numerator)
  return percent(value)
}
