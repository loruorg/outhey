export type BodyField = 'body_text' | 'body_html'

export interface Copy {
  subject: string
  body_text: string
  body_html: string
  weight: number
}

export interface Variant extends Omit<Copy, BodyField> {
  body_text: string | null
  id: string
  label: string
  enabled: boolean
  paused_at: string | null
  body_html: string | null
}

export interface Delay {
  delay_days: number
  delay_hours: number
  delay_minutes: number
  delay_day_basis: string
}

export interface Step extends Delay {
  id: string
  track_id: string
  enabled: boolean
  type: string
  variants: Variant[]
}

export interface Graph {
  version: { id: string; version_no: number; status: string }
  tracks: { id: string; kind: string; name: string }[]
  steps: Step[]
}

export function blankDelay(first: boolean): Delay {
  return { delay_days: first ? 0 : 3, delay_hours: 0, delay_minutes: 0, delay_day_basis: 'sending_days' }
}

export function delayName(delay: Delay): string {
  const { delay_days: days, delay_hours: hours, delay_minutes: minutes } = delay
  const text = [
    days
      ? days +
        (delay.delay_day_basis === 'sending_days' ? ' sending day' : ' calendar day') +
        (days === 1 ? '' : 's')
      : '',
    hours ? hours + 'h' : '',
    minutes ? minutes + 'm' : '',
  ].filter(Boolean)
  return text.length ? 'Wait ' + text.join(' ') : 'Next available time'
}

export function percentage(weight: number, otherWeights: number): string {
  return new Intl.NumberFormat('en-US', { style: 'percent', maximumFractionDigits: 1 }).format(
    weight > 0 ? weight / (weight + otherWeights) : 0,
  )
}

export function missingCopy(step: Step): boolean {
  const active = step.variants.filter((v) => v.enabled && v.weight > 0 && !v.paused_at)
  return (
    !active.length ||
    active.some((v) => !v.subject?.trim() || !(v.body_text?.trim() || v.body_html?.trim()))
  )
}

export function errorText(cause: unknown): string {
  return cause instanceof Error
    ? cause.message
    : 'The change did not save. Check your connection and try again.'
}

export function localInput(iso?: string | null): string {
  if (!iso) return ''
  const date = new Date(iso)
  return new Date(date.valueOf() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
}

export function timePercent(time: string): number {
  if (!time) return 0
  return (Number(time.slice(0, 2)) * 60 + Number(time.slice(3, 5))) / 14.4
}

// Omitted parts survive PATCH. An explicit blank clears a saved part.
export function variantPayload(copy: Copy, saved?: Variant) {
  const part = (field: BodyField) => {
    const value = copy[field]
    if (value.trim()) return value
    return saved?.[field] ? '' : undefined
  }
  return {
    subject: copy.subject.trim(),
    weight: copy.weight,
    body_text: part('body_text'),
    body_html: part('body_html'),
  }
}
