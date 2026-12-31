export const kinds = {
  manual: 'Task',
  follow_up: 'Follow-up',
  call: 'Call',
  meeting: 'Meeting',
  sequence_step: 'Sequence task',
  linkedin: 'LinkedIn',
}

export interface Activity {
  id: string
  title: string
  kind: keyof typeof kinds
  status: 'open' | 'done' | 'skipped' | 'cancelled'
  body: string | null
  due_at: string | null
  due_on: string | null
  duration_minutes: number | null
  location: string | null
  meeting_url: string | null
  contact: string | null
  lead_id: string | null
  assignee_user_id: string | null
}

export function localValue(time: Date) {
  return new Date(time.getTime() - time.getTimezoneOffset() * 60000).toISOString().slice(0, 16)
}
export function dayOf(row: Activity) {
  return row.due_at ? localValue(new Date(row.due_at)).slice(0, 10) : (row.due_on ?? '')
}
export function calendarDays(month: Date) {
  const first = new Date(month.getFullYear(), month.getMonth(), 1, 12)
  const offset = (first.getDay() + 6) % 7
  return Array.from(
    { length: 42 },
    (_, index) => new Date(first.getFullYear(), first.getMonth(), 1 + index - offset, 12),
  )
}
function icsEscape(value: string) {
  return value.replace(/[\\;,]/g, '\\$&').replace(/\r\n?|\n/g, '\\n')
}
function fold(line: string) {
  const encoder = new TextEncoder()
  let bytes = 0,
    out = ''
  for (const char of line) {
    const count = encoder.encode(char).length
    if (bytes + count > 75) {
      out += '\r\n '
      bytes = 1
    }
    out += char
    bytes += count
  }
  return out
}
function instant(value: number) {
  return new Date(value).toISOString().replace(/[-:]|\.\d+/g, '')
}
export function calendarFile(item: Activity, now = Date.now()) {
  if (!item.due_at) throw new Error('Choose a time first.')
  const start = Date.parse(item.due_at)
  const lines = [
    'BEGIN:VCALENDAR',
    'VERSION:2.0',
    'PRODID:-//Outhey//Calendar//EN',
    'BEGIN:VEVENT',
    'UID:' + item.id + '@outhey',
    'DTSTAMP:' + instant(now),
    'DTSTART:' + instant(start),
    'DTEND:' + instant(start + (item.duration_minutes ?? 15) * 60000),
    'SUMMARY:' + icsEscape(item.title),
  ]
  if (item.location) lines.push('LOCATION:' + icsEscape(item.location))
  if (item.meeting_url) lines.push('URL:' + item.meeting_url.replace(/[\r\n]/g, ''))
  if (item.body || item.meeting_url)
    lines.push('DESCRIPTION:' + icsEscape([item.body, item.meeting_url].filter(Boolean).join('\n')))
  return [...lines, 'END:VEVENT', 'END:VCALENDAR', ''].map(fold).join('\r\n')
}
