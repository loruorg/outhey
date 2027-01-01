const two = (n: number) => String(n).padStart(2, '0')

/** The day of an instant on the clock of this browser, as YYYY-MM-DD. */
export function localDay(at: Date): string {
  return [at.getFullYear(), two(at.getMonth() + 1), two(at.getDate())].join('-')
}

/** The last `days` days in an IANA zone, today included, as the reports ask for them. */
export function lastDays(timeZone: string, days = 28, now = new Date()) {
  const parts = new Intl.DateTimeFormat('en-US', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).formatToParts(now)
  const to = ['year', 'month', 'day'].map((type) => parts.find((part) => part.type === type)?.value).join('-')
  const from = new Date(Date.parse(to) - (days - 1) * 86_400_000).toISOString().slice(0, 10)
  return { from, to, timezone: timeZone }
}

/** Day and minute on the same clock, with seconds on request. */
export function localStamp(at: Date, seconds = false): string {
  const time = [at.getHours(), at.getMinutes(), ...(seconds ? [at.getSeconds()] : [])].map(two).join(':')
  return localDay(at) + ' ' + time
}
