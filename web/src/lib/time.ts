const two = (n: number) => String(n).padStart(2, '0')

/** The day of an instant on the clock of this browser, as YYYY-MM-DD. */
export function localDay(at: Date): string {
  return [at.getFullYear(), two(at.getMonth() + 1), two(at.getDate())].join('-')
}

/** Day and minute on the same clock, with seconds on request. */
export function localStamp(at: Date, seconds = false): string {
  const time = [at.getHours(), at.getMinutes(), ...(seconds ? [at.getSeconds()] : [])].map(two).join(':')
  return localDay(at) + ' ' + time
}
