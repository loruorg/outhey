export function parseMoney(value: string, currency: string) {
  const digits =
    new Intl.NumberFormat('en', { style: 'currency', currency }).resolvedOptions().maximumFractionDigits ??
    2
  const [units = '0', fraction = ''] = value.split('.')
  if (!/^\d+(?:\.\d+)?$/.test(value) || fraction.length > digits)
    throw new Error('Enter a positive amount with up to ' + digits + ' decimal places.')
  const amount = Number(units + fraction.padEnd(digits, '0'))
  if (!Number.isSafeInteger(amount)) throw new Error('Enter a smaller amount.')
  return amount
}
