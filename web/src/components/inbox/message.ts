export function replyRecipient(
  messages: ReadonlyArray<{
    direction: string
    reply_to_email?: string | null
    from_email: string
    to_emails: string[]
  }>,
  fallback = '',
) {
  const latest = [...messages].reverse()
  const received = latest.find((item) => item.direction === 'inbound')
  return (
    received?.reply_to_email?.trim() ||
    received?.from_email ||
    fallback ||
    latest.find((item) => item.direction === 'outbound')?.to_emails[0] ||
    ''
  )
}

export function replyText(text: string) {
  return {
    body_text: text,
    body_html: text
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replace(/\r\n?|\n/g, '<br>'),
  }
}

export function requestKey() {
  const bytes = crypto.getRandomValues(new Uint8Array(16))
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}
