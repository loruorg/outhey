export interface PlacementTest {
  id: string
  sender_id: string
  recipient_id: string
  created_at: string
  status: 'queued' | 'sending' | 'sent' | 'failed' | 'unknown' | 'skipped'
  placement: 'inbox' | 'spam' | 'other_folder' | 'undelivered' | null
  folder: string | null
  failure: string | null
  attempts: number
}
const explanation: Record<string, string> = {
  suppressed: 'The receiving address is on the suppression list.',
  credential_missing: 'Reconnect the sender and check its password.',
  missing_key: 'Check the encryption key on the server.',
  offline_mode: 'The server is offline. Check its network settings.',
  bad_smtp_settings: 'Check the SMTP server, port and security settings.',
  smtp_connect: 'Test the SMTP connection.',
  mailbox_paused: 'Check that both mailboxes are active.',
  tls_required: 'Use TLS or STARTTLS for SMTP.',
}
export function result(test: PlacementTest) {
  if (test.placement === 'undelivered') return 'Message not found'
  if (test.placement) return test.folder ?? test.placement
  switch (test.status) {
    case 'queued':
      return 'Queued'
    case 'sending':
      return 'Sending'
    case 'sent':
      return test.failure ? 'Sent. Check the IMAP connection on the receiving mailbox.' : 'Checking folders'
    case 'unknown':
      return 'Delivery uncertain. Check Sent before you try again.'
    case 'skipped':
      return explanation[test.failure ?? ''] ?? 'Skipped. Check both mailbox connections.'
    case 'failed':
      return 'SMTP refused the message. Check the sender.'
  }
}
export const pending = (row: PlacementTest) =>
  !row.placement && !row.failure && ['queued', 'sending', 'sent'].includes(row.status)
