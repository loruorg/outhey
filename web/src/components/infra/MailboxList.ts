import { api } from '../../lib/session'
import type { Mailbox, MailboxList } from './api'

export async function listMailboxes(query = '', signal?: AbortSignal): Promise<MailboxList> {
  const params = new URLSearchParams({ limit: '200' })
  if (query.trim()) params.set('q', query.trim())
  const data: Mailbox[] = []
  for (;;) {
    const page = await api<MailboxList>('/api/v1/mailboxes?' + params.toString(), { signal })
    const cursor = page.data.at(-1)?.id
    if (cursor && cursor === params.get('after'))
      throw new Error('The mailbox list stopped loading. Refresh the page.')
    data.push(...page.data)
    if (!cursor || page.data.length < 200) return { data }
    params.set('after', cursor)
  }
}
