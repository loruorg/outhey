export const destinations = {
  slack: {
    name: 'Slack',
    hint: 'Send event alerts to a channel.',
    help: 'Paste an incoming webhook URL for the channel. Alerts contain a link to Outhey. Lead and message details stay in the workspace.',
  },
  zapier: {
    name: 'Zapier',
    hint: 'Start a Zap when a lead replies.',
    help: 'Choose Catch Hook in Webhooks by Zapier. Paste its URL here, then send a test event.',
  },
  make: {
    name: 'Make',
    hint: 'Start a scenario with a webhook.',
    help: 'Create a custom webhook in Make and paste its URL here.',
  },
  n8n: {
    name: 'n8n',
    hint: 'Run a workflow on your server.',
    help: 'Set the Webhook node to POST. Activate the workflow and paste its production URL here.',
  },
  hubspot: {
    name: 'HubSpot',
    hint: 'Sync new and edited leads by email.',
    help: 'Use a private app token with contact write access. Outhey sends the email, name, company and job title when you add or edit a lead. This sync runs one way.',
  },
  webhook: {
    name: 'Webhook',
    hint: 'Send signed JSON to your app.',
    help: 'Use HTTPS. Outhey signs each payload with the signing secret.',
  },
} as const

export type Destination = keyof typeof destinations
export const hubspot = 'https://api.hubapi.com/crm/v3/objects/contacts/batch/upsert'

export function provider(url: string): Destination {
  if (!URL.canParse(url)) return 'webhook'
  const host = new URL(url).hostname
  if (host === 'hooks.slack.com' || host === 'hooks.slack-gov.com') return 'slack'
  if (host === 'hooks.zapier.com') return 'zapier'
  if (host.endsWith('.make.com') || host.endsWith('.integromat.com')) return 'make'
  if (host === 'api.hubapi.com') return 'hubspot'
  if (host.endsWith('.n8n.cloud')) return 'n8n'
  return 'webhook'
}

export function isSample(data: string | null): boolean {
  if (!data) return false
  try {
    const body = JSON.parse(data) as { livemode?: boolean; text?: string }
    return body.livemode === false || Boolean(body.text?.startsWith('Outhey test:'))
  } catch {
    return false
  }
}

export function destinationError(url: string, kind: Destination) {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return 'Enter the full URL, including https://.'
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    return 'Use an HTTPS address without a password or fragment.'
  }
  if (kind !== 'hubspot' && provider(url) === 'hubspot')
    return 'Use the HubSpot connection to sync contacts.'
  if (kind !== 'webhook' && kind !== 'n8n' && provider(url) !== kind) {
    return 'Paste a webhook URL from ' + destinations[kind].name + '.'
  }
  return ''
}
