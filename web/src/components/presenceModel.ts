const labels = {
  overview: 'Overview',
  inbox: 'Inbox',
  calendar: 'Calendar',
  campaigns: 'Campaigns',
  leads: 'Leads',
  forms: 'Forms',
  discover: 'Discover',
  pipeline: 'Pipeline',
  automations: 'Automations',
  social: 'Social posts',
  mailboxes: 'Mailboxes',
  warmup: 'Warmup',
  placement: 'Inbox placement',
  domains: 'Domains',
  measure: 'Reports',
  team: 'Team',
  integrations: 'Integrations',
  settings: 'Settings',
  imports: 'Imports',
  verification: 'Verification',
  ai: 'AI drafts',
  operations: 'Operations',
  incidents: 'Incidents',
  'tracking-domains': 'Tracking domains',
} as const

type Page = keyof typeof labels

export function sectionFor(pathname: string): Page | undefined {
  const [, prefix, section] = pathname.split('/')
  if (prefix !== 'app') return
  if (!section) return 'overview'
  if (Object.hasOwn(labels, section)) return section as Page
}

export function pageLabel(page: string) {
  return Object.hasOwn(labels, page) ? labels[page as Page] : 'Workspace'
}

export function initials(name: string) {
  const parts = name.trim().split(/\s+/)
  const first = Array.from(parts[0] ?? '')[0]
  const last = parts.length > 1 ? Array.from(parts.at(-1) ?? '')[0] : ''
  return first ? (first + (last ?? '')).toUpperCase() : '?'
}
