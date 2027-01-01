export interface BuiltSection {
  readonly id: string
  readonly title: string
  /** Absolute path of a page that exists. */
  readonly href: string
  /** What the operator decides there. One sentence, no marketing. */
  readonly summary: string
}

export const BUILT: readonly BuiltSection[] = [
  {
    id: 'team',
    title: 'Team and workspace',
    href: '/app/team',
    summary: 'Edit your workspace, invite members, and set access levels.',
  },
  {
    id: 'agency',
    title: 'Agency',
    href: '/app/agency',
    summary: 'Group client workspaces and manage staff access.',
  },
  {
    id: 'security',
    title: 'Account security',
    href: '/app/settings/security',
    summary: 'Manage two-factor authentication and signed-in devices.',
  },
  {
    id: 'integrations',
    title: 'Integrations',
    href: '/app/integrations',
    summary: 'Manage API keys and webhook subscriptions.',
  },
  {
    id: 'social',
    title: 'Social posts',
    href: '/app/social',
    summary: 'Connect ViceVox and schedule a post.',
  },
  {
    id: 'operations',
    title: 'Operations',
    href: '/app/operations',
    summary: 'Inspect jobs, schedules, and recent events.',
  },
  { id: 'incidents', title: 'Incidents', href: '/app/incidents', summary: 'Review delivery problems.' },
  {
    id: 'imports',
    title: 'Lead imports',
    href: '/app/imports',
    summary: 'Import a contact list and check rejected rows.',
  },
  {
    id: 'notifications',
    title: 'Notifications',
    href: '/app/settings/notifications',
    summary: 'Channels, routing, quiet hours and the delivery log.',
  },
  {
    id: 'privacy',
    title: 'Data and privacy',
    href: '/app/settings/privacy',
    summary: 'Export the workspace, erase a person and record privacy requests.',
  },
  {
    id: 'verification',
    title: 'Verification',
    href: '/app/verification',
    summary: 'Providers, their order and the rule for each result.',
  },
  {
    id: 'tracking-domains',
    title: 'Tracking domains',
    href: '/app/tracking-domains',
    summary: 'The domains for opens and links.',
  },
  {
    id: 'ai',
    title: 'AI',
    href: '/app/ai',
    summary: 'The AI model, prompts and reviews.',
  },
]
