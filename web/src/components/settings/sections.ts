export interface BuiltSection {
  readonly id: string
  readonly title: string
  /** Absolute path of a page that exists. */
  readonly href: string
  /** What the operator decides there. One sentence, no marketing. */
  readonly summary: string
}

export const BUILT: readonly BuiltSection[] = [
  {id:'team',title:'Team and workspace',href:'/app/team',summary:'Edit your workspace, invite members, and set access levels.'},
  {id:'agency',title:'Agency',href:'/app/agency',summary:'Group client workspaces and manage staff access.'},
  {id:'security',title:'Account security',href:'/app/settings/security',summary:'Manage two-factor authentication and signed-in devices.'},
  {id:'integrations',title:'Integrations',href:'/app/integrations',summary:'Manage API keys and webhook subscriptions.'},
  {id:'social',title:'Social posts',href:'/app/social',summary:'Connect ViceVox and schedule a post.'},
  {id:'operations',title:'Operations',href:'/app/operations',summary:'Inspect jobs, schedules, and recent events.'},
  {id:'incidents',title:'Incidents',href:'/app/incidents',summary:'Review delivery problems.'},
  {id:'imports',title:'Lead imports',href:'/app/imports',summary:'Import a contact list and check rejected rows.'},
  {
    id: 'notifications',
    title: 'Notifications',
    href: '/app/settings/notifications',
    summary:
      'Channels, per-severity routing, quiet hours, and the delivery log with its attempt history.',
  },
  {
    id: 'privacy',
    title: 'Data and privacy',
    href: '/app/settings/privacy',
    summary:
      'Request and download a workspace export, lodge an erasure and read its signed certificate, and the register of standing privacy directives.',
  },
  {
    id: 'verification',
    title: 'Verification',
    href: '/app/verification',
    summary:
      'Providers and their waterfall order, the send-time policy for each status, and what a run has actually cost.',
  },
  {
    id: 'tracking-domains',
    title: 'Tracking domains',
    href: '/app/tracking-domains',
    summary:
      'The domains that carry open and click links, their DNS records, certificate state and check history.',
  },
  {
    id: 'ai',
    title: 'AI',
    href: '/app/ai',
    summary:
      'The model this instance generates with, the prompts and their versions, and the review queue.',
  },
]
