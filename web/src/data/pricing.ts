import plans from './plans.json' with { type: 'json' }

export type Plan = (typeof plans)[number]
export { plans }

export const count = (number: number) => number.toLocaleString('en-US')
export const dollars = (cents: number) =>
  '$' + (cents / 100).toLocaleString('en-US', { minimumFractionDigits: cents % 100 ? 2 : 0 })
export const contents = (plan: Plan) => [
  count(plan.emails) + ' emails a month',
  count(plan.contacts) + ' contacts in each workspace',
  plan.workspaces === 1 ? '1 workspace' : plan.workspaces + ' workspaces',
  'Unlimited mailboxes and members',
]

export const pricing = {
  title: 'Pricing',
  description:
    'Outhey costs ' +
    plans.map((plan) => dollars(plan.monthlyCents) + ' (' + plan.name + ')').join(', ') +
    ' a month. Each plan has every feature, with unlimited mailboxes and members.',
  intro: 'Each plan has every feature. You pay for the number of emails.',
  included: [
    'Mailbox warmup',
    'Sequences with variants and conditions',
    'One inbox for all replies',
    'Placement tests between your mailboxes',
    'SPF, DKIM and DMARC checks',
    'Lead forms, deals and a calendar',
    'Reports you can share',
    'REST API, command line tool and MCP server',
  ],
  questions: [
    [
      'What happens when I reach the limit?',
      'Campaigns wait until your next month starts or you choose a larger plan. There is no charge for extra emails. Warmup emails do not count.',
    ],
    [
      'Can I change or cancel my plan?',
      'Yes, under Billing. A larger plan starts at once, and you pay the difference for the rest of the month. A smaller plan starts when the month ends. If you cancel, the plan runs until the end of the month. After that you can still read and export everything.',
    ],
    ['How can I pay?', 'By card, each month. With crypto you pay for 1, 3, 6 or 12 months in advance.'],
    [
      'Is there a free trial?',
      'No. To try Outhey without paying, install it on your own server. It is the same app.',
    ],
    [
      'How do workspaces work?',
      'One plan can cover several workspaces, for example one for each client. They share the emails of the plan. Each workspace has its own contacts, mailboxes, members and reports.',
    ],
    [
      'What do I need besides a plan?',
      'Your own mailboxes and domains. Social posts go out through a ViceVox account. AI drafts use your own model key.',
    ],
  ] as [string, string][],
}

/** The Markdown copy of the page, for readers that ask for it. */
export const pricingMarkdown = () =>
  [
    '# ' + pricing.title,
    pricing.intro,
    '| Plan | Price a month | Emails a month | Contacts in each workspace | Workspaces |\n| --- | --- | --- | --- | --- |\n' +
      plans
        .map(
          (plan) =>
            '| ' +
            [
              plan.name,
              dollars(plan.monthlyCents),
              count(plan.emails),
              count(plan.contacts),
              plan.workspaces,
            ].join(' | ') +
            ' |',
        )
        .join('\n'),
    '## Every plan has',
    ['Unlimited mailboxes and members', ...pricing.included].map((item) => '- ' + item).join('\n'),
    'You can also [install Outhey on your own server](/docs/self-host). It has no limits and no price.',
    ...pricing.questions.map(([question, answer]) => '## ' + question + '\n\n' + answer),
  ].join('\n\n')
