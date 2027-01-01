import { product } from './product.ts'

// Each fact about another product comes from the page in its `source`. No prices and no figures of theirs:
// those change often, and the reader finds them there.
export interface Fact {
  text: string
  source?: string
}
export type Topic = keyof typeof topics

export const topics = {
  host: 'Where it runs',
  code: 'Source code',
  limits: 'Limits',
  warmup: 'Mailbox warmup',
  leads: 'Finding leads',
  channels: 'Other channels',
  posts: 'Scheduled social posts',
  inbox: 'Shared inbox',
  deals: 'Deals',
  agents: 'API and MCP',
} as const

export const outhey: Record<Topic, Fact> = {
  host: { text: 'Hosted by Outhey, or on your own server', source: '/pricing' },
  code: { text: 'Public, under AGPL-3.0', source: product.source },
  limits: {
    text: 'Monthly emails and contacts depend on the plan. No limits on your own server',
    source: '/pricing',
  },
  warmup: { text: 'Between mailboxes that you choose', source: '/docs/warmup' },
  leads: { text: 'You bring them: CSV import or a lead form', source: '/docs/leads' },
  channels: { text: 'Email only' },
  posts: { text: 'Yes, through a ViceVox account', source: '/docs/vicevox' },
  inbox: { text: 'Yes', source: '/docs/replies' },
  deals: { text: 'Pipeline and calendar' },
  agents: { text: 'REST API, command line tool and MCP server', source: '/docs/agents' },
}

export interface Rival {
  slug: string
  name: string
  short: string
  answer: string
  facts: Record<Topic, Fact>
  theirs: string[]
  ours: string[]
  move: string
  questions: [string, string][]
}

const explains =
  'You want to know why something did not go out. Outhey names the limit that holds a campaign and keeps the answer of the receiving server for each email.'

export const rivals: Rival[] = [
  {
    slug: 'instantly',
    name: 'Instantly',
    short: 'A hosted service with a lead database and a large warmup network.',
    answer:
      'Choose Instantly if you want to find leads and send to them from one hosted service. Choose Outhey if you already have your leads and want to know why each email did or did not go out. You can use it on outhey.com or on your own server.',
    facts: {
      host: { text: 'Hosted by Instantly', source: 'https://instantly.ai/pricing' },
      code: { text: 'Not public' },
      limits: {
        text: 'Contacts and monthly emails depend on the plan',
        source: 'https://instantly.ai/pricing',
      },
      warmup: {
        text: 'Included, through its own warmup network',
        source: 'https://instantly.ai/email-warmup',
      },
      leads: { text: 'B2B lead database, paid with credits', source: 'https://instantly.ai/pricing' },
      channels: { text: 'None listed in its outreach plans', source: 'https://instantly.ai/pricing' },
      posts: { text: 'Not listed', source: 'https://instantly.ai/pricing' },
      inbox: { text: 'Yes, called Unibox', source: 'https://instantly.ai/pricing' },
      deals: { text: 'CRM, on higher plans', source: 'https://instantly.ai/pricing' },
      agents: { text: 'API and MCP server', source: 'https://developer.instantly.ai/' },
    },
    theirs: [
      'You need a database to find new contacts. Outhey has none.',
      'You want a large warmup network that is ready on the first day. Outhey warms up between the mailboxes that you connect.',
    ],
    ours: [
      explains,
      'Your lead lists and mailbox passwords have to stay on your own server. Outhey runs there without a cap on contacts or emails.',
      'You want to schedule social posts next to your campaigns, through a ViceVox account.',
    ],
    move: 'Export your leads from Instantly as a CSV file and import it in Outhey. The import shows a reason for each row that it skips. Connect the same mailboxes with SMTP and IMAP, and pause the old campaigns first, so that nobody gets two emails.',
    questions: [
      [
        'Does Outhey have a lead database like Instantly?',
        'No. You import a CSV file, add leads by hand or collect them with a form.',
      ],
      [
        'Can I use the mailboxes that I use in Instantly?',
        'Yes, if they are your own Google, Microsoft or SMTP mailboxes. Send campaigns from one tool at a time, because both count toward the same daily limit of the mailbox.',
      ],
      [
        'Is warmup in Outhey the same?',
        'Outhey exchanges mail between mailboxes that you choose, on different domains, with a daily increase that you set. It has no public network. No warmup can guarantee that an email reaches the inbox.',
      ],
    ],
  },
  {
    slug: 'smartlead',
    name: 'Smartlead',
    short: 'A hosted service for agencies that send from many mailboxes.',
    answer:
      'Choose Smartlead if you want to buy mailboxes from the tool that sends, or a team that runs the campaigns for you. Choose Outhey if you bring your own mailboxes and want each client in a workspace of its own.',
    facts: {
      host: { text: 'Hosted by Smartlead', source: 'https://www.smartlead.ai/pricing' },
      code: { text: 'Not public' },
      limits: {
        text: 'Monthly emails depend on the plan. So do contacts on the smaller plans',
        source: 'https://www.smartlead.ai/pricing',
      },
      warmup: { text: 'Included on every plan', source: 'https://www.smartlead.ai/email-warmup' },
      leads: {
        text: 'Prospect emails, an add-on on the smaller plans',
        source: 'https://www.smartlead.ai/pricing',
      },
      channels: { text: 'Phone calls with its dialer', source: 'https://www.smartlead.ai/power-dialer' },
      posts: { text: 'Not listed', source: 'https://www.smartlead.ai/pricing' },
      inbox: { text: 'Yes, called Master Inbox', source: 'https://www.smartlead.ai/' },
      deals: { text: 'CRM', source: 'https://www.smartlead.ai/' },
      agents: { text: 'API, webhooks and MCP server', source: 'https://www.smartlead.ai/' },
    },
    theirs: [
      'You want to buy mailboxes that are already warm, from the tool that sends.',
      'You want their team to build and run the campaigns.',
      'Your sales team calls people from the same place.',
    ],
    ours: [
      'You run campaigns for clients. Each client gets a workspace, and you can send a report link that you can revoke.',
      explains,
      'You want the choice to move to your own server later. Outhey is the same app there, without limits.',
    ],
    move: 'Export the leads of each client as a CSV file and make one Outhey workspace for each client. Import the people who asked you to stop first, as blocked addresses. Then connect the mailboxes and start the sequences again.',
    questions: [
      [
        'Can an agency use Outhey for its clients?',
        'Yes. Each client has a workspace of its own with its own mailboxes, leads and members. The Agency page shows them side by side.',
      ],
      [
        'Does Outhey sell mailboxes or domains?',
        'No. You buy them where you like. The planner tells you how many mailboxes and domains a daily volume needs, before you spend money on them.',
      ],
      [
        'What happens when a mailbox has a problem?',
        'Outhey shows the health signals of each mailbox with the evidence for each one. A mailbox that cannot send says why.',
      ],
    ],
  },
  {
    slug: 'lemlist',
    name: 'lemlist',
    short: 'A hosted service for sequences over email, LinkedIn and phone.',
    answer:
      'Choose lemlist if a sequence has to go from email to LinkedIn, a phone call or WhatsApp. Choose Outhey if email does the outreach, and social media is where you post in public.',
    facts: {
      host: { text: 'Hosted by lemlist', source: 'https://www.lemlist.com/pricing' },
      code: { text: 'Not public' },
      limits: {
        text: 'Monthly emails on the email plan. Paid for each user on the multichannel plan',
        source: 'https://www.lemlist.com/pricing',
      },
      warmup: { text: 'Included, called lemwarm', source: 'https://www.lemlist.com/pricing' },
      leads: {
        text: 'Lead database and contact finder, paid with credits',
        source: 'https://www.lemlist.com/pricing',
      },
      channels: { text: 'LinkedIn, calls, SMS and WhatsApp', source: 'https://www.lemlist.com/pricing' },
      posts: { text: 'Not listed', source: 'https://www.lemlist.com/pricing' },
      inbox: { text: 'Yes, called unified inbox', source: 'https://www.lemlist.com/pricing' },
      deals: {
        text: 'Syncs with HubSpot, Salesforce and Pipedrive',
        source: 'https://www.lemlist.com/pricing',
      },
      agents: { text: 'API, command line tool and MCP server', source: 'https://www.lemlist.com/pricing' },
    },
    theirs: [
      'Your sequence includes LinkedIn invitations, calls, SMS or WhatsApp. Outhey sends email only.',
      'You need to find email addresses and phone numbers.',
      'Your salespeople work from Gmail or LinkedIn with a browser extension.',
    ],
    ours: [
      'You publish on social media next to your campaigns. Outhey schedules the posts through your ViceVox account.',
      explains,
      'You add people to the team often. No Outhey plan counts users.',
    ],
    move: 'Export your leads from lemlist as a CSV file and import it in Outhey. Copy the email steps of each sequence. Steps on LinkedIn and calls have no match in Outhey, so keep them as tasks in the calendar.',
    questions: [
      [
        'Does Outhey send LinkedIn messages?',
        'No. Outhey sends email sequences. For social media it schedules public posts, which ViceVox publishes from your connected accounts.',
      ],
      [
        'Can a missing first name spoil an email?',
        'The check before launch renders each email for the real leads. If a field is empty and has no fallback, the campaign cannot start until you fix it.',
      ],
      [
        'Can several people answer replies?',
        'Yes. They share one inbox for all mailboxes, assign conversations and leave private notes.',
      ],
    ],
  },
]

export const title = (rival: Rival) => 'Outhey vs ' + rival.name
export const path = (rival: Rival) => '/compare/' + rival.slug
export const hub = {
  title: 'Compare Outhey with other cold email tools',
  description:
    'How Outhey differs from Instantly, Smartlead and lemlist, and when one of them is the better choice.',
  heading: 'Compare Outhey',
  intro:
    'Instantly, Smartlead and lemlist are hosted services with a monthly plan. Outhey has monthly plans too, and it is open source, so you can also run it on your own server. It does email campaigns, warmup, replies and scheduled social posts.',
}

const link = ({ text, source }: Fact) => (source ? '[' + text + '](' + source + ')' : text)
/** The Markdown copy of a comparison, for readers that ask for it. */
export function markdown(rival: Rival) {
  const rows = (Object.keys(topics) as Topic[]).map(
    (key) => '| ' + [topics[key], link(outhey[key]), link(rival.facts[key])].join(' | ') + ' |',
  )
  const list = (items: string[]) => items.map((item) => '- ' + item).join('\n')
  return [
    '# ' + title(rival),
    rival.answer,
    '| | Outhey | ' + rival.name + ' |\n| --- | --- | --- |\n' + rows.join('\n'),
    '## Choose ' + rival.name + ' if',
    list(rival.theirs),
    '## Choose Outhey if',
    list(rival.ours),
    '## Move from ' + rival.name,
    rival.move,
    ...rival.questions.map(([question, answer]) => '## ' + question + '\n\n' + answer),
  ].join('\n\n')
}
export const hubMarkdown = () =>
  [
    '# ' + hub.heading,
    hub.intro,
    rivals.map((rival) => '- [' + title(rival) + '](' + path(rival) + '). ' + rival.short).join('\n'),
  ].join('\n\n')
