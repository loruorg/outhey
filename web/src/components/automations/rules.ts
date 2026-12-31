export const triggers = {
  reply: 'A lead replies',
  auto_reply: 'An automatic reply arrives',
  unsubscribe: 'A lead asks to unsubscribe',
}
export const fields = {
  body: 'Reply text',
  subject: 'Subject',
  sender: 'Sender email',
  sender_domain: 'Sender domain',
  campaign: 'Campaign name',
}
export const operators = {
  contains: 'contains',
  excludes: 'does not contain',
  is: 'is',
  is_not: 'is not',
  starts_with: 'starts with',
}
export const actions = {
  task: 'Create task',
  assign: 'Assign conversation',
  label: 'Apply label',
  note: 'Add note',
  draft: 'Suggest reply',
  stop: 'Stop follow-ups',
  archive: 'Archive conversation',
  reopen: 'Flag for review',
}
export type Action =
  | { kind: 'task'; title: string; due_hours: number }
  | { kind: 'note' | 'draft'; text: string }
  | { kind: 'assign'; user_id: string }
  | { kind: 'label'; label_id: string }
  | { kind: 'stop' | 'archive' | 'reopen' }
export type Condition = {
  field: keyof typeof fields
  operator: keyof typeof operators
  value: string
}
export type Flow = {
  trigger: keyof typeof triggers
  conditions: Condition[]
  require_all: boolean
  actions: Action[]
  otherwise: Action[]
}
export type Rule = { id?: string; name: string; enabled: boolean; revision: number; definition: Flow }
export type Saved = Rule & { id: string }
export type Outcome = { matched: boolean; results: { action: string; issue: string | null }[] }
export type Run = Outcome & {
  automation_id: string
  revision: number
  thread_id: string
  created_at: string
}
export type Roster = { user_id: string; name: string; status: string }
export type Label = {
  id: string
  name: string
  system_key: string | null
  description: string | null
  ai_auto_apply: boolean
}

export function newAction(kind: keyof typeof actions): Action {
  switch (kind) {
    case 'assign':
      return { kind, user_id: '' }
    case 'label':
      return { kind, label_id: '' }
    case 'task':
      return { kind, title: 'Reply to {{sender}}', due_hours: 24 }
    case 'draft':
    case 'note':
      return { kind, text: '' }
    default:
      return { kind }
  }
}

export function newRule(name = '', flow: Partial<Flow> = {}): Rule {
  return {
    name,
    enabled: false,
    revision: 0,
    definition: {
      trigger: 'reply',
      require_all: true,
      conditions: [],
      actions: [newAction('task')],
      otherwise: [],
      ...flow,
    },
  }
}

export const recipes = [
  newRule('Answer pricing questions', {
    require_all: false,
    conditions: ['price', 'pricing', 'cost'].map((value) => ({
      field: 'body',
      operator: 'contains',
      value,
    })),
    actions: [
      { kind: 'task', title: 'Send pricing to {{sender}}', due_hours: 4 },
      { kind: 'draft', text: 'Thanks for asking. How many people will need access?' },
    ],
  }),
  newRule('Review automatic replies', {
    trigger: 'auto_reply',
    actions: [{ kind: 'task', title: 'Check when {{sender}} returns', due_hours: 48 }, { kind: 'archive' }],
  }),
  newRule('File opt-out requests', {
    trigger: 'unsubscribe',
    actions: [{ kind: 'note', text: '{{sender}} asked to stop email.' }, { kind: 'archive' }],
  }),
]

export function message(error: unknown): string {
  return error instanceof Error ? error.message : 'Check your connection and try again.'
}
