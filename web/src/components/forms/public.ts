export const fieldNames = ['first_name', 'last_name', 'company_name', 'title', 'phone'] as const
export type Field = (typeof fieldNames)[number]
export const labels: Record<Field, string> = {
  first_name: 'First name',
  last_name: 'Last name',
  company_name: 'Company',
  title: 'Job title',
  phone: 'Phone number',
}
export type Content = {
  title: string
  description: string
  fields: Field[]
  required: Field[]
  consent: string
  button: string
  confirmation: string
}
export type PublicForm = { revision: number; content: Content }

export function blank(): Content {
  return {
    title: 'Get in touch',
    description: 'Tell us how to reach you.',
    fields: ['first_name', 'company_name'],
    required: ['first_name'],
    consent: 'I agree to receive email about my request.',
    button: 'Send request',
    confirmation: 'Thank you. We received your request.',
  }
}

export function choose(content: Content, field: Field, mode: string): Content {
  const fields = fieldNames.filter((item) =>
    item === field ? mode !== 'hidden' : content.fields.includes(item),
  )
  const required = fields.filter((item) =>
    item === field ? mode === 'required' : content.required.includes(item),
  )
  return { ...content, fields, required }
}

function path(id: string) {
  if (!/^[a-f\d]{8}-(?:[a-f\d]{4}-){3}[a-f\d]{12}$/i.test(id))
    throw new Error('Check the form link and open it again.')
  return '/api/v1/public/forms/' + id
}

async function anonymous(id: string, body?: object) {
  const response = await fetch(path(id), {
    credentials: 'omit',
    redirect: 'error',
    referrerPolicy: 'no-referrer',
    cache: 'no-store',
    ...(body
      ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }
      : {}),
  })
  if (!response.ok) {
    if (response.status === 404) throw new Error('This form is closed or the link is incorrect.')
    if (response.status === 412)
      throw new Error('This form changed. Reload the page and check the new fields.')
    if (response.status === 429) throw new Error('Too many requests. Wait a minute and try again.')
    if (response.status === 422)
      throw new Error('Check your email address, the required fields and the consent box.')
    throw new Error('This form is unavailable. Try again later.')
  }
  return response
}

export async function read(id: string): Promise<PublicForm> {
  return (await anonymous(id)).json()
}

export async function submit(id: string, form: PublicForm, data: FormData) {
  const fields = Object.fromEntries(
    form.content.fields.map((key) => [key, String(data.get(key) ?? '').trim()]),
  )
  await anonymous(id, {
    revision: form.revision,
    email: String(data.get('email') ?? '').trim(),
    consent: data.has('consent'),
    website: data.get('website') ?? '',
    ...fields,
  })
}
