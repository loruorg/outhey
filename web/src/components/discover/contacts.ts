interface Profile {
  id: string
  first_name: string | null
  title: string | null
  organization: { name: string | null } | null
}

export interface Match extends Profile {
  has_email: boolean
  last_name_obfuscated: string | null
}

export interface Contact extends Profile {
  email: string
  email_status: string | null
  last_name: string | null
}

export function displayName(person: Match | Contact) {
  return (
    [person.first_name, 'last_name' in person ? person.last_name : person.last_name_obfuscated]
      .filter(Boolean)
      .join(' ') || 'Name unavailable'
  )
}

export function address(contact: Contact) {
  return contact.email.trim().toLowerCase()
}

export function selectedLeads(
  contacts: Map<string, Contact | null>,
  selected: Set<string>,
  listId: string,
) {
  const seen = new Set<string>()
  const leads = []
  for (const contact of contacts.values()) {
    if (!contact) continue
    const email = address(contact)
    if (!email || !selected.has(email) || seen.has(email)) continue
    seen.add(email)
    leads.push({
      email,
      first_name: contact.first_name,
      last_name: contact.last_name,
      title: contact.title,
      company_name: contact.organization?.name ?? null,
      list_ids: listId ? [listId] : [],
    })
  }
  return leads
}
