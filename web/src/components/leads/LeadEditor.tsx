import { api } from '../../lib/session'
import { Editor, read } from '../crm/Forms'
import type { Lead, LeadList } from './types'

export function ListEditor({
  onCreate,
  onClose,
}: {
  onCreate: (row: LeadList) => void
  onClose: () => void
}) {
  return (
    <Editor
      title="New list"
      submit="Create list"
      onClose={onClose}
      onSave={async (data) => {
        const list = await api<LeadList>('lead_lists', {
          method: 'POST',
          body: JSON.stringify({ name: read(data, 'name'), description: read(data, 'description') }),
        })
        onCreate(list)
      }}
    >
      <label>
        List name
        <input name="name" required maxLength={200} />
      </label>
      <label>
        Description
        <textarea name="description" rows={2} />
      </label>
    </Editor>
  )
}

export function LeadEditor({
  lead,
  lists,
  listId,
  onSave,
  onClose,
}: {
  lead?: Lead
  lists: LeadList[]
  listId: string
  onSave: () => void
  onClose: () => void
}) {
  return (
    <Editor
      title={lead ? 'Edit contact' : 'New lead'}
      submit={lead ? 'Save changes' : 'Add lead'}
      onClose={onClose}
      onSave={async (data) => {
        const details = Object.fromEntries(
          [
            'first_name',
            'last_name',
            'company_name',
            'title',
            'website',
            'city',
            'state',
            'country',
            'timezone',
          ].map((key) => [key, read(data, key)]),
        )
        await api(lead ? 'leads/' + lead.id : 'leads', {
          method: lead ? 'PATCH' : 'POST',
          body: JSON.stringify({
            ...details,
            ...(!lead && {
              email: read(data, 'email'),
              list_ids: data.getAll('list_ids').filter(Boolean),
              consent_basis: read(data, 'consent_basis'),
            }),
          }),
        })
        onSave()
      }}
    >
      <label>
        Email
        <input type="email" name="email" required readOnly={!!lead} defaultValue={lead?.email ?? ''} />
      </label>
      <div className="work-split">
        <label>
          First name
          <input name="first_name" defaultValue={lead?.first_name ?? ''} />
        </label>
        <label>
          Last name
          <input name="last_name" defaultValue={lead?.last_name ?? ''} />
        </label>
      </div>
      <div className="work-split">
        <label>
          Company
          <input name="company_name" defaultValue={lead?.company_name ?? ''} />
        </label>
        <label>
          Job title
          <input name="title" defaultValue={lead?.title ?? ''} />
        </label>
      </div>
      <label>
        Website
        <input name="website" defaultValue={lead?.website ?? ''} />
      </label>
      {!lead && (
        <div className="work-split">
          <label>
            List
            <select name="list_ids" defaultValue={listId}>
              <option value="">No list</option>
              {lists.map((list) => (
                <option value={list.id} key={list.id}>
                  {list.name}
                </option>
              ))}
            </select>
          </label>
          <label>
            Contact basis
            <select name="consent_basis" defaultValue="unknown">
              <option value="unknown">Unknown</option>
              <option value="express">Express consent</option>
              <option value="legitimate_interest">Legitimate interest</option>
              <option value="implied_business_relationship">Business relationship</option>
              <option value="implied_publication">Published contact details</option>
            </select>
          </label>
        </div>
      )}
      <details>
        <summary>Location and time zone</summary>
        <div className="work-split mt-2">
          <label>
            City
            <input name="city" defaultValue={lead?.location?.city ?? ''} />
          </label>
          <label>
            State or region
            <input name="state" defaultValue={lead?.location?.state ?? ''} />
          </label>
          <label>
            Country code
            <input
              name="country"
              pattern="[a-zA-Z]{2}"
              placeholder="US"
              defaultValue={lead?.location?.country ?? ''}
            />
          </label>
          <label>
            Time zone
            <input name="timezone" placeholder="America/New_York" defaultValue={lead?.timezone ?? ''} />
          </label>
        </div>
      </details>
      {lead && (
        <div className="work-line">
          <a className="work-button" href={'/app/calendar?lead=' + lead.id}>
            Schedule follow-up
          </a>
          <a className="work-button" href={'/app/pipeline?lead=' + lead.id}>
            New deal
          </a>
          <a className="work-button" href={'/app/inbox?lead=' + lead.id}>
            Conversations
          </a>
        </div>
      )}
    </Editor>
  )
}
