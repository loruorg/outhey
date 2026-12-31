import { Check, ChevronLeft, ChevronRight, Mail, UserPlus } from 'lucide-react'
import { address, displayName, type Contact, type Match } from './contacts'

export interface SearchPage {
  people: Match[]
  total_entries: number
}

export interface List {
  id: string
  name: string
}

type Outcome = 'Added' | 'Already in Leads' | 'Suppressed'

export interface ResultsProps {
  results: SearchPage
  page: number
  next: (page: number) => void
  busy: boolean
  canReveal: boolean
  contacts: Map<string, Contact | null>
  confirm: string
  setConfirm: (id: string) => void
  reveal: (id: string) => void
  selected: Set<string>
  select: (selection: Set<string>) => void
  list: string
  lists: List[]
  setList: (value: string) => void
  save: () => void
  outcomes: Map<string, Outcome>
  showRevealed: boolean
  setShowRevealed: (value: boolean) => void
}

function ContactRow({ row, props }: { row: Match | Contact; props: ResultsProps }) {
  const { contacts, confirm, setConfirm, reveal, busy, canReveal, selected, select, outcomes } = props
  const contact = contacts.get(row.id)
  const person = contact ?? row
  const name = displayName(person)
  const email = contact ? address(contact) : ''
  const result = outcomes.get(email)
  const checked = selected.has(email)
  function toggle() {
    const next = new Set(selected)
    if (checked) next.delete(email)
    else next.add(email)
    select(next)
  }
  return (
    <li className={checked ? 'ds-chosen' : ''}>
      <div className="ds-line">
        <div className="ds-person">
          {contact && !result && (
            <input
              aria-label={'Select ' + contact.email}
              type="checkbox"
              checked={checked}
              onChange={toggle}
              disabled={busy}
            />
          )}
          <div>
            <strong>{name}</strong>
            <p>{person.title || 'No job title'}</p>
          </div>
        </div>
        <div className="ds-company">{person.organization?.name || 'No company'}</div>
        <div className="ds-detail">
          {contact ? (
            <div>
              <span>{contact.email}</span>
              <p>
                {result ||
                  (contact.email_status === 'verified' ? 'Verified by Apollo' : 'Check before sending')}
              </p>
            </div>
          ) : contact === null ? (
            <p>No work email returned</p>
          ) : 'has_email' in row && !row.has_email ? (
            <p>No email on file</p>
          ) : canReveal ? (
            <button
              type="button"
              className="ds-btn"
              aria-expanded={confirm === row.id}
              disabled={busy}
              onClick={() => setConfirm(confirm === row.id ? '' : row.id)}
            >
              <Mail />
              Reveal email
            </button>
          ) : (
            <p>Contact an editor to reveal</p>
          )}
        </div>
      </div>
      {confirm === row.id && !contact && (
        <div className="ds-confirm ds-between" role="group" aria-label={'Reveal email for ' + name}>
          <p>Apollo can charge credits for this lookup, even if it returns no email.</p>
          <div className="ds-actions">
            <button type="button" disabled={busy} className="ds-btn" onClick={() => setConfirm('')}>
              Cancel
            </button>
            <button
              type="button"
              disabled={busy}
              className="ds-btn ds-primary"
              onClick={() => reveal(row.id)}
            >
              {busy ? 'Looking up…' : 'Use Apollo credits'}
            </button>
          </div>
        </div>
      )}
    </li>
  )
}

export default function Results(props: ResultsProps) {
  const {
    results,
    page,
    next,
    busy,
    contacts,
    selected,
    select,
    lists,
    list,
    setList,
    save,
    outcomes,
    showRevealed,
    setShowRevealed,
  } = props
  const found = Array.from(contacts.values()).filter((c): c is Contact => c !== null)
  const rows = showRevealed ? found : results.people
  const available = new Set(found.map(address).filter((email) => !outcomes.has(email)))
  const last = Math.min(500, Math.ceil(results.total_entries / 20))
  return (
    <section className="ds-results" aria-label="Contact results" aria-busy={busy}>
      <div className="ds-between">
        <div className="ds-tabs">
          <button
            type="button"
            disabled={busy}
            aria-pressed={!showRevealed}
            onClick={() => setShowRevealed(false)}
          >
            Matches <span>{results.total_entries.toLocaleString()}</span>
          </button>
          <button
            type="button"
            disabled={busy || !found.length}
            aria-pressed={showRevealed}
            onClick={() => setShowRevealed(true)}
          >
            Revealed <span>{found.length}</span>
          </button>
        </div>
        {!showRevealed && last > 1 && (
          <div className="ds-actions">
            <button
              type="button"
              className="ds-btn"
              aria-label="Previous page"
              disabled={busy || page <= 1}
              onClick={() => next(page - 1)}
            >
              <ChevronLeft />
            </button>
            <span>
              Page {page} of {last}
            </span>
            <button
              type="button"
              className="ds-btn"
              aria-label="Next page"
              disabled={busy || page >= last}
              onClick={() => next(page + 1)}
            >
              <ChevronRight />
            </button>
          </div>
        )}
      </div>
      {found.length > 0 && (
        <div className="ds-between ds-bulk">
          <div className="ds-actions">
            <span>{selected.size} selected</span>
            {showRevealed && available.size > 0 && (
              <button type="button" className="ds-link" disabled={busy} onClick={() => select(available)}>
                Select all
              </button>
            )}
            {selected.size > 0 && (
              <button type="button" className="ds-link" disabled={busy} onClick={() => select(new Set())}>
                Clear
              </button>
            )}
          </div>
          <div className="ds-actions">
            <select
              aria-label="Destination list"
              value={list}
              disabled={busy}
              onChange={(e) => setList(e.target.value)}
            >
              <option value="">No list</option>
              {lists.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
            <button
              className="ds-btn ds-primary"
              type="button"
              disabled={busy || !selected.size}
              onClick={save}
            >
              <UserPlus />
              Import selected{selected.size > 0 ? ' (' + selected.size + ')' : ''}
            </button>
          </div>
        </div>
      )}
      {rows.length > 0 ? (
        <>
          <div className="ds-line ds-columns" aria-hidden="true">
            <span>Person and role</span>
            <span>Company</span>
            <span>Work email</span>
          </div>
          <ul>
            {rows.map((row) => (
              <ContactRow row={row} key={row.id} props={props} />
            ))}
          </ul>
        </>
      ) : (
        <p className="ds-empty">No matches. Try a broader job title or remove a filter.</p>
      )}
      {found.length > 0 && (
        <div className="ds-actions ds-foot">
          <Check />
          <p>
            Revealed contacts stay on this page until you leave. Only imported leads go to your workspace.
          </p>
        </div>
      )}
    </section>
  )
}
