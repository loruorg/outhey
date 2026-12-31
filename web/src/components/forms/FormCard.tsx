import { ArrowRight, CheckCircle2, LoaderCircle } from 'lucide-react'
import type { FormEvent } from 'react'
import { labels } from './public'
import type { Content, Field } from './public'

const completion: Record<Field, string> = {
  first_name: 'given-name',
  last_name: 'family-name',
  company_name: 'organization',
  title: 'organization-title',
  phone: 'tel',
}

interface Props {
  content: Content
  done?: boolean
  pending?: boolean
  error?: string
  send?: (event: FormEvent<HTMLFormElement>) => void
}

export default function FormCard({ content, done, pending, error, send }: Props) {
  const Heading = send ? 'h1' : 'h3'
  return (
    <section className="capture-card">
      {done ? (
        <div role="status" className="capture-confirmation">
          <CheckCircle2 size={40} />
          <p>{content.confirmation}</p>
        </div>
      ) : (
        <>
          <Heading>{content.title}</Heading>
          {content.description && <p className="capture-description">{content.description}</p>}
          <form
            method="post"
            onSubmit={(event) => {
              event.preventDefault()
              send?.(event)
            }}
          >
            <fieldset disabled={!send || pending}>
              <label>
                Email address
                <input type="email" autoComplete="email" name="email" required maxLength={254} />
              </label>
              {content.fields.map((key) => (
                <label key={key}>
                  {labels[key]} {!content.required.includes(key) && <span>Optional</span>}
                  <input
                    name={key}
                    maxLength={120}
                    required={content.required.includes(key)}
                    type={key === 'phone' ? 'tel' : 'text'}
                    autoComplete={completion[key]}
                  />
                </label>
              ))}
              <label className="capture-consent">
                <input type="checkbox" name="consent" required />
                {content.consent}
              </label>
              <label className="capture-website" aria-hidden="true">
                Website
                <input tabIndex={-1} name="website" autoComplete="off" />
              </label>
              {error && <p role="alert">{error}</p>}
              <button className="action" type="submit">
                {content.button}{' '}
                {pending ? <LoaderCircle className="capture-spin" size={16} /> : <ArrowRight size={16} />}
              </button>
            </fieldset>
          </form>
        </>
      )}
    </section>
  )
}
