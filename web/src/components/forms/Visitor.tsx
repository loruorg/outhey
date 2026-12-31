import { useEffect, useState } from 'react'
import { read, submit } from './public'
import type { PublicForm } from './public'
import FormCard from './FormCard'

function message(cause: unknown) {
  return cause instanceof Error && !(cause instanceof TypeError)
    ? cause.message
    : 'Check your connection and try again.'
}

export default function Visitor() {
  const [form, setForm] = useState<PublicForm>()
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const [done, setDone] = useState(false)
  const [id, setId] = useState('')
  useEffect(() => {
    const value = new URLSearchParams(location.search).get('id') ?? ''
    setId(value)
    void read(value)
      .then((result) => {
        document.title = result.content.title + ' | Outhey'
        setForm(result)
      })
      .catch((cause: unknown) => setError(message(cause)))
  }, [])
  if (!form)
    return (
      <section className="capture-card" role="status">
        {error ? (
          <>
            <h1>Form unavailable</h1>
            <p className="capture-description">{error}</p>
          </>
        ) : (
          'Loading form…'
        )}
      </section>
    )
  return (
    <FormCard
      content={form.content}
      done={done}
      error={error}
      pending={pending}
      send={(event) => {
        if (pending || done) return
        const data = new FormData(event.currentTarget)
        setError('')
        setPending(true)
        void submit(id, form, data)
          .then(() => setDone(true))
          .catch((cause: unknown) => setError(message(cause)))
          .finally(() => setPending(false))
      }}
    />
  )
}
