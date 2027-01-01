import { useEffect } from 'react'
import PrivacyExports from './PrivacyExports'
import PrivacyErasure from './PrivacyErasure'
import PrivacyDirectives from './PrivacyDirectives'
import { useGoToGuard } from '../infra/opsUi'

/**
 * Data and privacy.
 *
 * Every mechanism on this screen already existed as an API route and nothing
 * more — `docs/self-host/privacy.md` said so outright, and told the reader to
 * use `curl` or build the panel. This is the panel. It surfaces three of the
 * mechanisms that page describes and it is careful not to imply the other half
 * of the work has been done too.
 *
 * # The two sentences this screen exists to keep true
 *
 * **A download link is a credential.** The archive is signed rather than
 * authenticated, so possession of the URL is possession of the workspace. That
 * is written beside the download control, in the row, at full size — never in a
 * title attribute, never behind a disclosure.
 *
 * **The archive is workspace-wide.** privacy.md grades portability *Partial —
 * machine-readable, not subject-scoped*, and no wording here upgrades it. A
 * screen headed "export your data" over a dump containing every other lead's
 * data would be the softening this product refuses everywhere else.
 *
 * # Sections are independent, on purpose
 *
 * Exports need `lead_export`, the erasure register needs `audit_read`, and the
 * directive register needs `suppression_read`. A member may hold one and not
 * the others, so each section resolves its own read and reports its own
 * refusal. Collapsing them into one screen-wide error would throw away the two
 * that loaded, and a 403 rendered as "no exports" is a lie the shape of a fact.
 */
export default function Privacy() {
  const guard = useGoToGuard()

  // The `g` prefix belongs to the shell. Without this, the trailing letter of
  // `g y` would be eaten by any local handler this screen grows later.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      guard(event)
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [guard])

  return (
    <div className="mx-auto w-full max-w-3xl px-5 py-5">
      <section aria-labelledby="overview">
        <h2 id="overview" className="sr-only">
          Your data
        </h2>
        <p className="measure record text-body">
          Export the workspace, erase a person, or record a privacy request. You are responsible for how you
          handle personal data.
        </p>

        <p className="measure record mt-3 text-body-quiet">
          See how long Outhey keeps data at <code className="text-body">GET /api/v1/gdpr/retention</code>.
        </p>

        <p className="measure record mt-3 text-body-quiet">Your role decides which sections you can see.</p>
      </section>

      <PrivacyExports />
      <PrivacyErasure />
      <PrivacyDirectives />
    </div>
  )
}
