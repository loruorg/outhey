import type { ReactNode } from 'react'
import type { Fact, InstanceState as State, ModelStatus, SystemInfo, VerificationPolicy } from './api'
import { duration, stamp } from '../infra/opsApi'

/**
 * What this instance is currently configured to do.
 *
 * This is the part of a self-hosted settings page that is worth the page. An
 * operator's real question is not "where is the form" but "is the thing I think
 * is on, on" — and the four switches below are the four that silently change
 * what the product does.
 *
 * **None of them is a warning.** An instance with billing off, no relay, no
 * model key and no verification provider is a correctly configured instance:
 * every one of those surfaces is inert-by-design when unset, and the rest of the
 * product works completely. So "not configured" is set in quiet body ink with
 * the environment variable named, never in revision red and never behind a badge
 * that implies breakage. Telling an operator their working install is broken is
 * a worse failure than telling them nothing.
 *
 * The other rule here is that **a fact we could not read is not a fact.** Two of
 * these come from permission-scoped endpoints, so a 403 says "could not read"
 * with the reason, rather than collapsing into "not configured". Inferring
 * configuration from the absence of data is how a panel like this starts lying.
 */

// ── rows ────────────────────────────────────────────────────────────────────

type Verdict = 'on' | 'off' | 'unknown'

/** The ink each verdict is written in. Green is earned; nothing here is red. */
function verdictInk(verdict: Verdict, why?: 'forbidden' | 'unavailable'): string {
  if (verdict === 'on') return 'text-verified'
  // An endpoint that refused us is expected on a limited role; an endpoint that
  // failed is a genuine ambiguity and is the one thing worth marking.
  if (verdict === 'unknown') return why === 'unavailable' ? 'text-conformance' : 'text-body-quiet'
  return 'text-body-quiet'
}

function Row({
  label,
  verdict,
  state,
  why,
  children,
}: {
  label: string
  verdict: Verdict
  /** The two or three words that answer the question. */
  state: string
  why?: 'forbidden' | 'unavailable'
  children: ReactNode
}) {
  return (
    <div className="px-5 py-2.5">
      <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
        <dt className="record w-40 shrink-0 text-body-quiet">{label}</dt>
        <dd className={`record font-semibold ${verdictInk(verdict, why)}`}>{state}</dd>
      </div>
      <dd className="measure record mt-1 ml-0 text-body-quiet sm:ml-44">{children}</dd>
    </div>
  )
}

/** An environment variable name, set as the machine value it is. */
function Env({ name }: { name: string }) {
  return <span className="text-body">{name}</span>
}

/** The row a fact we could not read collapses to. */
function Unreadable({
  label,
  fact,
  what,
}: {
  label: string
  fact: Extract<Fact<unknown>, { known: false }>
  /** What would have been reported, so the gap is specific. */
  what: string
}) {
  return (
    <Row label={label} verdict="unknown" state="Could not read" why={fact.why}>
      {fact.why === 'forbidden'
        ? `Your role cannot see ${what}. Ask an owner.`
        : `${what} did not load. ${fact.detail}`}
    </Row>
  )
}

// ── the four switches ───────────────────────────────────────────────────────

function Billing({ fact }: { fact: Fact<SystemInfo> }) {
  if (!fact.known) return <Unreadable label="Billing" fact={fact} what="the instance information" />
  const on = fact.value.billing_enabled
  return (
    <Row label="Billing" verdict={on ? 'on' : 'off'} state={on ? 'Switched on' : 'Not configured'}>
      {on ? (
        <>
          Stripe is switched on, so the billing routes are mounted and plan entitlements apply to this
          workspace.
        </>
      ) : (
        <>Billing is off, so there are no limits. This is normal on your own server.</>
      )}
    </Row>
  )
}

function Relay({ fact }: { fact: Fact<SystemInfo> }) {
  if (!fact.known) {
    return <Unreadable label="Email from this server" fact={fact} what="the instance information" />
  }
  const on = fact.value.providers_configured.transactional_smtp
  return (
    <Row
      label="Email from this server"
      verdict={on ? 'on' : 'off'}
      state={on ? 'Configured' : 'Not configured'}
    >
      {on ? (
        <>This server can send invitations, password resets and alerts.</>
      ) : (
        <>
          Set <Env name="TP_SMTP_HOST" /> and <Env name="TP_MAIL_FROM" /> to send invitations, password
          resets and alerts. Campaigns do not need this. They use your mailboxes.
        </>
      )}
    </Row>
  )
}

/**
 * The model provider.
 *
 * `GET /ai/model` is the better answer because a key may sit on the workspace
 * rather than the environment, and it returns the sentence to show verbatim. Its
 * permission is `agent:read`, so when it refuses we fall back to the
 * instance-level flag from `/system/info` and **say that is what we are showing**
 * rather than presenting a workspace answer we do not have.
 */
function Model({ model, system }: { model: Fact<ModelStatus>; system: Fact<SystemInfo> }) {
  if (model.known) {
    const status = model.value
    return (
      <Row
        label="AI model"
        verdict={status.configured ? 'on' : 'off'}
        state={status.configured ? 'Configured' : 'Not configured'}
      >
        <p>{status.detail}</p>
        {status.configured && (
          <p className="mt-1">
            {status.model_id && <span className="text-body">{status.model_id} · </span>}
            {status.source === 'workspace_provider' ? 'Workspace key' : 'Instance configuration'}
          </p>
        )}
        <p className="mt-1">
          <a className="text-accent underline" href="/app/automations?tab=assistant">
            OpenRouter settings
          </a>{' '}
          control reply labels and drafts. The provider receives the reply text, label definitions and
          brief.
        </p>
      </Row>
    )
  }

  if (system.known) {
    const on = system.value.providers_configured.llm
    return (
      <Row label="AI model" verdict={on ? 'on' : 'off'} state={on ? 'Configured' : 'Not configured'}>
        The workspace settings are unavailable.{' '}
        {system.value.features.workspace_provider_keys
          ? 'A workspace can use its own provider key.'
          : 'This server requires an instance key.'}
      </Row>
    )
  }

  return <Unreadable label="AI model" fact={model} what="the model status" />
}

/**
 * Verification providers are stored per workspace, not in the environment, so
 * there is no variable to name here — and saying "set TP_…" would be a fiction.
 */
function Verification({ fact }: { fact: Fact<VerificationPolicy> }) {
  if (!fact.known) {
    return <Unreadable label="Verification" fact={fact} what="the verification policy" />
  }
  const { verification_configured: on, available_adapters: adapters } = fact.value
  return (
    <Row label="Verification" verdict={on ? 'on' : 'off'} state={on ? 'Configured' : 'Not configured'}>
      {on ? (
        <>See the providers, their order and their cost in Verification.</>
      ) : (
        <>
          Outhey checks the address format and DNS. Add a provider in Verification to check mailboxes too.
        </>
      )}
      {adapters.length > 0 && <> Providers: {adapters.join(', ')}.</>}
    </Row>
  )
}

// ── build identity ──────────────────────────────────────────────────────────

/**
 * The line a bug report should carry. Every optional field says it was not
 * recorded rather than showing a plausible substitute — a build with no sha is a
 * local build, and printing one would send someone to a commit that is not this.
 */
function Build({ info }: { info: SystemInfo }) {
  const switches: readonly { label: string; on: boolean }[] = [
    { label: 'Open and click tracking', on: info.features.tracking },
    { label: 'Managed certificates', on: info.features.acme },
    { label: 'Public share links', on: info.features.public_share_links },
    { label: 'MCP server', on: info.features.mcp },
    { label: 'Workspace provider keys', on: info.features.workspace_provider_keys },
    { label: 'Password login', on: info.password_login_enabled },
    { label: 'Open registration', on: !info.registration_disabled },
  ]

  return (
    <div className="px-5 py-3">
      <h3 className="record font-semibold text-body">Version</h3>
      <dl className="record mt-2 grid gap-x-8 gap-y-1 sm:grid-cols-[10rem_1fr]">
        <dt className="text-body-quiet">Version</dt>
        <dd className="text-body">
          {info.version} · {info.mode}
        </dd>

        <dt className="text-body-quiet">Commit</dt>
        <dd className={info.git_sha === null ? 'text-body-quiet' : 'text-body'}>
          {info.git_sha ?? 'Not recorded'}
        </dd>

        <dt className="text-body-quiet">Built</dt>
        <dd className={info.built_at === null ? 'text-body-quiet' : 'text-body'}>
          {info.built_at === null ? 'Not recorded' : stamp(info.built_at)}
        </dd>

        <dt className="text-body-quiet">Schema</dt>
        <dd className="text-body">{info.schema_version}</dd>

        <dt className="text-body-quiet">Public URL</dt>
        <dd className="min-w-0 break-words text-body">{info.public_url}</dd>

        <dt className="text-body-quiet">Uptime</dt>
        <dd className="text-body">{duration(info.uptime_seconds)}</dd>

        <dt className="text-body-quiet">Default timezone</dt>
        <dd className="text-body">{info.features.default_timezone}</dd>
      </dl>

      <ul className="record mt-3 flex flex-wrap gap-x-6 gap-y-1">
        {switches.map((s) => (
          <li key={s.label} className={s.on ? 'text-body' : 'text-body-quiet'}>
            {s.label} <span className="text-body-quiet">{s.on ? 'on' : 'off'}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

// ── the panel ───────────────────────────────────────────────────────────────

export default function InstanceStatePanel({ state }: { state: State }) {
  return (
    <section aria-labelledby="instance-state">
      <div className="px-5 pt-5 pb-2">
        <h2 id="instance-state" className="heading">
          This server
        </h2>
        <p className="measure record mt-1 text-body-quiet">What this server can do now.</p>
      </div>

      <dl>
        <Billing fact={state.system} />
        <Relay fact={state.system} />
        <Model model={state.model} system={state.system} />
        <Verification fact={state.verification} />
      </dl>

      {state.system.known && <Build info={state.system.value} />}
    </section>
  )
}
