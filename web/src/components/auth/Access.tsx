import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ArrowRight, Eye, EyeOff, KeyRound } from 'lucide-react'
import { api, getSession, RequestError, type Session, type Role } from '../../lib/session'
import { dollars, plans } from '../../data/pricing'
import { rememberedPlan, rememberPlan } from '../billing/model'

export const titles = {
  login: 'Sign in',
  register: 'Create your account',
  setup: 'Set up Outhey',
  invite: 'Join a workspace',
  verify: 'Verify your email',
  reset: 'Reset your password',
}
export type Page = keyof typeof titles

interface Options {
  setup: 'complete' | 'local' | 'token'
  registration: boolean
  password_login: boolean
  oidc: string | null
  minimum_password_length: number
  email: boolean
}

interface Invitation {
  email: string
  role: Role
  workspace_name: string
  inviter_name: string | null
}

type Authentication = Session | { status: 'mfa_required' }
type Step = Page | 'code' | 'recovery' | 'password' | 'join'

const headings = {
  ...titles,
  code: 'Enter your sign-in code',
  recovery: 'Use a recovery code',
  password: 'Set a new password',
  join: 'Accept your invitation',
}
const actions = {
  ...headings,
  register: 'Create account',
  setup: 'Create administrator account',
  code: 'Sign in',
  recovery: 'Sign in',
  reset: 'Send reset link',
  password: 'Save new password',
  verify: 'Verify email',
  invite: 'Create account and join',
  join: 'Join workspace',
}

function post<T>(path: string, body: object) {
  return api<T>(path, { method: 'POST', body: JSON.stringify(body) })
}

export function Password({
  name = 'password',
  label = 'Password',
  minimum,
}: {
  name?: string
  label?: string
  minimum?: number
}) {
  const [visible, setVisible] = useState(false)
  return (
    <div className="auth-field">
      <label htmlFor={name}>{label}</label>
      <div className="auth-pass">
        <input
          id={name}
          name={name}
          type={visible ? 'text' : 'password'}
          autoComplete={minimum ? 'new-password' : 'current-password'}
          required
          minLength={minimum}
          maxLength={256}
          aria-describedby={minimum ? name + '-hint' : undefined}
        />
        <button
          type="button"
          aria-label={visible ? 'Hide password' : 'Show password'}
          onClick={() => setVisible(!visible)}
        >
          {visible ? <EyeOff aria-hidden="true" size={18} /> : <Eye aria-hidden="true" size={18} />}
        </button>
      </div>
      {minimum && <small id={name + '-hint'}>Use at least {minimum} characters.</small>}
    </div>
  )
}

function destination() {
  const next = new URLSearchParams(location.search).get('next')
  if (!next || !URL.canParse(next, location.origin)) return '/app'
  const url = new URL(next, location.origin)
  return url.origin === location.origin && /^\/app(?:\/|$)/.test(url.pathname)
    ? url.pathname + url.search + url.hash
    : '/app'
}

function readLink() {
  const url = new URL(location.href)
  const hash = new URLSearchParams(url.hash.slice(1))
  const token =
    hash.get('setup_token') ||
    hash.get('token') ||
    url.searchParams.get('setup_token') ||
    url.searchParams.get('token') ||
    ''
  if (token) {
    url.hash = ''
    url.searchParams.delete('token')
    url.searchParams.delete('setup_token')
    history.replaceState(null, '', url.pathname + url.search)
  }
  return token
}

function failure(error: unknown, step: Step) {
  if (!(error instanceof RequestError)) return 'Cannot reach Outhey. Check your connection and try again.'
  if (step === 'code' || step === 'recovery') {
    if (error.status === 410) return 'This sign-in attempt expired. Sign in again.'
    if ([401, 422].includes(error.status)) return 'Check your code and try again.'
  }
  if (step === 'setup' && error.code === 'invalid_token') return 'Check the setup token for this server.'
  return error.message
}

export default function Access({ page }: { page: Page }) {
  const [step, setStep] = useState<Step>(page)
  const linkRef = useRef('')
  const [link, setLink] = useState('')
  const [attempt, retry] = useState(0)
  const [options, setOptions] = useState<Options>()
  const [session, setSession] = useState<Session | null>(null)
  const [invite, setInvite] = useState<Invitation>()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [done, setDone] = useState('')
  const [plan, setPlan] = useState<string | null>(null)

  useEffect(() => {
    const onLink = () => {
      if (location.hash) location.reload()
    }
    window.addEventListener('hashchange', onLink)
    let active = true
    const token = (linkRef.current ||= readLink())
    if (page === 'register') {
      rememberPlan(new URLSearchParams(location.search).get('plan'))
      setPlan(rememberedPlan())
    }
    setLink(token)
    setError('')
    if (page === 'login' || page === 'invite') {
      const status = new URLSearchParams(location.search).get('sso')
      if (status === 'mfa') setStep('code')
      if (status === 'failed')
        setError(
          'Sign-in failed. Check that your provider verified your email and that you have access to Outhey.',
        )
      if (status === 'unavailable')
        setError('The sign-in provider is unavailable. Try again or contact your administrator.')
    }
    if (page === 'reset' && token) setStep('password')
    async function start() {
      const [methods, signedIn] = await Promise.all([
        api<Options>('auth/options'),
        page === 'invite' || page === 'verify' ? getSession() : null,
      ])
      if (!active) return
      setOptions(methods)
      setSession(signedIn)
      if (page === 'invite' && token) {
        const invitation = await post<Invitation>('invites/lookup', { token })
        if (!active) return
        setInvite(invitation)
        if (signedIn) setStep('join')
      }
    }
    void start().catch((reason: unknown) => {
      if (active) setError(failure(reason, page))
    })
    return () => {
      active = false
      window.removeEventListener('hashchange', onLink)
    }
  }, [page, attempt])

  const tryAgain = (
    <button type="button" className="auth-link" onClick={() => retry(attempt + 1)}>
      Try again
    </button>
  )

  const creating = step === 'register' || step === 'setup' || step === 'invite'
  const secondFactor = step === 'code' || step === 'recovery'
  const mailMissing = options && !options.email
  const signupClosed = options && !options.registration && step === 'register'
  const signingIn = step === 'login' || step === 'invite'
  const ssoOnly = signingIn && options?.password_login === false
  const alreadySetUp = options?.setup === 'complete' && page === 'setup'
  const wrongAccount = invite && session && invite.email.toLowerCase() !== session.user.email.toLowerCase()

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy) return
    const input = new FormData(event.currentTarget)
    const field = (key: string) => String(input.get(key) ?? '')
    const email = field('email').trim()
    const password = field('password')
    setBusy(true)
    setError('')
    try {
      if (step === 'reset') {
        await post('auth/password/forgot', { email })
        setDone(
          'If this address has an account, check your inbox for a reset link. It expires in one hour.',
        )
      } else if (step === 'password') {
        await post('auth/password/reset', { token: link, password })
        setDone('Your password changed. Sign in with your new password.')
      } else if (step === 'verify') {
        if (link) {
          await post('auth/email/verify', { token: link })
          setDone('Your email address is verified.')
        } else {
          await post('auth/email/verify/send', {})
          setDone('Check your inbox for the verification link. It expires in 24 hours.')
        }
      } else if (step === 'join') {
        await post('auth/invites/accept', { token: link })
        location.replace('/app')
      } else {
        let result: Authentication
        if (secondFactor) {
          result = await post<Authentication>('auth/login/mfa', {
            [step === 'code' ? 'code' : 'recovery_code']: field('code').trim(),
          })
        } else if (creating) {
          const values = {
            email,
            name: field('name').trim(),
            password,
            workspace_name: field('workspace').trim() || undefined,
            timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
          }
          result =
            step === 'setup'
              ? await post<Session>('auth/setup', { ...values, token: field('token').trim() })
              : await post<Session>('auth/register', { ...values, invite_token: invite ? link : undefined })
        } else {
          result = await post<Authentication>('auth/login', {
            email,
            password,
            remember: input.has('remember'),
          })
        }
        if (result.status === 'mfa_required') setStep('code')
        else if (result.verification_required && !invite) location.replace('/verify')
        else if (invite && step !== 'invite') {
          setSession(result)
          setStep('join')
        } else location.replace(destination())
      }
    } catch (reason) {
      setError(failure(reason, step))
    } finally {
      setBusy(false)
    }
  }

  function change(to: Step) {
    setError('')
    setStep(to)
  }

  async function signInToJoin() {
    setBusy(true)
    setError('')
    try {
      const { authorization_url } = await post<{ authorization_url: string }>('auth/oidc/invite', {
        token: link,
      })
      const provider = new URL(authorization_url)
      if (provider.protocol !== 'https:') throw new Error('Invalid sign-in provider')
      location.assign(provider.href)
    } catch (reason) {
      setError(failure(reason, step))
      setBusy(false)
    }
  }

  async function changeAccount() {
    setBusy(true)
    try {
      await api<void>('auth/logout', { method: 'POST' })
      if (step === 'verify') {
        location.replace('/login')
        return
      }
      setSession(null)
      change('login')
    } catch (reason) {
      setError(failure(reason, step))
    } finally {
      setBusy(false)
    }
  }

  const signin = (
    <p className="auth-support">
      <a href="/login">Back to sign in</a>
    </p>
  )
  const pending = step === 'verify' && !link && session?.verification_required
  const leaveVerification = pending ? (
    <button type="button" className="auth-link" disabled={busy} onClick={() => void changeAccount()}>
      Sign out
    </button>
  ) : (
    <a href="/app">Open Outhey</a>
  )
  const wanted = plans.find((entry) => entry.key === plan)
  const verificationAction = pending ? 'Resend verification link' : 'Send verification link'
  if (done)
    return (
      <>
        <h1>{headings[step]}</h1>
        <p role="status">{done}</p>
        {error && <p role="alert">{error}</p>}
        {step === 'verify' ? <p>{leaveVerification}</p> : signin}
      </>
    )
  if (alreadySetUp || signupClosed)
    return (
      <>
        <h1>{alreadySetUp ? 'Setup is complete' : 'Join by invitation'}</h1>
        <p>
          {alreadySetUp
            ? 'Sign in with your administrator account.'
            : 'Ask a workspace administrator for an invitation. Open the link to create your account.'}
        </p>
        <p>
          <a href="/login">Sign in</a>
        </p>
        {options?.setup !== 'complete' && (
          <p>
            <a href="/setup">Set up this server</a>
          </p>
        )}
      </>
    )
  if (step === 'reset' && mailMissing)
    return (
      <>
        <h1>Reset your password</h1>
        <p>This server cannot send reset links. Contact your administrator to reset your password.</p>
        {signin}
      </>
    )
  if (page === 'invite' && !invite)
    return (
      <>
        <h1>Join a workspace</h1>
        <p role={error ? 'alert' : 'status'}>
          {error ||
            (options && !link
              ? 'Open the full invitation link from your administrator.'
              : 'Checking your invitation…')}
        </p>
        {error && tryAgain}
        {signin}
      </>
    )
  if (step === 'verify' && options && !link && (!session || session.user.email_verified || mailMissing)) {
    return (
      <>
        <h1>Verify your email</h1>
        {!session ? (
          <p>
            <a href="/login">Sign in</a> to request a verification link.
          </p>
        ) : (
          <>
            <p>
              {session.user.email_verified
                ? 'Your address is verified.'
                : 'Ask your administrator to configure email for this server.'}
            </p>
            {error && <p role="alert">{error}</p>}
            <p>{leaveVerification}</p>
          </>
        )}
      </>
    )
  }
  return (
    <>
      <h1>{headings[step]}</h1>
      {invite && (
        <p>
          {invite.inviter_name || 'An administrator'} invited you to join {invite.workspace_name} as{' '}
          {invite.role === 'editor' || invite.role === 'admin' ? 'an' : 'a'} {invite.role}.
        </p>
      )}
      {step === 'register' && !invite && wanted && (
        <p>
          {wanted.name} costs {dollars(wanted.monthlyCents)} a month. You pay after you verify your email.
        </p>
      )}
      {step === 'setup' && <p>This account manages the server and owns the first workspace.</p>}
      {step === 'verify' && (
        <p>
          {link
            ? 'Confirm that this email address is yours.'
            : session?.verification_required
              ? 'Check your inbox for a verification link. You can request another link here.'
              : 'Send a verification link to your account email.'}
        </p>
      )}
      {step === 'reset' && <p>Enter your account email to get a reset link.</p>}
      {step === 'password' && <p>This signs you out on all devices.</p>}
      {step === 'code' && <p>Use the six digits in your authenticator app.</p>}
      {step === 'recovery' && <p>Each recovery code works once.</p>}
      {step === 'join' && <p>Signed in as {session?.user.email}</p>}
      {signingIn &&
        !wrongAccount &&
        options?.oidc &&
        (invite ? (
          <button
            type="button"
            disabled={busy}
            onClick={() => void signInToJoin()}
            className={ssoOnly ? 'action auth-sso' : 'secondary auth-sso'}
          >
            <KeyRound size={17} aria-hidden="true" />
            {options.oidc}
          </button>
        ) : (
          <a href="/api/v1/auth/oidc/start" className={ssoOnly ? 'action auth-sso' : 'secondary auth-sso'}>
            <KeyRound size={17} aria-hidden="true" />
            {options.oidc}
          </a>
        ))}
      {wrongAccount ? (
        <>
          <p>Sign in as {invite.email} to accept this invitation.</p>
          <button type="button" className="auth-link" disabled={busy} onClick={() => void changeAccount()}>
            Switch accounts
          </button>
        </>
      ) : ssoOnly ? (
        !options?.oidc && <p>Password sign-in is off. Contact the server administrator.</p>
      ) : (
        <form key={step} onSubmit={submit} method="post" aria-busy={busy}>
          {step === 'setup' && options?.setup !== 'local' && (
            <label className="auth-field">
              Setup token
              <input type="password" autoComplete="off" required name="token" defaultValue={link} />
              <small>Use the token from your server configuration or bootstrap-token.txt.</small>
            </label>
          )}
          {creating && (
            <label className="auth-field">
              Your name
              <input name="name" required autoComplete="name" maxLength={120} />
            </label>
          )}
          {(creating || step === 'login' || step === 'reset') && (
            <label className="auth-field">
              Email
              <input
                type="email"
                name="email"
                autoComplete={step === 'login' ? 'username' : 'email'}
                required
                readOnly={Boolean(invite)}
                defaultValue={invite?.email}
                maxLength={254}
              />
            </label>
          )}
          {(step === 'register' || step === 'setup') && (
            <label className="auth-field">
              Workspace name
              <input name="workspace" required autoComplete="organization" maxLength={120} />
            </label>
          )}
          {(creating || step === 'password' || step === 'login') && (
            <Password
              minimum={step === 'login' ? undefined : (options?.minimum_password_length ?? 12)}
              label={step === 'password' ? 'New password' : 'Password'}
            />
          )}
          {step === 'login' && (
            <div className="auth-choices">
              <label>
                <input type="checkbox" name="remember" defaultChecked />
                Stay signed in
              </label>
              <a className="auth-link" href="/reset">
                Forgot password?
              </a>
            </div>
          )}
          {secondFactor && (
            <label className="auth-field">
              {step === 'code' ? 'Sign-in code' : 'Recovery code'}
              <input
                name="code"
                autoComplete="one-time-code"
                required
                inputMode={step === 'code' ? 'numeric' : 'text'}
                pattern={step === 'code' ? '[0-9]{6}' : undefined}
                maxLength={step === 'code' ? 6 : 30}
              />
            </label>
          )}
          <button type="submit" className="action" disabled={busy || !options}>
            {busy ? 'Working…' : step === 'verify' && !link ? verificationAction : actions[step]}
            <ArrowRight aria-hidden="true" size={17} />
          </button>
        </form>
      )}
      {step === 'register' && !invite && (
        <p className="auth-support">
          <span>
            With an account you accept the <a href="/terms">terms</a> and the{' '}
            <a href="/privacy">privacy policy</a>.
          </span>
        </p>
      )}
      {error && <p role="alert">{error}</p>}
      {error && !options && tryAgain}
      {secondFactor && (
        <p className="auth-support">
          <button
            className="auth-link"
            type="button"
            onClick={() => change(step === 'code' ? 'recovery' : 'code')}
          >
            {step === 'code' ? 'Use a recovery code' : 'Use an authenticator code'}
          </button>
          <button className="auth-link" type="button" onClick={() => change('login')}>
            Sign in again
          </button>
        </p>
      )}
      {invite && signingIn && !ssoOnly && (
        <p className="auth-support">
          <button
            className="auth-link"
            type="button"
            onClick={() => change(step === 'invite' ? 'login' : 'invite')}
          >
            {step === 'invite' ? 'Sign in with an existing account' : 'Create an account'}
          </button>
        </p>
      )}
      {!invite && step === 'login' && options?.registration && (
        <p className="auth-support">
          New to Outhey? <a href="/register">Create an account</a>
        </p>
      )}
      {!invite && step === 'login' && options?.setup === 'complete' && !options.registration && (
        <p className="auth-support">
          <span>
            Ask a workspace admin for an invitation or <a href="/docs/self-host">run your own server</a>.
          </span>
        </p>
      )}
      {!invite && step === 'login' && options && options.setup !== 'complete' && (
        <p>
          <a href="/setup">Set up this server</a>
        </p>
      )}
      {step !== 'login' && !invite && !secondFactor && (pending ? <p>{leaveVerification}</p> : signin)}
    </>
  )
}
