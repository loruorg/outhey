/**
 * The names.
 *
 * Every table in this file is transcribed from the seed data the backend
 * migrations insert — `0081_dns_checks.sql`, `0086_health_signals.sql`,
 * `0087_readiness_and_allowance.sql` — and from the blocker strings
 * `tp-db/src/repo/mailbox.rs` emits. The API returns stable keys and leaves
 * presentation to the client, so these are the labels; none of them is
 * invented, and none of them is a number.
 *
 * A key with no entry here is rendered as the raw key next to the API's own
 * `detail` sentence. That is deliberate: a catalogue that silently drops an
 * unknown code is how a new backend finding becomes invisible.
 */

// ── health signals ──────────────────────────────────────────────────────────

/** How a signal's value should be read. */
export type SignalUnit = 'ratio' | 'count' | 'boolean'

export interface SignalMeta {
  label: string
  /** Where the number comes from. Shown when the operator opens the inputs. */
  source: string
  /** The observation window, stated in words. */
  window: string
  unit: SignalUnit
  /** Higher or lower being better decides which side of a threshold acts. */
  direction: 'lower_is_better' | 'higher_is_better' | 'binary_clear'
  /** What happens when the action threshold is met. */
  action: string
  /** Whether this signal can move rotation weight at all. */
  affectsRotation: boolean
  /** Whether it gates rather than deducts. */
  isGate: boolean
  /** The honest limit, printed on the panel rather than in a footnote. */
  statedLimit?: string
  /** Why this can be unmeasurable for the dominant provider. */
  unmeasurableNote?: string
}

export const SIGNALS: Readonly<Record<string, SignalMeta>> = {
  hard_bounce_rate: {
    label: 'Hard bounce rate',
    source: 'DSNs classified hard, divided by delivery attempts.',
    window: 'trailing 500 sends',
    unit: 'ratio',
    direction: 'lower_is_better',
    action: 'Throttle, then pause.',
    affectsRotation: true,
    isGate: false,
  },
  policy_rejection_rate: {
    label: 'Policy / reputation rejection rate',
    source: 'Refusals by receiving servers, as a share of delivery attempts.',
    window: 'trailing 24 hours',
    unit: 'ratio',
    direction: 'lower_is_better',
    action: 'Pause.',
    affectsRotation: true,
    isGate: false,
    statedLimit: 'The strongest signal. A receiving server refuses this mail.',
  },
  complaint_rate: {
    label: 'Complaint rate',
    source: 'Complaint reports from providers, Google Postmaster and one-click unsubscribes.',
    window: 'trailing 30 days',
    unit: 'ratio',
    direction: 'lower_is_better',
    action: 'Pause.',
    affectsRotation: true,
    isGate: false,
    statedLimit: "Acts below the provider's published never-exceed ceiling, never at it.",
    unmeasurableNote: 'Gmail sends no complaint reports. Connect Google Postmaster Tools to measure Gmail.',
  },
  auth_pass_rate: {
    label: 'Authentication pass rate',
    source: 'DMARC reports and the authentication results of received warmup email.',
    window: 'trailing 7 days',
    unit: 'ratio',
    direction: 'higher_is_better',
    action: 'Treated as a defect to fix.',
    affectsRotation: true,
    isGate: true,
    statedLimit: 'Any value below 100% is a defect to fix, not a rate to tolerate.',
    unmeasurableNote: 'Needs DMARC reports. Without them this signal has no data.',
  },
  warmup_inbox_placement_rate: {
    label: 'Warmup inbox placement',
    source: 'Where your warmup email arrived in the pool: inbox, spam or missing.',
    window: 'trailing 7 days',
    unit: 'ratio',
    direction: 'higher_is_better',
    action: 'Read as a trend.',
    affectsRotation: true,
    isGate: false,
    statedLimit:
      'Measured in the mailboxes of your warmup pool only. To check other mailboxes, use a placement test.',
  },
  warmup_reply_rate: {
    label: 'Warmup reply rate',
    source: 'Replies received from pool partners, divided by warmup messages sent.',
    window: 'trailing 7 days',
    unit: 'ratio',
    direction: 'higher_is_better',
    action: 'Read as a trend.',
    affectsRotation: false,
    isGate: false,
    statedLimit: 'Reported, never an input to rotation.',
  },
  deferral_rate: {
    label: 'Deferral rate',
    source: '4.x.x soft failures and retry depth. Deferrals precede blocks.',
    window: 'trailing 24 hours',
    unit: 'ratio',
    direction: 'lower_is_better',
    action: 'Read as an early warning.',
    affectsRotation: true,
    isGate: false,
  },
  blocklist_listings: {
    label: 'Blocklist listings',
    source: 'Blocklist checks of the sending address and domain.',
    window: 'trailing 6 hours',
    unit: 'count',
    direction: 'binary_clear',
    action: 'Pause.',
    affectsRotation: true,
    isGate: true,
    unmeasurableNote: 'No data until the operator of this server turns on a blocklist.',
  },
  credential_validity: {
    label: 'Credential validity',
    source: 'Last successful IMAP and SMTP authentication.',
    window: 'live',
    unit: 'boolean',
    direction: 'binary_clear',
    action: 'Pause.',
    affectsRotation: true,
    isGate: true,
  },
}

/** Why a signal has no number. Never rendered as `0.0%` or `100%`. */
export const NO_DATA_REASONS: Readonly<Record<string, string>> = {
  insufficient_sample: 'Too few events in the window to compute a number honestly.',
  no_feedback_loop: 'No feedback loop is available for these recipients.',
  no_dmarc_reports: 'No DMARC aggregate reports have been received.',
  no_blocklist_source_enabled: 'No blocklist source is enabled in this workspace.',
  not_yet_sent: 'This mailbox has not sent anything yet.',
  ingestion_not_configured: 'Report ingestion is not configured on this instance.',
  provider_does_not_publish: 'The provider publishes nothing that would answer this.',
}

// ── readiness gates ─────────────────────────────────────────────────────────

export interface GateMeta {
  label: string
  /** What the gate is computed from. */
  evidence: string
  /** What to do when it fails. */
  fix: string
  family: 'connection' | 'authentication' | 'compliance' | 'reputation' | 'warmup'
}

export const GATES: Readonly<Record<string, GateMeta>> = {
  imap_smtp_authenticate: {
    label: 'IMAP and SMTP authenticate',
    evidence: "Last probe, with the server's verbatim response",
    fix: 'Re-enter credentials or re-authorise the mailbox.',
    family: 'connection',
  },
  no_recent_auth_errors: {
    label: 'No recent authentication errors',
    evidence: 'Probe history, last 7 days',
    fix: 'Resolve the credential or token failure.',
    family: 'connection',
  },
  external_auth_verdict: {
    label: 'External authentication verdict',
    evidence:
      'The authentication results of an email to another provider, or DMARC reports for this address',
    fix: 'Add a mailbox at another provider, or set up DMARC reports.',
    family: 'authentication',
  },
  domain_publishes_dmarc: {
    label: 'Domain publishes DMARC',
    evidence: 'The DMARC record as found',
    fix: 'Publish a _dmarc TXT record for the sending domain.',
    family: 'authentication',
  },
  list_unsubscribe_configured: {
    label: 'List-Unsubscribe and One-Click configured',
    evidence: 'Tracking host and unsubscribe endpoint',
    fix: 'Set an active tracking domain for this mailbox.',
    family: 'compliance',
  },
  sender_identity_set: {
    label: 'From-name set and signature carries no links',
    evidence: 'The stored signature',
    fix: 'Set a sender name; remove links from the signature.',
    family: 'compliance',
  },
  reverse_dns_matches_helo: {
    label: 'Egress IP has reverse DNS matching HELO',
    evidence: "The probe's Received chain",
    fix: 'For information on Google and Microsoft. You can change it on your own mail server.',
    family: 'reputation',
  },
  not_blocklisted: {
    label: 'Egress IP and domain not on enabled blocklists',
    evidence: 'The list, listing reason and delisting URL',
    fix: 'Follow the delisting process for the named list.',
    family: 'reputation',
  },
  ramp_day_started: {
    label: 'Ramp day at least 1',
    evidence: 'First successful outbound of any class',
    fix: 'Enable warmup, or send a verified test message, to start the ramp.',
    family: 'warmup',
  },
  days_warming: {
    label: 'Days in warmup',
    evidence: 'Warmup start date and accrued ramp days',
    fix: 'Keep warmup running. Idle days do not accrue.',
    family: 'warmup',
  },
  current_daily_volume: {
    label: 'Warmup daily volume reached',
    evidence: "Today's effective allowance",
    fix: 'Let the ramp continue, or raise the ramp ceiling.',
    family: 'warmup',
  },
  cumulative_pool_sends: {
    label: 'Cumulative pool sends',
    evidence: 'Count of warmup messages sent',
    fix: 'Keep warmup on, or add mailboxes to the pool.',
    family: 'warmup',
  },
  pool_placement_ratio: {
    label: 'Pool inbox placement ratio',
    evidence: 'Warmup messages by placement over 7 days',
    fix: 'Fix authentication first; placement in your own pool follows it.',
    family: 'warmup',
  },
  spam_placement_trend: {
    label: 'Spam placement trend not rising',
    evidence: 'Daily spam placement, last 7 days',
    fix: 'Investigate content and authentication before raising volume.',
    family: 'warmup',
  },
  distinct_partner_domains: {
    label: 'Distinct partner domains engaged',
    evidence: 'Pairings in the last 7 days',
    fix: 'Add mailboxes on more domains, or keep the lower limit.',
    family: 'warmup',
  },
  pool_sufficiently_sized: {
    label: 'Pool large enough for the configured volume',
    evidence: 'Pool participant count versus daily limit',
    fix: 'Add mailboxes to the pool. Until then the volume stays limited.',
    family: 'warmup',
  },
}

// ── mailbox state vocabulary ────────────────────────────────────────────────

/** Why a mailbox may not send. Every one is structural and named. */
export const BLOCKERS: Readonly<Record<string, string>> = {
  setup_pending: 'Setup has not finished',
  operator_paused: 'Paused by an operator',
  needs_reauth: 'Credential or token needs re-authorising',
  connection_error: 'Last connection attempt failed',
  dns_error: "The sending domain's DNS is failing",
  disconnected: 'Disconnected',
  disabled_for_campaigns: 'Excluded from campaign rotation',
  retired: 'Retired: receives mail, sends none',
  cooling: 'Cooling off after a fault',
  circuit_open: 'Circuit breaker is open',
  daily_limit_zero: 'Daily campaign limit is 0',
}

export const MAILBOX_STATUS: Readonly<Record<string, string>> = {
  active: 'Active',
  setup_pending: 'Setup pending',
  paused: 'Paused',
  needs_reauth: 'Needs re-auth',
  connection_error: 'Connection error',
  dns_error: 'DNS error',
  disconnected: 'Disconnected',
}

export const WARMUP_STATE: Readonly<Record<string, string>> = {
  disabled: 'Warmup off',
  paused: 'Warmup paused',
  ramping: 'Ramping',
  active: 'Warmed',
  degraded: 'Degraded',
}

// ── the DNS failure catalogue ───────────────────────────────────────────────

export interface FindingMeta {
  title: string
  /** What it means, in one sentence. */
  meaning: string
  /** The fix, where there is one. */
  fix?: string
  severity: 'pass' | 'info' | 'warn' | 'fail'
}

/**
 * Transcribed from `dns_finding_code` in `0081_dns_checks.sql`.
 *
 * The four the product argument rests on — doubled record name, NS delegation
 * mismatch, two SPF records, proxied tracking CNAME — are each one query to
 * detect and undetectable from any registrar's own guide. Naming them is the
 * feature; a red cross is not.
 */
export const FINDINGS: Readonly<Record<string, FindingMeta>> = {
  'ns.doubled_name': {
    title: 'Record found at name.domain.domain',
    meaning: 'The host includes the domain, and your DNS provider added the domain again.',
    fix: 'Enter the host without the domain, or end it with a dot.',
    severity: 'warn',
  },
  'ns.delegation_mismatch': {
    title: 'Parent NS does not match the configured DNS host',
    meaning: 'You edit the records at one DNS provider, and the domain uses another.',
    fix: 'Change the nameservers of the domain, or edit the records at the provider that it uses.',
    severity: 'warn',
  },
  'spf.multiple_records': {
    title: 'Two SPF records',
    meaning: 'Two SPF records are at this name, so SPF fails.',
    fix: 'Merge them into one record.',
    severity: 'fail',
  },
  'tracking.cname_proxied': {
    title: 'Tracking CNAME appears to be proxied',
    meaning: 'The answer comes from a proxy. It blocks the certificate and can change links.',
    fix: 'Set the record to DNS-only rather than proxied.',
    severity: 'warn',
  },
  'ns.literal_quotes_stored': {
    title: 'Record value contains literal quote characters',
    meaning: 'The DNS host stored the surrounding quotes as part of the value.',
    fix: 'Re-enter the value without quotes.',
    severity: 'warn',
  },
  'ns.value_differs': {
    title: 'Published value differs from the generated value',
    meaning: 'The record exists but does not match what we generated.',
    fix: 'Compare each character. The evidence shows invisible ones.',
    severity: 'fail',
  },
  'spf.pass': {
    title: 'SPF passes',
    meaning: 'One valid SPF record.',
    severity: 'pass',
  },
  'spf.missing': {
    title: 'No SPF record',
    meaning: 'This domain has no SPF record.',
    fix: 'Publish a TXT record at the domain apex beginning "v=spf1".',
    severity: 'fail',
  },
  'spf.lookup_limit_exceeded': {
    title: 'SPF over the 10-lookup limit',
    meaning: 'The SPF record needs more than 10 DNS lookups, so it fails.',
    fix: 'Remove an include that you do not need. SPF allows 10 DNS lookups.',
    severity: 'fail',
  },
  'spf.lookup_limit_near': {
    title: 'SPF near the lookup limit',
    meaning: 'The SPF record uses 8 or 9 of its 10 DNS lookups. One more include can break it.',
    fix: 'Flatten or remove an include before adding another sender.',
    severity: 'warn',
  },
  'spf.permerror': {
    title: 'SPF permerror',
    meaning: 'The record could not be parsed. Receivers treat this as no SPF at all.',
    fix: 'Correct the record syntax.',
    severity: 'fail',
  },
  'spf.plus_all': {
    title: 'SPF ends with +all',
    meaning: 'The SPF record lets every server send for this domain.',
    fix: 'Change the final mechanism to ~all or -all.',
    severity: 'fail',
  },
  'spf.ptr_mechanism': {
    title: 'SPF uses the ptr mechanism',
    meaning: 'RFC 7208 deprecates ptr; several receivers ignore or penalise it.',
    fix: 'Replace ptr with ip4/ip6/include mechanisms.',
    severity: 'warn',
  },
  'dkim.pass': {
    title: 'DKIM key published',
    meaning: 'The selector resolves to a valid public key.',
    severity: 'pass',
  },
  'dkim.no_selector_configured': {
    title: 'DKIM selector required',
    meaning: 'Enter the selector from your mail provider to check the public key.',
    severity: 'fail',
  },
  'dkim.lookup_unconfirmed': {
    title: 'DKIM check incomplete',
    meaning: 'DNS servers did not return a consistent answer.',
    fix: 'Check the selector and try again after DNS updates.',
    severity: 'warn',
  },
  'dkim.selector_not_published': {
    title: 'No DKIM key found',
    meaning: 'The selector has no public key in DNS.',
    fix: 'Check the TXT or CNAME record against your provider’s instructions.',
    severity: 'fail',
  },
  'dkim.key_truncated': {
    title: 'Invalid DKIM key',
    meaning: 'This selector needs one complete public key for email.',
    fix: 'Compare the DNS record with the one your provider supplied.',
    severity: 'fail',
  },
  'dkim.key_too_small': {
    title: 'Short DKIM key',
    meaning: 'The RSA key has fewer than 2048 bits.',
    fix: 'Ask your provider for a 2048-bit key.',
    severity: 'warn',
  },
  'dkim.revoked_empty_p': {
    title: 'DKIM key revoked',
    meaning: 'An empty p= tag means the provider revoked this key.',
    fix: 'Enter the current selector or publish the new key.',
    severity: 'fail',
  },
  'dkim.testing_mode': {
    title: 'DKIM in testing mode (t=y)',
    meaning: 'The DKIM key is in test mode. Receivers can ignore failures.',
    fix: 'Remove the t=y tag once signing is verified.',
    severity: 'warn',
  },
  'dkim.sha1_permitted': {
    title: 'DKIM record permits SHA-1',
    meaning: 'The h= tag allows sha1, which several receivers no longer accept.',
    fix: 'Restrict the record to h=sha256.',
    severity: 'warn',
  },
  'dmarc.pass': {
    title: 'DMARC published',
    meaning: 'A valid DMARC record was found for the organizational domain.',
    severity: 'pass',
  },
  'dmarc.missing': {
    title: 'No DMARC record',
    meaning: 'This domain has no DMARC policy. Large providers require one.',
    fix: 'Publish _dmarc TXT with at least v=DMARC1; p=none; rua=mailto:...',
    severity: 'fail',
  },
  'dmarc.parse_error': {
    title: 'DMARC record does not parse',
    meaning: 'The record exists but is malformed, so receivers ignore it entirely.',
    fix: 'Correct the record syntax.',
    severity: 'fail',
  },
  'dmarc.policy_none': {
    title: 'DMARC policy is p=none',
    meaning: 'Receivers can send reports without blocking messages that fail DMARC.',
    fix: 'Check the reports for all your senders before you change the policy.',
    severity: 'warn',
  },
  'dmarc.no_rua': {
    title: 'DMARC has no rua address',
    meaning: 'There is no report address, so you cannot see who sends for your domain.',
    fix: 'Add rua=mailto: pointing at your report ingest address.',
    severity: 'warn',
  },
  'dmarc.pct_tag_removed_in_9989': {
    title: 'DMARC uses the removed pct tag',
    meaning: 'The pct= tag is no longer in the standard. Receivers can ignore it.',
    fix: 'Remove pct=.',
    severity: 'warn',
  },
  'mx.missing': {
    title: 'No MX record',
    meaning: 'The domain cannot receive mail, so bounces and replies are lost.',
    fix: 'Publish MX records for this domain.',
    severity: 'fail',
  },
  'mx.points_elsewhere': {
    title: 'MX does not match the configured provider',
    meaning: 'The mail server does not match the provider that you selected.',
    fix: "Confirm which provider actually handles this domain's mail.",
    severity: 'info',
  },
  'tracking.cname_missing': {
    title: 'Tracking CNAME not published',
    meaning: 'Open pixels and link rewrites on this host will not resolve.',
    fix: 'Publish the generated CNAME.',
    severity: 'fail',
  },
}

/** The four this surface leads with, in the order the argument is made. */
export const HEADLINE_FINDINGS: readonly string[] = [
  'ns.doubled_name',
  'ns.delegation_mismatch',
  'spf.multiple_records',
  'tracking.cname_proxied',
]

/** What each generated record is for. */
export const RECORD_KIND: Readonly<Record<string, string>> = {
  spf: 'SPF: which servers can send for this domain',
  dkim: 'DKIM: the public key of your signatures',
  dmarc: 'DMARC: what receivers do when a check fails',
  mx: 'MX: where mail for this domain arrives',
  tracking: 'Tracking host: opens and links',
  forwarding: 'Forwarding: where replies go',
  mta_sts: 'MTA-STS: encryption of incoming mail',
  tls_rpt: 'TLS-RPT: reports about encryption problems',
  report_authorization: 'Report permission: lets another domain receive the reports',
}
