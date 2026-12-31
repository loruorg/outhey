//! `billing` endpoints — subscription, plans, usage, invoices, entitlements.
//!
//! # Self-host behaviour is part of the contract, not a fallback
//!
//! With `TP_BILLING_ENABLED=false` — the default, and the only state a pure
//! self-host is ever in:
//!
//! - `GET /billing/subscription` answers `plan_key: "self_hosted"`,
//!   `billing_enabled: false`, and every limit `null`. `null` means unlimited.
//! - `GET /billing/entitlements` answers the same, so a UI can render "no
//!   limits" without a special case.
//! - Every **mutating** endpoint answers `501 billing_disabled` with a `detail`
//!   that names the flag, rather than pretending to work or 500-ing.
//! - **No `402` is ever returned.** Every `402` below is produced from a
//!   `BillingError` that a disabled instance cannot construct, because the
//!   service short-circuits to unlimited before any of them can be reached.
//!
//! # And no read here calls Stripe
//!
//! Invoices come from `invoice_snapshot`, written when Stripe told us the
//! invoice was finalised. Usage comes from `usage_period`, one indexed row.
//! Entitlements come from one more. A billing page that made a round trip to a
//! vendor would be a billing page that is down when the vendor is.
//!
//! # Two invoice lists, and why that is the smaller change
//!
//! `invoice_snapshot` holds invoices from **both** rails —
//! `0185_crypto_invoicing.sql` widened it rather than creating a second table,
//! so an operator running Stripe and a crypto processor has one billing
//! history instead of two that disagree. That left a decision, and it is
//! recorded here rather than guessed at:
//!
//! * `list_invoices` — `GET /billing/invoices` — is **unchanged**. It stays
//!   gated on `BillingService::enabled()`, the *Stripe* flag, it stays a
//!   `501 billing_disabled` on an instance with `TP_BILLING_ENABLED=false`,
//!   and [`InvoiceView`] keeps exactly the fields it shipped with. Widening
//!   it would have moved a status code that existing clients branch on: a
//!   self-host that switched crypto invoicing on would start getting `200`
//!   from an endpoint that answered `501` yesterday, and no client asked for
//!   that.
//! * `list_billing_history` — `GET /billing/history` — is the new,
//!   **provider-agnostic** reader. Every field [`InvoiceView`] has, plus
//!   `provider`, plus a `crypto` block on the rows a crypto processor issued.
//!
//! What changes for a client that exists today: **nothing**. `/billing/invoices`
//! keeps its request, its response body and its status codes byte for byte.
//! A client that wants crypto invoices moves to `/billing/history`.
//!
//! One honesty note that predates this module and is not fixed by it: because
//! `tp_db::repo::billing::list_invoices` does not filter on `provider`, an
//! instance with **both** rails on already sees crypto rows in
//! `/billing/invoices`, rendered with no `provider` and none of their crypto
//! facts. That is precisely the reason `/billing/history` exists; changing the
//! Stripe reader to filter them out would hide invoices that were really
//! issued, which is the worse of the two.
//!
//! # `/billing/history` is gated on neither flag
//!
//! Not on `TP_BILLING_ENABLED` and not on crypto readiness. It reads one local
//! table, so on a pure self-host it answers `200` with an empty list — the same
//! shape as `/billing/subscription`, which also answers on every instance. The
//! crypto half of that is deliberate and load-bearing:
//! `billing_crypto::list_invoices` is **not** gated on readiness, so an
//! operator who turns a processor off cannot thereby hide invoices that were
//! already issued and, in some cases, already paid.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::entitlement::{Metric, Status};
use tp_app::services::billing::{BillingError, BillingService, CheckoutRequest};
use tp_app::services::billing_crypto::{self, CryptoBillingError, InvoiceRow, Settlement};
use tp_domain::auth::Permission;
use tp_domain::ids::WorkspaceId;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::Json as ReqJson;
use crate::extract::idempotency::Idempotent;
use crate::middleware::tenancy::{Scoped, ScopedGuarded};

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_subscription))
        .routes(routes!(get_entitlements))
        .routes(routes!(list_plans))
        .routes(routes!(get_usage))
        .routes(routes!(list_invoices))
        .routes(routes!(get_invoice))
        .routes(routes!(list_billing_history))
        .routes(routes!(list_credits))
        .routes(routes!(create_checkout_session))
        .routes(routes!(create_portal_session))
}

/// Turn a service failure into a problem document.
///
/// The mapping is the contract clients branch on, so it lives in exactly one
/// place:
///
/// | Failure | Code | Status |
/// |---|---|---|
/// | billing switched off | `billing_disabled` | 501 |
/// | Stripe not configured | `provider_not_configured` | 501 |
/// | contact ceiling | `contact_limit_reached` | 402 |
/// | any other quota | `quota_exceeded` | 402 |
/// | read-only after grace | `subscription_inactive` | 402 |
/// | zero credits | `credits_exhausted` | 402 |
/// | unknown plan | `validation_failed` | 422 |
/// | no Stripe price for a plan on sale | `provider_not_configured` | 501 |
/// | Stripe refused, or was unreachable | `service_unavailable` | 503 |
impl From<BillingError> for ApiError {
    fn from(error: BillingError) -> Self {
        match &error {
            BillingError::Db(inner) => Self::from(db_shape(inner)),
            BillingError::Disabled => Self::with_detail(
                ErrorCode::BillingDisabled,
                "TP_BILLING_ENABLED is false on this instance",
            ),
            BillingError::Unconfigured { setting } => Self::with_detail(
                ErrorCode::ProviderNotConfigured,
                format!("{setting} is not configured"),
            ),
            BillingError::QuotaExceeded {
                metric,
                current,
                limit,
            } => {
                let code = if matches!(metric, Metric::ContactsStored) {
                    ErrorCode::ContactLimitReached
                } else {
                    ErrorCode::QuotaExceeded
                };
                // Both numbers, always. "Upgrade" is not an error message.
                Self::with_detail(
                    code,
                    format!("{metric} is at {current} of {limit} for this billing period"),
                )
            }
            BillingError::ReadOnly => Self::with_detail(
                ErrorCode::SubscriptionInactive,
                "the subscription is not active; reads, the inbox and exports keep working",
            ),
            BillingError::CreditsExhausted {
                kind,
                available,
                requested,
            } => Self::with_detail(
                ErrorCode::CreditsExhausted,
                format!("{available} {kind} credits remain and {requested} are needed"),
            ),
            BillingError::UnknownPlan(key) => Self::field(
                "/plan_key",
                "unknown_plan",
                format!("`{key}` is not a plan that can be bought here"),
            ),
            // Not `unknown_plan`: the plan is known and on sale, and the Stripe
            // account has no single active price for it. Nothing the caller can
            // change fixes that, so it is reported as the provider being
            // unfinished rather than as a bad request — and the lookup key is
            // named, because it is the only string an operator can search the
            // Stripe dashboard for.
            BillingError::PriceUnresolvable { lookup_key, detail } => Self::with_detail(
                ErrorCode::ProviderNotConfigured,
                format!("Stripe has no price for `{lookup_key}`: {detail}"),
            ),
            BillingError::SignatureInvalid(_) | BillingError::PayloadInvalid(_) => {
                Self::new(ErrorCode::ValidationFailed).with_source(error)
            }
            BillingError::Stripe { .. } | BillingError::Transport(_) => {
                Self::new(ErrorCode::ServiceUnavailable)
                    .with_retry_after(15)
                    .with_source(error)
            }
            // `BillingError` is `#[non_exhaustive]`. A variant added later and
            // not mapped here becomes a 500 with the real cause in the log,
            // which is the right default: an unmapped failure must never be
            // guessed into a 402, because a wrong 402 tells a paying customer
            // they are out of quota when they are not.
            _ => Self::new(ErrorCode::InternalError).with_source(error),
        }
    }
}

/// Reconstruct a `DbError`'s *shape* so the existing mapping can classify it.
///
/// `DbError` is not `Clone` and the match above borrows the enclosing error.
/// The edge only ever branches on the variant — the message is never rendered
/// to a client, because a database message names columns and values.
///
/// # The fallback arm no longer copies the original's `Display`
///
/// It used to be `other => DbError::Config(other.to_string())`, justified by
/// "no `DbError` `Display` carries server text". That justification was false
/// for exactly one variant: [`tp_db::DbError::Migration`] wraps
/// `MigrationError::Failed { detail }`, and that `detail` is
/// `sqlx::migrate::MigrateError`'s own `Display`, which renders the server's
/// message. So the arm was a laundering route — an unrecognised `DbError` whose
/// text *was* server-written, re-emerging as a `Config`, which is the variant
/// whose `Display` is its whole payload.
///
/// Nothing exploited it: a `Migration` cannot reach this function, because it is
/// only ever built by `tp-db`'s migrator, which runs before the router exists.
/// But "safe because of what happens to be upstream" is what the previous three
/// leak audits each said about their own sink, and the point of making
/// `DbError::Config` a `&'static str` is to stop having that conversation. The
/// arm now carries a fixed string, which costs nothing here: the caller branches
/// on the **variant**, and the discarded text was already a copy — the original
/// error is what `ApiError::with_source` logs.
fn db_shape(error: &tp_db::DbError) -> tp_db::DbError {
    use tp_db::DbError;
    match error {
        DbError::NotFound { entity } => DbError::NotFound { entity },
        DbError::Conflict { constraint } => DbError::Conflict {
            constraint: constraint.clone(),
        },
        DbError::Unreachable { detail } => DbError::Unreachable {
            detail: detail.clone(),
        },
        DbError::PoolTimeout { waited } => DbError::PoolTimeout { waited: *waited },
        _ => DbError::Config(DB_SHAPE_UNCLASSIFIED),
    }
}

/// What [`db_shape`] puts in the shape it could not classify.
///
/// A constant so that "does this string contain server text" is answered by
/// reading one literal, the same reason `tp-db`'s `INSUFFICIENT_PRIVILEGE` is
/// one — and so the sink-map test can name it.
pub(crate) const DB_SHAPE_UNCLASSIFIED: &str = "the database refused this operation for a reason the billing edge does not classify; \
     the cause is in the log line for this request";

/// Turn a crypto-invoicing failure into a problem document.
///
/// Lives here, beside the Stripe mapping, because it is one contract with two
/// producers: this module's `/billing/history` and
/// [`crate::public::billing_crypto`]'s webhook. A payment processor branches on
/// the **status**, so the status is the part that has to be right:
///
/// | Failure | Code | Status | What the processor does |
/// |---|---|---|---|
/// | no processor named | `provider_not_configured` | 501 | stops; the detail names `TP_CRYPTO_BILLING_PROVIDER` |
/// | a setting is absent | `provider_not_configured` | 501 | stops; the detail names the setting |
/// | bad or missing signature | `signature_invalid` | 400 | stops. The digest will never start matching |
/// | unusable body, wrong store | `webhook_payload_invalid` | 400 | stops |
/// | no such invoice | `not_found` | 404 | stops |
/// | processor refused, or unreachable | `service_unavailable` | 503 | **redelivers** |
/// | database | mapped from `DbError` | 503 | **redelivers** |
///
/// The 503 arms are the ones that matter for money. A delivery we could not
/// finish must come back, and the *only* retry mechanism in this design is the
/// processor's own redelivery schedule — so anything transient answers 503 with
/// a `Retry-After` rather than swallowing the delivery behind a `200`. Nothing
/// here can produce a response that implies an invoice was paid: settlement is
/// written by the service from amounts the processor reported, and every arm
/// above is a refusal.
impl From<CryptoBillingError> for ApiError {
    fn from(error: CryptoBillingError) -> Self {
        match &error {
            CryptoBillingError::Db(inner) => Self::from(db_shape(inner)),
            CryptoBillingError::Off => Self::with_detail(
                ErrorCode::ProviderNotConfigured,
                "TP_CRYPTO_BILLING_PROVIDER names no payment processor on this instance",
            ),
            CryptoBillingError::Incomplete { setting } => Self::with_detail(
                ErrorCode::ProviderNotConfigured,
                format!("{setting} is not configured"),
            ),
            // 400, not 422. A processor is not a form: `errors[]` would be
            // empty and the only useful thing to say is "do not send this
            // again", which is what 400 says to a redelivery schedule.
            CryptoBillingError::SignatureInvalid(why) => Self::with_detail(
                ErrorCode::SignatureInvalid,
                format!("the webhook signature did not verify: {why}"),
            ),
            CryptoBillingError::PayloadInvalid(why) => Self::with_detail(
                ErrorCode::WebhookPayloadInvalid,
                format!("the webhook payload is not usable: {why}"),
            ),
            CryptoBillingError::WrongStore => Self::with_detail(
                ErrorCode::WebhookPayloadInvalid,
                "the delivery names a store this instance does not bill for",
            ),
            CryptoBillingError::NotFound => Self::new(ErrorCode::NotFound),
            // The processor's own words are never echoed to the caller — they
            // can carry an account identifier — but they are attached as the
            // source so they reach the log against this request id.
            CryptoBillingError::Processor { .. } | CryptoBillingError::Transport(_) => {
                Self::new(ErrorCode::ServiceUnavailable)
                    .with_retry_after(15)
                    .with_source(error)
            }
            // `CryptoBillingError` is `#[non_exhaustive]`. An unmapped variant
            // becomes a 500 with the real cause in the log. It must never fall
            // through to a `200`: a `200` on a delivery we did not understand
            // is a payment the processor stops telling us about.
            _ => Self::new(ErrorCode::InternalError).with_source(error),
        }
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Views
// ═══════════════════════════════════════════════════════════════════════════

/// The capacity limits, where `null` means unlimited.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LimitsView {
    /// Emails per billing period. `null` is unlimited.
    pub emails: Option<u64>,
    /// Stored contacts. `null` is unlimited.
    pub contacts: Option<u64>,
    /// Connected mailboxes. `null` is unlimited, which every paid tier is.
    pub mailboxes: Option<u32>,
    /// Sub-workspaces.
    pub workspaces: Option<u32>,
    /// Seats. Never billed.
    pub seats: Option<u32>,
}

/// The `subscription` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct SubscriptionView {
    /// Always `"subscription"`.
    pub object: &'static str,
    /// `self_hosted` on an instance with billing off.
    pub plan_key: String,
    /// Whether any of this is billed at all.
    pub billing_enabled: bool,
    /// `trialing` | `active` | `past_due` | `unpaid` | `canceled` | `paused` |
    /// `self_hosted`.
    #[schema(value_type = String)]
    pub status: Status,
    /// The limits. Every field `null` when billing is off.
    pub limits: LimitsView,
    /// Service features. `["all"]` on a self-hosted install, because nothing is
    /// withheld from a self-hoster.
    pub features: Vec<String>,
    /// The banner to show, if any.
    pub banner: Option<String>,
    /// Whether writes that affect sending are refused.
    pub read_only: bool,
    /// When dunning grace ends.
    pub grace_until: Option<DateTime<Utc>>,
    /// Old capacity honoured until this instant, through a mid-cycle downgrade.
    pub effective_until: Option<DateTime<Utc>>,
    /// Period start, when there is a subscription.
    pub current_period_start: Option<DateTime<Utc>>,
    /// Period end.
    pub current_period_end: Option<DateTime<Utc>>,
    /// Whether it stops at period end.
    pub cancel_at_period_end: bool,
}

/// The `plan` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlanView {
    /// Always `"plan"`.
    pub object: &'static str,
    /// Stable key.
    pub key: String,
    /// Display name.
    pub name: String,
    /// Upgrade/downgrade direction.
    pub rank: i16,
    /// Trial length in days. Zero means no trial.
    pub trial_days: i32,
    /// The limits, `null` for unlimited.
    pub limits: LimitsView,
    /// Included credits per period.
    pub included_credits: PlanCreditsView,
    /// Email overage, in cents per thousand. `null` means none is sold, and
    /// therefore that the tier hard-stops.
    pub overage_email_per_k_cents: Option<i32>,
    /// Service features.
    pub features: Vec<String>,
    /// The prices, by term.
    pub prices: Vec<PlanPriceView>,
}

/// Included credits, per period.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlanCreditsView {
    /// Email verification.
    pub verification: Option<i64>,
    /// Contact enrichment.
    pub enrichment: Option<i64>,
    /// AI.
    pub ai: Option<i64>,
    /// Inbox placement tests.
    pub placement: Option<i32>,
}

/// One price.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlanPriceView {
    /// `monthly` or `annual`.
    pub term: String,
    /// ISO 4217, lowercase.
    pub currency: String,
    /// The amount, in the currency's minor unit.
    pub unit_amount_cents: i32,
    /// The Stripe `lookup_key`. Exposed because it is stable and public; the
    /// `price_…` id never is.
    pub lookup_key: String,
}

/// A list of plans.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlanListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The plans.
    pub data: Vec<PlanView>,
}

/// One metric's usage.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct UsageMetricView {
    /// The metric key.
    pub key: String,
    /// Period-to-date total.
    pub used: u64,
    /// Period peak, for level metrics.
    pub peak: u64,
    /// The included allowance. `null` is unlimited.
    pub included: Option<u64>,
    /// How far past the allowance.
    pub overage: u64,
    /// Whether this reaches an invoice.
    pub billable: bool,
    /// Overage price in cents per thousand.
    pub overage_unit_price_cents: Option<i32>,
    /// Set on `emails_warmup`, so the page says *why* it is not billed rather
    /// than leaving a reader to wonder.
    pub note: Option<String>,
}

/// One credit balance.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CreditView {
    /// `verification` | `enrichment` | `ai` | `placement`.
    pub kind: String,
    /// Credits held.
    pub balance: i64,
    /// Credits committed to in-flight calls.
    pub reserved: i64,
    /// What may still be spent.
    pub available: i64,
}

/// The `usage` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct UsageResponse {
    /// Always `"usage"`.
    pub object: &'static str,
    /// Period start.
    pub period_start: DateTime<Utc>,
    /// Period end.
    pub period_end: DateTime<Utc>,
    /// The plan.
    pub plan_key: String,
    /// Whether any of this is billed.
    pub billing_enabled: bool,
    /// Per metric.
    pub metrics: Vec<UsageMetricView>,
    /// Credit balances.
    pub credits: Vec<CreditView>,
    /// The projected invoice, when it can be computed honestly. `null` rather
    /// than a guess: a projected number that turns out wrong is worse than none.
    pub projected_cents: Option<i64>,
}

/// The `invoice` object, from the local snapshot.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct InvoiceView {
    /// Always `"invoice"`.
    pub object: &'static str,
    /// Stripe's `in_…` id.
    pub id: String,
    /// The human-facing number.
    pub number: Option<String>,
    /// Stripe's status.
    pub status: String,
    /// ISO 4217, lowercase.
    pub currency: String,
    /// Total, in the currency's minor unit.
    pub total_cents: i64,
    /// Tax.
    pub tax_cents: i64,
    /// Paid so far.
    pub amount_paid_cents: i64,
    /// Period start.
    pub period_start: Option<DateTime<Utc>>,
    /// Period end.
    pub period_end: Option<DateTime<Utc>>,
    /// When Stripe finalised it.
    pub finalized_at: Option<DateTime<Utc>>,
    /// The hosted page.
    pub hosted_invoice_url: Option<String>,
    /// The PDF.
    pub invoice_pdf_url: Option<String>,
}

/// The crypto facts of an invoice a crypto processor issued.
///
/// # Every amount is a string
///
/// A JSON number is a float in most clients, and a float is not a currency —
/// `0.1 + 0.2` is where a satoshi goes missing. These are decimal strings,
/// rendered from the `numeric` columns without ever passing through an `f64`.
/// The fiat side of the same invoice stays in minor units as an integer, which
/// is the same rule stated a different way.
///
/// # An amount is not a price
///
/// `total_cents` on the enclosing view is the price. [`Self::amount_due`] is a
/// *quote* of that price in coins, taken at [`Self::rate`] at
/// [`Self::rate_quoted_at`]. All three are here because a dispute is argued
/// against the rate that was applied, not the rate today.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CryptoInvoiceView {
    /// The settlement asset — `BTC`, `XMR`, … `null` until the processor names
    /// one.
    pub asset: Option<String>,
    /// What was quoted, in whole units of [`Self::asset`]. A decimal string.
    pub amount_due: Option<String>,
    /// What has actually arrived. A decimal string.
    pub amount_received: Option<String>,
    /// Fiat major units per whole unit of the asset, at quote time.
    pub rate: Option<String>,
    /// When that rate was taken.
    pub rate_quoted_at: Option<DateTime<Utc>>,
    /// The lowest confirmation count across this invoice's payments.
    pub confirmations: Option<i32>,
    /// The threshold recorded when the invoice was issued — not the threshold
    /// configured today.
    pub required_confirmations: Option<i32>,
    /// `unpaid` | `pending` | `settled` | `underpaid` | `overpaid` | `expired`
    /// | `invalid`.
    ///
    /// `pending` means money was seen and has not reached the confirmation
    /// threshold. It is **not** paid, and a client must not render it as paid.
    pub settlement: Option<String>,
    /// Whether this invoice is settled or overpaid — the only two states that
    /// are paid.
    ///
    /// Derived from the stored settlement alone. An absent or unrecognised
    /// settlement is `false`: this field is never computed from an amount
    /// comparison at render time, because that would let a page call an
    /// invoice paid that the settlement policy did not.
    pub paid: bool,
    /// Coins short of the amount due. `null`, never `"0"`, when nothing is
    /// short.
    pub shortfall: Option<String>,
    /// Coins beyond the amount due. `null` when there is no surplus. This
    /// product never moves a surplus on its own; refunding or crediting it is
    /// the operator's policy to write.
    pub surplus: Option<String>,
    /// When the quote stops being honoured.
    pub expires_at: Option<DateTime<Utc>>,
    /// The underpayment tolerance recorded when the invoice was issued.
    pub underpayment_tolerance_bps: Option<i32>,
}

/// One invoice, from whichever processor issued it.
///
/// A superset of [`InvoiceView`]: same members, same meanings, plus
/// [`Self::provider`], [`Self::created_at`], [`Self::subtotal_cents`] and
/// [`Self::crypto`].
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BillingHistoryView {
    /// Always `"invoice"`.
    pub object: &'static str,
    /// **The issuing processor's** invoice id — Stripe's `in_…`, or the crypto
    /// processor's own. Unique across both rails, because it is one table's
    /// primary key.
    pub id: String,
    /// `stripe` | `btcpay`. The member `/billing/invoices` does not carry, and
    /// the reason this endpoint exists.
    pub provider: String,
    /// The human-facing number, when the processor issues one.
    pub number: Option<String>,
    /// `draft` | `open` | `paid` | `void` | `uncollectible` — the
    /// processor-agnostic word, so a client that reads only this renders a
    /// coherent invoice whichever rail produced it.
    pub status: String,
    /// ISO 4217, lowercase. The invoice is denominated in this, whatever it
    /// was eventually paid in.
    pub currency: String,
    /// Before tax, in minor units.
    pub subtotal_cents: i64,
    /// Tax, in minor units.
    pub tax_cents: i64,
    /// The price, in minor units.
    pub total_cents: i64,
    /// Covered so far, in minor units.
    pub amount_paid_cents: i64,
    /// Period start.
    pub period_start: Option<DateTime<Utc>>,
    /// Period end.
    pub period_end: Option<DateTime<Utc>>,
    /// When it was finalised.
    pub finalized_at: Option<DateTime<Utc>>,
    /// When the row was first written. Present because a crypto invoice is
    /// written at creation and may never be finalised.
    pub created_at: DateTime<Utc>,
    /// The processor's hosted checkout or invoice page.
    pub hosted_invoice_url: Option<String>,
    /// The PDF, when the processor makes one.
    pub invoice_pdf_url: Option<String>,
    /// The crypto facts. `null` on a Stripe invoice.
    pub crypto: Option<CryptoInvoiceView>,
}

/// A list of invoices from every processor.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BillingHistoryResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The invoices, newest first.
    pub data: Vec<BillingHistoryView>,
}

/// A list of invoices.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct InvoiceListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The invoices.
    pub data: Vec<InvoiceView>,
}

/// A list of credit balances.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CreditListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The balances.
    pub data: Vec<CreditView>,
}

fn limits_view(resolved: &tp_app::entitlement::Resolved) -> LimitsView {
    LimitsView {
        emails: resolved.limits.monthly_sends,
        contacts: resolved.limits.stored_leads,
        mailboxes: resolved.limits.mailboxes,
        workspaces: resolved.limits.sub_workspaces,
        seats: resolved.limits.members,
    }
}

// ═══════════════════════════════════════════════════════════════════════════
// Handlers
// ═══════════════════════════════════════════════════════════════════════════

/// The workspace's subscription and resolved limits.
///
/// Answers on **every** instance, including one with billing switched off: a
/// client should not need to know which kind of instance it is talking to in
/// order to render a settings page.
#[utoipa::path(
    get,
    path = "/billing/subscription",
    tag = "billing",
    responses(
        (status = 200, description = "The subscription", body = SubscriptionView),
        (status = 403, description = "Insufficient role"),
    ),
)]
async fn get_subscription(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<SubscriptionView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    let service = BillingService::new(state.ctx.clone());
    let resolved = service
        .entitlements(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;
    let subscription = service
        .subscription(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;

    Ok(Json(SubscriptionView {
        object: "subscription",
        plan_key: resolved.plan_key.clone(),
        billing_enabled: resolved.billing_enabled,
        status: resolved.status,
        limits: limits_view(&resolved),
        features: resolved.features.clone(),
        banner: resolved.banner.map(|banner| banner.as_str().to_owned()),
        read_only: resolved.read_only,
        grace_until: resolved.grace_until,
        effective_until: resolved.effective_until,
        current_period_start: subscription.as_ref().and_then(|s| s.current_period_start),
        current_period_end: subscription.as_ref().and_then(|s| s.current_period_end),
        cancel_at_period_end: subscription
            .as_ref()
            .is_some_and(|s| s.cancel_at_period_end),
    }))
}

/// The resolved entitlements alone.
///
/// The same numbers as `GET /billing/subscription` without the Stripe-shaped
/// fields, so a UI that only needs to know what it may do does not have to ask
/// for account information.
#[utoipa::path(
    get,
    path = "/billing/entitlements",
    tag = "billing",
    responses((status = 200, description = "The entitlements", body = SubscriptionView)),
)]
async fn get_entitlements(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<SubscriptionView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    let resolved = BillingService::new(state.ctx.clone())
        .entitlements(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;

    Ok(Json(SubscriptionView {
        object: "subscription",
        plan_key: resolved.plan_key.clone(),
        billing_enabled: resolved.billing_enabled,
        status: resolved.status,
        limits: limits_view(&resolved),
        features: resolved.features.clone(),
        banner: resolved.banner.map(|banner| banner.as_str().to_owned()),
        read_only: resolved.read_only,
        grace_until: resolved.grace_until,
        effective_until: resolved.effective_until,
        current_period_start: None,
        current_period_end: None,
        cancel_at_period_end: false,
    }))
}

/// The published plan catalogue.
///
/// `501 billing_disabled` on a self-hosted instance: there is nothing to sell,
/// and a list of prices would be an invitation to a page that cannot work.
#[utoipa::path(
    get,
    path = "/billing/plans",
    tag = "billing",
    responses(
        (status = 200, description = "The catalogue", body = PlanListResponse),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn list_plans(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<PlanListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    let service = BillingService::new(state.ctx.clone());
    if !service.enabled() {
        return Err(BillingError::Disabled.into());
    }

    let plans = service.plans().await?;
    let scope = tp_db::WorkspaceScope::system();
    let mut conn = scope.acquire(state.ctx.pool()).await?;

    let mut data = Vec::with_capacity(plans.len());
    for plan in &plans {
        let prices = tp_db::repo::billing::prices_for_plan(&mut conn, &plan.key).await?;
        data.push(PlanView {
            object: "plan",
            key: plan.key.clone(),
            name: plan.name.clone(),
            rank: plan.rank,
            trial_days: plan.trial_days,
            limits: LimitsView {
                emails: plan.emails_included.and_then(|v| u64::try_from(v).ok()),
                contacts: plan.contacts_included.and_then(|v| u64::try_from(v).ok()),
                mailboxes: plan.mailboxes_included.and_then(|v| u32::try_from(v).ok()),
                workspaces: plan.workspaces_included.and_then(|v| u32::try_from(v).ok()),
                seats: plan.seats_included.and_then(|v| u32::try_from(v).ok()),
            },
            included_credits: PlanCreditsView {
                verification: plan.verification_included,
                enrichment: plan.enrichment_included,
                ai: plan.ai_included,
                placement: plan.placement_included,
            },
            overage_email_per_k_cents: plan.overage_email_per_k_cents,
            features: plan.features.clone(),
            prices: prices
                .into_iter()
                .map(|price| PlanPriceView {
                    term: price.term,
                    currency: price.currency,
                    unit_amount_cents: price.unit_amount_cents,
                    lookup_key: price.lookup_key,
                })
                .collect(),
        });
    }

    Ok(Json(PlanListResponse {
        object: "list",
        data,
    }))
}

/// Usage for the current billing period.
#[utoipa::path(
    get,
    path = "/billing/usage",
    tag = "billing",
    responses((status = 200, description = "Usage", body = UsageResponse)),
)]
async fn get_usage(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<UsageResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    let snapshot = BillingService::new(state.ctx.clone())
        .usage_snapshot(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;

    Ok(Json(UsageResponse {
        object: "usage",
        period_start: snapshot.period_start,
        period_end: snapshot.period_end,
        plan_key: snapshot.plan_key,
        billing_enabled: snapshot.billing_enabled,
        metrics: snapshot
            .metrics
            .into_iter()
            .map(|metric| UsageMetricView {
                note: matches!(metric.metric, Metric::EmailsWarmup)
                    .then(|| "warmup traffic is never billed".to_owned()),
                key: metric.metric.as_str().to_owned(),
                used: metric.used,
                peak: metric.peak,
                included: metric.included,
                overage: metric.overage,
                billable: metric.billable,
                overage_unit_price_cents: metric.overage_unit_price_cents,
            })
            .collect(),
        credits: snapshot
            .credits
            .into_iter()
            .map(|credit| CreditView {
                kind: credit.kind,
                balance: credit.balance,
                reserved: credit.reserved,
                available: credit.available,
            })
            .collect(),
        projected_cents: snapshot.projected_cents,
    }))
}

/// How many invoices to return.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct InvoiceQuery {
    /// Page size, 1–200.
    pub limit: Option<i64>,
}

/// Billing history, from the local snapshot. **Never a call to Stripe.**
#[utoipa::path(
    get,
    path = "/billing/invoices",
    tag = "billing",
    params(InvoiceQuery),
    responses(
        (status = 200, description = "The invoices", body = InvoiceListResponse),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn list_invoices(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<InvoiceQuery>,
) -> Result<Json<InvoiceListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    let service = BillingService::new(state.ctx.clone());
    if !service.enabled() {
        return Err(BillingError::Disabled.into());
    }
    let rows = service
        .invoices(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            query.limit.unwrap_or(50),
        )
        .await?;

    Ok(Json(InvoiceListResponse {
        object: "list",
        data: rows.iter().map(invoice_view).collect(),
    }))
}

/// One invoice.
#[utoipa::path(
    get,
    path = "/billing/invoices/{id}",
    tag = "billing",
    params(("id" = String, Path, description = "The Stripe invoice id")),
    responses(
        (status = 200, description = "The invoice", body = InvoiceView),
        (status = 404, description = "Not found"),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn get_invoice(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(id): Path<String>,
) -> Result<Json<InvoiceView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    let service = BillingService::new(state.ctx.clone());
    if !service.enabled() {
        return Err(BillingError::Disabled.into());
    }
    let row = service
        .invoice(&scoped.tenant.scope, scoped.tenant.workspace_id, &id)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound))?;
    Ok(Json(invoice_view(&row)))
}

fn invoice_view(row: &tp_db::repo::billing::InvoiceSnapshotRow) -> InvoiceView {
    InvoiceView {
        object: "invoice",
        id: row.stripe_invoice_id.clone(),
        number: row.number.clone(),
        status: row.status.clone(),
        currency: row.currency.clone(),
        total_cents: row.total_cents,
        tax_cents: row.tax_cents,
        amount_paid_cents: row.amount_paid_cents,
        period_start: row.period_start,
        period_end: row.period_end,
        finalized_at: row.finalized_at,
        hosted_invoice_url: row.hosted_invoice_url.clone(),
        invoice_pdf_url: row.invoice_pdf_url.clone(),
    }
}

/// Billing history from **every** processor, from the local snapshot.
///
/// The provider-agnostic sibling of `GET /billing/invoices`. See this module's
/// header for why it is a second endpoint rather than a widening of the first:
/// the short version is that widening would have changed when
/// `/billing/invoices` answers `501`, and that is a contract existing clients
/// branch on.
///
/// # Gated on neither billing flag
///
/// Not on `TP_BILLING_ENABLED`, not on `TP_CRYPTO_BILLING_PROVIDER`. It reads
/// one local table under the caller's own workspace scope, so a pure self-host
/// gets `200` and an empty list. Gating it on crypto readiness would mean an
/// operator could hide already-issued — possibly already-paid — invoices by
/// turning a processor off, and an invoice that exists must stay visible to the
/// tenant who owes it.
///
/// # Never a call to a processor
///
/// Same rule as every other read here. The snapshot is written by the webhook
/// path; this endpoint only reads it. An invoice therefore renders while the
/// processor is down, and — the half that matters — an unreachable processor
/// can never make this endpoint report a payment that was not confirmed,
/// because it never asks one.
#[utoipa::path(
    get,
    path = "/billing/history",
    tag = "billing",
    params(InvoiceQuery),
    responses(
        (status = 200, description = "The invoices, from every processor", body = BillingHistoryResponse),
    ),
)]
async fn list_billing_history(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<InvoiceQuery>,
) -> Result<Json<BillingHistoryResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    // The caller's already-verified scope; the reader clamps the limit to
    // 1..=200 itself, which is the same ceiling `/billing/invoices` applies.
    let rows = billing_crypto::list_invoices(
        &state.ctx,
        &scoped.tenant.scope,
        scoped.tenant.workspace_id,
        query.limit.unwrap_or(50),
    )
    .await?;

    Ok(Json(BillingHistoryResponse {
        object: "list",
        data: rows.iter().map(history_view).collect(),
    }))
}

/// Render one row, whichever rail issued it.
fn history_view(row: &InvoiceRow) -> BillingHistoryView {
    BillingHistoryView {
        object: "invoice",
        id: row.invoice_id.clone(),
        provider: row.provider.clone(),
        number: row.number.clone(),
        status: row.status.clone(),
        currency: row.currency.clone(),
        subtotal_cents: row.subtotal_cents,
        tax_cents: row.tax_cents,
        total_cents: row.total_cents,
        amount_paid_cents: row.amount_paid_cents,
        period_start: row.period_start,
        period_end: row.period_end,
        finalized_at: row.finalized_at,
        created_at: row.created_at,
        hosted_invoice_url: row.hosted_invoice_url.clone(),
        invoice_pdf_url: row.invoice_pdf_url.clone(),
        crypto: crypto_view(row),
    }
}

/// The crypto block, or `None` on a Stripe invoice.
///
/// Keyed on `provider`, which is `not null default 'stripe'` in
/// `0185_crypto_invoicing.sql` and therefore the one column that always answers
/// "whose invoice is this". Keying it on whether a crypto column happens to be
/// populated would render an empty block on a Stripe row.
fn crypto_view(row: &InvoiceRow) -> Option<CryptoInvoiceView> {
    if row.provider == "stripe" {
        return None;
    }
    Some(CryptoInvoiceView {
        asset: row.crypto_asset.clone(),
        amount_due: row.crypto_amount_due.map(|value| value.to_string()),
        amount_received: row.crypto_amount_received.map(|value| value.to_string()),
        rate: row.crypto_rate.map(|value| value.to_string()),
        rate_quoted_at: row.crypto_rate_quoted_at,
        confirmations: row.crypto_confirmations,
        required_confirmations: row.crypto_required_confirmations,
        settlement: row.crypto_settlement.clone(),
        // From the stored settlement word alone. `Pending` and `Underpaid` are
        // false here, which is the entire reason those words exist.
        paid: row.settlement().is_some_and(Settlement::is_paid),
        shortfall: row.shortfall().map(|value| value.to_string()),
        surplus: row.surplus().map(|value| value.to_string()),
        expires_at: row.crypto_expires_at,
        underpayment_tolerance_bps: row.crypto_underpayment_tolerance_bps,
    })
}

/// Credit balances.
///
/// Answers on every instance. A self-hosted operator pays their verification
/// vendor directly and sees zeroes, which is the truth rather than a missing
/// page.
#[utoipa::path(
    get,
    path = "/billing/credits",
    tag = "billing",
    responses((status = 200, description = "The balances", body = CreditListResponse)),
)]
async fn list_credits(
    State(state): State<AppState>,
    scoped: Scoped,
) -> Result<Json<CreditListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    let rows = BillingService::new(state.ctx.clone())
        .credits(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;
    Ok(Json(CreditListResponse {
        object: "list",
        data: rows
            .into_iter()
            .map(|row| CreditView {
                kind: row.kind.clone(),
                balance: row.balance,
                reserved: row.reserved,
                available: row.available(),
            })
            .collect(),
    }))
}

/// Refuse a browser-return URL that does not point back at this instance.
///
/// `success_url`, `cancel_url` and `return_url` are handed to Stripe, which
/// navigates the buyer's browser to them when the hosted page finishes. An
/// unchecked value makes those hosted pages a redirector to any origin the
/// caller names — a phishing chain that begins on `checkout.stripe.com`. The
/// only legitimate destination is this instance, so the check is an origin
/// comparison against `TP_PUBLIC_URL` rather than a denylist.
///
/// Scheme, host and port must all match. The path and query are free: the app
/// legitimately returns to different screens with a session id in the query.
fn require_own_origin(public_url: &url::Url, pointer: &str, value: &str) -> Result<(), ApiError> {
    let parsed = url::Url::parse(value).map_err(|error| {
        ApiError::field(
            pointer,
            "invalid_redirect",
            format!("that URL will not parse: {error}"),
        )
    })?;
    let same = parsed.scheme() == public_url.scheme()
        && parsed.host() == public_url.host()
        && parsed.port_or_known_default() == public_url.port_or_known_default();
    if same {
        return Ok(());
    }
    Err(ApiError::field(
        pointer,
        "invalid_redirect",
        "the browser is returned to this URL after checkout, so it must be on \
         the same origin as TP_PUBLIC_URL",
    ))
}

/// `POST /billing/checkout_sessions`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreateCheckoutRequest {
    /// The plan to buy. `enterprise` is refused: it is quote-driven and never
    /// sold through Checkout.
    pub plan_key: String,
    /// `monthly` or `annual`. Annual is 20% off.
    pub term: String,
    /// Where Stripe sends the browser on success.
    pub success_url: String,
    /// Where Stripe sends the browser on abandonment.
    pub cancel_url: String,
    /// An optional promotion code.
    pub promotion_code: Option<String>,
}

impl tp_domain::error::Validate for CreateCheckoutRequest {
    /// `term` is the one rule that can be settled from the body alone. The two
    /// URL checks need the instance's own public URL, so they stay in the
    /// handler where the configuration is.
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        let mut errors = tp_domain::error::ValidationErrors::default();
        if !matches!(self.term.as_str(), "monthly" | "annual") {
            errors.push(tp_domain::error::FieldError::new(
                "/term",
                "invalid_enum_value",
                "expected `monthly` or `annual`",
            ));
        }
        errors.into_result()
    }
}

/// The hosted Checkout page.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CheckoutResponse {
    /// Always `"checkout_session"`.
    pub object: &'static str,
    /// Stripe's `cs_…` id.
    pub session_id: String,
    /// Where to send the browser.
    pub url: String,
}

/// Start a Checkout Session.
///
/// `501 billing_disabled` on a self-hosted instance — the honest answer, and
/// the one design-api.md §4.23 requires of every mutating billing endpoint.
///
/// `Idem: req` (design-api.md §1.8): every billing mutation carries a key,
/// because a duplicate here is a second Checkout Session and, if the customer
/// completes both, a second subscription. The replay hands the retry the *same*
/// `cs_…` id and URL, so the browser lands on the page it was already going to.
#[utoipa::path(
    post,
    path = "/billing/checkout_sessions",
    tag = "billing",
    request_body = CreateCheckoutRequest,
    responses(
        (status = 200, description = "The session", body = CheckoutResponse),
        (status = 403, description = "Insufficient role"),
        (status = 409, description = "That key is in flight"),
        (status = 422, description = "Unknown plan or term, or no Idempotency-Key"),
        (status = 501, description = "Billing is disabled, or no single active Stripe price \
                                      answers to this tier's lookup key"),
    ),
)]
async fn create_checkout_session(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<CreateCheckoutRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingWrite)?;
    let public_url = &state.ctx.config().public_url;
    require_own_origin(public_url, "/success_url", &body.success_url)?;
    require_own_origin(public_url, "/cancel_url", &body.cancel_url)?;

    let ctx = state.ctx.clone();
    let workspace_id = scoped.tenant.workspace_id;
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace_id,
        move || async move {
            let (session_id, url) = checkout(
                &BillingService::new(ctx),
                workspace_id,
                &CheckoutRequest {
                    plan_key: body.plan_key,
                    term: body.term,
                    success_url: body.success_url,
                    cancel_url: body.cancel_url,
                    promotion_code: body.promotion_code,
                },
            )
            .await?;
            let payload = serde_json::to_value(CheckoutResponse {
                object: "checkout_session",
                session_id,
                url,
            })
            .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, payload))
        },
    )
    .await
}

/// `POST /billing/portal_sessions`.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CreatePortalRequest {
    /// Where the portal returns the browser.
    pub return_url: String,
}

/// A portal deep link.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PortalResponse {
    /// Always `"portal_session"`.
    pub object: &'static str,
    /// Where to send the browser.
    pub url: String,
}

/// Deep-link into the Stripe customer portal.
///
/// The portal configuration is never exposed to the client: the browser gets a
/// session URL and nothing else.
#[utoipa::path(
    post,
    path = "/billing/portal_sessions",
    tag = "billing",
    request_body = CreatePortalRequest,
    responses(
        (status = 200, description = "The portal link", body = PortalResponse),
        (status = 403, description = "Insufficient role"),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn create_portal_session(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CreatePortalRequest>,
) -> Result<Json<PortalResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingWrite)?;
    require_own_origin(
        &state.ctx.config().public_url,
        "/return_url",
        &body.return_url,
    )?;
    let url = portal(
        &BillingService::new(state.ctx.clone()),
        scoped.tenant.workspace_id,
        &body.return_url,
    )
    .await?;
    Ok(Json(PortalResponse {
        object: "portal_session",
        url,
    }))
}

// ───────────────────────────────────────────────────────────────────────────
// The two calls that exist only in a build with the `billing` feature
// ───────────────────────────────────────────────────────────────────────────
//
// The routes themselves exist in every build, so the OpenAPI document, the
// generated clients and the 501 contract are identical either way. What differs
// is that a build without the feature links no Stripe code at all, and these
// two shims are where that difference lives.

#[cfg(feature = "billing")]
async fn checkout(
    service: &BillingService,
    workspace: WorkspaceId,
    request: &CheckoutRequest,
) -> Result<(String, String), ApiError> {
    let session = service.create_checkout_session(workspace, request).await?;
    Ok((session.id, session.url))
}

#[cfg(not(feature = "billing"))]
#[allow(
    clippy::unused_async,
    reason = "the signature must match the feature-enabled arm"
)]
async fn checkout(
    _service: &BillingService,
    _workspace: WorkspaceId,
    _request: &CheckoutRequest,
) -> Result<(String, String), ApiError> {
    Err(BillingError::Disabled.into())
}

#[cfg(feature = "billing")]
async fn portal(
    service: &BillingService,
    workspace: WorkspaceId,
    return_url: &str,
) -> Result<String, ApiError> {
    Ok(service.create_portal_session(workspace, return_url).await?)
}

#[cfg(not(feature = "billing"))]
#[allow(
    clippy::unused_async,
    reason = "the signature must match the feature-enabled arm"
)]
async fn portal(
    _service: &BillingService,
    _workspace: WorkspaceId,
    _return_url: &str,
) -> Result<String, ApiError> {
    Err(BillingError::Disabled.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The sink test for `db_shape`'s fallback arm.
    ///
    /// `db_shape` used to re-wrap an unrecognised `DbError`'s whole `Display`
    /// into `DbError::Config`, on the stated ground that no `DbError` `Display`
    /// carries server text. That ground was false for exactly one variant —
    /// `DbError::Migration`, whose `MigrationError::Failed { detail }` is
    /// `sqlx::migrate::MigrateError`'s own `Display`. Nothing exploited it,
    /// because a `Migration` is only ever built by the migrator and the migrator
    /// runs before the router exists; but it was a laundering route from the one
    /// variant that carries server text into the one variant whose `Display` is
    /// its whole payload.
    ///
    /// `Migration` is used here deliberately, precisely because it is the case
    /// the old reasoning got wrong.
    #[test]
    fn db_shape_does_not_copy_the_original_display_into_the_config_it_returns() {
        const SERVER_TEXT: &str = "relation \"lead\" does not exist";
        let original = tp_db::DbError::Migration(tp_db::MigrationError::Failed {
            version: 211,
            detail: SERVER_TEXT.to_owned(),
        });
        assert!(
            original.to_string().contains(SERVER_TEXT),
            "premise: this is the one `DbError` variant whose `Display` renders what the \
             server said. If that has changed, `tp-db`'s doc on the variant is stale"
        );

        let reshaped = db_shape(&original);
        assert!(
            matches!(reshaped, tp_db::DbError::Config(_)),
            "the fallback arm still classifies as `Config`, which is what the mapping \
             above branches on. Got {reshaped:?}"
        );
        let rendered = reshaped.to_string();
        assert!(
            !rendered.contains(SERVER_TEXT) && !rendered.contains("lead"),
            "`db_shape` copied the original's `Display` into the shape it returned. \
             Got {rendered}"
        );
        assert_eq!(
            rendered, DB_SHAPE_UNCLASSIFIED,
            "and the replacement is the authored constant, so `does this contain server \
             text` is answered by reading one literal"
        );
    }

    /// The shapes `db_shape` *does* preserve, pinned so the fix above cannot be
    /// "simplified" into collapsing them.
    ///
    /// The whole point of this function is that the edge branches on the
    /// variant: a `NotFound` must stay a 404 and a `PoolTimeout` must stay a 503
    /// with a `Retry-After`. Turning them all into `Config` would answer 500.
    #[test]
    fn db_shape_still_preserves_the_variants_the_edge_branches_on() {
        assert!(matches!(
            db_shape(&tp_db::DbError::not_found("invoice")),
            tp_db::DbError::NotFound { entity: "invoice" }
        ));
        assert!(
            db_shape(&tp_db::DbError::PoolTimeout {
                waited: std::time::Duration::from_secs(5)
            })
            .is_unavailable(),
            "a pool timeout must stay a 503, not become an opaque 500"
        );
        assert!(matches!(
            db_shape(&tp_db::DbError::Conflict {
                constraint: "billing_customer_unique".to_owned()
            }),
            tp_db::DbError::Conflict { .. }
        ));
    }

    #[test]
    fn a_disabled_instance_answers_501_and_names_the_flag() {
        let error = ApiError::from(BillingError::Disabled);
        let rendered = format!("{error:?}");
        assert!(
            rendered.contains("BillingDisabled"),
            "a mutating billing endpoint on a self-host must say so, not 500"
        );
        assert!(rendered.contains("TP_BILLING_ENABLED"));
    }

    #[test]
    fn a_contact_ceiling_has_its_own_code_and_names_both_numbers() {
        let error = ApiError::from(BillingError::QuotaExceeded {
            metric: Metric::ContactsStored,
            current: 5_000,
            limit: 5_000,
        });
        let rendered = format!("{error:?}");
        assert!(rendered.contains("ContactLimitReached"));
        assert!(
            rendered.contains("5000"),
            "`upgrade` is not an error message; the body carries the numbers"
        );
    }

    #[test]
    fn an_email_quota_is_the_generic_402() {
        let error = ApiError::from(BillingError::QuotaExceeded {
            metric: Metric::EmailsSent,
            current: 1_200,
            limit: 1_000,
        });
        assert!(format!("{error:?}").contains("QuotaExceeded"));
    }

    #[test]
    fn read_only_says_what_still_works() {
        let error = ApiError::from(BillingError::ReadOnly);
        let rendered = format!("{error:?}");
        assert!(rendered.contains("SubscriptionInactive"));
        assert!(
            rendered.contains("exports"),
            "withholding a customer's own data over an unpaid invoice is hostage \
             taking; the message has to say exports keep working"
        );
    }

    #[test]
    fn a_stripe_outage_is_a_503_with_a_retry_after_not_a_500() {
        let error = ApiError::from(BillingError::Transport("connection reset".to_owned()));
        assert!(format!("{error:?}").contains("ServiceUnavailable"));
    }

    #[test]
    fn exhausted_credits_report_the_balance_and_the_ask() {
        let error = ApiError::from(BillingError::CreditsExhausted {
            kind: "ai".to_owned(),
            available: 3,
            requested: 10,
        });
        let rendered = format!("{error:?}");
        assert!(rendered.contains("CreditsExhausted"));
        assert!(rendered.contains('3') && rendered.contains("10"));
    }

    #[test]
    fn an_unknown_plan_is_a_field_error_not_a_500() {
        let error = ApiError::from(BillingError::UnknownPlan("platinum".to_owned()));
        let rendered = format!("{error:?}");
        assert!(rendered.contains("ValidationFailed"));
        assert!(rendered.contains("/plan_key"));
    }

    #[test]
    fn a_database_failure_never_leaks_its_message() {
        let error = ApiError::from(BillingError::Db(tp_db::DbError::Conflict {
            constraint: "entitlement_pkey".to_owned(),
        }));
        // The constraint name is safe to log and is carried as a source, but the
        // rendered problem document must not derive its `detail` from it.
        assert!(format!("{error:?}").contains("ResourceInUse"));
    }

    #[test]
    fn a_return_url_off_our_origin_is_refused() {
        let public = url::Url::parse("https://mail.acme.com").expect("a valid public url");
        // The shape the app actually sends.
        assert!(
            require_own_origin(
                &public,
                "/success_url",
                "https://mail.acme.com/billing?ok=1"
            )
            .is_ok()
        );
        // Every way of naming somebody else's origin.
        for hostile in [
            "https://evil.example/",
            "https://mail.acme.com.evil.example/",
            "http://mail.acme.com/",
            "https://mail.acme.com:8443/",
            "javascript:alert(1)",
            "//evil.example/",
        ] {
            let error = require_own_origin(&public, "/success_url", hostile)
                .expect_err("an off-origin return URL must be refused");
            assert!(
                format!("{error:?}").contains("/success_url"),
                "{hostile} was not refused against /success_url"
            );
        }
    }
}
