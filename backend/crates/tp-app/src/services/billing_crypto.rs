//! Crypto invoicing — **bring your own processor**.
//!
//! # This module ships no payment processor
//!
//! Nothing here is a vendor SDK, nothing here has a hardcoded endpoint, and
//! nothing here phones home. What it implements is the wire protocol of a
//! processor the **operator** runs or subscribes to and names in the
//! environment — [BTCPay Server] is the natural fit for a self-hosted product,
//! because the operator already owns the box.
//!
//! With `TP_CRYPTO_BILLING_PROVIDER` unset — the default, and the only state a
//! plain self-host is ever in — this subsystem is **inert and says so**:
//! [`CryptoBillingService::readiness`] answers `Off` and every mutating entry
//! point returns [`CryptoBillingError::Off`] — refused *before* any database
//! access and before any outbound call, so an unconfigured instance carries no
//! crypto behaviour at all rather than a half-working one. That is the same
//! contract `TP_BILLING_ENABLED=false` already gives Stripe, and
//! `tests/billing_crypto_inert.rs` is what holds it.
//!
//! [`Readiness::Incomplete`] exists so that "a processor was named but a
//! setting it needs is absent" is a *reportable* state naming the variable,
//! rather than a broken button. Nothing renders it yet — see the note on the
//! HTTP surface below.
//!
//! [BTCPay Server]: https://btcpayserver.org
//!
//! # No HTTP surface is mounted yet
//!
//! This module is a service, and nothing in `tp-api` routes to it. That is
//! deliberate and it is stated here rather than left for a reader to discover:
//!
//! * `GET /billing/invoices` is currently gated on `BillingService::enabled()`,
//!   which is the **Stripe** flag. Serving crypto invoices from it means
//!   changing when that endpoint answers `501`, which is a change to a contract
//!   Stripe clients already depend on, and widening [`InvoiceRow`] into the
//!   response body.
//! * The webhook needs a route that is exempt from tenancy (the delivery
//!   arrives before any workspace is known), reads the **raw** body, and maps
//!   [`CryptoBillingError`] onto problem documents — `503` for
//!   [`CryptoBillingError::Transport`] so the processor redelivers, `400` for a
//!   bad signature.
//!
//! Both are surface decisions, not gaps in this module. Guessing at either
//! would ship a payment endpoint nobody designed, so the service is left
//! unreachable and honest instead.
//!
//! # It writes to the invoice table that already exists
//!
//! `invoice_snapshot` was created for Stripe but is not about Stripe: it is the
//! local copy of an invoice, so a billing page never makes a round trip to a
//! vendor. `0185_crypto_invoicing.sql` widened it with a `provider` column and
//! the crypto facts, so an operator running both rails gets **one** billing
//! history rather than two that disagree. [`list_invoices`] is the
//! processor-agnostic reader over that table, and it is deliberately **not**
//! gated on crypto readiness: turning the processor off must not hide invoices
//! that were already issued.
//!
//! # The three things crypto billing gets wrong if you let it
//!
//! 1. **An amount is not a price.** The invoice is denominated in fiat
//!    (`total_cents`); the crypto amount is a *quote* — a rate, taken at an
//!    instant, converting that price into coins. All three facts are stored:
//!    `crypto_amount_due`, `crypto_rate` + `crypto_rate_quoted_at`, and
//!    `crypto_amount_received`. Every one is a [`Decimal`], never a float.
//!
//! 2. **Underpayment and overpayment are normal.** Wallet fees and rate drift
//!    make an exact amount rare, so neither is an error and neither is silently
//!    rounded away — see [`classify`], which is the whole policy in one pure
//!    function:
//!
//!    * short by no more than `TP_CRYPTO_BILLING_UNDERPAYMENT_TOLERANCE_BPS`
//!      (default `0`) → [`Settlement::Settled`];
//!    * short by more → [`Settlement::Underpaid`]. The invoice **stays open**
//!      and records the shortfall. Calling it paid is a revenue bug; calling it
//!      unpaid strands a customer who did pay, so it is neither.
//!    * over → [`Settlement::Overpaid`]. Paid, with the surplus recorded for
//!      the operator to refund or credit. This code never moves a surplus on
//!      its own — an automatic credit is a refund policy, and a refund policy
//!      is the operator's to write.
//!
//! 3. **Confirmations.** A payment is not final on first sight. The threshold
//!    is `TP_CRYPTO_BILLING_CONFIRMATIONS` (default `1`) and it is **copied
//!    onto the invoice** at creation, so a dispute is reconstructed against the
//!    rule that was applied rather than the rule in force today. Below the
//!    threshold an invoice is [`Settlement::Pending`], which is never rendered
//!    as paid.
//!
//! # Webhooks are attacker-supplied
//!
//! Same shape as the Stripe path in [`crate::services::billing`], for the same
//! reasons:
//!
//! 1. **Verify the signature before any database access** — a forged body costs
//!    one HMAC and no query, so this endpoint cannot be pointed at Postgres as
//!    an amplifier.
//! 2. **Check the store id.** A signature proves the sender holds the shared
//!    secret; it does not prove the delivery is about *this* store.
//! 3. **Insert on conflict do nothing.** The processor's delivery id is the
//!    exactly-once boundary, exactly as `evt_…` is for Stripe.
//! 4. **Resolve the workspace from our own row**, never from the body. We
//!    created the invoice, so we know whose it is; an invoice id we have never
//!    seen is recorded and ignored rather than guessed at. That read runs under
//!    [`WorkspaceScope::system`] and therefore needs `invoice_snapshot` to have
//!    a system arm — `0191_invoice_snapshot_system_read.sql` adds it, `FOR
//!    SELECT` only. Without it every delivery resolves to "an invoice this
//!    instance never issued" and nothing ever settles, silently;
//!    `tests/billing_crypto_schema.rs` is the gate against that regressing.
//!    Every crypto **write** scopes to the resolved workspace first
//!    ([`WorkspaceScope::system_for`]), so no write is instance-wide.
//!
//! Unlike the Stripe path the work is done in the request rather than handed to
//! the queue. The queue registry lives in the binary and this module cannot
//! reach it, and a job that nothing registers is the failure mode this
//! repository has hit repeatedly — so the honest choice is the one that runs.
//! It stays exactly-once regardless: the insert is the boundary, the claim is a
//! compare-and-swap, and a failure answers `503` so the processor redelivers.
//!
//! # The `AssertSqlSafe` audit, written once
//!
//! Three reads in this module build their SQL with [`format!`]. The audit
//! `sqlx::AssertSqlSafe` asks for: **every** interpolated fragment is a
//! compile-time constant of this module — the only fragment any of the three
//! interpolates is [`INVOICE_COLUMNS`], a `const &str` literal, and nothing
//! else is ever written into the string. No caller-supplied value reaches the
//! SQL; every caller-supplied value — `workspace`, `limit`, `invoice_id` — is a
//! `.bind()`. The reason the column list is interpolated at all is that
//! twenty-six columns repeated across three projections is twenty-six chances
//! to drop one silently, and `query!` is banned here so nothing would catch it.
//!
//! # Never fabricate a payment state
//!
//! Settlement is only ever derived from amounts the processor reported. If the
//! processor cannot be reached during reconciliation, the handler fails and the
//! invoice stays `pending` — "not confirmed" — and never becomes `paid`.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive as _;
use secrecy::{ExposeSecret as _, SecretString};
use tp_db::tx::WorkspaceScope;
use tp_db::{DbError, scoped_transaction};
use tp_domain::ids::WorkspaceId;
use url::Url;

use crate::AppCtx;

// ═══════════════════════════════════════════════════════════════════════════
// Configuration — every value comes from the operator's environment
// ═══════════════════════════════════════════════════════════════════════════

/// The default confirmation threshold.
///
/// One, not zero. Zero means "accept on first sight", which for an on-chain
/// payment is a statement about mempool optimism rather than about money
/// arriving. An operator who wants it can set it; it is not the default.
pub const DEFAULT_CONFIRMATIONS: i32 = 1;

/// The default underpayment tolerance, in basis points of the amount due.
///
/// Zero. Any shortfall is reported as a shortfall, and an operator who would
/// rather absorb dust widens it deliberately.
pub const DEFAULT_UNDERPAYMENT_TOLERANCE_BPS: i32 = 0;

/// How long a quote is honoured, in minutes, unless the operator says otherwise.
pub const DEFAULT_EXPIRY_MINUTES: i64 = 60;

/// The largest webhook body accepted, in bytes.
pub const MAX_WEBHOOK_BODY_BYTES: usize = 256 * 1024;

/// Which processor the operator brought.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CryptoProvider {
    /// None. The subsystem is inert and says so.
    #[default]
    None,
    /// `BTCPay Server`, self-hosted by the operator.
    BtcPay,
}

impl CryptoProvider {
    /// Parse the value of `TP_CRYPTO_BILLING_PROVIDER`.
    ///
    /// An unrecognised value is [`Self::None`], not an error and not a guess: a
    /// typo must leave the instance inert rather than half-configured against a
    /// processor nobody named.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "btcpay" | "btcpayserver" | "btcpay_server" => Self::BtcPay,
            _ => Self::None,
        }
    }

    /// A stable label for the API, metrics and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::BtcPay => "btcpay",
        }
    }
}

/// The operator's processor settings.
///
/// Read from the process environment by [`Self::from_env`] rather than added to
/// `AppConfig`, so that a build with no crypto processor carries no crypto
/// configuration surface at all. Every field is `Option` and the accessors
/// name the missing variable, because "not configured" has to be reportable.
#[derive(Debug, Clone, Default)]
pub struct CryptoBillingConfig {
    /// `TP_CRYPTO_BILLING_PROVIDER`: `none` (default) or `btcpay`.
    pub provider: CryptoProvider,
    /// `TP_CRYPTO_BILLING_URL`: the operator's own `BTCPay Server`.
    pub base_url: Option<Url>,
    /// `TP_CRYPTO_BILLING_STORE_ID`.
    pub store_id: Option<String>,
    /// `TP_CRYPTO_BILLING_API_KEY`.
    pub api_key: Option<SecretString>,
    /// `TP_CRYPTO_BILLING_WEBHOOK_SECRET`.
    pub webhook_secret: Option<SecretString>,
    /// `TP_CRYPTO_BILLING_CONFIRMATIONS`.
    pub required_confirmations: i32,
    /// `TP_CRYPTO_BILLING_UNDERPAYMENT_TOLERANCE_BPS`.
    pub underpayment_tolerance_bps: i32,
    /// `TP_CRYPTO_BILLING_EXPIRY_MINUTES`.
    pub expiry_minutes: i64,
}

impl CryptoBillingConfig {
    /// Read the settings from the process environment.
    ///
    /// Nothing here fails: a malformed number falls back to its documented
    /// default rather than refusing to start, because a billing rail that
    /// prevents boot is worse than a billing rail that is off.
    #[must_use]
    pub fn from_env() -> Self {
        let provider = std::env::var("TP_CRYPTO_BILLING_PROVIDER")
            .map(|raw| CryptoProvider::parse(&raw))
            .unwrap_or_default();

        Self {
            provider,
            base_url: std::env::var("TP_CRYPTO_BILLING_URL")
                .ok()
                .and_then(|raw| Url::parse(raw.trim()).ok()),
            store_id: non_empty(std::env::var("TP_CRYPTO_BILLING_STORE_ID").ok()),
            api_key: non_empty(std::env::var("TP_CRYPTO_BILLING_API_KEY").ok())
                .map(SecretString::from),
            webhook_secret: non_empty(std::env::var("TP_CRYPTO_BILLING_WEBHOOK_SECRET").ok())
                .map(SecretString::from),
            required_confirmations: parse_or(
                "TP_CRYPTO_BILLING_CONFIRMATIONS",
                DEFAULT_CONFIRMATIONS,
            )
            .max(0),
            underpayment_tolerance_bps: parse_or(
                "TP_CRYPTO_BILLING_UNDERPAYMENT_TOLERANCE_BPS",
                DEFAULT_UNDERPAYMENT_TOLERANCE_BPS,
            )
            .clamp(0, 10_000),
            expiry_minutes: parse_or("TP_CRYPTO_BILLING_EXPIRY_MINUTES", DEFAULT_EXPIRY_MINUTES)
                .clamp(1, 60 * 24 * 30),
        }
    }

    /// What this instance can actually do with these settings.
    #[must_use]
    pub fn readiness(&self) -> Readiness {
        if self.provider == CryptoProvider::None {
            return Readiness::Off;
        }
        for (present, setting) in [
            (self.base_url.is_some(), "TP_CRYPTO_BILLING_URL"),
            (self.store_id.is_some(), "TP_CRYPTO_BILLING_STORE_ID"),
            (self.api_key.is_some(), "TP_CRYPTO_BILLING_API_KEY"),
            (
                self.webhook_secret.is_some(),
                // Without it no delivery can be trusted, so an invoice could be
                // created and never confirmed. Half-configured is worse than off.
                "TP_CRYPTO_BILLING_WEBHOOK_SECRET",
            ),
        ] {
            if !present {
                return Readiness::Incomplete { setting };
            }
        }
        Readiness::Configured
    }
}

/// Trim, and treat an empty string as absent.
fn non_empty(value: Option<String>) -> Option<String> {
    value
        .map(|raw| raw.trim().to_owned())
        .filter(|raw| !raw.is_empty())
}

/// Read an integer environment variable, or its default.
fn parse_or<T: std::str::FromStr>(name: &str, fallback: T) -> T {
    std::env::var(name)
        .ok()
        .and_then(|raw| raw.trim().parse::<T>().ok())
        .unwrap_or(fallback)
}

/// Whether crypto invoicing is off, misconfigured, or working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Readiness {
    /// No processor named. The honest default.
    Off,
    /// A processor was named but a setting it needs is absent.
    Incomplete {
        /// The environment variable to set.
        setting: &'static str,
    },
    /// Ready.
    Configured,
}

// ═══════════════════════════════════════════════════════════════════════════
// Errors
// ═══════════════════════════════════════════════════════════════════════════

/// What crypto invoicing can refuse, and why.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoBillingError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),

    /// No processor is configured. **Not a failure** — the documented state of
    /// a self-host that has not brought one.
    #[error("no crypto payment processor is configured (TP_CRYPTO_BILLING_PROVIDER)")]
    Off,

    /// A processor was named but one of its settings is missing.
    #[error("{setting} is not configured")]
    Incomplete {
        /// The environment variable to set.
        setting: &'static str,
    },

    /// The signature header was absent, malformed, or did not verify.
    #[error("the webhook signature did not verify: {0}")]
    SignatureInvalid(&'static str),

    /// The body was not a delivery from this processor.
    #[error("the webhook payload is not usable: {0}")]
    PayloadInvalid(&'static str),

    /// The delivery is signed, but names a store this instance does not bill
    /// for.
    #[error("the delivery names a store this instance does not bill for")]
    WrongStore,

    /// The processor answered, and said no. Its own words, never a paraphrase.
    #[error("the payment processor returned {status}: {message}")]
    Processor {
        /// The HTTP status.
        status: u16,
        /// The processor's message.
        message: String,
    },

    /// The processor could not be reached, or the egress policy refused the
    /// destination. **An invoice never becomes `paid` because of this.**
    #[error("could not reach the payment processor: {0}")]
    Transport(String),

    /// No such invoice for this workspace.
    #[error("no such invoice")]
    NotFound,
}

// ═══════════════════════════════════════════════════════════════════════════
// Settlement — the policy, as one pure function
// ═══════════════════════════════════════════════════════════════════════════

/// The crypto-side state of an invoice.
///
/// Stored in `invoice_snapshot.crypto_settlement`. Kept separate from the
/// shared `status` column, which stays the processor-agnostic word a client
/// renders; [`Settlement::invoice_status`] is the mapping between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Settlement {
    /// Nothing has arrived.
    Unpaid,
    /// Something arrived and has not reached the confirmation threshold.
    /// **Never rendered as paid.**
    Pending,
    /// Confirmed, and at or above the amount due.
    Settled,
    /// Confirmed, and short by more than the tolerance. The invoice stays open.
    Underpaid,
    /// Confirmed, and above the amount due. Paid; the surplus is recorded.
    Overpaid,
    /// The quote window closed.
    Expired,
    /// The processor marked the invoice invalid.
    Invalid,
}

impl Settlement {
    /// The stored word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpaid => "unpaid",
            Self::Pending => "pending",
            Self::Settled => "settled",
            Self::Underpaid => "underpaid",
            Self::Overpaid => "overpaid",
            Self::Expired => "expired",
            Self::Invalid => "invalid",
        }
    }

    /// Parse a stored word.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        Some(match raw {
            "unpaid" => Self::Unpaid,
            "pending" => Self::Pending,
            "settled" => Self::Settled,
            "underpaid" => Self::Underpaid,
            "overpaid" => Self::Overpaid,
            "expired" => Self::Expired,
            "invalid" => Self::Invalid,
            _ => return None,
        })
    }

    /// Is the invoice paid?
    ///
    /// `Overpaid` is paid. `Underpaid` and `Pending` are not — that is the
    /// whole point of them existing as separate words.
    #[must_use]
    pub const fn is_paid(self) -> bool {
        matches!(self, Self::Settled | Self::Overpaid)
    }

    /// The value for the shared `invoice_snapshot.status` column, so a client
    /// that reads only `status` sees a coherent invoice whichever rail produced
    /// it.
    #[must_use]
    pub const fn invoice_status(self) -> &'static str {
        match self {
            Self::Settled | Self::Overpaid => "paid",
            Self::Expired | Self::Invalid => "void",
            Self::Unpaid | Self::Pending | Self::Underpaid => "open",
        }
    }
}

/// Decide the settlement of an invoice from what arrived.
///
/// Pure, and the only place the under/overpayment policy is written down. Every
/// rule it encodes is a decision that has to be *stated* rather than left to
/// whatever a comparison happens to do:
///
/// * nothing arrived → [`Settlement::Unpaid`];
/// * something arrived but `confirmations < required` → [`Settlement::Pending`],
///   because a payment is not final on first sight;
/// * at or above the amount due → [`Settlement::Settled`], or
///   [`Settlement::Overpaid`] when it is strictly above;
/// * below it, but by no more than `tolerance_bps` of the amount due →
///   [`Settlement::Settled`]. Wallet fees make exact amounts rare.
/// * below it by more → [`Settlement::Underpaid`].
///
/// A zero or absent `due` with confirmations met settles: there is nothing
/// owed, and reporting a shortfall against zero would be arithmetic theatre.
#[must_use]
pub fn classify(
    due: Decimal,
    received: Decimal,
    confirmations: i32,
    required: i32,
    tolerance_bps: i32,
) -> Settlement {
    if received <= Decimal::ZERO {
        return Settlement::Unpaid;
    }
    if confirmations < required {
        return Settlement::Pending;
    }
    if due <= Decimal::ZERO || received > due {
        return if received > due && due > Decimal::ZERO {
            Settlement::Overpaid
        } else {
            Settlement::Settled
        };
    }
    if received == due {
        return Settlement::Settled;
    }
    // `Decimal` arithmetic throughout: this is money, and the workspace denies
    // `float_cmp` precisely so that this comparison cannot be written on floats.
    let tolerance = due * Decimal::from(tolerance_bps) / Decimal::from(10_000);
    if due - received <= tolerance {
        Settlement::Settled
    } else {
        Settlement::Underpaid
    }
}

/// How much of the fiat price a crypto payment covered, in minor units.
///
/// Derived from the **quote**, not from a fresh rate: the customer owes
/// `total_cents`, the quote said that was `due` coins, so `received` coins
/// covers `total_cents * received / due`. Re-quoting at settlement time would
/// silently reprice an invoice the customer already agreed to.
///
/// Returns `total_cents` when nothing is owed in coins, and clamps at
/// `total_cents` for an overpayment: the surplus is recorded on the invoice as
/// coins, and inflating the fiat "paid" figure past the price would make the
/// billing history lie about revenue.
#[must_use]
pub fn covered_cents(total_cents: i64, due: Decimal, received: Decimal) -> i64 {
    if due <= Decimal::ZERO {
        return total_cents;
    }
    let ratio = (received / due).min(Decimal::ONE).max(Decimal::ZERO);
    (Decimal::from(total_cents) * ratio)
        .round()
        .to_i64()
        .unwrap_or(total_cents)
}

// ═══════════════════════════════════════════════════════════════════════════
// The unified invoice row — one table, one list, whichever rail produced it
// ═══════════════════════════════════════════════════════════════════════════

/// One row of `invoice_snapshot`, with the crypto columns.
///
/// The primary key column is still named `stripe_invoice_id` in the schema and
/// is aliased to `invoice_id` here: it holds *the issuing processor's* invoice
/// id, and `provider` says whose. `0185_crypto_invoicing.sql` explains why it
/// was not renamed.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InvoiceRow {
    /// The issuing processor's invoice id.
    pub invoice_id: String,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// `stripe` | `btcpay`.
    pub provider: String,
    /// The human-facing number, when the processor issues one.
    pub number: Option<String>,
    /// `draft` | `open` | `paid` | `void` | `uncollectible`.
    pub status: String,
    /// ISO 4217, lowercase. The invoice is denominated in this.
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
    /// The processor's hosted checkout or invoice page.
    pub hosted_invoice_url: Option<String>,
    /// The PDF, when the processor makes one.
    pub invoice_pdf_url: Option<String>,
    /// When it was finalised.
    pub finalized_at: Option<DateTime<Utc>>,
    /// When the row was first written.
    pub created_at: DateTime<Utc>,
    /// The settlement asset: `BTC`, `XMR`, …
    pub crypto_asset: Option<String>,
    /// What was quoted, in whole units of [`Self::crypto_asset`].
    pub crypto_amount_due: Option<Decimal>,
    /// Fiat major units per one whole unit of the asset, at quote time.
    pub crypto_rate: Option<Decimal>,
    /// When that rate was taken.
    pub crypto_rate_quoted_at: Option<DateTime<Utc>>,
    /// What actually arrived.
    pub crypto_amount_received: Option<Decimal>,
    /// The lowest confirmation count across this invoice's payments.
    pub crypto_confirmations: Option<i32>,
    /// The threshold recorded when the invoice was created.
    pub crypto_required_confirmations: Option<i32>,
    /// The [`Settlement`], as stored.
    pub crypto_settlement: Option<String>,
    /// When the quote stops being honoured.
    pub crypto_expires_at: Option<DateTime<Utc>>,
    /// The tolerance recorded when the invoice was created.
    pub crypto_underpayment_tolerance_bps: Option<i32>,
}

impl InvoiceRow {
    /// The parsed settlement, when this is a crypto invoice.
    #[must_use]
    pub fn settlement(&self) -> Option<Settlement> {
        self.crypto_settlement
            .as_deref()
            .and_then(Settlement::parse)
    }

    /// Coins short of the amount due, when the invoice is underpaid.
    ///
    /// `None` rather than zero for anything else, so a caller cannot render
    /// "short by 0" on an invoice that is not short.
    #[must_use]
    pub fn shortfall(&self) -> Option<Decimal> {
        let (due, received) = (self.crypto_amount_due?, self.crypto_amount_received?);
        (due > received).then(|| due - received)
    }

    /// Coins beyond the amount due, when the invoice is overpaid.
    #[must_use]
    pub fn surplus(&self) -> Option<Decimal> {
        let (due, received) = (self.crypto_amount_due?, self.crypto_amount_received?);
        (received > due).then(|| received - due)
    }
}

/// Every column of `invoice_snapshot`, in the order [`InvoiceRow`] declares.
///
/// A `const`, not a `macro_rules!`, because it is used from three statements in
/// this file and nowhere else. `query!` is banned in this workspace, so this
/// list is not compile-checked against the schema — the migrations and this
/// constant are kept together by `tests/billing_crypto_schema.rs`, which reads
/// both. That gate is the reason this is `pub`.
pub const INVOICE_COLUMNS: &str = "stripe_invoice_id as invoice_id, workspace_id, provider, number, \
     status, currency, subtotal_cents, tax_cents, total_cents, amount_paid_cents, \
     period_start, period_end, hosted_invoice_url, invoice_pdf_url, finalized_at, \
     created_at, crypto_asset, crypto_amount_due, crypto_rate, crypto_rate_quoted_at, \
     crypto_amount_received, crypto_confirmations, crypto_required_confirmations, \
     crypto_settlement, crypto_expires_at, crypto_underpayment_tolerance_bps";

/// The workspace's invoices, newest first, **whichever processor issued them**.
///
/// The scope is the caller's already-verified [`WorkspaceScope`]; row-level
/// security on `invoice_snapshot` is what actually confines the read, and the
/// `workspace_id` predicate is the belt to its braces.
pub async fn list_invoices(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    limit: i64,
) -> Result<Vec<InvoiceRow>, CryptoBillingError> {
    let mut conn = scope.acquire(ctx.pool()).await?;
    // AUDIT (`AssertSqlSafe`): see the module header — `INVOICE_COLUMNS` is the
    // only interpolation and is a `const` literal; `workspace` and `limit` bind.
    let sql = format!(
        "select {INVOICE_COLUMNS} from invoice_snapshot where workspace_id = $1 \
         order by finalized_at desc nulls first, created_at desc limit $2"
    );
    let rows = sqlx::query_as::<_, InvoiceRow>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(limit.clamp(1, 200))
        .fetch_all(&mut *conn)
        .await
        .map_err(DbError::from)?;
    Ok(rows)
}

/// One invoice, from whichever processor issued it.
pub async fn get_invoice(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    invoice_id: &str,
) -> Result<Option<InvoiceRow>, CryptoBillingError> {
    let mut conn = scope.acquire(ctx.pool()).await?;
    // AUDIT (`AssertSqlSafe`): see the module header — `INVOICE_COLUMNS` is the
    // only interpolation and is a `const` literal; both values bind.
    let sql = format!(
        "select {INVOICE_COLUMNS} from invoice_snapshot \
         where workspace_id = $1 and stripe_invoice_id = $2"
    );
    let row = sqlx::query_as::<_, InvoiceRow>(sqlx::AssertSqlSafe(sql))
        .bind(workspace.as_uuid())
        .bind(invoice_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(DbError::from)?;
    Ok(row)
}

/// The payments recorded against one invoice, oldest first.
pub async fn list_payments(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    workspace: WorkspaceId,
    invoice_id: &str,
) -> Result<Vec<PaymentRow>, CryptoBillingError> {
    let mut conn = scope.acquire(ctx.pool()).await?;
    let rows = sqlx::query_as::<_, PaymentRow>(
        "select invoice_id, payment_ref, asset, amount, rate, received_at, \
                confirmations, required_confirmations, confirmed \
         from crypto_payment where workspace_id = $1 and invoice_id = $2 \
         order by received_at asc, payment_ref asc",
    )
    .bind(workspace.as_uuid())
    .bind(invoice_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(DbError::from)?;
    Ok(rows)
}

/// One arrival against an invoice.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PaymentRow {
    /// The invoice it pays.
    pub invoice_id: String,
    /// The processor's identifier for this arrival — a txid, or `txid:vout`.
    pub payment_ref: String,
    /// The asset it arrived in.
    pub asset: String,
    /// How much arrived.
    pub amount: Decimal,
    /// The rate the processor valued it at, when it says.
    pub rate: Option<Decimal>,
    /// When it was seen.
    pub received_at: DateTime<Utc>,
    /// How many confirmations it has.
    pub confirmations: i32,
    /// How many it needed, copied from the invoice when first seen.
    pub required_confirmations: i32,
    /// Whether it has reached that threshold.
    pub confirmed: bool,
}

// ═══════════════════════════════════════════════════════════════════════════
// The service
// ═══════════════════════════════════════════════════════════════════════════

/// What ingesting a delivery did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// First time this delivery id has been seen.
    Accepted,
    /// The processor has delivered this before. Acknowledged; the handler is
    /// idempotent, so a repeat changes nothing.
    Duplicate,
}

/// What applying a delivery did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Applied {
    /// Handled, for this workspace.
    Processed(WorkspaceId),
    /// Recorded and acknowledged; nothing to act on.
    Ignored,
}

/// Crypto invoicing for one instance.
#[derive(Debug, Clone)]
pub struct CryptoBillingService {
    ctx: AppCtx,
    config: Arc<CryptoBillingConfig>,
}

impl CryptoBillingService {
    /// Bind the service to a context, reading the operator's settings.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self {
            ctx,
            config: Arc::new(CryptoBillingConfig::from_env()),
        }
    }

    /// Bind the service to a context and an explicit configuration.
    ///
    /// The seam a test uses instead of mutating the process environment, which
    /// is global and would make these tests order-dependent.
    #[must_use]
    pub fn with_config(ctx: AppCtx, config: CryptoBillingConfig) -> Self {
        Self {
            ctx,
            config: Arc::new(config),
        }
    }

    /// The operator's settings.
    #[must_use]
    pub fn config(&self) -> &CryptoBillingConfig {
        &self.config
    }

    /// Off, incomplete, or working.
    #[must_use]
    pub fn readiness(&self) -> Readiness {
        self.config.readiness()
    }

    /// Is crypto invoicing usable on this instance?
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.readiness() == Readiness::Configured
    }

    /// The refusal that matches the current readiness, or the settings.
    fn require_ready(&self) -> Result<Ready<'_>, CryptoBillingError> {
        match self.readiness() {
            Readiness::Off => Err(CryptoBillingError::Off),
            Readiness::Incomplete { setting } => Err(CryptoBillingError::Incomplete { setting }),
            Readiness::Configured => {
                // Every one of these was proved present by `readiness`; the
                // `ok_or` keeps the proof local instead of relying on it.
                let missing = |setting| CryptoBillingError::Incomplete { setting };
                Ok(Ready {
                    base_url: self
                        .config
                        .base_url
                        .as_ref()
                        .ok_or_else(|| missing("TP_CRYPTO_BILLING_URL"))?,
                    store_id: self
                        .config
                        .store_id
                        .as_deref()
                        .ok_or_else(|| missing("TP_CRYPTO_BILLING_STORE_ID"))?,
                    api_key: self
                        .config
                        .api_key
                        .as_ref()
                        .ok_or_else(|| missing("TP_CRYPTO_BILLING_API_KEY"))?,
                    webhook_secret: self
                        .config
                        .webhook_secret
                        .as_ref()
                        .ok_or_else(|| missing("TP_CRYPTO_BILLING_WEBHOOK_SECRET"))?,
                })
            }
        }
    }

    // ───────────────────────────────────────────────────────────────────────
    // Creating an invoice
    // ───────────────────────────────────────────────────────────────────────

    /// Ask the operator's processor for an invoice, and record it locally.
    ///
    /// The fiat price is the input; the coins are the processor's quote of it.
    /// The rate, the instant it was quoted, the confirmation threshold and the
    /// underpayment tolerance are all written onto the row here, at creation,
    /// because they are the terms the invoice was issued under and a later
    /// configuration change must not rewrite them.
    ///
    /// The outbound call goes through the egress guard under
    /// [`Purpose::OperatorConfigured`], which is the purpose that permits a
    /// private address: a self-hosted `BTCPay` on the operator's own network is
    /// the expected deployment, and it is trusted because only somebody who can
    /// set the process environment could have named it.
    ///
    /// [`Purpose::OperatorConfigured`]: tp_mail::egress::Purpose::OperatorConfigured
    pub async fn create_invoice(
        &self,
        scope: &WorkspaceScope,
        workspace: WorkspaceId,
        request: &InvoiceRequest,
    ) -> Result<InvoiceRow, CryptoBillingError> {
        let ready = self.require_ready()?;
        let now = self.ctx.now();

        let quote = self
            .request_invoice(&ready, workspace, request, now)
            .await?;

        let settlement = Settlement::Unpaid;
        let expires_at = quote
            .expires_at
            .unwrap_or_else(|| now + chrono::Duration::minutes(self.config.expiry_minutes));
        // Copied out of the configuration *before* the row is written: these are
        // the terms this invoice is issued under, and they must not be re-read
        // from a setting that may have changed by the time a dispute is heard.
        let required = self.config.required_confirmations;
        let tolerance = self.config.underpayment_tolerance_bps;
        let currency = request.currency.to_ascii_lowercase();

        scoped_transaction(self.ctx.pool(), scope, |conn| {
            let quote = quote.clone();
            let request = request.clone();
            let currency = currency.clone();
            Box::pin(async move {
                sqlx::query(
                    "insert into invoice_snapshot \
                        (stripe_invoice_id, workspace_id, provider, number, status, currency, \
                         subtotal_cents, tax_cents, total_cents, amount_paid_cents, \
                         period_start, period_end, hosted_invoice_url, invoice_pdf_url, \
                         finalized_at, payload, created_at, crypto_asset, crypto_amount_due, \
                         crypto_rate, crypto_rate_quoted_at, crypto_amount_received, \
                         crypto_confirmations, crypto_required_confirmations, \
                         crypto_settlement, crypto_expires_at, \
                         crypto_underpayment_tolerance_bps) \
                     values ($1,$2,'btcpay',$3,'open',$4,$5,0,$5,0,$6,$7,$8,null,null,$9,$10, \
                             $11,$12,$13,$10,null,0,$14,$15,$16,$17) \
                     on conflict (stripe_invoice_id) do nothing",
                )
                .bind(&quote.invoice_id)
                .bind(workspace.as_uuid())
                .bind(request.number.as_deref())
                .bind(&currency)
                .bind(request.total_cents)
                .bind(request.period_start)
                .bind(request.period_end)
                .bind(quote.checkout_url.as_deref())
                .bind(&quote.payload)
                .bind(now)
                .bind(quote.asset.as_deref())
                .bind(quote.amount_due)
                .bind(quote.rate)
                .bind(required)
                .bind(settlement.as_str())
                .bind(expires_at)
                .bind(tolerance)
                .execute(&mut *conn)
                .await?;
                Ok(())
            })
        })
        .await?;

        metrics::counter!(
            "outhey_crypto_invoice_created_total",
            "provider" => self.config.provider.as_str(),
        )
        .increment(1);

        get_invoice(&self.ctx, scope, workspace, &quote.invoice_id)
            .await?
            .ok_or(CryptoBillingError::NotFound)
    }

    // ───────────────────────────────────────────────────────────────────────
    // Webhook ingest
    // ───────────────────────────────────────────────────────────────────────

    /// Verify the processor's signature over the raw body.
    ///
    /// `BTCPay` signs with `BTCPay-Sig: sha256=<hex>`, an HMAC-SHA256 of the
    /// **raw bytes**. Re-serialising the JSON changes key order and whitespace
    /// and the digest with it, so the caller must hand over what arrived.
    ///
    /// The comparison is `Mac::verify_slice`, which is constant time.
    ///
    /// Unlike Stripe's, this signature binds no timestamp, so there is no
    /// replay window to enforce here and pretending otherwise would be
    /// security theatre. Replay is handled where it can actually be handled: the
    /// delivery id is a primary key, and a replayed body is therefore a
    /// duplicate that changes nothing.
    pub fn verify_signature(
        &self,
        raw_body: &[u8],
        signature_header: &str,
    ) -> Result<(), CryptoBillingError> {
        use hmac::{Hmac, KeyInit as _, Mac as _};

        let ready = self.require_ready()?;
        let candidate = signature_header
            .trim()
            .strip_prefix("sha256=")
            .unwrap_or(signature_header.trim());
        let candidate = hex::decode(candidate)
            .map_err(|_| CryptoBillingError::SignatureInvalid("the digest is not hex"))?;

        let Ok(mut mac) =
            Hmac::<sha2::Sha256>::new_from_slice(ready.webhook_secret.expose_secret().as_bytes())
        else {
            return Err(CryptoBillingError::SignatureInvalid(
                "the configured secret cannot key an HMAC",
            ));
        };
        mac.update(raw_body);
        mac.verify_slice(&candidate)
            .map_err(|_| CryptoBillingError::SignatureInvalid("the digest did not match"))
    }

    /// Accept a signed delivery and apply it.
    ///
    /// Order, and none of it is negotiable:
    ///
    /// 1. verify the signature — before any database access;
    /// 2. check the store id — a signature proves the sender, not the subject;
    /// 3. `insert … on conflict do nothing` on the delivery id — the
    ///    exactly-once boundary;
    /// 4. apply, under a compare-and-swap claim.
    ///
    /// A delivery that has already been applied returns [`Delivery::Duplicate`]
    /// and does nothing. One that failed before is retried, because the
    /// processor redelivering it is the only retry mechanism there is.
    pub async fn ingest_webhook(
        &self,
        raw_body: &[u8],
        signature_header: &str,
    ) -> Result<Delivery, CryptoBillingError> {
        let ready = self.require_ready()?;
        if raw_body.len() > MAX_WEBHOOK_BODY_BYTES {
            return Err(CryptoBillingError::PayloadInvalid("the body is too large"));
        }
        self.verify_signature(raw_body, signature_header)?;

        let payload: serde_json::Value = serde_json::from_slice(raw_body)
            .map_err(|_| CryptoBillingError::PayloadInvalid("the body is not JSON"))?;

        // A signed body still has to be about this store. Without this check an
        // operator who reuses one secret across stores — or a processor
        // misconfiguration — bills the wrong instance.
        let store_id = string_field(&payload, "storeId")
            .ok_or(CryptoBillingError::PayloadInvalid("no `storeId`"))?;
        if store_id != ready.store_id {
            return Err(CryptoBillingError::WrongStore);
        }

        let delivery_id = string_field(&payload, "deliveryId")
            .ok_or(CryptoBillingError::PayloadInvalid("no `deliveryId`"))?;
        let event_type = string_field(&payload, "type")
            .ok_or(CryptoBillingError::PayloadInvalid("no `type`"))?;
        let invoice_id = string_field(&payload, "invoiceId");
        let now = self.ctx.now();

        let scope = WorkspaceScope::system();
        let first = scoped_transaction(self.ctx.pool(), &scope, |conn| {
            let delivery_id = delivery_id.clone();
            let event_type = event_type.clone();
            let invoice_id = invoice_id.clone();
            let payload = payload.clone();
            Box::pin(async move {
                let inserted = sqlx::query(
                    "insert into crypto_webhook_event \
                        (delivery_id, provider, type, invoice_id, signature_verified, \
                         received_at, payload) \
                     values ($1,'btcpay',$2,$3,true,$4,$5) \
                     on conflict (delivery_id) do nothing",
                )
                .bind(&delivery_id)
                .bind(&event_type)
                .bind(invoice_id.as_deref())
                .bind(now)
                .bind(&payload)
                .execute(&mut *conn)
                .await?;
                Ok(inserted.rows_affected() > 0)
            })
        })
        .await?;

        metrics::counter!(
            "outhey_crypto_webhook_total",
            "type" => event_type.clone(),
            "result" => if first { "accepted" } else { "duplicate" },
        )
        .increment(1);

        // Applied inline rather than queued — see the module header. A delivery
        // that has already been applied claims nothing and returns immediately,
        // so the duplicate costs one indexed update that matches no row.
        self.process_delivery(&delivery_id).await?;

        Ok(if first {
            Delivery::Accepted
        } else {
            Delivery::Duplicate
        })
    }

    /// Apply one stored delivery, exactly once.
    ///
    /// The compare-and-swap in the claim is what makes this exactly-once even
    /// if two requests carry the same delivery concurrently: only one moves the
    /// row out of `received`, and the loser does nothing.
    pub async fn process_delivery(&self, delivery_id: &str) -> Result<(), CryptoBillingError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::system();

        let claimed: Option<(String, Option<String>)> = {
            let id = delivery_id.to_owned();
            scoped_transaction(self.ctx.pool(), &scope, move |conn| {
                let id = id.clone();
                Box::pin(async move {
                    let row = sqlx::query_as::<_, (String, Option<String>)>(
                        "update crypto_webhook_event \
                            set status = 'processing', attempts = attempts + 1 \
                          where delivery_id = $1 and status in ('received','failed') \
                          returning type, invoice_id",
                    )
                    .bind(&id)
                    .fetch_optional(&mut *conn)
                    .await
                    .map_err(DbError::from)?;
                    Ok(row)
                })
            })
            .await?
        };
        let Some((event_type, invoice_id)) = claimed else {
            // Already applied, or in flight. Both are success.
            return Ok(());
        };

        let outcome = self.apply(&event_type, invoice_id.as_deref(), now).await;

        let (status, workspace, error) = match &outcome {
            Ok(Applied::Processed(workspace)) => ("processed", Some(*workspace), None),
            Ok(Applied::Ignored) => ("ignored", None, None),
            Err(error) => (
                "failed",
                None,
                Some(serde_json::json!({ "message": error.to_string() })),
            ),
        };

        let id = delivery_id.to_owned();
        let status = status.to_owned();
        scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            let id = id.clone();
            let status = status.clone();
            let error = error.clone();
            Box::pin(async move {
                sqlx::query(
                    "update crypto_webhook_event set status = $2, \
                        processed_at = case when $2 in ('processed','ignored') then $3 end, \
                        workspace_id = coalesce($4, workspace_id), error = $5 \
                      where delivery_id = $1",
                )
                .bind(&id)
                .bind(&status)
                .bind(now)
                .bind(workspace.map(|workspace| workspace.as_uuid()))
                .bind(error.as_ref())
                .execute(&mut *conn)
                .await
                .map_err(DbError::from)?;
                Ok(())
            })
        })
        .await?;

        outcome.map(|_| ())
    }

    /// Dispatch one delivery.
    ///
    /// Every branch is idempotent on its own, not merely because the claim
    /// protects it: an operator redelivering from the processor's dashboard
    /// must be safe too.
    async fn apply(
        &self,
        event_type: &str,
        invoice_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Applied, CryptoBillingError> {
        let Some(invoice_id) = invoice_id else {
            return Ok(Applied::Ignored);
        };
        // The workspace comes from **our** row, never from the body. We created
        // this invoice, so we know whose it is; an id we have never issued is
        // recorded and ignored rather than guessed at.
        let Some(local) = self.local_invoice(invoice_id).await? else {
            tracing::warn!(
                invoice = invoice_id,
                event = event_type,
                "a signed crypto webhook named an invoice this instance never issued"
            );
            return Ok(Applied::Ignored);
        };
        let workspace = local.workspace_id;

        match event_type {
            // Terminal states the processor decides on its own. No network call
            // is needed and none is made: a quote that expired is expired even
            // if the processor is now unreachable. A partially paid invoice that
            // expires is `underpaid`, not `expired` — coins arrived, and saying
            // otherwise strands the customer who sent them.
            "InvoiceExpired" | "InvoiceExpiredPaidPartial" => {
                let received = local.crypto_amount_received.unwrap_or(Decimal::ZERO);
                let settlement = if received > Decimal::ZERO {
                    Settlement::Underpaid
                } else {
                    Settlement::Expired
                };
                self.write_settlement(&local, settlement, None, now).await?;
                Ok(Applied::Processed(workspace))
            }
            "InvoiceInvalid" => {
                self.write_settlement(&local, Settlement::Invalid, None, now)
                    .await?;
                Ok(Applied::Processed(workspace))
            }

            // Everything that moves money is reconciled against the processor's
            // own view rather than against the delivery body. The body is a
            // notification; the amounts are a question, and the processor is
            // the only thing that can answer it.
            "InvoiceReceivedPayment"
            | "InvoicePaymentSettled"
            | "InvoiceProcessing"
            | "InvoiceSettled" => {
                self.reconcile(&local, now).await?;
                Ok(Applied::Processed(workspace))
            }

            // Recorded and acknowledged. `InvoiceCreated` lands here on purpose
            // — we wrote the row when we asked for the invoice, so there is
            // nothing to do — and so does anything else this build does not act
            // on. A delivery we do not act on is not an error, and marking it
            // `ignored` rather than `processed` keeps "what did this build
            // actually do" answerable from the table.
            _ => Ok(Applied::Ignored),
        }
    }

    /// Re-derive an invoice's settlement from the processor's own state.
    ///
    /// **This is the only place an invoice becomes paid**, and it can only do so
    /// from amounts the processor reported. If the processor cannot be reached
    /// the error propagates, the delivery is marked `failed`, the endpoint
    /// answers `503` so the processor redelivers — and the invoice keeps saying
    /// "not confirmed". An unreachable processor never produces a payment.
    async fn reconcile(
        &self,
        local: &InvoiceRow,
        now: DateTime<Utc>,
    ) -> Result<(), CryptoBillingError> {
        let ready = self.require_ready()?;
        let state = self.fetch_invoice(&ready, &local.invoice_id).await?;

        let due = state
            .amount_due
            .or(local.crypto_amount_due)
            .unwrap_or(Decimal::ZERO);
        let received = state.amount_received;
        let required = local
            .crypto_required_confirmations
            .unwrap_or(self.config.required_confirmations);
        let tolerance = local
            .crypto_underpayment_tolerance_bps
            .unwrap_or(self.config.underpayment_tolerance_bps);

        let settlement = classify(due, received, state.confirmations, required, tolerance);
        self.write_payments(local, &state, required, now).await?;
        self.write_settlement(local, settlement, Some(&state), now)
            .await?;

        metrics::counter!(
            "outhey_crypto_settlement_total",
            "settlement" => settlement.as_str(),
        )
        .increment(1);
        Ok(())
    }

    /// Store the invoice's settlement, its arrived amount and its fiat cover.
    async fn write_settlement(
        &self,
        local: &InvoiceRow,
        settlement: Settlement,
        state: Option<&ProcessorInvoice>,
        now: DateTime<Utc>,
    ) -> Result<(), CryptoBillingError> {
        let due = state
            .and_then(|s| s.amount_due)
            .or(local.crypto_amount_due)
            .unwrap_or(Decimal::ZERO);
        let received = state.map_or_else(
            || local.crypto_amount_received.unwrap_or(Decimal::ZERO),
            |s| s.amount_received,
        );
        let confirmations = state.map_or(local.crypto_confirmations, |s| Some(s.confirmations));
        // Fiat cover is reported for a settled invoice and for an underpaid one
        // — the underpaid case is the whole reason this figure exists, because
        // "paid $9 of $10" is what tells an operator a customer is not a
        // deadbeat. A `pending` invoice has nothing final to report and must
        // not look part-paid.
        let paid_cents = if settlement.is_paid() || matches!(settlement, Settlement::Underpaid) {
            covered_cents(local.total_cents, due, received)
        } else {
            0
        };
        let finalized = settlement.is_paid().then_some(now);
        let asset = state
            .and_then(|s| s.asset.clone())
            .or_else(|| local.crypto_asset.clone());
        let rate = state.and_then(|s| s.rate).or(local.crypto_rate);
        // The quote-time rate is written once and never re-stamped: it is the
        // rate the invoice was issued at, not the rate at settlement.
        let rate_quoted_at = local.crypto_rate_quoted_at.or(Some(local.created_at));

        let scope = WorkspaceScope::system_for(local.workspace_id);
        let invoice_id = local.invoice_id.clone();
        scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            let invoice_id = invoice_id.clone();
            let asset = asset.clone();
            Box::pin(async move {
                sqlx::query(
                    "update invoice_snapshot set \
                        crypto_settlement = $2, status = $3, \
                        crypto_amount_received = $4, crypto_confirmations = $5, \
                        crypto_asset = coalesce($6, crypto_asset), \
                        crypto_rate = coalesce($7, crypto_rate), \
                        crypto_rate_quoted_at = coalesce(crypto_rate_quoted_at, $8), \
                        amount_paid_cents = $9, \
                        finalized_at = coalesce(finalized_at, $10) \
                      where stripe_invoice_id = $1",
                )
                .bind(&invoice_id)
                .bind(settlement.as_str())
                .bind(settlement.invoice_status())
                .bind(received)
                .bind(confirmations)
                .bind(asset.as_deref())
                .bind(rate)
                .bind(rate_quoted_at)
                .bind(paid_cents)
                .bind(finalized)
                .execute(&mut *conn)
                .await
                .map_err(DbError::from)?;
                Ok(())
            })
        })
        .await?;
        Ok(())
    }

    /// Store what arrived, transaction by transaction.
    ///
    /// Keyed on `(invoice, payment_ref)`, so a redelivered notification updates
    /// the arrival it already recorded instead of adding the same coins twice.
    async fn write_payments(
        &self,
        local: &InvoiceRow,
        state: &ProcessorInvoice,
        required: i32,
        now: DateTime<Utc>,
    ) -> Result<(), CryptoBillingError> {
        if state.payments.is_empty() {
            return Ok(());
        }
        let scope = WorkspaceScope::system_for(local.workspace_id);
        let invoice_id = local.invoice_id.clone();
        let workspace = local.workspace_id;
        let payments = state.payments.clone();
        let asset = state
            .asset
            .clone()
            .or_else(|| local.crypto_asset.clone())
            .unwrap_or_else(|| "unknown".to_owned());
        let rate = state.rate.or(local.crypto_rate);

        scoped_transaction(self.ctx.pool(), &scope, move |conn| {
            let invoice_id = invoice_id.clone();
            let payments = payments.clone();
            let asset = asset.clone();
            Box::pin(async move {
                for payment in &payments {
                    sqlx::query(
                        "insert into crypto_payment \
                            (invoice_id, workspace_id, payment_ref, asset, amount, rate, \
                             received_at, confirmations, required_confirmations, confirmed, \
                             payload, created_at, updated_at) \
                         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12) \
                         on conflict (invoice_id, payment_ref) do update set \
                             amount = excluded.amount, rate = excluded.rate, \
                             confirmations = excluded.confirmations, \
                             confirmed = excluded.confirmed, payload = excluded.payload, \
                             updated_at = excluded.updated_at",
                    )
                    .bind(&invoice_id)
                    .bind(workspace.as_uuid())
                    .bind(&payment.reference)
                    .bind(&asset)
                    .bind(payment.amount)
                    .bind(rate)
                    .bind(payment.received_at.unwrap_or(now))
                    .bind(payment.confirmations)
                    .bind(required)
                    .bind(payment.confirmations >= required)
                    .bind(&payment.payload)
                    .bind(now)
                    .execute(&mut *conn)
                    .await
                    .map_err(DbError::from)?;
                }
                Ok(())
            })
        })
        .await?;
        Ok(())
    }

    /// Our own row for a processor invoice id, under the system scope.
    async fn local_invoice(
        &self,
        invoice_id: &str,
    ) -> Result<Option<InvoiceRow>, CryptoBillingError> {
        let scope = WorkspaceScope::system();
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        // AUDIT (`AssertSqlSafe`): see the module header — `INVOICE_COLUMNS` is
        // the only interpolation and is a `const` literal; `invoice_id` binds.
        let sql = format!(
            "select {INVOICE_COLUMNS} from invoice_snapshot \
             where stripe_invoice_id = $1 and provider <> 'stripe'"
        );
        let row = sqlx::query_as::<_, InvoiceRow>(sqlx::AssertSqlSafe(sql))
            .bind(invoice_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(DbError::from)?;
        Ok(row)
    }

    // ───────────────────────────────────────────────────────────────────────
    // The processor's wire protocol
    // ───────────────────────────────────────────────────────────────────────

    /// A guarded HTTP client pinned to this URL.
    async fn client(&self, url: &Url) -> Result<reqwest::Client, CryptoBillingError> {
        let guard = crate::services::domain::egress_guard(self.ctx.config())
            .map_err(|error| CryptoBillingError::Transport(error.to_string()))?;
        guard
            .http_client(tp_mail::egress::Purpose::OperatorConfigured, url)
            .await
            .map_err(|error| CryptoBillingError::Transport(error.to_string()))
    }

    /// Build `{base}/api/v1/stores/{store}/{tail}`.
    fn endpoint(ready: &Ready<'_>, tail: &str) -> Result<Url, CryptoBillingError> {
        let store = utf8_percent(ready.store_id);
        ready
            .base_url
            .join(&format!("/api/v1/stores/{store}/{tail}"))
            .map_err(|error| {
                CryptoBillingError::Transport(format!("TP_CRYPTO_BILLING_URL is unusable: {error}"))
            })
    }

    /// POST an invoice request to the processor and read back its quote.
    async fn request_invoice(
        &self,
        ready: &Ready<'_>,
        workspace: WorkspaceId,
        request: &InvoiceRequest,
        now: DateTime<Utc>,
    ) -> Result<Quote, CryptoBillingError> {
        let url = Self::endpoint(ready, "invoices")?;
        // The price, in major units, as a string: a JSON number would be parsed
        // as a float somewhere along the way, and this is money.
        let amount = Decimal::new(request.total_cents, 2).normalize().to_string();
        let body = serde_json::json!({
            "amount": amount,
            "currency": request.currency.to_ascii_uppercase(),
            "metadata": {
                "workspace_id": workspace.as_uuid().to_string(),
                "orderId": request.reference,
            },
            "checkout": {
                // Ask the processor to apply the same confirmation policy this
                // instance records on the invoice, so the two agree.
                "speedPolicy": speed_policy(self.config.required_confirmations),
                "expirationMinutes": self.config.expiry_minutes,
            },
        });

        let response = self
            .client(&url)
            .await?
            .post(url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("token {}", ready.api_key.expose_secret()),
            )
            .json(&body)
            .send()
            .await
            .map_err(|error| CryptoBillingError::Transport(error.to_string()))?;

        let payload = read_json(response).await?;
        let invoice_id = string_field(&payload, "id").ok_or(CryptoBillingError::PayloadInvalid(
            "the quote carries no id",
        ))?;

        // The quote's coin amount and rate are on the payment methods, not on
        // the invoice object. A processor that has not chosen one yet leaves
        // them absent, and absent is recorded as absent — never as zero.
        let methods = self.fetch_payment_methods(ready, &invoice_id).await.ok();
        let chosen = methods.as_ref().and_then(|m| choose_method(m));

        Ok(Quote {
            invoice_id,
            checkout_url: string_field(&payload, "checkoutLink"),
            asset: chosen.as_ref().and_then(|m| m.asset.clone()),
            amount_due: chosen.as_ref().and_then(ProcessorInvoice::due),
            rate: chosen.as_ref().and_then(|m| m.rate),
            expires_at: millis_field(&payload, "expirationTime")
                .or_else(|| seconds_field(&payload, "expirationTime"))
                .or(Some(
                    now + chrono::Duration::minutes(self.config.expiry_minutes),
                )),
            payload,
        })
    }

    /// The processor's own view of one invoice.
    async fn fetch_invoice(
        &self,
        ready: &Ready<'_>,
        invoice_id: &str,
    ) -> Result<ProcessorInvoice, CryptoBillingError> {
        let methods = self.fetch_payment_methods(ready, invoice_id).await?;
        let Some(method) = choose_method(&methods) else {
            // The processor answered and reported no payment method at all.
            // That is "nothing has arrived", which is a fact, not a failure.
            return Ok(ProcessorInvoice {
                asset: None,
                amount_due: None,
                amount_received: Decimal::ZERO,
                rate: None,
                confirmations: 0,
                payments: Vec::new(),
            });
        };
        Ok(method)
    }

    /// `GET /api/v1/stores/{store}/invoices/{id}/payment-methods`.
    async fn fetch_payment_methods(
        &self,
        ready: &Ready<'_>,
        invoice_id: &str,
    ) -> Result<Vec<ProcessorInvoice>, CryptoBillingError> {
        let url = Self::endpoint(
            ready,
            &format!("invoices/{}/payment-methods", utf8_percent(invoice_id)),
        )?;
        let response = self
            .client(&url)
            .await?
            .get(url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("token {}", ready.api_key.expose_secret()),
            )
            .send()
            .await
            .map_err(|error| CryptoBillingError::Transport(error.to_string()))?;
        let payload = read_json(response).await?;
        Ok(parse_payment_methods(&payload))
    }
}

/// The settings, proved present once so the call sites do not re-prove them.
#[derive(Debug)]
struct Ready<'a> {
    base_url: &'a Url,
    store_id: &'a str,
    api_key: &'a SecretString,
    webhook_secret: &'a SecretString,
}

/// What to ask the processor for.
#[derive(Debug, Clone)]
pub struct InvoiceRequest {
    /// The price, in the currency's minor units. **This is the invoice.** The
    /// coins are a quote of it.
    pub total_cents: i64,
    /// ISO 4217.
    pub currency: String,
    /// The operator's own reference, passed to the processor as `orderId` so
    /// the two systems can be reconciled by hand.
    pub reference: String,
    /// A human-facing number, when the caller has one.
    pub number: Option<String>,
    /// Period start, when this invoice covers one.
    pub period_start: Option<DateTime<Utc>>,
    /// Period end.
    pub period_end: Option<DateTime<Utc>>,
}

/// What the processor quoted.
#[derive(Debug, Clone)]
struct Quote {
    invoice_id: String,
    checkout_url: Option<String>,
    asset: Option<String>,
    amount_due: Option<Decimal>,
    rate: Option<Decimal>,
    expires_at: Option<DateTime<Utc>>,
    payload: serde_json::Value,
}

/// The processor's view of one payment method on one invoice.
#[derive(Debug, Clone)]
struct ProcessorInvoice {
    asset: Option<String>,
    amount_due: Option<Decimal>,
    amount_received: Decimal,
    rate: Option<Decimal>,
    confirmations: i32,
    payments: Vec<ProcessorPayment>,
}

impl ProcessorInvoice {
    /// The coin amount quoted for this method.
    const fn due(&self) -> Option<Decimal> {
        self.amount_due
    }
}

/// One arrival, as the processor reports it.
#[derive(Debug, Clone)]
struct ProcessorPayment {
    reference: String,
    amount: Decimal,
    confirmations: i32,
    received_at: Option<DateTime<Utc>>,
    payload: serde_json::Value,
}

// ═══════════════════════════════════════════════════════════════════════════
// Parsing the processor's answers — defensively, and never into a float
// ═══════════════════════════════════════════════════════════════════════════

/// Map a confirmation threshold onto the processor's own speed policy.
///
/// So the invoice's recorded threshold and the processor's behaviour agree
/// rather than being two independent opinions about when money has arrived.
#[must_use]
pub fn speed_policy(required_confirmations: i32) -> &'static str {
    match required_confirmations {
        i32::MIN..=0 => "HighSpeed",
        1 => "MediumSpeed",
        2..=5 => "LowMediumSpeed",
        _ => "LowSpeed",
    }
}

/// Read a string field.
fn string_field(object: &serde_json::Value, field: &str) -> Option<String> {
    object
        .get(field)
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .filter(|value| !value.is_empty())
}

/// Read a decimal that may be a JSON string **or** a JSON number.
///
/// Processors serialise money both ways. A number is read through its textual
/// form rather than through `f64`, because a float is exactly what must not
/// touch this value.
fn decimal_field(object: &serde_json::Value, field: &str) -> Option<Decimal> {
    let value = object.get(field)?;
    let text = match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Number(number) => number.to_string(),
        _ => return None,
    };
    text.trim().parse::<Decimal>().ok()
}

/// Read an integer that may be a JSON string or number.
fn int_field(object: &serde_json::Value, field: &str) -> Option<i64> {
    match object.get(field)? {
        serde_json::Value::Number(number) => number.as_i64(),
        serde_json::Value::String(text) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Read a Unix-millisecond field.
fn millis_field(object: &serde_json::Value, field: &str) -> Option<DateTime<Utc>> {
    let raw = int_field(object, field)?;
    // Anything past the year 33658 is a seconds value, not milliseconds.
    (raw > 100_000_000_000)
        .then(|| DateTime::from_timestamp_millis(raw))
        .flatten()
}

/// Read a Unix-second field, or an RFC 3339 string.
fn seconds_field(object: &serde_json::Value, field: &str) -> Option<DateTime<Utc>> {
    if let Some(raw) = int_field(object, field)
        && let Some(stamp) = DateTime::from_timestamp(raw, 0)
    {
        return Some(stamp);
    }
    object
        .get(field)
        .and_then(serde_json::Value::as_str)
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|stamp| stamp.with_timezone(&Utc))
}

/// Percent-encode a path segment.
///
/// A store or invoice id is operator- or processor-supplied and lands in a URL
/// path. Anything that is not unreserved is encoded, so an id containing `/` or
/// `..` cannot walk the path.
fn utf8_percent(segment: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            // Writing into a `String` is infallible; the `Result` is discarded
            // rather than unwrapped because this module denies `unwrap`.
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

/// Read a response body, turning a non-2xx into the processor's own words.
async fn read_json(response: reqwest::Response) -> Result<serde_json::Value, CryptoBillingError> {
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|error| CryptoBillingError::Transport(error.to_string()))?;
    if !status.is_success() {
        // Verbatim and truncated. An operator debugging their own server needs
        // to read what their own server said, not our paraphrase of it.
        let truncated: String = body.chars().take(400).collect();
        return Err(CryptoBillingError::Processor {
            status: status.as_u16(),
            message: if truncated.trim().is_empty() {
                "no body".to_owned()
            } else {
                truncated
            },
        });
    }
    serde_json::from_str(&body)
        .map_err(|_| CryptoBillingError::PayloadInvalid("the processor's answer was not JSON"))
}

/// Parse the payment-methods array.
fn parse_payment_methods(payload: &serde_json::Value) -> Vec<ProcessorInvoice> {
    let Some(entries) = payload.as_array() else {
        return Vec::new();
    };
    entries
        .iter()
        .map(|entry| {
            let payments: Vec<ProcessorPayment> = entry
                .get("payments")
                .and_then(serde_json::Value::as_array)
                .map(|list| list.iter().filter_map(parse_payment).collect())
                .unwrap_or_default();
            ProcessorInvoice {
                asset: string_field(entry, "cryptoCode")
                    .or_else(|| string_field(entry, "currency"))
                    .or_else(|| string_field(entry, "paymentMethod")),
                amount_due: decimal_field(entry, "amount"),
                amount_received: decimal_field(entry, "totalPaid")
                    .or_else(|| decimal_field(entry, "paymentMethodPaid"))
                    .unwrap_or(Decimal::ZERO),
                rate: decimal_field(entry, "rate"),
                confirmations: lowest_confirmations(&payments),
                payments,
            }
        })
        .collect()
}

/// Parse one arrival.
fn parse_payment(entry: &serde_json::Value) -> Option<ProcessorPayment> {
    let reference = string_field(entry, "id")
        .or_else(|| string_field(entry, "paymentId"))
        .or_else(|| string_field(entry, "transactionId"))?;
    let amount = decimal_field(entry, "value")
        .or_else(|| decimal_field(entry, "amount"))
        .unwrap_or(Decimal::ZERO);
    Some(ProcessorPayment {
        reference,
        amount,
        confirmations: int_field(entry, "confirmationCount")
            .or_else(|| int_field(entry, "confirmations"))
            .unwrap_or(0)
            .clamp(0, i64::from(i32::MAX))
            .try_into()
            .unwrap_or(i32::MAX),
        received_at: seconds_field(entry, "receivedDate")
            .or_else(|| millis_field(entry, "receivedDate")),
        payload: entry.clone(),
    })
}

/// The lowest confirmation count across a set of arrivals.
///
/// The lowest, not the highest: an invoice is only as confirmed as its least
/// confirmed payment, and taking the maximum would call an invoice final while
/// part of it is still reversible.
fn lowest_confirmations(payments: &[ProcessorPayment]) -> i32 {
    payments
        .iter()
        .map(|payment| payment.confirmations)
        .min()
        .unwrap_or(0)
}

/// Pick the payment method an invoice was actually paid on.
///
/// A processor offers several; the one that matters is the one coins arrived
/// on. With nothing paid, the first that quoted an amount — that is the one the
/// checkout page is showing.
fn choose_method(methods: &[ProcessorInvoice]) -> Option<ProcessorInvoice> {
    methods
        .iter()
        .filter(|method| method.amount_received > Decimal::ZERO)
        .max_by(|a, b| a.amount_received.cmp(&b.amount_received))
        .or_else(|| methods.iter().find(|method| method.due().is_some()))
        .or_else(|| methods.first())
        .cloned()
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn dec(value: &str) -> Decimal {
        value.parse().expect("a valid decimal")
    }

    #[test]
    fn nothing_arrived_is_unpaid_whatever_the_confirmations_say() {
        assert_eq!(
            classify(dec("0.01"), Decimal::ZERO, 6, 1, 0),
            Settlement::Unpaid
        );
    }

    #[test]
    fn a_payment_below_the_threshold_is_pending_and_never_paid() {
        let settlement = classify(dec("0.01"), dec("0.01"), 0, 1, 0);
        assert_eq!(settlement, Settlement::Pending);
        assert!(!settlement.is_paid());
        assert_eq!(settlement.invoice_status(), "open");
    }

    #[test]
    fn the_exact_amount_confirmed_settles() {
        let settlement = classify(dec("0.01"), dec("0.01"), 1, 1, 0);
        assert_eq!(settlement, Settlement::Settled);
        assert_eq!(settlement.invoice_status(), "paid");
    }

    #[test]
    fn a_shortfall_outside_tolerance_is_underpaid_not_paid_and_not_unpaid() {
        let settlement = classify(dec("0.01"), dec("0.009"), 3, 1, 0);
        assert_eq!(settlement, Settlement::Underpaid);
        assert!(!settlement.is_paid(), "an underpayment is not revenue");
        assert_eq!(
            settlement.invoice_status(),
            "open",
            "the invoice stays open so the customer can top it up"
        );
    }

    #[test]
    fn a_shortfall_inside_tolerance_settles() {
        // 1% tolerance, 0.5% short.
        assert_eq!(
            classify(dec("1.00"), dec("0.995"), 1, 1, 100),
            Settlement::Settled
        );
        // 1% tolerance, 2% short.
        assert_eq!(
            classify(dec("1.00"), dec("0.98"), 1, 1, 100),
            Settlement::Underpaid
        );
    }

    #[test]
    fn the_default_tolerance_is_zero_so_a_shortfall_is_reported() {
        assert_eq!(DEFAULT_UNDERPAYMENT_TOLERANCE_BPS, 0);
        assert_eq!(
            classify(
                dec("1.00"),
                dec("0.99999999"),
                1,
                1,
                DEFAULT_UNDERPAYMENT_TOLERANCE_BPS
            ),
            Settlement::Underpaid
        );
    }

    #[test]
    fn an_overpayment_is_paid_and_keeps_its_surplus_visible() {
        let settlement = classify(dec("1.00"), dec("1.05"), 1, 1, 0);
        assert_eq!(settlement, Settlement::Overpaid);
        assert!(settlement.is_paid());
        assert_eq!(settlement.invoice_status(), "paid");
    }

    #[test]
    fn a_zero_price_invoice_settles_rather_than_reporting_a_shortfall() {
        assert_eq!(
            classify(Decimal::ZERO, dec("0.00001"), 1, 1, 0),
            Settlement::Settled
        );
    }

    #[test]
    fn fiat_cover_comes_from_the_quote_and_never_exceeds_the_price() {
        assert_eq!(covered_cents(1_000, dec("0.01"), dec("0.01")), 1_000);
        assert_eq!(covered_cents(1_000, dec("0.01"), dec("0.005")), 500);
        assert_eq!(
            covered_cents(1_000, dec("0.01"), dec("0.02")),
            1_000,
            "an overpayment must not inflate recorded revenue"
        );
        assert_eq!(covered_cents(1_000, Decimal::ZERO, dec("0.01")), 1_000);
    }

    #[test]
    fn the_default_configuration_is_off_and_names_nothing() {
        let config = CryptoBillingConfig::default();
        assert_eq!(config.provider, CryptoProvider::None);
        assert_eq!(config.readiness(), Readiness::Off);
    }

    #[test]
    fn a_named_provider_with_no_settings_names_the_first_missing_one() {
        let config = CryptoBillingConfig {
            provider: CryptoProvider::BtcPay,
            ..CryptoBillingConfig::default()
        };
        assert_eq!(
            config.readiness(),
            Readiness::Incomplete {
                setting: "TP_CRYPTO_BILLING_URL"
            }
        );
    }

    #[test]
    fn a_provider_without_a_webhook_secret_is_incomplete_not_ready() {
        // Half-configured is worse than off: invoices could be created and
        // never confirmed, because no delivery could be trusted.
        let config = CryptoBillingConfig {
            provider: CryptoProvider::BtcPay,
            base_url: Url::parse("https://pay.example.invalid").ok(),
            store_id: Some("store".to_owned()),
            api_key: Some(SecretString::from("key")),
            webhook_secret: None,
            ..CryptoBillingConfig::default()
        };
        assert_eq!(
            config.readiness(),
            Readiness::Incomplete {
                setting: "TP_CRYPTO_BILLING_WEBHOOK_SECRET"
            }
        );
    }

    #[test]
    fn an_unknown_provider_name_leaves_the_instance_inert() {
        assert_eq!(CryptoProvider::parse("coinbase"), CryptoProvider::None);
        assert_eq!(CryptoProvider::parse(""), CryptoProvider::None);
        assert_eq!(CryptoProvider::parse("BTCPay"), CryptoProvider::BtcPay);
    }

    #[test]
    fn a_decimal_is_read_from_a_string_or_a_number_and_never_through_a_float() {
        let payload = serde_json::json!({ "a": "0.00000001", "b": 0.1, "c": true });
        assert_eq!(decimal_field(&payload, "a"), Some(dec("0.00000001")));
        assert_eq!(decimal_field(&payload, "b"), Some(dec("0.1")));
        assert_eq!(decimal_field(&payload, "c"), None);
    }

    #[test]
    fn an_invoice_is_only_as_confirmed_as_its_least_confirmed_payment() {
        let payments = vec![
            ProcessorPayment {
                reference: "a".to_owned(),
                amount: dec("0.5"),
                confirmations: 9,
                received_at: None,
                payload: serde_json::Value::Null,
            },
            ProcessorPayment {
                reference: "b".to_owned(),
                amount: dec("0.5"),
                confirmations: 0,
                received_at: None,
                payload: serde_json::Value::Null,
            },
        ];
        assert_eq!(lowest_confirmations(&payments), 0);
    }

    #[test]
    fn the_payment_methods_array_parses_amounts_as_decimals() {
        let payload = serde_json::json!([{
            "paymentMethod": "BTC",
            "cryptoCode": "BTC",
            "amount": "0.00031250",
            "totalPaid": "0.00031250",
            "rate": "64000.00",
            "payments": [{
                "id": "abc:0",
                "value": "0.00031250",
                "confirmationCount": 2,
                "receivedDate": 1_770_000_000_i64
            }]
        }]);
        let methods = parse_payment_methods(&payload);
        let method = methods.first().expect("one method");
        assert_eq!(method.asset.as_deref(), Some("BTC"));
        assert_eq!(method.amount_due, Some(dec("0.00031250")));
        assert_eq!(method.amount_received, dec("0.00031250"));
        assert_eq!(method.rate, Some(dec("64000.00")));
        assert_eq!(method.confirmations, 2);
        assert_eq!(method.payments.len(), 1);
    }

    #[test]
    fn a_path_segment_cannot_walk_out_of_its_place_in_the_url() {
        assert_eq!(utf8_percent("../../admin"), "..%2F..%2Fadmin");
        assert_eq!(utf8_percent("store-1_A.b~c"), "store-1_A.b~c");
    }

    #[test]
    fn the_speed_policy_agrees_with_the_recorded_threshold() {
        assert_eq!(speed_policy(0), "HighSpeed");
        assert_eq!(speed_policy(1), "MediumSpeed");
        assert_eq!(speed_policy(2), "LowMediumSpeed");
        assert_eq!(speed_policy(6), "LowSpeed");
    }

    #[test]
    fn every_settlement_word_round_trips_through_the_column() {
        for settlement in [
            Settlement::Unpaid,
            Settlement::Pending,
            Settlement::Settled,
            Settlement::Underpaid,
            Settlement::Overpaid,
            Settlement::Expired,
            Settlement::Invalid,
        ] {
            assert_eq!(Settlement::parse(settlement.as_str()), Some(settlement));
        }
        assert_eq!(Settlement::parse("paid"), None);
    }
}
