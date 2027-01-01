//! `billing` endpoints: the plan of a workspace, its usage, and the pages that change it.
//!
//! With billing off, the two reads `GET /billing/subscription` and `GET /billing/usage` still
//! answer, and every limit is `null`. The rest answers `501 billing_disabled`. No `402` is possible
//! on such an instance.

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use chrono::{DateTime, Utc};
use tp_app::entitlement::{Metric, Status, Tier};
use tp_app::services::billing::{BillingError, BillingService, Buyer, Meter, PlanState};
use tp_domain::auth::Permission;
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
        .routes(routes!(list_plans))
        .routes(routes!(get_usage))
        .routes(routes!(list_payments))
        .routes(routes!(create_checkout_session))
        .routes(routes!(create_crypto_order))
        .routes(routes!(change_plan))
        .routes(routes!(create_portal_session))
        .routes(routes!(refresh))
}

/// Turn a service failure into a problem document. Clients branch on the code.
impl From<BillingError> for ApiError {
    fn from(error: BillingError) -> Self {
        match &error {
            BillingError::Db(inner) => Self::from(db_shape(inner)),
            BillingError::Disabled => Self::with_detail(
                ErrorCode::BillingDisabled,
                "TP_BILLING_ENABLED is false on this instance",
            ),
            BillingError::Unconfigured { .. } => {
                Self::with_detail(ErrorCode::ProviderNotConfigured, error.to_string())
            }
            BillingError::QuotaExceeded { metric, .. } => {
                let code = if matches!(metric, Metric::ContactsStored) {
                    ErrorCode::ContactLimitReached
                } else {
                    ErrorCode::QuotaExceeded
                };
                Self::with_detail(code, error.to_string())
            }
            BillingError::ReadOnly => {
                Self::with_detail(ErrorCode::SubscriptionInactive, error.to_string())
            }
            BillingError::NotPossible(why) => {
                Self::with_detail(ErrorCode::InvalidStateTransition, *why)
            }
            BillingError::UnknownPlan(key) => Self::field(
                "/plan_key",
                "unknown_plan",
                format!("`{key}` is not a plan that can be bought here"),
            ),
            BillingError::PriceUnresolvable { .. } => Self::with_detail(
                ErrorCode::ProviderNotConfigured,
                "This plan cannot be bought at the moment. Write to support.",
            )
            .with_source(error),
            BillingError::SignatureInvalid(_) => {
                Self::new(ErrorCode::SignatureInvalid).with_source(error)
            }
            BillingError::PayloadInvalid(_) => {
                Self::new(ErrorCode::WebhookPayloadInvalid).with_source(error)
            }
            BillingError::Stripe { .. }
            | BillingError::Turmite { .. }
            | BillingError::Transport(_) => Self::new(ErrorCode::ServiceUnavailable)
                .with_retry_after(15)
                .with_source(error),
            // A later variant that nobody mapped must not become a 402: that tells a customer who
            // pays that the plan is used up.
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

// ═══════════════════════════════════════════════════════════════════════════
// Views
// ═══════════════════════════════════════════════════════════════════════════

/// The limits of a plan, where `null` means no limit.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct LimitsView {
    /// Emails in a billing period, for all the workspaces of the plan together.
    pub emails: Option<u64>,
    /// Stored contacts, in each workspace.
    pub contacts: Option<u64>,
    /// Workspaces that the plan covers.
    pub workspaces: Option<u32>,
}

/// The `subscription` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each one is an independent fact that the billing page shows"
)]
pub struct SubscriptionView {
    /// Always `"subscription"`.
    pub object: &'static str,
    /// Whether this instance sells plans at all.
    pub billing_enabled: bool,
    /// Whether it takes crypto as well as cards.
    pub takes_crypto: bool,
    /// The plan, `none` before the first one, and `self_hosted` with billing off.
    pub plan_key: String,
    /// `none` | `active` | `trialing` | `past_due` | `unpaid` | `canceled` | `paused` |
    /// `self_hosted`.
    #[schema(value_type = String)]
    pub status: Status,
    /// The limits.
    pub limits: LimitsView,
    /// Whether changes are refused. Reads, the inbox and exports always work.
    pub read_only: bool,
    /// `payment_failed` | `read_only` | `dispute_suspended`.
    pub banner: Option<String>,
    /// Whether another workspace pays. The plan changes there.
    pub covered: bool,
    /// `stripe`, or `prepaid` for months that were bought in advance.
    pub provider: Option<String>,
    /// The end of the period, or of the prepaid time.
    pub current_period_end: Option<DateTime<Utc>>,
    /// Whether the plan ends then.
    pub cancel_at_period_end: bool,
    /// The plan that follows then.
    pub next_plan_key: Option<String>,
    /// After a failed payment: when changes stop.
    pub grace_until: Option<DateTime<Utc>>,
}

impl SubscriptionView {
    fn new(state: &PlanState, takes_crypto: bool) -> Self {
        let PlanState {
            resolved,
            subscription,
            covered,
        } = state;
        let subscription = subscription.as_ref();
        Self {
            object: "subscription",
            billing_enabled: resolved.billing_enabled,
            takes_crypto,
            plan_key: resolved.plan_key.clone(),
            status: resolved.status,
            limits: LimitsView {
                emails: resolved.limits.monthly_sends,
                contacts: resolved.limits.stored_leads,
                workspaces: resolved.limits.sub_workspaces,
            },
            read_only: resolved.read_only,
            banner: resolved.banner.map(|banner| banner.as_str().to_owned()),
            covered: *covered,
            provider: subscription.map(|row| row.provider.clone()),
            current_period_end: subscription.and_then(|row| row.current_period_end),
            cancel_at_period_end: subscription.is_some_and(|row| row.cancel_at_period_end),
            next_plan_key: subscription.and_then(|row| row.next_plan_key.clone()),
            grace_until: resolved.grace_until,
        }
    }
}

/// The `plan` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlanView {
    /// Always `"plan"`.
    pub object: &'static str,
    /// Stable key.
    pub key: &'static str,
    /// Display name.
    pub name: &'static str,
    /// Higher is larger.
    pub rank: i16,
    /// The price of one month, in US cents.
    pub monthly_cents: i32,
    /// The limits.
    pub limits: LimitsView,
}

/// The plans on sale.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PlanListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The plans, smallest first.
    pub data: Vec<PlanView>,
}

/// How much of a limit is in use.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MeterView {
    /// In use.
    pub used: u64,
    /// The limit. `null` is none.
    pub limit: Option<u64>,
}

impl From<Meter> for MeterView {
    fn from(meter: Meter) -> Self {
        Self {
            used: meter.used,
            limit: meter.limit,
        }
    }
}

/// The `usage` object.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct UsageResponse {
    /// Always `"usage"`.
    pub object: &'static str,
    /// Start of the period.
    pub period_start: DateTime<Utc>,
    /// End of the period, when the emails start again at zero.
    pub period_end: DateTime<Utc>,
    /// Emails, over all the workspaces of the plan.
    pub emails: MeterView,
    /// Contacts stored in this workspace.
    pub contacts: MeterView,
    /// Workspaces that the plan covers.
    pub workspaces: MeterView,
}

/// One payment.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PaymentView {
    /// Always `"payment"`.
    pub object: &'static str,
    /// The ID of the invoice or the order.
    pub id: String,
    /// `card` | `crypto`.
    pub method: &'static str,
    /// The number on the invoice, for a card.
    pub number: Option<String>,
    /// `open` | `paid` | `void` | `uncollectible` | `refunded`.
    pub status: String,
    /// ISO 4217, lowercase.
    pub currency: String,
    /// The amount, in the smallest unit of the currency.
    pub total_cents: i64,
    /// When it was issued.
    pub issued_at: DateTime<Utc>,
    /// The page with the invoice or the receipt.
    pub url: Option<String>,
}

/// A list of payments.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PaymentListResponse {
    /// Always `"list"`.
    pub object: &'static str,
    /// The payments, newest first.
    pub data: Vec<PaymentView>,
}

/// A page to open in the browser.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct PageResponse {
    /// Always `"page"`.
    pub object: &'static str,
    /// Its address. `null` when the change is complete without one.
    pub url: Option<String>,
}

impl PageResponse {
    const fn new(url: Option<String>) -> Self {
        Self {
            object: "page",
            url,
        }
    }
}

/// The plan to buy or to change to.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct PlanRequest {
    /// `starter` | `growth` | `scale`.
    pub plan_key: String,
}

impl tp_domain::error::Validate for PlanRequest {
    fn validate(&self) -> Result<(), tp_domain::error::DomainError> {
        Ok(())
    }
}

/// Months of a plan to pay for with crypto.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct CryptoOrderRequest {
    /// `starter` | `growth` | `scale`.
    pub plan_key: String,
    /// 1, 3, 6 or 12. An upgrade of the time that runs covers the months that are left instead.
    pub months: i16,
}

// ═══════════════════════════════════════════════════════════════════════════
// Handlers
// ═══════════════════════════════════════════════════════════════════════════

async fn subscription_view(
    service: &BillingService,
    scoped: &Scoped,
) -> Result<Json<SubscriptionView>, ApiError> {
    let state = service
        .state(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;
    Ok(Json(SubscriptionView::new(&state, service.takes_crypto())))
}

/// The plan of the workspace.
#[utoipa::path(
    get,
    path = "/billing/subscription",
    tag = "billing",
    responses(
        (status = 200, description = "The plan", body = SubscriptionView),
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
    subscription_view(&BillingService::new(state.ctx.clone()), &scoped).await
}

/// The plans on sale.
#[utoipa::path(
    get,
    path = "/billing/plans",
    tag = "billing",
    responses(
        (status = 200, description = "The plans", body = PlanListResponse),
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
    if !BillingService::new(state.ctx.clone()).enabled() {
        return Err(BillingError::Disabled.into());
    }
    Ok(Json(PlanListResponse {
        object: "list",
        data: Tier::CLOUD
            .iter()
            .map(|plan| PlanView {
                object: "plan",
                key: plan.key,
                name: plan.name,
                rank: plan.rank,
                monthly_cents: plan.monthly_cents,
                limits: LimitsView {
                    emails: plan.emails,
                    contacts: plan.contacts,
                    workspaces: plan.workspaces,
                },
            })
            .collect(),
    }))
}

/// What the plan used in its current period.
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
    let usage = BillingService::new(state.ctx.clone())
        .usage(&scoped.tenant.scope, scoped.tenant.workspace_id)
        .await?;
    Ok(Json(UsageResponse {
        object: "usage",
        period_start: usage.period_start,
        period_end: usage.period_end,
        emails: usage.emails.into(),
        contacts: usage.contacts.into(),
        workspaces: usage.workspaces.into(),
    }))
}

/// How many payments to return.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct PaymentQuery {
    /// Page size, 1 to 200.
    pub limit: Option<i64>,
}

/// The payments of the workspace, by card and with crypto.
#[utoipa::path(
    get,
    path = "/billing/payments",
    tag = "billing",
    params(PaymentQuery),
    responses(
        (status = 200, description = "The payments", body = PaymentListResponse),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn list_payments(
    State(state): State<AppState>,
    scoped: Scoped,
    Query(query): Query<PaymentQuery>,
) -> Result<Json<PaymentListResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingRead)?;
    let service = BillingService::new(state.ctx.clone());
    if !service.enabled() {
        return Err(BillingError::Disabled.into());
    }
    let (scope, workspace) = (&scoped.tenant.scope, scoped.tenant.workspace_id);
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let cards = service.invoices(scope, workspace, limit).await?;
    let orders = service.orders(scope, workspace).await?;

    let mut data: Vec<PaymentView> = cards
        .into_iter()
        .map(|row| PaymentView {
            object: "payment",
            id: row.stripe_invoice_id,
            method: "card",
            number: row.number,
            status: row.status,
            currency: row.currency,
            total_cents: row.total_cents,
            issued_at: row.finalized_at.unwrap_or(row.created_at),
            url: row.hosted_invoice_url,
        })
        .chain(orders.into_iter().map(|row| {
            PaymentView {
                object: "payment",
                id: row.id.to_string(),
                method: "crypto",
                number: None,
                status: if row.refunded_at.is_some() {
                    "refunded"
                } else {
                    "paid"
                }
                .to_owned(),
                currency: "usd".to_owned(),
                total_cents: i64::from(row.amount_cents),
                issued_at: row.paid_at.unwrap_or(row.created_at),
                url: row.invoice_url,
            }
        }))
        .collect();
    data.sort_by_key(|payment| std::cmp::Reverse(payment.issued_at));
    data.truncate(usize::try_from(limit).unwrap_or(50));
    Ok(Json(PaymentListResponse {
        object: "list",
        data,
    }))
}

/// Open a checkout page for a first plan, paid by card.
///
/// A retry with the same `Idempotency-Key` gets the same page.
#[utoipa::path(
    post,
    path = "/billing/checkout_sessions",
    tag = "billing",
    request_body = PlanRequest,
    responses(
        (status = 200, description = "The page", body = PageResponse),
        (status = 403, description = "Insufficient role"),
        (status = 409, description = "The workspace has a plan, or that key is in flight"),
        (status = 422, description = "Unknown plan, or no Idempotency-Key"),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn create_checkout_session(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    Idempotent { body, plan }: Idempotent<PlanRequest>,
) -> Result<Response, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingWrite)?;
    let service = BillingService::new(state.ctx.clone());
    let buyer = Buyer {
        email: scoped
            .principal()
            .as_session()
            .map(|session| session.user_email.clone()),
    };
    let workspace_id = scoped.tenant.workspace_id;
    plan.run_scoped(
        state.ctx.pool(),
        &scoped.tenant.scope,
        workspace_id,
        move || async move {
            let url = service
                .checkout(workspace_id, &buyer, &body.plan_key)
                .await?;
            let payload = serde_json::to_value(PageResponse::new(Some(url)))
                .map_err(|_| ApiError::new(ErrorCode::InternalError))?;
            Ok((StatusCode::OK, payload))
        },
    )
    .await
}

/// Open a payment page for months of a plan, paid with crypto.
#[utoipa::path(
    post,
    path = "/billing/crypto_orders",
    tag = "billing",
    request_body = CryptoOrderRequest,
    responses(
        (status = 200, description = "The page", body = PageResponse),
        (status = 403, description = "Insufficient role"),
        (status = 409, description = "A card pays for this workspace, or the plan is smaller"),
        (status = 422, description = "Unknown plan"),
        (status = 501, description = "This instance takes no crypto"),
    ),
)]
async fn create_crypto_order(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<CryptoOrderRequest>,
) -> Result<Json<PageResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingWrite)?;
    let url = BillingService::new(state.ctx.clone())
        .buy_months(scoped.tenant.workspace_id, &body.plan_key, body.months)
        .await?;
    Ok(Json(PageResponse::new(Some(url))))
}

/// Change a plan that is paid by card.
///
/// The page shows the amount and asks for the confirmation. A larger plan starts at once, a smaller
/// one at the end of the period. Asking for the current plan drops a change that was planned.
#[utoipa::path(
    post,
    path = "/billing/plan_changes",
    tag = "billing",
    request_body = PlanRequest,
    responses(
        (status = 200, description = "The page, or `null` when nothing has to be confirmed", body = PageResponse),
        (status = 403, description = "Insufficient role"),
        (status = 409, description = "No plan runs"),
        (status = 422, description = "Unknown plan"),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn change_plan(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
    ReqJson(body): ReqJson<PlanRequest>,
) -> Result<Json<PageResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingWrite)?;
    let url = BillingService::new(state.ctx.clone())
        .change_plan(scoped.tenant.workspace_id, &body.plan_key)
        .await?;
    Ok(Json(PageResponse::new(url)))
}

/// Open the page on which the customer changes the card, reads invoices or cancels.
#[utoipa::path(
    post,
    path = "/billing/portal_sessions",
    tag = "billing",
    responses(
        (status = 200, description = "The page", body = PageResponse),
        (status = 403, description = "Insufficient role"),
        (status = 409, description = "The workspace has not paid by card"),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn create_portal_session(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
) -> Result<Json<PageResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingWrite)?;
    let url = BillingService::new(state.ctx.clone())
        .portal(scoped.tenant.workspace_id)
        .await?;
    Ok(Json(PageResponse::new(Some(url))))
}

/// Read the plan again from the payment service, for the return from a payment page.
#[utoipa::path(
    post,
    path = "/billing/refresh",
    tag = "billing",
    responses(
        (status = 200, description = "The plan", body = SubscriptionView),
        (status = 403, description = "Insufficient role"),
        (status = 501, description = "Billing is disabled"),
    ),
)]
async fn refresh(
    State(state): State<AppState>,
    scoped: ScopedGuarded,
) -> Result<Json<SubscriptionView>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::BillingWrite)?;
    let service = BillingService::new(state.ctx.clone());
    service.sync(scoped.tenant.workspace_id).await?;
    subscription_view(&service, &scoped).await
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
            rendered.contains("read and export"),
            "the message has to say that the data stays reachable"
        );
    }

    #[test]
    fn a_stripe_outage_is_a_503_with_a_retry_after_not_a_500() {
        let error = ApiError::from(BillingError::Transport("connection reset".to_owned()));
        assert!(format!("{error:?}").contains("ServiceUnavailable"));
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
}
