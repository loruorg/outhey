//! Queries and row structs for the `billing` aggregate.
//!
//! # What lives here
//!
//! Five things that are related only because Stripe is the reason all five
//! exist, and that are kept apart everywhere else:
//!
//! 1. **Who pays** — `workspace.plan_workspace_id`. One plan covers the workspace
//!    that pays and the workspaces that its owner added, and `plan_usage` counts
//!    the emails of all of them.
//! 2. **Subscription state** — `workspace_subscription` and the resolved
//!    `entitlement` row. The second is a *cache* of the first crossed with the
//!    plan: the request path reads `entitlement` and nothing else, which is what
//!    makes an enforcement check one indexed single-row read.
//! 3. **Webhook ingest** — `stripe_event`, keyed on Stripe's own `evt_…` id.
//!    Stripe retries by design, so [`insert_event`] is an
//!    `insert … on conflict do nothing` that reports whether *this* delivery was
//!    the first. Everything downstream keys off that boolean.
//! 4. **Metering** — `usage_bucket` (hot, sharded, partitioned), `usage_period`
//!    (the read path), `usage_daily_level` (levels sampled daily).
//!    [`record_usage`] writes the first two in **one statement**, which is the
//!    only reason they cannot diverge (research-pricing.md §5.2).
//! 5. **Credits** — `credit_balance`, `credit_ledger`, `credit_reservation`.
//!    Credits are money, so they get reserve → call → commit-or-release and a
//!    `unique (workspace_id, kind, ref)` that makes a retried job safe.
//!
//! # Tenancy
//!
//! Every function that touches tenant data takes the workspace as its first
//! argument after the connection and names `workspace_id = $1` as its first
//! predicate, per `repo/mod.rs`. The handful that legitimately cross tenants are
//! annotated `// outhey:cross-tenant-ok` and return identifiers only: the
//! caller re-enters each workspace under `WorkspaceScope::system_for(..)`.
//!
//! # Nothing here knows what Stripe is
//!
//! No HTTP, no API version, no secret. These are rows. The Stripe REST calls
//! live in `tp_app::services::billing` behind the `billing` cargo feature, so a
//! build without that feature still compiles every query in this file — the
//! tables exist either way, and a self-hosted install writes usage rows it
//! simply never ships.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgConnection;
use sqlx::types::Json;
use tp_domain::ids::WorkspaceId;
use uuid::Uuid;

use crate::error::DbError;

// ═══════════════════════════════════════════════════════════════════════════
// Subscription and entitlement
// ═══════════════════════════════════════════════════════════════════════════

/// One workspace's subscription, as the payment service last reported it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubscriptionRow {
    /// The workspace that pays.
    pub workspace_id: WorkspaceId,
    /// `stripe`, or `prepaid` for time that was bought in advance.
    pub provider: String,
    /// The plan.
    pub plan_key: String,
    /// `trialing` | `active` | `past_due` | `unpaid` | `canceled` | `paused` | `self_hosted`.
    pub status: String,
    /// The Stripe Customer.
    pub stripe_customer_id: Option<String>,
    /// The Stripe Subscription.
    pub stripe_subscription_id: Option<String>,
    /// ISO 4217, lowercase.
    pub currency: Option<String>,
    /// Start of the current billing period, which is also the `plan_usage` key.
    pub current_period_start: Option<DateTime<Utc>>,
    /// End of the current billing period.
    pub current_period_end: Option<DateTime<Utc>>,
    /// Whether it stops at the end of the period.
    pub cancel_at_period_end: bool,
    /// While this is in the future, a failed payment changes no limit.
    pub grace_until: Option<DateTime<Utc>>,
    /// The plan that follows at the end of the period.
    pub next_plan_key: Option<String>,
    /// Set while a card dispute is open.
    pub suspended_at: Option<DateTime<Utc>>,
    /// The moment at which the payment service was asked for this state.
    pub synced_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

macro_rules! subscription_columns {
    () => {
        "workspace_id, provider, plan_key, status, stripe_customer_id, stripe_subscription_id, \
         currency, current_period_start, current_period_end, cancel_at_period_end, grace_until, \
         next_plan_key, suspended_at, synced_at, created_at, updated_at"
    };
}

/// The workspace whose plan covers this one. It is the workspace itself when no other pays.
pub async fn plan_workspace(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<WorkspaceId, DbError> {
    let row: Option<(Uuid,)> =
        sqlx::query_as("select coalesce(plan_workspace_id, id) from workspace where id = $1")
            .bind(workspace.as_uuid())
            .fetch_optional(conn)
            .await?;
    Ok(row.map_or(workspace, |(id,)| WorkspaceId::from_uuid(id)))
}

/// Let another workspace pay for this one.
pub async fn cover_workspace(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    payer: WorkspaceId,
) -> Result<(), DbError> {
    sqlx::query("update workspace set plan_workspace_id = $2 where id = $1 and id <> $2")
        .bind(workspace.as_uuid())
        .bind(payer.as_uuid())
        .execute(conn)
        .await?;
    Ok(())
}

/// How many live workspaces one plan covers, the payer included.
///
// outhey:cross-tenant-ok a count over `workspace`, which the system scope may read.
pub async fn covered_workspaces(
    conn: &mut PgConnection,
    payer: WorkspaceId,
) -> Result<i64, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from workspace \
          where (id = $1 or plan_workspace_id = $1) and deleted_at is null",
    )
    .bind(payer.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(count)
}

/// The subscription of this workspace itself, or `None` when it never had one.
pub async fn get_subscription(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<SubscriptionRow>, DbError> {
    sqlx::query_as::<_, SubscriptionRow>(concat!(
        "select ",
        subscription_columns!(),
        " from workspace_subscription where workspace_id = $1"
    ))
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The subscription that covers this workspace, whichever workspace pays.
pub async fn covering_subscription(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<SubscriptionRow>, DbError> {
    let payer = plan_workspace(&mut *conn, workspace).await?;
    get_subscription(conn, payer).await
}

/// What the payment service reports about a subscription.
#[derive(Debug, Clone)]
pub struct SubscriptionUpsert {
    /// The workspace that pays.
    pub workspace_id: WorkspaceId,
    /// `stripe` or `prepaid`.
    pub provider: &'static str,
    /// The plan.
    pub plan_key: String,
    /// The state, mapped one to one.
    pub status: String,
    /// The Stripe Customer.
    pub stripe_customer_id: Option<String>,
    /// The Stripe Subscription.
    pub stripe_subscription_id: Option<String>,
    /// ISO 4217, lowercase.
    pub currency: Option<String>,
    /// Start of the period.
    pub current_period_start: Option<DateTime<Utc>>,
    /// End of the period.
    pub current_period_end: Option<DateTime<Utc>>,
    /// Stops at the end of the period.
    pub cancel_at_period_end: bool,
    /// End of the grace period, when a payment failed.
    pub grace_until: Option<DateTime<Utc>>,
    /// The plan that follows at the end of the period.
    pub next_plan_key: Option<String>,
}

/// Write the subscription row, unless a later question already got its answer.
///
/// `asked_at` is the moment before the question went out. Two answers can arrive in the wrong
/// order, and the one to the later question is the newer state. Returns `None` when this answer is
/// the older one. `suspended_at` belongs to disputes and does not change here.
pub async fn upsert_subscription(
    conn: &mut PgConnection,
    sub: &SubscriptionUpsert,
    asked_at: DateTime<Utc>,
) -> Result<Option<SubscriptionRow>, DbError> {
    sqlx::query_as::<_, SubscriptionRow>(concat!(
        "insert into workspace_subscription \
             (workspace_id, provider, plan_key, status, stripe_customer_id, \
              stripe_subscription_id, currency, current_period_start, current_period_end, \
              cancel_at_period_end, grace_until, next_plan_key, synced_at, created_at, \
              updated_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13,$13) \
         on conflict (workspace_id) do update set \
             provider = excluded.provider, plan_key = excluded.plan_key, status = excluded.status, \
             stripe_customer_id = coalesce(excluded.stripe_customer_id, \
                                           workspace_subscription.stripe_customer_id), \
             stripe_subscription_id = excluded.stripe_subscription_id, \
             currency = coalesce(excluded.currency, workspace_subscription.currency), \
             current_period_start = excluded.current_period_start, \
             current_period_end = excluded.current_period_end, \
             cancel_at_period_end = excluded.cancel_at_period_end, \
             grace_until = excluded.grace_until, next_plan_key = excluded.next_plan_key, \
             synced_at = excluded.synced_at, updated_at = excluded.updated_at \
           where workspace_subscription.synced_at is null \
              or workspace_subscription.synced_at <= excluded.synced_at \
         returning ",
        subscription_columns!()
    ))
    .bind(sub.workspace_id.as_uuid())
    .bind(sub.provider)
    .bind(&sub.plan_key)
    .bind(&sub.status)
    .bind(sub.stripe_customer_id.as_deref())
    .bind(sub.stripe_subscription_id.as_deref())
    .bind(sub.currency.as_deref())
    .bind(sub.current_period_start)
    .bind(sub.current_period_end)
    .bind(sub.cancel_at_period_end)
    .bind(sub.grace_until)
    .bind(sub.next_plan_key.as_deref())
    .bind(asked_at)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Stop a workspace for a card dispute, or let it continue.
pub async fn set_suspended(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<Option<SubscriptionRow>, DbError> {
    sqlx::query_as::<_, SubscriptionRow>(concat!(
        "update workspace_subscription set suspended_at = $2, updated_at = $3 \
          where workspace_id = $1 returning ",
        subscription_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(at)
    .bind(now)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Claim the reminder that a prepaid plan ends soon. `true` for the one caller that sends it.
pub async fn claim_end_reminder(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    due_since: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let done = sqlx::query(
        "update workspace_subscription set reminded_at = $3 \
          where workspace_id = $1 and (reminded_at is null or reminded_at < $2)",
    )
    .bind(workspace.as_uuid())
    .bind(due_since)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// The name of a workspace and the address of its owner.
pub async fn owner_contact(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<(String, String)>, DbError> {
    sqlx::query_as(
        "select w.name, u.email from workspace w join app_user u on u.id = w.owner_user_id \
          where w.id = $1 and w.deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Months of a plan, bought in advance.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PlanOrderRow {
    /// The order number that the payment server gets.
    pub id: Uuid,
    /// The workspace that pays.
    pub workspace_id: WorkspaceId,
    /// The plan.
    pub plan_key: String,
    /// `time`, or `upgrade` for a move of the running time to a larger plan.
    pub kind: String,
    /// How many months it pays for.
    pub months: i16,
    /// The price, in US cents.
    pub amount_cents: i32,
    /// The payment page.
    pub invoice_url: Option<String>,
    /// The payment that paid it.
    pub payment_id: Option<String>,
    /// Opened.
    pub created_at: DateTime<Utc>,
    /// Paid.
    pub paid_at: Option<DateTime<Utc>>,
    /// Began to count.
    pub starts_at: Option<DateTime<Utc>>,
    /// Sent back.
    pub refunded_at: Option<DateTime<Utc>>,
}

macro_rules! plan_order_columns {
    () => {
        "id, workspace_id, plan_key, kind, months, amount_cents, invoice_url, payment_id, \
         created_at, paid_at, starts_at, refunded_at"
    };
}

/// Open an order.
pub async fn insert_plan_order(
    conn: &mut PgConnection,
    order: &PlanOrderRow,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into plan_order \
             (id, workspace_id, plan_key, kind, months, amount_cents, created_at) \
         values ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(order.id)
    .bind(order.workspace_id.as_uuid())
    .bind(&order.plan_key)
    .bind(&order.kind)
    .bind(order.months)
    .bind(order.amount_cents)
    .bind(order.created_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Keep the address of the payment page.
pub async fn set_plan_order_page(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    order: Uuid,
    page: &str,
) -> Result<(), DbError> {
    sqlx::query("update plan_order set invoice_url = $3 where workspace_id = $1 and id = $2")
        .bind(workspace.as_uuid())
        .bind(order)
        .bind(page)
        .execute(conn)
        .await?;
    Ok(())
}

/// One order by its number.
///
// outhey:cross-tenant-ok a payment names its order and no workspace. Each write that follows runs
// inside `WorkspaceScope::system_for(..)` for the workspace of this row.
pub async fn find_plan_order(
    conn: &mut PgConnection,
    order: Uuid,
) -> Result<Option<PlanOrderRow>, DbError> {
    sqlx::query_as::<_, PlanOrderRow>(concat!(
        "select ",
        plan_order_columns!(),
        " from plan_order where id = $1"
    ))
    .bind(order)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// The orders of a workspace, oldest first.
pub async fn plan_orders(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<PlanOrderRow>, DbError> {
    sqlx::query_as::<_, PlanOrderRow>(concat!(
        "select ",
        plan_order_columns!(),
        " from plan_order where workspace_id = $1 and paid_at is not null \
           order by starts_at nulls last, paid_at, id limit 500"
    ))
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Mark an order as paid. `false` when another payment already paid it.
pub async fn pay_plan_order(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    order: Uuid,
    payment: &str,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let done = sqlx::query(
        "update plan_order set paid_at = coalesce(paid_at, $4), payment_id = $3 \
          where workspace_id = $1 and id = $2 and (payment_id is null or payment_id = $3)",
    )
    .bind(workspace.as_uuid())
    .bind(order)
    .bind(payment)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(done.rows_affected() == 1)
}

/// Take an order back. Only a refund of the payment that paid it counts.
pub async fn refund_plan_order(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    order: Uuid,
    payment: &str,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update plan_order set refunded_at = coalesce(refunded_at, $4) \
          where workspace_id = $1 and id = $2 and payment_id = $3",
    )
    .bind(workspace.as_uuid())
    .bind(order)
    .bind(payment)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Let the paid orders that wait begin.
pub async fn start_plan_orders(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update plan_order set starts_at = $2 \
          where workspace_id = $1 and paid_at is not null and starts_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Count emails against the plan that covers this workspace.
pub async fn add_plan_emails(
    conn: &mut PgConnection,
    payer: WorkspaceId,
    period_start: DateTime<Utc>,
    emails: i64,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into plan_usage (plan_workspace_id, period_start, emails) values ($1,$2,$3) \
         on conflict (plan_workspace_id, period_start) \
             do update set emails = plan_usage.emails + excluded.emails",
    )
    .bind(payer.as_uuid())
    .bind(period_start)
    .bind(emails.max(0))
    .execute(conn)
    .await?;
    Ok(())
}

/// The emails that one plan sent in one period, over all its workspaces.
pub async fn plan_emails(
    conn: &mut PgConnection,
    payer: WorkspaceId,
    period_start: DateTime<Utc>,
) -> Result<i64, DbError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "select emails from plan_usage where plan_workspace_id = $1 and period_start = $2",
    )
    .bind(payer.as_uuid())
    .bind(period_start)
    .fetch_optional(conn)
    .await?;
    Ok(row.map_or(0, |(emails,)| emails))
}

/// The resolved entitlement row — **the only table the request path reads.**
///
/// Every limit is nullable and `None` is unlimited.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct EntitlementRow {
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The plan this was resolved from.
    pub plan_key: String,
    /// The subscription status it was resolved at.
    pub status: String,
    /// Emails per period. `None` is unlimited.
    pub emails_limit: Option<i64>,
    /// Stored contacts. `None` is unlimited.
    pub contacts_limit: Option<i64>,
    /// Sub-workspaces.
    pub workspaces_limit: Option<i32>,
    /// Mailboxes.
    pub mailboxes_limit: Option<i32>,
    /// Seats.
    pub seats_limit: Option<i32>,
    /// Service features, by entitlement `lookup_key`.
    pub features: Vec<String>,
    /// Whether every write that affects sending is refused.
    pub read_only: bool,
    /// The in-app banner to show, if any.
    pub banner: Option<String>,
    /// The end of a plan that was paid in advance.
    pub ends_at: Option<DateTime<Utc>>,
    /// Dunning grace.
    pub grace_until: Option<DateTime<Utc>>,
    /// `file`, `stripe` or `override`.
    pub source: String,
    /// Why an operator overrode it.
    pub override_note: Option<String>,
    /// When this row was written.
    pub resolved_at: DateTime<Utc>,
}

macro_rules! entitlement_columns {
    () => {
        "workspace_id, plan_key, status, emails_limit, contacts_limit, workspaces_limit, \
         mailboxes_limit, seats_limit, features, read_only, banner, ends_at, grace_until, \
         source, override_note, resolved_at"
    };
}

/// The limits that cover this workspace, whichever workspace pays.
pub async fn get_entitlement(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<EntitlementRow>, DbError> {
    sqlx::query_as::<_, EntitlementRow>(concat!(
        "select ",
        entitlement_columns!(),
        " from entitlement where workspace_id = \
          (select coalesce(plan_workspace_id, id) from workspace where id = $1)"
    ))
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Write the limits that a subscription gives.
///
/// A row that an operator wrote (`source = 'override'`) stays as it is.
pub async fn upsert_entitlement(
    conn: &mut PgConnection,
    row: &EntitlementRow,
) -> Result<(), DbError> {
    sqlx::query(concat!(
        "insert into entitlement (",
        entitlement_columns!(),
        ") values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) \
         on conflict (workspace_id) do update set \
             plan_key = excluded.plan_key, status = excluded.status, \
             emails_limit = excluded.emails_limit, contacts_limit = excluded.contacts_limit, \
             workspaces_limit = excluded.workspaces_limit, \
             mailboxes_limit = excluded.mailboxes_limit, seats_limit = excluded.seats_limit, \
             features = excluded.features, read_only = excluded.read_only, \
             banner = excluded.banner, ends_at = excluded.ends_at, \
             grace_until = excluded.grace_until, source = excluded.source, \
             resolved_at = excluded.resolved_at \
           where entitlement.source <> 'override'"
    ))
    .bind(row.workspace_id.as_uuid())
    .bind(&row.plan_key)
    .bind(&row.status)
    .bind(row.emails_limit)
    .bind(row.contacts_limit)
    .bind(row.workspaces_limit)
    .bind(row.mailboxes_limit)
    .bind(row.seats_limit)
    .bind(&row.features)
    .bind(row.read_only)
    .bind(row.banner.as_deref())
    .bind(row.ends_at)
    .bind(row.grace_until)
    .bind(&row.source)
    .bind(row.override_note.as_deref())
    .bind(row.resolved_at)
    .execute(conn)
    .await?;
    Ok(())
}

// ═══════════════════════════════════════════════════════════════════════════
// Stripe object map
// ═══════════════════════════════════════════════════════════════════════════

/// Bind a Stripe object to a workspace, or to a local key.
///
/// Runs under the system scope from the webhook path: the whole point of this
/// table is to answer "which workspace is `cus_…`?" *before* a workspace scope
/// exists, and its policy is `tenant_or_system` for exactly that reason.
#[allow(
    clippy::too_many_arguments,
    reason = "the composite key, the two possible owners and the livemode flag \
              are all part of one row; grouping them would hide that a mapping \
              may legitimately have no workspace yet"
)]
pub async fn map_stripe_object(
    conn: &mut PgConnection,
    object_type: &str,
    stripe_id: &str,
    workspace: Option<WorkspaceId>,
    local_id: Option<&str>,
    livemode: bool,
    metadata: &serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into stripe_object_map \
             (object_type, stripe_id, workspace_id, local_id, livemode, metadata, \
              created_at, updated_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$7) \
         on conflict (object_type, stripe_id) do update set \
             workspace_id = coalesce(excluded.workspace_id, stripe_object_map.workspace_id), \
             local_id = coalesce(excluded.local_id, stripe_object_map.local_id), \
             livemode = excluded.livemode, metadata = excluded.metadata, \
             updated_at = excluded.updated_at",
    )
    .bind(object_type)
    .bind(stripe_id)
    .bind(workspace.map(|id| id.as_uuid()))
    .bind(local_id)
    .bind(livemode)
    .bind(metadata)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Which workspace a Stripe object belongs to.
///
// outhey:cross-tenant-ok webhook resolution: the caller has no workspace yet —
// resolving one is the point — and every subsequent write runs inside
// `WorkspaceScope::system_for(..)` for the workspace this returns.
pub async fn workspace_for_stripe_object(
    conn: &mut PgConnection,
    object_type: &str,
    stripe_id: &str,
) -> Result<Option<WorkspaceId>, DbError> {
    let row: Option<(Option<Uuid>,)> = sqlx::query_as(
        "select workspace_id from stripe_object_map where object_type = $1 and stripe_id = $2",
    )
    .bind(object_type)
    .bind(stripe_id)
    .fetch_optional(conn)
    .await?;
    Ok(row.and_then(|(id,)| id).map(WorkspaceId::from_uuid))
}

/// The Stripe Customer of a workspace, when it has one.
pub async fn customer_of_workspace(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Option<String>, DbError> {
    let row: Option<(String,)> = sqlx::query_as(
        "select stripe_id from stripe_object_map \
          where workspace_id = $1 and object_type = 'customer' \
          order by created_at desc limit 1",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(id,)| id))
}

// ═══════════════════════════════════════════════════════════════════════════
// Webhook ingest — the replay guard
// ═══════════════════════════════════════════════════════════════════════════

/// One received Stripe event.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StripeEventRow {
    /// Stripe's `evt_…` id. **The primary key, and the whole replay guard.**
    pub id: String,
    /// `customer.subscription.updated`, and so on.
    pub r#type: String,
    /// The API version the event was rendered at.
    pub api_version: Option<String>,
    /// Whether it came from live mode.
    pub livemode: bool,
    /// Whether the `Stripe-Signature` header verified. **Always true for a
    /// stored event**: an unverified body is refused at the edge and never
    /// reaches this table.
    pub signature_verified: bool,
    /// The workspace, once resolved.
    pub workspace_id: Option<WorkspaceId>,
    /// When it arrived.
    pub received_at: DateTime<Utc>,
    /// When it finished.
    pub processed_at: Option<DateTime<Utc>>,
    /// `received` | `processing` | `processed` | `ignored` | `failed`.
    pub status: String,
    /// How many times processing has been attempted.
    pub attempts: i16,
    /// The verbatim event.
    pub payload: Json<serde_json::Value>,
    /// Why the last attempt failed.
    pub error: Option<Json<serde_json::Value>>,
}

macro_rules! stripe_event_columns {
    () => {
        "id, type, api_version, livemode, signature_verified, workspace_id, received_at, \
         processed_at, status, attempts, payload, error"
    };
}

/// Record a delivery, and say whether it was the first.
///
/// **This is the exactly-once boundary.** Stripe retries by design and will
/// happily deliver the same `evt_…` several times; the primary key refuses the
/// second insert and `false` comes back, which is the caller's signal to
/// acknowledge with `200` and do nothing else. Everything downstream depends on
/// this being an `on conflict do nothing` and not an upsert.
pub async fn insert_event(
    conn: &mut PgConnection,
    id: &str,
    event_type: &str,
    api_version: Option<&str>,
    livemode: bool,
    payload: &serde_json::Value,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let inserted: Option<(String,)> = sqlx::query_as(
        "insert into stripe_event \
             (id, type, api_version, livemode, signature_verified, received_at, status, payload) \
         values ($1,$2,$3,$4,true,$5,'received',$6) \
         on conflict (id) do nothing \
         returning id",
    )
    .bind(id)
    .bind(event_type)
    .bind(api_version)
    .bind(livemode)
    .bind(now)
    .bind(payload)
    .fetch_optional(conn)
    .await?;
    Ok(inserted.is_some())
}

/// One event by id, whatever its state.
pub async fn get_event(
    conn: &mut PgConnection,
    id: &str,
) -> Result<Option<StripeEventRow>, DbError> {
    sqlx::query_as::<_, StripeEventRow>(concat!(
        "select ",
        stripe_event_columns!(),
        " from stripe_event where id = $1"
    ))
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Move an event to `processing` and hand it to the caller, or refuse.
///
/// The `status in ('received','failed')` predicate is a compare-and-swap: a
/// second worker that claims the same event after the first has already moved it
/// gets `None` and does nothing. That, not the job queue's lease, is what makes
/// handling exactly-once — the queue may hand the same job to two workers and
/// this still holds.
pub async fn claim_event(
    conn: &mut PgConnection,
    id: &str,
) -> Result<Option<StripeEventRow>, DbError> {
    sqlx::query_as::<_, StripeEventRow>(concat!(
        "update stripe_event set status = 'processing', attempts = attempts + 1 \
          where id = $1 and status in ('received','failed') \
         returning ",
        stripe_event_columns!()
    ))
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Record the outcome of processing.
///
/// `processed` and `ignored` set `processed_at`; the schema's
/// `stripe_event_processed_shape` check makes the two agree, so a "processed"
/// row with no timestamp cannot exist.
pub async fn finish_event(
    conn: &mut PgConnection,
    id: &str,
    status: &str,
    workspace: Option<WorkspaceId>,
    error: Option<&serde_json::Value>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update stripe_event \
            set status = $2, \
                workspace_id = coalesce($3, workspace_id), \
                error = $4, \
                processed_at = case when $2 in ('processed','ignored') then $5 else null end \
          where id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(workspace.map(|id| id.as_uuid()))
    .bind(error)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Events stuck in `received` or `failed`, oldest first.
///
/// The sweeper's input: a webhook whose enqueued job was lost still gets
/// processed, because the row is the source of truth and the job is only a
/// prompt.
///
/// Three predicates, and each one is load-bearing:
///
/// * `received_at < $1` — the age gate. It must be wider than the queue's own
///   retry curve for `billing.stripe_event`, or the sweeper races the retries it
///   is meant to be the backstop for.
/// * `attempts < $2` — the **retry ceiling**. `claim_event` increments
///   `attempts` on every claim, so this counts real processing attempts, not
///   sweeps. Without it one poison event is re-enqueued forever and the sweeper
///   becomes a permanent hot loop against Stripe's API.
/// * `not exists (…)` — no live job already carries this event. The enqueue is
///   deduplicated only while a job is `queued`, so without this a `running` job
///   would get a twin on every tick. `claim_event` makes the twin harmless, but
///   harmless work done forever is still a defect.
///
/// `job_kind_status_idx` on `(kind, status, created_at desc)` is what keeps the
/// `not exists` cheap: the live set for one kind is small even when `job` is not.
///
// outhey:cross-tenant-ok webhook sweep: identifiers only, under the system
// scope; each event is then processed inside its own workspace scope.
pub async fn pending_events(
    conn: &mut PgConnection,
    older_than: DateTime<Utc>,
    max_attempts: i16,
    job_kind: &str,
    dedupe_prefix: &str,
    limit: i64,
) -> Result<Vec<String>, DbError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "select e.id from stripe_event e \
          where e.status in ('received','failed') \
            and e.received_at < $1 \
            and e.attempts < $2 \
            and not exists ( \
                select 1 from job j \
                 where j.kind = $3 \
                   and j.status in ('queued','running') \
                   and j.dedupe_key = $4 || e.id) \
          order by e.received_at limit $5",
    )
    .bind(older_than)
    .bind(max_attempts)
    .bind(job_kind)
    .bind(dedupe_prefix)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

/// How many events the sweeper has given up on.
///
/// The retry ceiling is the difference between a backstop and a hot loop, but a
/// ceiling nobody can see is a lost payment nobody is looking for. This is the
/// number the tick reports so an operator can alert on it.
///
// outhey:cross-tenant-ok webhook sweep: a count over the instance's event
// table under the system scope; no tenant data is read.
pub async fn exhausted_event_count(
    conn: &mut PgConnection,
    older_than: DateTime<Utc>,
    max_attempts: i16,
) -> Result<i64, DbError> {
    let (count,): (i64,) = sqlx::query_as(
        "select count(*) from stripe_event \
          where status in ('received','failed') \
            and received_at < $1 \
            and attempts >= $2",
    )
    .bind(older_than)
    .bind(max_attempts)
    .fetch_one(conn)
    .await?;
    Ok(count)
}

/// Return events orphaned in `processing` to `failed`, so the sweeper can see
/// them.
///
/// **The hole this closes is not the one `pending_events` closes.**
/// `claim_event`'s compare-and-swap moves a row to `processing` and only
/// `finish_event` moves it out. A worker killed between the two leaves the row
/// in `processing` forever: `claim_event` will never re-claim it (`processing`
/// is not in its predicate, and widening it there would destroy the
/// exactly-once guarantee the whole design rests on), and `pending_events` will
/// never see it. The queue's reaper revives the *job*, but that job's handler
/// then claims nothing and reports success — so the event is lost with every
/// component reporting health.
///
/// Two independent guards, because a false positive here re-applies a payment
/// event:
///
/// * `received_at < $1` — the same age gate as the sweep.
/// * `not exists (…)` — no `queued` or `running` job for this event, so no
///   worker can still be inside `apply_event`. A live worker holds a `running`
///   row until its lease expires, and the reaper is what ends that lease.
///
/// Even if both were wrong, every `apply_event` branch is an upsert keyed on
/// Stripe's own identifier, so a re-apply converges rather than double-charges.
///
// outhey:cross-tenant-ok webhook sweep: instance housekeeping on the event
// table's own status column, under the system scope; no tenant data is read.
pub async fn release_orphaned_events(
    conn: &mut PgConnection,
    older_than: DateTime<Utc>,
    job_kind: &str,
    dedupe_prefix: &str,
    limit: i64,
) -> Result<Vec<String>, DbError> {
    let rows: Vec<(String,)> = sqlx::query_as(
        "update stripe_event \
            set status = 'failed', \
                error = jsonb_build_object( \
                    'code', 'orphaned_in_processing', \
                    'message', 'a worker claimed this event and never finished it') \
          where id in ( \
              select e.id from stripe_event e \
               where e.status = 'processing' \
                 and e.received_at < $1 \
                 and not exists ( \
                     select 1 from job j \
                      where j.kind = $2 \
                        and j.status in ('queued','running') \
                        and j.dedupe_key = $3 || e.id) \
               order by e.received_at limit $4 \
               for update skip locked) \
         returning id",
    )
    .bind(older_than)
    .bind(job_kind)
    .bind(dedupe_prefix)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows.into_iter().map(|(id,)| id).collect())
}

// ═══════════════════════════════════════════════════════════════════════════
// Invoices
// ═══════════════════════════════════════════════════════════════════════════

/// A finalised invoice, snapshotted locally so billing history renders without
/// calling Stripe.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct InvoiceSnapshotRow {
    /// Stripe's `in_…` id.
    pub stripe_invoice_id: String,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The human-facing invoice number.
    pub number: Option<String>,
    /// Stripe's invoice status.
    pub status: String,
    /// ISO 4217, lowercase.
    pub currency: String,
    /// Before tax.
    pub subtotal_cents: i64,
    /// Tax.
    pub tax_cents: i64,
    /// Total.
    pub total_cents: i64,
    /// Paid so far.
    pub amount_paid_cents: i64,
    /// Period start.
    pub period_start: Option<DateTime<Utc>>,
    /// Period end.
    pub period_end: Option<DateTime<Utc>>,
    /// The Stripe-hosted page.
    pub hosted_invoice_url: Option<String>,
    /// The PDF.
    pub invoice_pdf_url: Option<String>,
    /// When Stripe finalised it.
    pub finalized_at: Option<DateTime<Utc>>,
    /// The verbatim invoice.
    pub payload: Json<serde_json::Value>,
    /// When we stored it.
    pub created_at: DateTime<Utc>,
}

macro_rules! invoice_columns {
    () => {
        "stripe_invoice_id, workspace_id, number, status, currency, subtotal_cents, tax_cents, \
         total_cents, amount_paid_cents, period_start, period_end, hosted_invoice_url, \
         invoice_pdf_url, finalized_at, payload, created_at"
    };
}

/// The money on an invoice, in the invoice's own currency.
///
/// Every field is a minor-unit amount and every field says so. The repetition is
/// the point: an `i64` named `total` beside an `i64` named `total_cents` is how
/// a hundredfold error reaches an invoice.
#[allow(
    clippy::struct_field_names,
    reason = "the `_cents` suffix names the unit, and a money field without its \
              unit in the name is how a hundredfold error reaches an invoice"
)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InvoiceAmounts {
    /// Before tax.
    pub subtotal_cents: i64,
    /// Tax.
    pub tax_cents: i64,
    /// Total.
    pub total_cents: i64,
    /// Paid so far.
    pub amount_paid_cents: i64,
}

/// Store or refresh one invoice snapshot.
#[allow(
    clippy::too_many_arguments,
    reason = "an invoice carries its identity, its money, its period, its links \
              and its verbatim payload; the money is already grouped and \
              flattening the rest would not make the call site clearer"
)]
pub async fn upsert_invoice(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    invoice_id: &str,
    number: Option<&str>,
    status: &str,
    currency: &str,
    amounts: InvoiceAmounts,
    period: (Option<DateTime<Utc>>, Option<DateTime<Utc>>),
    urls: (Option<&str>, Option<&str>),
    finalized_at: Option<DateTime<Utc>>,
    payload: &serde_json::Value,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    let (period_start, period_end) = period;
    let (hosted, pdf) = urls;
    sqlx::query(
        "insert into invoice_snapshot \
             (stripe_invoice_id, workspace_id, number, status, currency, subtotal_cents, \
              tax_cents, total_cents, amount_paid_cents, period_start, period_end, \
              hosted_invoice_url, invoice_pdf_url, finalized_at, payload, created_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) \
         on conflict (stripe_invoice_id) do update set \
             number = excluded.number, status = excluded.status, \
             subtotal_cents = excluded.subtotal_cents, tax_cents = excluded.tax_cents, \
             total_cents = excluded.total_cents, \
             amount_paid_cents = excluded.amount_paid_cents, \
             hosted_invoice_url = excluded.hosted_invoice_url, \
             invoice_pdf_url = excluded.invoice_pdf_url, \
             finalized_at = coalesce(excluded.finalized_at, invoice_snapshot.finalized_at), \
             payload = excluded.payload",
    )
    .bind(invoice_id)
    .bind(workspace.as_uuid())
    .bind(number)
    .bind(status)
    .bind(currency)
    .bind(amounts.subtotal_cents)
    .bind(amounts.tax_cents)
    .bind(amounts.total_cents)
    .bind(amounts.amount_paid_cents)
    .bind(period_start)
    .bind(period_end)
    .bind(hosted)
    .bind(pdf)
    .bind(finalized_at)
    .bind(payload)
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// The workspace's invoices, newest first.
pub async fn list_invoices(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    limit: i64,
) -> Result<Vec<InvoiceSnapshotRow>, DbError> {
    sqlx::query_as::<_, InvoiceSnapshotRow>(concat!(
        "select ",
        invoice_columns!(),
        " from invoice_snapshot where workspace_id = $1 \
          order by finalized_at desc nulls last, created_at desc limit $2"
    ))
    .bind(workspace.as_uuid())
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// One invoice, scoped to the workspace that owns it.
pub async fn get_invoice(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    invoice_id: &str,
) -> Result<Option<InvoiceSnapshotRow>, DbError> {
    sqlx::query_as::<_, InvoiceSnapshotRow>(concat!(
        "select ",
        invoice_columns!(),
        " from invoice_snapshot where workspace_id = $1 and stripe_invoice_id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(invoice_id)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

// ═══════════════════════════════════════════════════════════════════════════
// Metering
// ═══════════════════════════════════════════════════════════════════════════

/// One `(metric, period)` total, as the request path reads it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct UsagePeriodRow {
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The metric key.
    pub metric: String,
    /// Start of the billing period.
    pub period_start: DateTime<Utc>,
    /// End of the billing period.
    pub period_end: DateTime<Utc>,
    /// Sum of every event in the period.
    pub total: i64,
    /// The period's peak, for level metrics. Zero for event metrics.
    pub peak: i64,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

/// The shard count `usage_bucket.shard` is checked against.
///
/// Sixteen, from research-pricing.md §5.3: without sharding every worker
/// contends on a single `(workspace, metric, hour)` row; with it, contention
/// drops sixteenfold and a read still touches only sixteen rows.
pub const USAGE_SHARDS: i16 = 16;

/// Add `count` to a metric, in one statement that writes both tables.
///
/// **One statement on purpose.** `usage_bucket` is the hourly detail the charts
/// read and `usage_period` is the single row enforcement reads; as two
/// statements they could diverge under a partial failure, and the invoice would
/// then disagree with the in-app usage display — the single most expensive
/// support category in a usage-billed product (research-pricing.md §5.6).
///
/// Callers must aggregate a batch in memory and call this **once per batch**,
/// not once per email.
#[allow(
    clippy::too_many_arguments,
    reason = "the statement writes two tables and needs the key of each; the \
              billing period is deliberately not derived from the hour, and a \
              struct would hide that"
)]
pub async fn record_usage(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    metric: &str,
    at: DateTime<Utc>,
    shard: i16,
    count: i64,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
) -> Result<(), DbError> {
    if count <= 0 {
        return Ok(());
    }
    sqlx::query(
        "with b as ( \
             insert into usage_bucket (workspace_id, metric, bucket_hour, shard, count) \
             values ($1,$2,date_trunc('hour', $3::timestamptz),$4,$5) \
             on conflict (workspace_id, metric, bucket_hour, shard) \
                 do update set count = usage_bucket.count + excluded.count \
             returning 1 \
         ) \
         insert into usage_period \
             (workspace_id, metric, period_start, period_end, total, updated_at) \
         select $1,$2,$6,$7,$5,$3 from b \
         on conflict (workspace_id, metric, period_start) \
             do update set total = usage_period.total + excluded.total, \
                           updated_at = excluded.updated_at",
    )
    .bind(workspace.as_uuid())
    .bind(metric)
    .bind(at)
    .bind(shard.rem_euclid(USAGE_SHARDS))
    .bind(count)
    .bind(period_start)
    .bind(period_end)
    .execute(conn)
    .await?;
    Ok(())
}

/// The period total for one metric. **The enforcement read.**
///
/// One primary-key lookup on `usage_period`. Never a `sum()` over buckets: a
/// Scale-tier workspace has thousands of bucket rows per metric per month and
/// the send scheduler consults this every batch.
pub async fn usage_total(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    metric: &str,
    period_start: DateTime<Utc>,
) -> Result<i64, DbError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "select total from usage_period \
          where workspace_id = $1 and metric = $2 and period_start = $3",
    )
    .bind(workspace.as_uuid())
    .bind(metric)
    .bind(period_start)
    .fetch_optional(conn)
    .await?;
    Ok(row.map_or(0, |(total,)| total))
}

/// Every metric's row for one period, for `GET /billing/usage`.
pub async fn usage_for_period(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    period_start: DateTime<Utc>,
) -> Result<Vec<UsagePeriodRow>, DbError> {
    sqlx::query_as::<_, UsagePeriodRow>(
        "select workspace_id, metric, period_start, period_end, total, peak, updated_at \
           from usage_period where workspace_id = $1 and period_start = $2 \
          order by metric",
    )
    .bind(workspace.as_uuid())
    .bind(period_start)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Sample a level metric for one day, keeping the day's maximum.
///
/// Levels are billed on **period peak from a daily max**, not on the value at
/// period end — otherwise deleting contacts on the 30th dodges the bill — and
/// not on every transient either, or an import that is undone an hour later
/// bills as if it had stood (research-pricing.md §5.1).
pub async fn sample_level(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    metric: &str,
    day: NaiveDate,
    value: i64,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into usage_daily_level \
             (workspace_id, metric, day, max_value, last_value, sampled_at) \
         values ($1,$2,$3,$4,$4,$5) \
         on conflict (workspace_id, metric, day) do update set \
             max_value = greatest(usage_daily_level.max_value, excluded.max_value), \
             last_value = excluded.last_value, sampled_at = excluded.sampled_at",
    )
    .bind(workspace.as_uuid())
    .bind(metric)
    .bind(day)
    .bind(value.max(0))
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// Recompute `usage_period.peak` for a level metric from the daily samples.
///
/// Nightly, not on read. Returns the peak it wrote.
pub async fn refresh_period_peak(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    metric: &str,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    let row: Option<(i64,)> = sqlx::query_as(
        "with peak as ( \
             select coalesce(max(max_value), 0) as value \
               from usage_daily_level \
              where workspace_id = $1 and metric = $2 \
                and day >= $3::date and day <= $4::date \
         ) \
         insert into usage_period \
             (workspace_id, metric, period_start, period_end, total, peak, updated_at) \
         select $1,$2,$3,$4,0,peak.value,$5 from peak \
         on conflict (workspace_id, metric, period_start) \
             do update set peak = excluded.peak, updated_at = excluded.updated_at \
         returning peak",
    )
    .bind(workspace.as_uuid())
    .bind(metric)
    .bind(period_start)
    .bind(period_end)
    .bind(now)
    .fetch_optional(conn)
    .await?;
    Ok(row.map_or(0, |(peak,)| peak))
}

/// What one metric's buckets say the period total should be, and what
/// `usage_period` currently claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeriodDrift {
    /// Summed from `usage_bucket`.
    pub recomputed: i64,
    /// Read from `usage_period`.
    pub stored: i64,
}

impl PeriodDrift {
    /// `recomputed - stored`. Non-zero is a defect worth logging.
    #[must_use]
    pub const fn delta(&self) -> i64 {
        self.recomputed.saturating_sub(self.stored)
    }
}

/// Recompute a period total from raw buckets, for the nightly reconcile.
///
/// **Reports drift; never silently fixes it.** A stored total that disagrees
/// with the buckets means something is wrong upstream, and overwriting the
/// number destroys the only evidence of what.
pub async fn recompute_period_total(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    metric: &str,
    period_start: DateTime<Utc>,
    period_end: DateTime<Utc>,
) -> Result<PeriodDrift, DbError> {
    let row: Option<(i64, Option<i64>)> = sqlx::query_as(
        "select coalesce(( \
                    select sum(count) from usage_bucket \
                     where workspace_id = $1 and metric = $2 \
                       and bucket_hour >= $3 and bucket_hour < $4), 0)::bigint, \
                (select total from usage_period \
                  where workspace_id = $1 and metric = $2 and period_start = $3)",
    )
    .bind(workspace.as_uuid())
    .bind(metric)
    .bind(period_start)
    .bind(period_end)
    .fetch_optional(conn)
    .await?;
    let (recomputed, stored) = row.unwrap_or((0, None));
    Ok(PeriodDrift {
        recomputed,
        stored: stored.unwrap_or(0),
    })
}

// ═══════════════════════════════════════════════════════════════════════════
// The Stripe meter outbox
// ═══════════════════════════════════════════════════════════════════════════

// ═══════════════════════════════════════════════════════════════════════════
// Credits
// ═══════════════════════════════════════════════════════════════════════════

/// The four credit kinds. Each is real vendor spend, which is why every one of
/// them hard-stops at zero rather than accruing overage.
pub const CREDIT_KINDS: &[&str] = &["verification", "enrichment", "ai", "placement"];

/// One kind's balance.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CreditBalanceRow {
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// `verification` | `enrichment` | `ai` | `placement`.
    pub kind: String,
    /// Credits held.
    pub balance: i64,
    /// Credits committed to in-flight vendor calls.
    pub reserved: i64,
    /// Last change.
    pub updated_at: DateTime<Utc>,
}

impl CreditBalanceRow {
    /// What may still be spent: `balance - reserved`, floored at zero.
    #[must_use]
    pub const fn available(&self) -> i64 {
        let remaining = self.balance.saturating_sub(self.reserved);
        if remaining < 0 { 0 } else { remaining }
    }
}

/// One movement of credit, positive or negative.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct CreditLedgerRow {
    /// Primary key (UUIDv7).
    pub id: Uuid,
    /// Tenant.
    pub workspace_id: WorkspaceId,
    /// The kind.
    pub kind: String,
    /// Positive is a grant, negative a spend.
    pub delta: i64,
    /// The balance after this row.
    pub balance_after: i64,
    /// Why.
    pub reason: String,
    /// The idempotency key. `unique (workspace_id, kind, ref)` is what makes a
    /// retried job safe.
    pub r#ref: String,
    /// Model, token counts — whatever lets the conversion be re-derived.
    pub metadata: Json<serde_json::Value>,
    /// When.
    pub created_at: DateTime<Utc>,
}

/// Every balance the workspace holds.
pub async fn credit_balances(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<CreditBalanceRow>, DbError> {
    sqlx::query_as::<_, CreditBalanceRow>(
        "select workspace_id, kind, balance, reserved, updated_at \
           from credit_balance where workspace_id = $1 order by kind",
    )
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What a reservation attempt did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reservation {
    /// The credits are held. Make the vendor call.
    Held,
    /// This `ref` was already reserved. The caller is a retry; carry on.
    AlreadyHeld,
    /// Not enough. **Hard stop** — real money leaves on each call and there is
    /// no honest way to let this run negative.
    Insufficient {
        /// What could be spent.
        available: i64,
        /// What was asked for.
        requested: i64,
    },
}

/// Step 1 of reserve → call → commit-or-release.
///
/// Takes the balance row `for update`, refuses if `balance - reserved` is short,
/// and otherwise increments `reserved`. Must be committed **before** the vendor
/// call: the whole point is that the credits are spoken for while a third party
/// is thinking.
#[allow(
    clippy::too_many_arguments,
    reason = "a reservation is (workspace, kind, amount, idempotency ref, \
              expiry) and every one is load-bearing; dropping the ref is the \
              bug this signature exists to prevent"
)]
pub async fn reserve_credits(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    amount: i64,
    reference: &str,
    expires_at: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Result<Reservation, DbError> {
    if amount <= 0 {
        return Ok(Reservation::Held);
    }

    let existing: Option<(String,)> = sqlx::query_as(
        "select state from credit_reservation \
          where workspace_id = $1 and kind = $2 and ref = $3",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(reference)
    .fetch_optional(&mut *conn)
    .await?;
    if existing.is_some() {
        return Ok(Reservation::AlreadyHeld);
    }

    let row: Option<(i64, i64)> = sqlx::query_as(
        "select balance, reserved from credit_balance \
          where workspace_id = $1 and kind = $2 for update",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .fetch_optional(&mut *conn)
    .await?;
    let (balance, reserved) = row.unwrap_or((0, 0));
    let available = balance.saturating_sub(reserved).max(0);
    if available < amount {
        return Ok(Reservation::Insufficient {
            available,
            requested: amount,
        });
    }

    sqlx::query(
        "update credit_balance set reserved = reserved + $3, updated_at = $4 \
          where workspace_id = $1 and kind = $2",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(amount)
    .bind(now)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "insert into credit_reservation \
             (id, workspace_id, kind, amount, ref, state, created_at, expires_at) \
         values ($1,$2,$3,$4,$5,'held',$6,$7)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(amount)
    .bind(reference)
    .bind(now)
    .bind(expires_at)
    .execute(conn)
    .await?;

    Ok(Reservation::Held)
}

/// Step 3a: the vendor call succeeded.
///
/// One transaction: the negative ledger row (idempotent on `ref`), the balance
/// decrement, and the reservation settled. Returns the balance afterwards.
///
/// A second call with the same `ref` leaves the ledger untouched — the unique
/// constraint refuses the row — which is exactly what a retried job needs.
#[allow(
    clippy::too_many_arguments,
    reason = "the commit carries the idempotency ref and the provenance \
              metadata that lets a credits-to-tokens conversion be re-derived; \
              both must be at the call site"
)]
pub async fn commit_credits(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    amount: i64,
    reference: &str,
    reason: &str,
    metadata: &serde_json::Value,
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    let settled: Option<(i64,)> = sqlx::query_as(
        "update credit_reservation set state = 'committed', settled_at = $4 \
          where workspace_id = $1 and kind = $2 and ref = $3 and state = 'held' \
         returning amount",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(reference)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;

    let held = settled.map_or(0, |(amount,)| amount);
    let spend = amount.max(1);
    let balance: Option<(i64,)> = sqlx::query_as(
        "update credit_balance \
            set balance = greatest(balance - $3, 0), \
                reserved = greatest(reserved - $4, 0), \
                updated_at = $5 \
          where workspace_id = $1 and kind = $2 \
         returning balance",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(spend)
    .bind(held)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;
    let balance_after = balance.map_or(0, |(balance,)| balance);

    sqlx::query(
        "insert into credit_ledger \
             (id, workspace_id, kind, delta, balance_after, reason, ref, metadata, created_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9) \
         on conflict (workspace_id, kind, ref) do nothing",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(-spend)
    .bind(balance_after)
    .bind(reason)
    .bind(reference)
    .bind(metadata)
    .bind(now)
    .execute(conn)
    .await?;

    Ok(balance_after)
}

/// Step 3b: the vendor call failed. Give the credits back.
pub async fn release_credits(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    reference: &str,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    let settled: Option<(i64,)> = sqlx::query_as(
        "update credit_reservation set state = 'released', settled_at = $4 \
          where workspace_id = $1 and kind = $2 and ref = $3 and state = 'held' \
         returning amount",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(reference)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?;

    if let Some((amount,)) = settled {
        sqlx::query(
            "update credit_balance set reserved = greatest(reserved - $3, 0), updated_at = $4 \
              where workspace_id = $1 and kind = $2",
        )
        .bind(workspace.as_uuid())
        .bind(kind)
        .bind(amount)
        .bind(now)
        .execute(conn)
        .await?;
    }
    Ok(())
}

/// Add credits — a plan's monthly allowance, a purchased pack, a support grant.
///
/// Idempotent on `ref`, so a webhook Stripe delivers three times grants once.
/// Returns the balance afterwards.
pub async fn grant_credits(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    amount: i64,
    reference: &str,
    reason: &str,
    now: DateTime<Utc>,
) -> Result<i64, DbError> {
    if amount <= 0 {
        return Ok(0);
    }
    let already: Option<(i64,)> = sqlx::query_as(
        "select balance_after from credit_ledger \
          where workspace_id = $1 and kind = $2 and ref = $3",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(reference)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((balance,)) = already {
        return Ok(balance);
    }

    let balance: (i64,) = sqlx::query_as(
        "insert into credit_balance (workspace_id, kind, balance, reserved, updated_at) \
         values ($1,$2,$3,0,$4) \
         on conflict (workspace_id, kind) do update set \
             balance = credit_balance.balance + excluded.balance, \
             updated_at = excluded.updated_at \
         returning balance",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(amount)
    .bind(now)
    .fetch_one(&mut *conn)
    .await?;

    sqlx::query(
        "insert into credit_ledger \
             (id, workspace_id, kind, delta, balance_after, reason, ref, metadata, created_at) \
         values ($1,$2,$3,$4,$5,$6,$7,'{}'::jsonb,$8) \
         on conflict (workspace_id, kind, ref) do nothing",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(amount)
    .bind(balance.0)
    .bind(reason)
    .bind(reference)
    .bind(now)
    .execute(conn)
    .await?;

    Ok(balance.0)
}

/// The workspace's credit movements, newest first.
pub async fn credit_ledger(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    kind: Option<&str>,
    limit: i64,
) -> Result<Vec<CreditLedgerRow>, DbError> {
    sqlx::query_as::<_, CreditLedgerRow>(
        "select id, workspace_id, kind, delta, balance_after, reason, ref, metadata, created_at \
           from credit_ledger \
          where workspace_id = $1 and ($2::text is null or kind = $2) \
          order by created_at desc limit $3",
    )
    .bind(workspace.as_uuid())
    .bind(kind)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Release one workspace's reservations that were never settled. **The
/// crash-recovery path.**
///
/// A worker that dies between reserving and committing leaves credits held
/// forever; without this the workspace slowly loses its balance to ghosts.
/// Returns how many balance rows were adjusted.
///
/// # Why this takes a workspace
///
/// It used to sweep the whole instance in one statement under a bare
/// `WorkspaceScope::system()`. Both tables it touches — `credit_reservation`
/// and `credit_balance` — carry only `workspace_id = tp_current_workspace()`,
/// and that scope leaves `app.workspace_id` empty, so as `outhey_app` the
/// `update` matched nothing, `expired` was empty, the balance update affected
/// no rows and the tick logged a clean zero. Every expired hold leaked, for
/// ever. Only the shipped deployment's `rolbypassrls` superuser made the old
/// shape work.
///
/// The caller now enumerates `workspace` — the one table a bare system scope
/// can read — and calls this once per workspace under
/// `WorkspaceScope::system_for`. `$3` appears in **both** legs: the `expired`
/// CTE and the `credit_balance` update. Scoping only the first would leave the
/// second relying on the policy alone, and a statement whose two halves
/// disagree about their boundary is the kind of thing that survives a
/// refactor.
pub async fn sweep_expired_reservations(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<u64, DbError> {
    let released = sqlx::query(
        "with expired as ( \
             update credit_reservation set state = 'released', settled_at = $1 \
              where id in ( \
                  select id from credit_reservation \
                   where workspace_id = $3 and state = 'held' and expires_at < $1 \
                   order by expires_at limit $2 for update skip locked) \
             returning workspace_id, kind, amount \
         ), totals as ( \
             select workspace_id, kind, sum(amount) as amount from expired \
              group by workspace_id, kind \
         ) \
         update credit_balance b \
            set reserved = greatest(b.reserved - t.amount, 0), updated_at = $1 \
           from totals t \
          where b.workspace_id = $3 and b.workspace_id = t.workspace_id and b.kind = t.kind",
    )
    .bind(now)
    .bind(limit)
    .bind(workspace.as_uuid())
    .execute(conn)
    .await?;
    Ok(released.rows_affected())
}

// ═══════════════════════════════════════════════════════════════════════════
// Reconciliation
// ═══════════════════════════════════════════════════════════════════════════

/// Record one nightly reconciliation run.
///
/// `drift` is recomputed-versus-stored per metric. It is written even when
/// clean, because "the reconciler ran and found nothing" and "the reconciler did
/// not run" are different facts and only one of them is fine.
#[allow(
    clippy::too_many_arguments,
    reason = "a reconciliation record is its scope, its instant, its period, its \
              verdict and its evidence; the evidence is two distinct documents"
)]
pub async fn record_reconciliation(
    conn: &mut PgConnection,
    workspace: Option<WorkspaceId>,
    ran_at: DateTime<Utc>,
    period_start: DateTime<Utc>,
    status: &str,
    drift: &serde_json::Value,
    actions: &serde_json::Value,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into billing_reconciliation_run \
             (id, workspace_id, ran_at, period_start, status, drift, actions) \
         values ($1,$2,$3,$4,$5,$6,$7)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.map(|id| id.as_uuid()))
    .bind(ran_at)
    .bind(period_start)
    .bind(status)
    .bind(drift)
    .bind(actions)
    .execute(conn)
    .await?;
    Ok(())
}

/// Workspaces whose subscription has not been reconciled recently.
///
// outhey:cross-tenant-ok scheduler sweep: identifiers only. Each workspace is
// re-entered under `WorkspaceScope::system_for(..)` before anything is read.
pub async fn workspaces_needing_sync(
    conn: &mut PgConnection,
    older_than: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<WorkspaceId>, DbError> {
    let rows: Vec<(Uuid,)> = sqlx::query_as(
        "select workspace_id from workspace_subscription \
          where status <> 'self_hosted' \
            and (synced_at is null or synced_at < $1) \
          order by synced_at nulls first limit $2",
    )
    .bind(older_than)
    .bind(limit)
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id,)| WorkspaceId::from_uuid(id))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(unix: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(unix, 0).unwrap_or_default()
    }

    #[test]
    fn drift_reports_the_signed_difference() {
        assert_eq!(
            PeriodDrift {
                recomputed: 1_000,
                stored: 990,
            }
            .delta(),
            10
        );
        assert_eq!(
            PeriodDrift {
                recomputed: 990,
                stored: 1_000,
            }
            .delta(),
            -10
        );
    }

    #[test]
    fn available_credit_never_goes_negative() {
        let row = CreditBalanceRow {
            workspace_id: WorkspaceId::from_uuid(Uuid::nil()),
            kind: "ai".to_owned(),
            balance: 10,
            reserved: 40,
            updated_at: at(1_770_000_000),
        };
        assert_eq!(
            row.available(),
            0,
            "a floor at zero, because a negative available balance reads as \
             credit the workspace does not have"
        );
    }

    #[test]
    fn every_credit_kind_matches_the_schema_check() {
        // `credit_balance.kind` and `credit_ledger.kind` both carry
        // `check (kind in ('verification','enrichment','ai','placement'))`.
        // A kind added here but not there is an insert that fails in
        // production and nowhere else.
        assert_eq!(
            CREDIT_KINDS,
            &["verification", "enrichment", "ai", "placement"]
        );
    }
}
