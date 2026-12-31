//! Warmup **evidence**: the message log, the pairing decisions, and the daily
//! rollups.
//!
//! `v1/warmup.rs` exposes the warmup *engine* — settings, pools, enable and
//! disable, readiness, the filter tag and the filter recipes that quote it.
//! This module exposes the numbers that engine produced and the rows those
//! numbers were counted from. They are separate surfaces because they answer
//! separate questions, and because the second one carries an obligation the
//! first does not.
//!
//! # The obligation: a warmup inbox rate is not deliverability
//!
//! Warmup placement is measured **in mailboxes the operator controls, inside
//! their own pool**. It says that a message sent from mailbox A arrived in the
//! inbox of mailbox B, where B is a mailbox this same operator connected. It
//! says nothing whatsoever about whether a stranger at a company the operator
//! is prospecting will see their mail. Presenting it as deliverability is the
//! single most misleading number this product could publish, and the industry
//! publishes it routinely.
//!
//! So [`WarmupAnalyticsResponse`] carries `caveat` as a **required string
//! member of the response body**, not as documentation, alongside
//! `measured_against` naming the pool's participant, provider and domain counts
//! — because a ratio measured across one provider and two domains generalises
//! to nothing at all, and the client cannot know that from the ratio.
//!
//! # No ratio without a denominator
//!
//! `placement_ratio_in_pool` is `null` whenever nothing has resolved. It is
//! never `0.0`, never `?? 0`, and never omitted-so-the-client-defaults-it.
//! `0.0` means "everything we measured landed in spam", which is a five-alarm
//! fact; "we have not measured anything yet" is not that fact, and a mailbox
//! has been pulled from rotation over the difference. Per-day
//! `placement_ratio` follows the same rule, and `pending` is reported as its
//! own count rather than being folded into a failure.
//!
//! # `warmup_message` is partitioned, and the cursor knows it
//!
//! The table is `RANGE`-partitioned monthly on `sent_at`, whose primary key is
//! `(id, sent_at)` — an id alone does not identify a row. **The keyset cursor
//! for `GET /mailboxes/{id}/warmup/messages` is therefore `(sent_at, id)`, and
//! `sent_at` is the partition key**, so the anchor prunes partitions as well as
//! ordering rows. The `days` window is bounded for the same reason: an
//! unbounded log read touches all thirteen retained months.

use axum::Json;
use axum::extract::{Path, Query, State};
use chrono::{DateTime, NaiveDate, Utc};
use tp_app::services::warmup::WarmupService;
use tp_app::services::warmup_log::WarmupLogService;
use tp_db::repo::warmup as warmup_repo;
use tp_db::repo::warmup_log as repo;
use tp_domain::auth::Permission;
use tp_domain::ids::MailboxId;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use uuid::Uuid;

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::extract::{ListResponse, Pagination, filter_fingerprint};
use crate::middleware::auth::map_auth_error;
use crate::middleware::tenancy::Scoped;

/// The only sort the message log offers, and the partition key.
const SORT_SENT_AT: &str = "sent_at";

/// The only sort the pairing log offers.
const SORT_PAIRED_ON: &str = "paired_on";

/// The placements `warmup_message.placement` may hold.
///
/// Listed here so an unknown value is a `422` naming the accepted set rather
/// than an empty page — an empty page reads as "nothing landed there", which
/// for a typo is a lie.
const PLACEMENTS: &[&str] = &[
    "pending",
    "inbox",
    "spam",
    "promotions",
    "updates",
    "social",
    "other_folder",
    "undelivered",
];

/// The only granularity this product stores.
///
/// `warmup_daily_stat` is a per-day rollup. There is no hourly warmup series
/// and no weekly one, so asking for either is refused instead of being served a
/// resampled number that would imply a measurement that was never taken.
const GRANULARITY_DAY: &str = "day";

/// Routes for this resource group.
pub fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list_warmup_messages))
        .routes(routes!(list_warmup_pairings))
        .routes(routes!(get_warmup_analytics))
}

// ── The message log ─────────────────────────────────────────────────────────

/// One warmup message, as the log renders it.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupMessageView {
    /// Always `"warmup_message"`.
    pub object: &'static str,
    /// Primary key, jointly with [`Self::sent_at`].
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// **The partition key**, and the first half of this row's cursor.
    pub sent_at: DateTime<Utc>,
    /// `sent` or `received`, from the point of view of the mailbox in the path.
    pub direction: &'static str,
    /// The pool this went through.
    #[schema(value_type = String, format = Uuid)]
    pub pool_id: Uuid,
    /// The pairing decision that scheduled it, when one is still on file.
    #[schema(value_type = Option<String>, format = Uuid)]
    pub pairing_id: Option<Uuid>,
    /// Who sent.
    #[schema(value_type = String, format = Uuid)]
    pub sender_mailbox_id: Uuid,
    /// Who received.
    #[schema(value_type = String, format = Uuid)]
    pub recipient_mailbox_id: Uuid,
    /// Whether the partner mailbox belongs to this same workspace. `false`
    /// only inside an instance-scoped pool.
    pub partner_in_this_workspace: bool,
    /// The simulated thread's root.
    #[schema(value_type = String, format = Uuid)]
    pub thread_root_id: Uuid,
    /// 1 for a first message, up to 8 for a deep reply chain.
    pub depth: i16,
    /// Our own `Message-ID`.
    pub message_id: String,
    /// The filter tag in force when it was sent, so a rotated tag still
    /// explains an older row.
    pub filter_tag: String,
    /// Which subject template was used. **A key, never the rendered subject** —
    /// this is a placement log, not a mail reader.
    pub subject_template_key: Option<String>,
    /// Whether the mailbox's tracking host rode along.
    pub carries_tracking_domain: bool,
    /// `sent`, `failed` or `skipped`.
    pub send_status: String,
    /// Where it landed, **as the receiving side observed it** over that
    /// mailbox's own IMAP or API connection. `pending` means not yet measured;
    /// it is neither a placement nor a failure.
    pub placement: String,
    /// When placement was established. `null` exactly while `placement` is
    /// `pending`.
    pub placement_at: Option<DateTime<Utc>>,
    /// The folder name as the receiving provider spelled it.
    pub placement_folder: Option<String>,
    /// How many times the receiving side has looked for it.
    pub probe_attempts: i16,
    /// Whether it was moved out of spam and marked not-spam.
    pub rescued: bool,
    /// When.
    pub rescued_at: Option<DateTime<Utc>>,
    /// When read emulation marked it read.
    pub marked_read_at: Option<DateTime<Utc>>,
    /// When it was starred or flagged.
    pub marked_important_at: Option<DateTime<Utc>>,
    /// When the pool replied to it.
    pub replied_at: Option<DateTime<Utc>>,
    /// The receiver's own `Authentication-Results`. **A real external verdict**
    /// whenever sender and recipient sit on different providers — unlike
    /// placement, this one does generalise.
    pub authentication_results: Option<String>,
}

impl WarmupMessageView {
    /// Render one row from the point of view of `mailbox`.
    fn from_row(row: &repo::MessageRow, mailbox: MailboxId, workspace: Uuid) -> Self {
        let sent_by_us = row.sender_mailbox_id == mailbox;
        let partner_workspace = if sent_by_us {
            row.recipient_workspace_id.as_uuid()
        } else {
            row.workspace_id.as_uuid()
        };
        Self {
            object: "warmup_message",
            id: row.id.as_uuid(),
            sent_at: row.sent_at,
            direction: if sent_by_us { "sent" } else { "received" },
            pool_id: row.pool_id.as_uuid(),
            pairing_id: row.pairing_id.map(|id| id.as_uuid()),
            sender_mailbox_id: row.sender_mailbox_id.as_uuid(),
            recipient_mailbox_id: row.recipient_mailbox_id.as_uuid(),
            partner_in_this_workspace: partner_workspace == workspace,
            thread_root_id: row.thread_root_id.as_uuid(),
            depth: row.depth,
            message_id: row.message_id.clone(),
            filter_tag: row.filter_tag.clone(),
            subject_template_key: row.subject_template_key.clone(),
            carries_tracking_domain: row.carries_tracking_domain,
            send_status: row.send_status.clone(),
            placement: row.placement.clone(),
            placement_at: row.placement_at,
            placement_folder: row.placement_folder.clone(),
            probe_attempts: row.probe_attempts,
            rescued: row.rescued,
            rescued_at: row.rescued_at,
            marked_read_at: row.marked_read_at,
            marked_important_at: row.marked_important_at,
            replied_at: row.replied_at,
            authentication_results: row.authentication_results.clone(),
        }
    }
}

/// Filters for `GET /mailboxes/{id}/warmup/messages`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct WarmupMessageQuery {
    /// One exact placement: `pending`, `inbox`, `spam`, `promotions`,
    /// `updates`, `social`, `other_folder` or `undelivered`.
    pub placement: Option<String>,
    /// `sent` or `received`. Omit for both sides.
    pub direction: Option<String>,
    /// How far back to read, in days. Default 30, maximum 400.
    ///
    /// **Bounded on purpose.** `warmup_message` is partitioned monthly on
    /// `sent_at`; an unbounded read touches every retained partition.
    pub days: Option<i64>,
    /// Page size, 1–200. Default 50.
    ///
    /// Consumed by the shared [`Pagination`] extractor, and declared here only
    /// so the published document names the parameter `design-api.md` §4.9 says
    /// this route takes.
    pub limit: Option<u32>,
    /// Opaque keyset cursor, copied verbatim from a previous `next_cursor`.
    ///
    /// It anchors on `(sent_at, id)`. `sent_at` is the **partition key**, so
    /// the cursor decides which monthly partitions the next page reads as well
    /// as where in them it starts.
    pub cursor: Option<String>,
}

/// The warmup message log for one mailbox.
///
/// Keyset-paginated on `(sent_at, id)` — `sent_at` is the table's **partition
/// key** as well as the sort, so the cursor prunes partitions rather than
/// merely ordering rows.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/warmup/messages",
    tag = "warmup",
    params(
        ("id" = String, Path, description = "The mailbox"),
        WarmupMessageQuery,
    ),
    responses(
        (status = 200, description = "A page of warmup messages, newest first"),
        (status = 403, description = "Your role or key does not permit this"),
        (status = 404, description = "No such mailbox here — deliberately not an empty page"),
        (status = 422, description = "An unknown placement or direction"),
    ),
)]
async fn list_warmup_messages(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(mailbox): Path<MailboxId>,
    Query(query): Query<WarmupMessageQuery>,
    pagination: Pagination,
) -> Result<Json<ListResponse<WarmupMessageView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupRead)
        .map_err(map_auth_error)?;

    let placement = validate_placement(query.placement.as_deref())?;
    let direction = validate_direction(query.direction.as_deref())?;
    let days = WarmupLogService::window_days(query.days);

    let fingerprint = filter_fingerprint(&[
        ("placement", placement.as_deref().unwrap_or_default()),
        ("direction", direction.map_or("", repo::Direction::as_str)),
        ("days", &days.to_string()),
    ]);
    let sort = pagination.sort_key(&[SORT_SENT_AT], SORT_SENT_AT)?;
    let after = timestamp_keyset(pagination.cursor(sort, &fingerprint)?);
    let descending = pagination.order == crate::extract::Order::Desc;

    let rows = WarmupLogService::new(state.ctx.clone())
        .messages(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            mailbox,
            days,
            placement,
            direction,
            after,
            descending,
            pagination.fetch_limit(),
        )
        .await?
        .ok_or_else(no_such_mailbox)?;

    let workspace = scoped.tenant.workspace_id.as_uuid();
    let views: Vec<WarmupMessageView> = rows
        .iter()
        .map(|row| WarmupMessageView::from_row(row, mailbox, workspace))
        .collect();
    Ok(Json(pagination.into_page(
        views,
        SORT_SENT_AT,
        &fingerprint,
        |view| (vec![serde_json::json!(view.sent_at)], view.id),
    )?))
}

// ── The pairing log ─────────────────────────────────────────────────────────

/// One pairing decision.
///
/// `planned_count` against `sent_count` is the honest record of pool
/// degradation: a pool too small to fill the ramp yields a smaller plan, and
/// the shortfall shows here instead of being invented elsewhere.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupPairingView {
    /// Always `"warmup_pairing"`.
    pub object: &'static str,
    /// Primary key.
    #[schema(value_type = String, format = Uuid)]
    pub id: Uuid,
    /// The day this pairing is for.
    pub paired_on: NaiveDate,
    /// `sent` or `received`, from the point of view of the mailbox in the path.
    pub direction: &'static str,
    /// The pool the decision was made inside.
    #[schema(value_type = String, format = Uuid)]
    pub pool_id: Uuid,
    /// The other mailbox.
    #[schema(value_type = String, format = Uuid)]
    pub partner_mailbox_id: Uuid,
    /// Whether the partner belongs to this same workspace.
    pub partner_in_this_workspace: bool,
    /// The partner's ESP, when known. Part of why the pairing was chosen:
    /// pairing is ESP-stratified so the mix is not all-Gmail.
    pub partner_esp: Option<String>,
    /// The partner's sending domain — **`null` when the partner belongs to
    /// another workspace**, which happens only inside an instance-scoped pool.
    /// The row is readable from both sides; another tenant's sending domain is
    /// still theirs.
    pub partner_domain: Option<String>,
    /// This mailbox's own sending domain, for the same pairing.
    pub own_domain: String,
    /// How many messages the planner allotted this pairing.
    pub planned_count: i16,
    /// How many actually went out. Below `planned_count` when the day was
    /// capped; volume is capped, never faked.
    pub sent_count: i16,
    /// How many times these two had paired before this one. The cooldown rule
    /// reads this.
    pub pair_count_to_date: i32,
    /// When the decision was recorded.
    pub created_at: DateTime<Utc>,
}

impl WarmupPairingView {
    /// Render one row from the point of view of `mailbox`.
    fn from_row(row: &repo::PairingRow, mailbox: MailboxId, workspace: Uuid) -> Self {
        let sent_by_us = row.sender_mailbox_id == mailbox;
        let (partner_mailbox, partner_workspace, partner_esp, partner_domain, own_domain) =
            if sent_by_us {
                (
                    row.recipient_mailbox_id.as_uuid(),
                    row.recipient_workspace_id.as_uuid(),
                    row.recipient_esp.clone(),
                    row.recipient_domain.clone(),
                    row.sender_domain.clone(),
                )
            } else {
                (
                    row.sender_mailbox_id.as_uuid(),
                    row.workspace_id.as_uuid(),
                    row.sender_esp.clone(),
                    row.sender_domain.clone(),
                    row.recipient_domain.clone(),
                )
            };
        let partner_here = partner_workspace == workspace;
        Self {
            object: "warmup_pairing",
            id: row.id.as_uuid(),
            paired_on: row.paired_on,
            direction: if sent_by_us { "sent" } else { "received" },
            pool_id: row.pool_id.as_uuid(),
            partner_mailbox_id: partner_mailbox,
            partner_in_this_workspace: partner_here,
            partner_esp,
            partner_domain: partner_here.then_some(partner_domain),
            own_domain,
            planned_count: row.planned_count,
            sent_count: row.sent_count,
            pair_count_to_date: row.pair_count_to_date,
            created_at: row.created_at,
        }
    }
}

/// Filters for `GET /mailboxes/{id}/warmup/pairings`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct WarmupPairingQuery {
    /// `sent` or `received`. Omit for both sides.
    pub direction: Option<String>,
    /// How far back to read, in days. Default 30, maximum 400.
    pub days: Option<i64>,
    /// Page size, 1–200. Default 50. Consumed by the shared [`Pagination`]
    /// extractor; declared here so the published document names it.
    pub limit: Option<u32>,
    /// Opaque keyset cursor, anchored on `(paired_on, id)`.
    pub cursor: Option<String>,
}

/// The pairing decisions behind a mailbox's warmup volume.
///
/// This is the evidence surface for the two questions the volume raises: *why
/// did this mailbox send only six messages today* (the pool could not supply
/// more partners — compare `planned_count` with the ramp) and *is this pool
/// actually diverse* (`partner_domain` and `partner_esp`, which the readiness
/// gate `distinct_partner_domains` counts).
///
/// Keyset-paginated on `(paired_on, id)`. `warmup_pairing` is not partitioned;
/// only `warmup_message` is.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/warmup/pairings",
    tag = "warmup",
    params(
        ("id" = String, Path, description = "The mailbox"),
        WarmupPairingQuery,
    ),
    responses(
        (status = 200, description = "A page of pairing decisions, newest first"),
        (status = 403, description = "Your role or key does not permit this"),
        (status = 404, description = "No such mailbox here"),
        (status = 422, description = "An unknown direction"),
    ),
)]
async fn list_warmup_pairings(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(mailbox): Path<MailboxId>,
    Query(query): Query<WarmupPairingQuery>,
    pagination: Pagination,
) -> Result<Json<ListResponse<WarmupPairingView>>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupRead)
        .map_err(map_auth_error)?;

    let direction = validate_direction(query.direction.as_deref())?;
    let days = WarmupLogService::window_days(query.days);

    let fingerprint = filter_fingerprint(&[
        ("direction", direction.map_or("", repo::Direction::as_str)),
        ("days", &days.to_string()),
    ]);
    let sort = pagination.sort_key(&[SORT_PAIRED_ON], SORT_PAIRED_ON)?;
    let after = date_keyset(pagination.cursor(sort, &fingerprint)?);
    let descending = pagination.order == crate::extract::Order::Desc;

    let rows = WarmupLogService::new(state.ctx.clone())
        .pairings(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            mailbox,
            days,
            direction,
            after,
            descending,
            pagination.fetch_limit(),
        )
        .await?
        .ok_or_else(no_such_mailbox)?;

    let workspace = scoped.tenant.workspace_id.as_uuid();
    let views: Vec<WarmupPairingView> = rows
        .iter()
        .map(|row| WarmupPairingView::from_row(row, mailbox, workspace))
        .collect();
    Ok(Json(pagination.into_page(
        views,
        SORT_PAIRED_ON,
        &fingerprint,
        |view| (vec![serde_json::json!(view.paired_on)], view.id),
    )?))
}

// ── The rollups ─────────────────────────────────────────────────────────────

/// One day of the warmup series.
///
/// Every member is a **count of rows that exist**. Nothing here is modelled,
/// smoothed, extrapolated or filled forward.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupDayView {
    /// The day.
    pub on: NaiveDate,
    /// Warmup messages this mailbox sent.
    pub sent: i32,
    /// Warmup messages it received from the pool.
    pub received: i32,
    /// Replies the pool sent back to it.
    pub replied: i32,
    /// Of the sent messages, how many were found in a pool inbox.
    pub landed_inbox: i32,
    /// …in a spam folder.
    pub landed_spam: i32,
    /// …in a promotions-style tab.
    pub landed_promotions: i32,
    /// …in some other folder.
    pub landed_other: i32,
    /// How many were moved out of spam and marked not-spam.
    pub rescued_from_spam: i32,
    /// How many were never found at all. **Counted, not assumed delivered.**
    pub not_found: i32,
    /// How many are still being looked for. These are in **no** placement
    /// bucket and in no ratio's denominator.
    pub still_pending: i32,
    /// The day's inbox share among resolved placements, or `null` when nothing
    /// resolved. **Never `0.0` for "unmeasured".**
    pub placement_ratio: Option<f64>,
    /// Which cap bound the day's volume — `pool_size`, `daily_limit`, and so
    /// on — or `null` when nothing did.
    pub volume_capped_by: Option<String>,
}

/// What the placement figure was measured against.
///
/// Returned beside the ratio because the ratio alone cannot tell you that it
/// came from three mailboxes on one provider.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MeasuredAgainst {
    /// How many mailboxes were in the pool when the latest day was computed.
    pub pool_participants: i32,
    /// How many distinct providers those mailboxes sat on.
    pub pool_providers: i32,
    /// How many distinct domains.
    pub pool_domains: i32,
    /// `true` when the pool is one provider or fewer than two domains — at
    /// which point the figure generalises to essentially nothing.
    pub concentrated: bool,
}

/// Totals across the window.
///
/// Every member is a sum of `warmup_daily_stat` columns and nothing else, so a
/// client can add the published counts up and get the published denominator.
#[derive(Debug, Default, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupTotalsView {
    /// Warmup messages sent — **the seeded sample**.
    pub sent: i64,
    /// Warmup messages received from the pool.
    pub received: i64,
    /// Replies the pool sent back.
    pub replied: i64,
    /// Found in a pool inbox.
    pub landed_inbox: i64,
    /// Found in spam.
    pub landed_spam: i64,
    /// Found in a promotions-style tab.
    pub landed_promotions: i64,
    /// Found in some other folder.
    pub landed_other: i64,
    /// Rescued out of spam and marked not-spam.
    pub rescued_from_spam: i64,
    /// Never found.
    pub not_found: i64,
    /// Still being looked for. **In no placement bucket and in no denominator.**
    pub still_pending: i64,
    /// The denominator of [`WarmupAnalyticsResponse::placement_ratio_in_pool`]:
    /// `landed_inbox + landed_spam + landed_promotions + landed_other +
    /// not_found`.
    ///
    /// Published, and identical to the one `warmup_daily_stat.placement_ratio`
    /// is generated over, so the window figure and the per-day figures are the
    /// same measurement at two scales rather than two numbers that disagree.
    pub resolved_placements: i64,
}

impl WarmupTotalsView {
    /// Fold a series into its totals.
    fn fold(series: &[warmup_repo::DailyStatRow]) -> Self {
        let mut totals = series.iter().fold(Self::default(), |mut acc, day| {
            acc.sent = acc.sent.saturating_add(i64::from(day.sent));
            acc.received = acc.received.saturating_add(i64::from(day.received));
            acc.replied = acc.replied.saturating_add(i64::from(day.replied));
            acc.landed_inbox = acc.landed_inbox.saturating_add(i64::from(day.landed_inbox));
            acc.landed_spam = acc.landed_spam.saturating_add(i64::from(day.landed_spam));
            acc.landed_promotions = acc
                .landed_promotions
                .saturating_add(i64::from(day.landed_promotions));
            acc.landed_other = acc.landed_other.saturating_add(i64::from(day.landed_other));
            acc.rescued_from_spam = acc
                .rescued_from_spam
                .saturating_add(i64::from(day.rescued_from_spam));
            acc.not_found = acc.not_found.saturating_add(i64::from(day.not_found));
            acc.still_pending = acc
                .still_pending
                .saturating_add(i64::from(day.still_pending));
            acc
        });
        totals.resolved_placements = totals.resolved();
        totals
    }

    /// The denominator, spelled exactly as `0088_warmup.sql` spells it.
    fn resolved(&self) -> i64 {
        self.landed_inbox
            .saturating_add(self.landed_spam)
            .saturating_add(self.landed_promotions)
            .saturating_add(self.landed_other)
            .saturating_add(self.not_found)
    }

    /// Inbox share among resolved placements, or `None`.
    ///
    /// **`None`, never `0.0`, when nothing has resolved.** `0.0` is the claim
    /// that every message we looked for landed outside the inbox — a five-alarm
    /// fact. "We have not measured anything yet" is not that fact, and a
    /// mailbox has been pulled from rotation over the difference.
    #[allow(
        clippy::cast_precision_loss,
        reason = "these are per-mailbox warmup placement counts; a count large enough to exceed f64's 53-bit mantissa cannot arise from a warmup pool"
    )]
    fn placement_ratio(&self) -> Option<f64> {
        let resolved = self.resolved();
        if resolved <= 0 {
            return None;
        }
        let ratio = self.landed_inbox as f64 / resolved as f64;
        ratio.is_finite().then_some(ratio)
    }
}

/// `GET /mailboxes/{id}/warmup/analytics`.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WarmupAnalyticsResponse {
    /// Always `"warmup_analytics"`.
    pub object: &'static str,
    /// The mailbox.
    #[schema(value_type = String, format = Uuid)]
    pub mailbox_id: Uuid,
    /// Always `"day"`: `warmup_daily_stat` is a daily rollup and this API does
    /// not resample it into a granularity it never measured.
    pub granularity: &'static str,
    /// How many days the window covers.
    pub days: i64,
    /// One entry per day that has a rollup. Days with no warmup activity have
    /// no row and are **not** back-filled with zeroes.
    pub series: Vec<WarmupDayView>,
    /// Totals across the window.
    pub totals: WarmupTotalsView,
    /// Inbox share among resolved placements **inside the operator's own
    /// pool**, or `null` when nothing has resolved.
    pub placement_ratio_in_pool: Option<f64>,
    /// **Part of the contract, not the documentation.** Clients render this
    /// next to the ratio. It states, in words, that the figure was measured
    /// among the operator's own warmup peers and is not a measurement of inbox
    /// placement at arbitrary recipients.
    pub caveat: String,
    /// The shape of the pool the figure was measured against.
    pub measured_against: MeasuredAgainst,
}

/// Query for `GET /mailboxes/{id}/warmup/analytics`.
#[derive(Debug, Default, serde::Deserialize, utoipa::IntoParams)]
pub struct WarmupAnalyticsQuery {
    /// How many days back. Default 30, maximum 400.
    pub days: Option<i64>,
    /// Only `day` is accepted; anything else is a `422`.
    pub granularity: Option<String>,
}

/// A mailbox's warmup rollups, with the caveat that makes them readable.
///
/// The `caveat` and `measured_against` members are not optional decoration.
/// **Inbox placement measured during warmup is placement among warmup peers —
/// mailboxes the operator connected themselves — and not placement at real
/// recipients.** A client that renders `placement_ratio_in_pool` as a
/// deliverability percentage is publishing a number this product did not
/// measure.
#[utoipa::path(
    get,
    path = "/mailboxes/{id}/warmup/analytics",
    tag = "warmup",
    params(
        ("id" = String, Path, description = "The mailbox"),
        WarmupAnalyticsQuery,
    ),
    responses(
        (status = 200, description = "The daily series, its totals and its caveat",
         body = WarmupAnalyticsResponse),
        (status = 403, description = "Your role or key does not permit this"),
        (status = 404, description = "No such mailbox here"),
        (status = 422, description = "A granularity this product does not measure"),
    ),
)]
async fn get_warmup_analytics(
    State(state): State<AppState>,
    scoped: Scoped,
    Path(mailbox): Path<MailboxId>,
    Query(query): Query<WarmupAnalyticsQuery>,
) -> Result<Json<WarmupAnalyticsResponse>, ApiError> {
    scoped
        .tenant
        .require(scoped.principal(), Permission::WarmupRead)
        .map_err(map_auth_error)?;

    if let Some(granularity) = query.granularity.as_deref()
        && granularity != GRANULARITY_DAY
    {
        return Err(ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            "warmup rollups are stored per day; this API will not resample them into a \
             granularity that was never measured. Accepted: day",
        )
        .with_field_error(tp_domain::FieldError::new(
            "/granularity",
            "invalid_enum_value",
            "only `day` is measured",
        )));
    }

    let days = WarmupLogService::window_days(query.days);
    let log = WarmupLogService::new(state.ctx.clone());
    if !log
        .mailbox_exists(&scoped.tenant.scope, scoped.tenant.workspace_id, mailbox)
        .await?
    {
        return Err(no_such_mailbox());
    }

    // The service's own `Totals` are deliberately not used for the ratio. They
    // divide by inbox + spam + not-found, while
    // `warmup_daily_stat.placement_ratio` — the per-day figure returned in the
    // same body — divides by inbox + spam + promotions + other + not-found.
    // Publishing both would be publishing two numbers that disagree about what
    // "resolved" means, so the window figure is folded here over the same
    // denominator the generated column uses.
    let (series, _service_totals, caveat) = WarmupService::new(state.ctx.clone())
        .analytics(
            &scoped.tenant.scope,
            scoped.tenant.workspace_id,
            mailbox,
            days,
        )
        .await?;

    let totals = WarmupTotalsView::fold(&series);
    // `None` on a zero denominator, carried all the way to the wire as `null`.
    // Substituting a zero here would be inventing a measurement.
    let placement_ratio_in_pool = totals.placement_ratio();

    Ok(Json(WarmupAnalyticsResponse {
        object: "warmup_analytics",
        mailbox_id: mailbox.as_uuid(),
        granularity: GRANULARITY_DAY,
        days,
        series: series.iter().map(day_view).collect(),
        totals,
        placement_ratio_in_pool,
        caveat: caveat.text.clone(),
        measured_against: MeasuredAgainst {
            pool_participants: caveat.pool_participants,
            pool_providers: caveat.pool_providers,
            pool_domains: caveat.pool_domains,
            concentrated: caveat.concentrated,
        },
    }))
}

/// One rollup row as the wire renders it.
fn day_view(row: &warmup_repo::DailyStatRow) -> WarmupDayView {
    WarmupDayView {
        on: row.on_date,
        sent: row.sent,
        received: row.received,
        replied: row.replied,
        landed_inbox: row.landed_inbox,
        landed_spam: row.landed_spam,
        landed_promotions: row.landed_promotions,
        landed_other: row.landed_other,
        rescued_from_spam: row.rescued_from_spam,
        not_found: row.not_found,
        still_pending: row.still_pending,
        placement_ratio: row.placement_ratio,
        volume_capped_by: row.volume_capped_by.clone(),
    }
}

// ── Filter recipes ──────────────────────────────────────────────────────────
//
// `GET /warmup/filter_recipes` is **not** here. It is registered by
// `v1/warmup.rs`, which owns the tag itself (`POST
// /mailboxes/{id}/warmup/regenerate_tag`) and therefore owns the instructions
// that quote it. A second handler on the same path is not a richer surface, it
// is a duplicate front door — the failure this codebase has produced at every
// layer — and `utoipa-axum` refuses to build a router containing one.
//
// The recipes matter to this module all the same, because they are what makes
// the placement numbers above readable: a mailbox rule keyed on the warmup tag
// files warmup mail out of the human's way *without* whitelisting the sender or
// bypassing spam classification. A pool whose mail cannot land in spam cannot
// measure placement at all, so the recipes deliberately do not tell anyone to
// do that, and `warmup_message.filter_tag` records the tag in force at send
// time so a rotated tag still explains an older row.

// ── Helpers ─────────────────────────────────────────────────────────────────

/// `404`, with the sentence that distinguishes it from an empty page.
fn no_such_mailbox() -> ApiError {
    ApiError::with_detail(
        ErrorCode::NotFound,
        "no such mailbox in this workspace. This is deliberately not an empty warmup log: \
         `no warmup activity` and `wrong mailbox id` are different answers, and only one of \
         them is a reason to pull a mailbox out of rotation",
    )
}

/// Check a placement against what the column may hold.
fn validate_placement(value: Option<&str>) -> Result<Option<String>, ApiError> {
    let Some(value) = value else { return Ok(None) };
    if PLACEMENTS.contains(&value) {
        return Ok(Some(value.to_owned()));
    }
    Err(ApiError::with_detail(
        ErrorCode::InvalidEnumValue,
        format!(
            "`{value}` is not a warmup placement. Accepted: {}",
            PLACEMENTS.join(", ")
        ),
    )
    .with_field_error(tp_domain::FieldError::new(
        "/placement",
        "invalid_enum_value",
        "not a warmup placement",
    )))
}

/// Check a direction.
fn validate_direction(value: Option<&str>) -> Result<Option<repo::Direction>, ApiError> {
    let Some(value) = value else { return Ok(None) };
    repo::Direction::parse(value).map(Some).ok_or_else(|| {
        ApiError::with_detail(
            ErrorCode::InvalidEnumValue,
            format!("`{value}` is not a direction. Accepted: sent, received"),
        )
        .with_field_error(tp_domain::FieldError::new(
            "/direction",
            "invalid_enum_value",
            "not a direction",
        ))
    })
}

/// The `(sent_at, id)` anchor a message cursor carries.
///
/// `sent_at` is `warmup_message`'s **partition key**, so this pair is what lets
/// the next page start inside the right monthly partition instead of scanning
/// all thirteen.
fn timestamp_keyset(cursor: Option<crate::extract::Cursor>) -> Option<(DateTime<Utc>, Uuid)> {
    let cursor = cursor?;
    let at = cursor
        .keys
        .first()
        .and_then(|value| value.as_str())
        .and_then(|text| DateTime::parse_from_rfc3339(text).ok())
        .map(|at| at.with_timezone(&Utc))?;
    Some((at, cursor.id))
}

/// The `(paired_on, id)` anchor a pairing cursor carries.
fn date_keyset(cursor: Option<crate::extract::Cursor>) -> Option<(NaiveDate, Uuid)> {
    let cursor = cursor?;
    let on = cursor
        .keys
        .first()
        .and_then(|value| value.as_str())
        .and_then(|text| text.parse::<NaiveDate>().ok())?;
    Some((on, cursor.id))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_placement_is_refused_rather_than_served_an_empty_page() {
        // An empty page reads as "nothing landed there". For a typo that is a
        // lie, and it is a lie about the number an operator uses to decide a
        // mailbox is safe to send from.
        let error = validate_placement(Some("inbox_")).expect_err("must refuse");
        assert_eq!(error.code(), ErrorCode::InvalidEnumValue);
        assert!(error.to_string().contains("other_folder"));

        for placement in PLACEMENTS {
            assert_eq!(
                validate_placement(Some(placement)).expect("accepted"),
                Some((*placement).to_owned())
            );
        }
        assert_eq!(validate_placement(None).expect("absent is fine"), None);
    }

    #[test]
    fn pending_is_a_placement_value_in_its_own_right() {
        // `pending` means "not yet measured". It must be filterable, because
        // "how much of this window have we actually resolved" is a question
        // whose answer decides whether the ratio means anything.
        assert!(PLACEMENTS.contains(&"pending"));
        assert!(PLACEMENTS.contains(&"undelivered"));
    }

    #[test]
    fn direction_is_validated() {
        assert_eq!(
            validate_direction(Some("sent")).expect("accepted"),
            Some(repo::Direction::Sent)
        );
        assert_eq!(
            validate_direction(Some("received")).expect("accepted"),
            Some(repo::Direction::Received)
        );
        assert_eq!(validate_direction(None).expect("absent"), None);
        assert_eq!(
            validate_direction(Some("both"))
                .expect_err("must refuse")
                .code(),
            ErrorCode::InvalidEnumValue
        );
    }

    #[test]
    fn the_message_cursor_carries_the_partition_key() {
        let id = Uuid::now_v7();
        let cursor = crate::extract::Cursor::new(
            SORT_SENT_AT,
            crate::extract::Order::Desc,
            vec![serde_json::json!("2026-08-04T09:15:00Z")],
            id,
            "abcd1234",
        );
        let (at, anchor) = timestamp_keyset(Some(cursor)).expect("an anchor");
        assert_eq!(anchor, id);
        assert_eq!(at.to_rfc3339(), "2026-08-04T09:15:00+00:00");
        assert!(timestamp_keyset(None).is_none());
    }

    #[test]
    fn a_message_cursor_without_a_timestamp_is_not_an_anchor() {
        // `warmup_message`'s primary key is (id, sent_at). An id on its own
        // cannot locate a row without scanning every partition, so a cursor
        // missing the timestamp must yield no anchor rather than a half one.
        let cursor = crate::extract::Cursor::new(
            SORT_SENT_AT,
            crate::extract::Order::Desc,
            vec![],
            Uuid::now_v7(),
            "abcd1234",
        );
        assert!(timestamp_keyset(Some(cursor)).is_none());
    }

    #[test]
    fn the_pairing_cursor_carries_the_day() {
        let id = Uuid::now_v7();
        let cursor = crate::extract::Cursor::new(
            SORT_PAIRED_ON,
            crate::extract::Order::Desc,
            vec![serde_json::json!("2026-08-04")],
            id,
            "abcd1234",
        );
        let (on, anchor) = date_keyset(Some(cursor)).expect("an anchor");
        assert_eq!(anchor, id);
        assert_eq!(on.to_string(), "2026-08-04");
    }

    #[test]
    fn the_window_is_bounded_by_what_the_partitions_retain() {
        assert_eq!(
            WarmupLogService::window_days(Some(100_000)),
            tp_app::services::warmup_log::MAX_WINDOW_DAYS
        );
        assert_eq!(WarmupLogService::window_days(None), 30);
    }

    /// One rollup row, with everything zeroed but what the test sets.
    fn day(
        landed_inbox: i32,
        landed_spam: i32,
        landed_promotions: i32,
        landed_other: i32,
        not_found: i32,
        still_pending: i32,
    ) -> warmup_repo::DailyStatRow {
        warmup_repo::DailyStatRow {
            on_date: NaiveDate::from_ymd_opt(2026, 8, 4).expect("a real date"),
            sent: landed_inbox
                + landed_spam
                + landed_promotions
                + landed_other
                + not_found
                + still_pending,
            received: 0,
            replied: 0,
            landed_inbox,
            landed_spam,
            landed_promotions,
            landed_other,
            rescued_from_spam: 0,
            not_found,
            still_pending,
            placement_ratio: None,
            pool_participant_count: 4,
            pool_provider_count: 2,
            pool_domain_count: 3,
            volume_capped_by: None,
        }
    }

    #[test]
    fn a_ratio_is_never_synthesised_where_the_denominator_is_zero() {
        // Not `0.0`, not `?? 0`, not an omitted member the client defaults.
        // `0.0` says every message we looked for landed outside the inbox.
        assert_eq!(WarmupTotalsView::fold(&[]).placement_ratio(), None);

        // A window in which everything is still being probed has resolved
        // nothing, however much was sent.
        let all_pending = WarmupTotalsView::fold(&[day(0, 0, 0, 0, 0, 40)]);
        assert_eq!(all_pending.sent, 40);
        assert_eq!(all_pending.still_pending, 40);
        assert_eq!(all_pending.resolved_placements, 0);
        assert_eq!(
            all_pending.placement_ratio(),
            None,
            "40 sent and nothing resolved is not a placement of zero"
        );
    }

    #[test]
    fn zero_inbox_placements_is_a_real_zero_and_is_reported_as_one() {
        // The mirror of the test above: when placements *have* resolved and
        // none of them was an inbox, the answer is 0.0 and must not be
        // suppressed. Refusing to publish that would hide the worst case.
        let totals = WarmupTotalsView::fold(&[day(0, 12, 0, 0, 3, 0)]);
        assert_eq!(totals.resolved_placements, 15);
        assert_eq!(totals.placement_ratio(), Some(0.0));
    }

    #[test]
    fn the_window_denominator_is_the_one_the_generated_column_uses() {
        // `warmup_daily_stat.placement_ratio` is generated over
        // inbox + spam + promotions + other + not_found. The window figure sits
        // in the same response body as the per-day figures; a different
        // denominator would make the two disagree about what "resolved" means.
        let totals = WarmupTotalsView::fold(&[day(6, 2, 1, 1, 2, 5)]);
        assert_eq!(totals.resolved_placements, 6 + 2 + 1 + 1 + 2);
        assert_eq!(
            totals.resolved_placements,
            totals.landed_inbox
                + totals.landed_spam
                + totals.landed_promotions
                + totals.landed_other
                + totals.not_found,
            "the published counts must add up to the published denominator"
        );
        assert_eq!(
            totals.still_pending, 5,
            "pending is in no bucket and in no denominator"
        );
        assert_eq!(totals.placement_ratio(), Some(6.0 / 12.0));
    }

    #[test]
    fn totals_sum_the_series_and_nothing_else() {
        let totals = WarmupTotalsView::fold(&[day(3, 1, 0, 0, 1, 0), day(4, 0, 0, 1, 0, 2)]);
        assert_eq!(totals.landed_inbox, 7);
        assert_eq!(totals.landed_spam, 1);
        assert_eq!(totals.landed_other, 1);
        assert_eq!(totals.not_found, 1);
        assert_eq!(totals.still_pending, 2);
        assert_eq!(totals.sent, 5 + 7);
    }

    #[test]
    fn a_partner_in_another_workspace_does_not_have_its_domain_published() {
        // Inside an instance-scoped pool the row is readable from both sides.
        // The partner's *sending domain* is still theirs.
        let ours = Uuid::now_v7();
        let theirs = Uuid::now_v7();
        let mailbox = MailboxId::from_uuid(Uuid::now_v7());
        let partner = MailboxId::from_uuid(Uuid::now_v7());
        let row = repo::PairingRow {
            id: tp_db::repo::warmup::WarmupPairingId::from_uuid(Uuid::now_v7()),
            pool_id: tp_domain::ids::WarmupPoolId::from_uuid(Uuid::now_v7()),
            workspace_id: tp_domain::ids::WorkspaceId::from_uuid(ours),
            recipient_workspace_id: tp_domain::ids::WorkspaceId::from_uuid(theirs),
            sender_mailbox_id: mailbox,
            recipient_mailbox_id: partner,
            paired_on: NaiveDate::from_ymd_opt(2026, 8, 4).expect("a real date"),
            planned_count: 3,
            sent_count: 2,
            sender_esp: Some("google".to_owned()),
            recipient_esp: Some("microsoft".to_owned()),
            sender_domain: "ours.example".to_owned(),
            recipient_domain: "theirs.example".to_owned(),
            pair_count_to_date: 4,
            created_at: DateTime::from_timestamp(1_770_000_000, 0).expect("a real instant"),
        };

        let view = WarmupPairingView::from_row(&row, mailbox, ours);
        assert_eq!(view.direction, "sent");
        assert!(!view.partner_in_this_workspace);
        assert_eq!(
            view.partner_domain, None,
            "another tenant's domain is theirs"
        );
        assert_eq!(view.own_domain, "ours.example");
        assert_eq!(view.partner_esp.as_deref(), Some("microsoft"));
        assert_eq!(
            view.sent_count, 2,
            "the shortfall against planned_count is the record of a capped day"
        );

        // Same pool, same workspace on both sides: the domain is the
        // operator's own and is shown.
        let mut private = row;
        private.recipient_workspace_id = tp_domain::ids::WorkspaceId::from_uuid(ours);
        let view = WarmupPairingView::from_row(&private, mailbox, ours);
        assert!(view.partner_in_this_workspace);
        assert_eq!(view.partner_domain.as_deref(), Some("theirs.example"));
    }
}
