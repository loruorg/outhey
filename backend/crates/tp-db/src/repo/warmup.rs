//! Queries and row structs for the `warmup` aggregate.
//!
//! Covers `warmup_pool`, `warmup_pool_member`, `warmup_setting`,
//! `warmup_filter_tag`, `warmup_filter_recipe`, `warmup_pairing`,
//! `warmup_message`, `warmup_rescue_action` and `warmup_daily_stat`.
//!
//! # Three things this module refuses to make possible
//!
//! 1. **Fabricated traffic.** There is no query here that invents a partner. A
//!    pool too small to fill the ramp yields fewer pairings, and the day's
//!    `volume_capped_by` says `pool_size`. Volume is capped, never faked.
//! 2. **Warmup mail leaking into campaign statistics.** Nothing in this file
//!    references `thread`, `message` or `scheduled_send`, and
//!    `warmup_message`'s table comment says why: a warmup reply appearing in
//!    the operator's reply queue is a defect.
//! 3. **A ratio computed from nothing.** `warmup_daily_stat.placement_ratio` is
//!    a generated column that is `NULL` when no placement has resolved. An
//!    unmeasured ratio is never rendered as a number.

use chrono::{DateTime, NaiveDate, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{MailboxId, TrackingDomainId, UserId, WarmupPoolId, WorkspaceId};

use crate::error::DbError;
use crate::sub_id;

sub_id!(
    /// One mailbox's membership of one pool.
    WarmupPoolMemberId
);
sub_id!(
    /// One versioned per-mailbox filter tag.
    WarmupFilterTagId
);
sub_id!(
    /// One (sender, recipient, day) pairing.
    WarmupPairingId
);
sub_id!(
    /// One warmup message.
    WarmupMessageId
);
sub_id!(
    /// One attempted rescue action on a received warmup message.
    WarmupRescueActionId
);

// ── pools ───────────────────────────────────────────────────────────────────

/// One row of `warmup_pool`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PoolRow {
    /// Primary key.
    pub id: WarmupPoolId,
    /// The owning workspace.
    pub workspace_id: WorkspaceId,
    /// Operator-chosen name.
    pub name: String,
    /// `workspace` (private, the default, always free) or `instance`.
    pub scope: String,
    /// What it is for.
    pub description: Option<String>,
    /// Whether new mailboxes join this one.
    pub is_default: bool,
    /// Below this many participants, volume is capped rather than faked.
    pub min_participants_for_full_volume: i32,
    /// Row creation.
    pub created_at: DateTime<Utc>,
}

/// The columns a pool read selects.
macro_rules! pool_columns {
    () => {
        "id, workspace_id, name, scope, description, is_default, \
         min_participants_for_full_volume, created_at"
    };
}

/// Create a pool.
pub async fn insert_pool(
    conn: &mut PgConnection,
    id: WarmupPoolId,
    workspace: WorkspaceId,
    name: &str,
    scope: &str,
    is_default: bool,
    created_by: Option<UserId>,
) -> Result<PoolRow, DbError> {
    sqlx::query_as::<_, PoolRow>(concat!(
        "insert into warmup_pool (id, workspace_id, name, scope, is_default, created_by) \
         values ($1,$2,$3,$4,$5,$6) returning ",
        pool_columns!()
    ))
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(name)
    .bind(scope)
    .bind(is_default)
    .bind(created_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Pools the workspace can join, including those shared by this server.
pub async fn pools(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<PoolRow>, DbError> {
    sqlx::query_as::<_, PoolRow>(concat!(
        "select ",
        pool_columns!(),
        " from warmup_pool where (workspace_id = $1 or scope = 'instance') and archived_at is null \
          order by is_default desc, lower(name)"
    ))
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The workspace's private pool, creating it on first use.
///
/// Every workspace has one and it is the default, so enabling warmup never
/// requires the operator to first understand what a pool is.
pub async fn default_pool(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    created_by: Option<UserId>,
) -> Result<PoolRow, DbError> {
    let existing = sqlx::query_as::<_, PoolRow>(concat!(
        "select ",
        pool_columns!(),
        " from warmup_pool where workspace_id = $1 and is_default and archived_at is null"
    ))
    .bind(workspace.as_uuid())
    .fetch_optional(&mut *conn)
    .await?;
    if let Some(pool) = existing {
        return Ok(pool);
    }
    insert_pool(
        conn,
        WarmupPoolId::new(),
        workspace,
        "Private pool",
        "workspace",
        true,
        created_by,
    )
    .await
}

/// One member of a warmup pool, **as one workspace is allowed to see it**.
///
/// The shape is the database's answer, not the table's row: `0208`'s
/// `tp_warmup_pool_roster` decides what a caller may see before the row is
/// sent, so [`Self::email`] and [`Self::sending_domain`] are `None` for a
/// member belonging to another tenant and there is no `workspace_id` to leak
/// which tenant that is. Rendering code cannot forget the redaction because it
/// never holds the value.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PoolMemberRow {
    /// Primary key.
    pub id: WarmupPoolMemberId,
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// Whether this member belongs to the workspace that asked.
    pub same_workspace: bool,
    /// `active` | `paused` | `left`.
    pub state: String,
    /// How much this mailbox may receive per day.
    pub receive_cap_per_day: i32,
    /// How much it has received today.
    pub received_today: i32,
    /// The ESP behind its MX, for stratified pairing. Not redacted: the
    /// composition widget reports the provider mix to every participant, and a
    /// provider name identifies nobody.
    pub esp: Option<String>,
    /// The address — `None` for another tenant's member.
    pub email: Option<String>,
    /// The sending domain — `None` for another tenant's member.
    pub sending_domain: Option<String>,
}

/// One candidate the pairing planner may consider.
///
/// Deliberately a different shape from [`PoolMemberRow`]: the planner needs a
/// foreign member's sending domain (the never-pair-inside-one-domain rule is a
/// comparison against that value, and a `None` there would silently disable the
/// rule for exactly the cross-tenant pairs an instance pool exists to make) and
/// never needs the address. `0208`'s `tp_warmup_pool_pairing_candidates`
/// therefore returns the domain and not the mailbox, doing the
/// `email.split_once('@')` fallback inside the database rather than handing the
/// address out so Rust can do it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PoolCandidateRow {
    /// The mailbox.
    pub mailbox_id: MailboxId,
    /// Its workspace, recorded on the pairing as `recipient_workspace_id`.
    pub workspace_id: WorkspaceId,
    /// Its ESP, for stratification.
    pub esp: Option<String>,
    /// Its sending domain, already resolved from the address when the
    /// membership row does not carry one.
    pub sending_domain: String,
    /// How much more it may receive today, floored at zero.
    pub receive_headroom: i32,
}

/// Join a pool, or rejoin one previously left.
///
/// Membership is opt-in per mailbox and revocable. The unique index is
/// `(pool_id, mailbox_id) where left_at is null`, so rejoining after leaving is
/// an insert rather than a conflict.
pub async fn join_pool(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pool: WarmupPoolId,
    mailbox: MailboxId,
    receive_cap_per_day: i32,
    esp: Option<&str>,
    sending_domain: Option<&str>,
    opt_in_by: Option<UserId>,
) -> Result<WarmupPoolMemberId, DbError> {
    let id = WarmupPoolMemberId::new();
    sqlx::query(
        "insert into warmup_pool_member \
           (id, workspace_id, pool_id, mailbox_id, receive_cap_per_day, esp, \
            sending_domain, opt_in_by) \
         values ($1,$2,$3,$4,$5,$6,$7,$8) \
         on conflict (pool_id, mailbox_id) where left_at is null \
         do update set state = 'active', \
                       receive_cap_per_day = excluded.receive_cap_per_day, \
                       esp = excluded.esp, \
                       sending_domain = excluded.sending_domain",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(pool.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(receive_cap_per_day)
    .bind(esp)
    .bind(sending_domain)
    .bind(opt_in_by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(id)
}

/// Recompute the roster counter after a send and at the start of each plan.
/// Replaying the hourly job cannot increment the counter twice.
pub async fn refresh_receive_capacity(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    today: NaiveDate,
) -> Result<(), DbError> {
    sqlx::query(
        "update warmup_pool_member m
         set receive_cap_per_day=floor(s.daily_limit*s.receive_cap_multiplier)::int,
             received_today=(select count(*)::int from warmup_delivery d
                where d.recipient_workspace_id=$1 and d.recipient_id=$2 and d.pool_id=m.pool_id
                  and d.status='sent' and d.created_at >= $3::date and d.created_at < $3::date+1)
        from warmup_setting s where m.workspace_id=$1 and m.mailbox_id=$2 and m.left_at is null
          and s.workspace_id=$1 and s.mailbox_id=$2 and s.pool_id=m.pool_id and s.enabled",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(today)
    .execute(conn)
    .await?;
    Ok(())
}

/// A full ramp is independent of weekend reductions and partner availability.
pub async fn mark_ramp_state(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    full: bool,
) -> Result<(), DbError> {
    sqlx::query("update mailbox m set warmup_state=$3 where workspace_id=$1 and id=$2 and warmup_state<>$3
        and exists (select 1 from warmup_setting where workspace_id=$1 and mailbox_id=$2 and enabled)")
        .bind(workspace.as_uuid()).bind(mailbox.as_uuid())
        .bind(if full{super::mailbox::WarmupState::Active}else{super::mailbox::WarmupState::Ramping})
        .execute(conn).await?;
    Ok(())
}

/// Leave a pool.
pub async fn leave_pool(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pool: WarmupPoolId,
    mailbox: MailboxId,
    at: DateTime<Utc>,
) -> Result<bool, DbError> {
    let result = sqlx::query(
        "update warmup_pool_member set state = 'left', left_at = $4 \
          where workspace_id = $1 and pool_id = $2 and mailbox_id = $3 and left_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(pool.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Every active member of a pool, as `workspace` is allowed to see it.
///
/// An instance-scoped pool spans workspaces on purpose — the counterparties
/// *are* the feature — so this cannot be keyed on the caller's workspace
/// without returning the wrong answer. Before task #69 it was a direct read of
/// `warmup_pool_member`, which as `outhey_app` returned 1 of 2 seeded members
/// from both sides of a two-tenant pool, and `v1/warmup.rs` hid the foreign
/// tenant's address afterwards in the view layer. Both halves now live in
/// `0208`: the function is the only thing that reads the table across tenants,
/// and it returns no address and no sending domain for a row this workspace
/// does not own.
///
/// `workspace` must be the workspace the connection's scope was built with —
/// the function refuses any other, so passing one is a boundary rather than a
/// request.
// outhey:cross-tenant-ok an instance-scoped pool's members belong to several
// workspaces by construction; the rows are redacted inside the database by the
// `0208` definer function this calls, which takes the caller's workspace and
// returns another tenant's member without its address or sending domain.
pub async fn pool_members(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pool: WarmupPoolId,
) -> Result<Vec<PoolMemberRow>, DbError> {
    sqlx::query_as::<_, PoolMemberRow>(
        "select id, mailbox_id, same_workspace, state, receive_cap_per_day, \
                received_today, esp, email, sending_domain \
           from tp_warmup_pool_roster($1, $2)",
    )
    .bind(pool.as_uuid())
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// The pairing planner's candidates for one pool.
///
/// The same cross-tenant read as [`pool_members`] with a different column set:
/// domains but no addresses. See [`PoolCandidateRow`] for why the two are not
/// one function.
// outhey:cross-tenant-ok an instance-scoped pool's members belong to several
// workspaces by construction; the rows are redacted inside the database by the
// `0208` definer function this calls, which returns a partner's sending domain
// — the never-pair-inside-one-domain rule compares against it — and never an
// address.
pub async fn pool_pairing_candidates(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pool: WarmupPoolId,
) -> Result<Vec<PoolCandidateRow>, DbError> {
    sqlx::query_as::<_, PoolCandidateRow>(
        "select mailbox_id, workspace_id, esp, sending_domain, receive_headroom \
           from tp_warmup_pool_pairing_candidates($1, $2)",
    )
    .bind(pool.as_uuid())
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What a pool is actually made of.
///
/// The honesty widget of design-ux-flows §2.5.5: `N mailboxes · M providers ·
/// K domains`, with a concentration warning. Six Google mailboxes on domains
/// you own tell you very little about how other providers will treat this mail,
/// and the product says so rather than reporting a placement percentage as if
/// it generalised.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, sqlx::FromRow, serde::Serialize)]
pub struct PoolComposition {
    /// Active participants.
    pub participants: i64,
    /// Distinct ESPs among them.
    pub providers: i64,
    /// Distinct sending domains among them.
    pub domains: i64,
}

impl PoolComposition {
    /// Is this pool concentrated enough that its placement number generalises
    /// poorly?
    ///
    /// One provider, or fewer than two domains, means every measurement is
    /// really a measurement of one relationship. The thresholds are named
    /// constants rather than magic numbers, and they are conventions rather
    /// than measurements.
    #[must_use]
    pub const fn is_concentrated(&self) -> bool {
        self.providers <= 1 || self.domains < MIN_DOMAINS_FOR_DIVERSITY
    }
}

/// Below this many distinct sending domains a pool's placement figure is
/// measuring one relationship. A convention, not a measurement.
pub const MIN_DOMAINS_FOR_DIVERSITY: i64 = 2;

/// Count a pool's participants, providers and domains.
///
/// Three counts and no values, which is why every participant may have them:
/// the widget's whole job is to tell a workspace how concentrated the pool it
/// is warming in actually is. Before task #69 a participant was told `1 · 1 · 1`
/// about a two-tenant pool — a wrong number presented as a fact, which is worse
/// than the honesty widget refusing to answer.
// outhey:cross-tenant-ok an instance-scoped pool's members belong to several
// workspaces by construction; the `0208` definer function this calls returns
// counts rather than rows, so no other tenant's address, domain or workspace id
// is disclosed by it.
pub async fn pool_composition(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    pool: WarmupPoolId,
) -> Result<PoolComposition, DbError> {
    sqlx::query_as::<_, PoolComposition>(
        "select participants, providers, domains \
           from tp_warmup_pool_composition($1, $2)",
    )
    .bind(pool.as_uuid())
    .bind(workspace.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

// ── per-mailbox settings ────────────────────────────────────────────────────

/// One row of `warmup_setting`.
#[derive(Debug, Clone, sqlx::FromRow)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "a one-to-one mirror of the `warmup_setting` columns, which are independent \
              operator toggles rather than a state machine; folding them into enums here \
              would put the row struct out of step with the table it decodes from"
)]
pub struct SettingRow {
    /// The mailbox this configures.
    pub mailbox_id: MailboxId,
    /// The tenant.
    pub workspace_id: WorkspaceId,
    /// Which pool it exchanges with.
    pub pool_id: Option<WarmupPoolId>,
    /// Whether warmup runs.
    pub enabled: bool,
    /// Where the ramp starts.
    pub ramp_start: i32,
    /// Multiplicative growth per accrued day.
    pub ramp_growth: f64,
    /// Additive growth per accrued day.
    pub increase_by_day: i32,
    /// The ceiling.
    pub daily_limit: i32,
    /// The day the curve flattens.
    pub plateau_from_day: i32,
    /// Whether the operator skipped the ramp.
    pub disable_slow_warmup: bool,
    /// Share of warmup mail that receives a pool reply.
    pub reply_rate_pct: i16,
    /// Share that is opened.
    pub open_rate_pct: i16,
    /// Share of pool mail found in spam that is rescued.
    pub spam_protection_pct: i16,
    /// Share marked important.
    pub mark_important_pct: i16,
    /// Whether dwell is simulated before marking read.
    pub read_emulation: bool,
    /// Whether weekends are skipped entirely.
    pub weekdays_only: bool,
    /// How much weekend volume is damped instead — zero weekend traffic is
    /// itself a machine signature.
    pub weekend_damping_pct: i16,
    /// How much holiday volume is damped.
    pub holiday_damping_pct: i16,
    /// The IANA region key holiday damping follows.
    pub holiday_calendar: Option<String>,
    /// Days before two mailboxes may pair again.
    pub pair_cooldown_days: i16,
    /// How much more a mailbox may receive than it sends.
    pub receive_cap_multiplier: f64,
    /// Whether the tracking host rides along inside warmup mail.
    pub warm_tracking_domain: bool,
    /// Floor of the steady-state maintenance volume.
    pub steady_state_floor: i32,
    /// Share of campaign volume the steady state tracks.
    pub steady_state_share: f64,
    /// Ceiling of the steady-state maintenance volume.
    pub steady_state_ceiling: i32,
    /// When a protection rule turned warmup off.
    pub auto_disabled_at: Option<DateTime<Utc>>,
    /// Why.
    pub auto_disabled_reason: Option<String>,
    /// When warmup started.
    pub started_at: Option<DateTime<Utc>>,
}

/// The columns a settings read selects.
macro_rules! setting_columns {
    () => {
        "mailbox_id, workspace_id, pool_id, enabled, ramp_start, \
         ramp_growth::float8 as ramp_growth, increase_by_day, daily_limit, \
         plateau_from_day, disable_slow_warmup, reply_rate_pct, open_rate_pct, \
         spam_protection_pct, mark_important_pct, read_emulation, weekdays_only, \
         weekend_damping_pct, holiday_damping_pct, holiday_calendar, pair_cooldown_days, \
         receive_cap_multiplier::float8 as receive_cap_multiplier, warm_tracking_domain, \
         steady_state_floor, steady_state_share::float8 as steady_state_share, \
         steady_state_ceiling, auto_disabled_at, auto_disabled_reason, started_at"
    };
}

/// A mailbox's warmup settings, creating the defaults row on first read.
pub async fn settings(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<SettingRow, DbError> {
    sqlx::query_as::<_, SettingRow>(concat!(
        "insert into warmup_setting (mailbox_id, workspace_id) values ($2, $1) \
         on conflict (mailbox_id) do update set updated_at = warmup_setting.updated_at \
         returning ",
        setting_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// A partial update of the warmup settings.
///
/// Same `Option` discipline as the mailbox patch: absent means unchanged. There
/// is no field here whose "cleared" state differs from its default, so a single
/// `Option` layer is enough — except `holiday_calendar`, which genuinely has
/// one.
#[derive(Debug, Clone, Default)]
#[allow(
    clippy::option_option,
    reason = "only `holiday_calendar` carries the extra layer, and it needs all three \
              states: absent = leave unchanged, Some(None) = clear the region, \
              Some(Some(v)) = set it. There is no sentinel string that means \
              'no calendar' without colliding with a real region name"
)]
pub struct SettingPatch {
    /// Which pool to exchange with.
    pub pool_id: Option<WarmupPoolId>,
    /// Where the ramp starts.
    pub ramp_start: Option<i32>,
    /// Additive growth per accrued day.
    pub increase_by_day: Option<i32>,
    /// The ceiling.
    pub daily_limit: Option<i32>,
    /// Skip the ramp.
    pub disable_slow_warmup: Option<bool>,
    /// Share that receives a reply.
    pub reply_rate_pct: Option<i16>,
    /// Share that is opened.
    pub open_rate_pct: Option<i16>,
    /// Share rescued from spam.
    pub spam_protection_pct: Option<i16>,
    /// Share marked important.
    pub mark_important_pct: Option<i16>,
    /// Simulate dwell.
    pub read_emulation: Option<bool>,
    /// Skip weekends entirely.
    pub weekdays_only: Option<bool>,
    /// Damp weekends instead.
    pub weekend_damping_pct: Option<i16>,
    /// The holiday region, `Some(None)` to clear.
    pub holiday_calendar: Option<Option<String>>,
    /// Include the tracking host inside warmup mail.
    pub warm_tracking_domain: Option<bool>,
}

impl SettingPatch {
    /// Does this patch ask for any change at all?
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pool_id.is_none()
            && self.ramp_start.is_none()
            && self.increase_by_day.is_none()
            && self.daily_limit.is_none()
            && self.disable_slow_warmup.is_none()
            && self.reply_rate_pct.is_none()
            && self.open_rate_pct.is_none()
            && self.spam_protection_pct.is_none()
            && self.mark_important_pct.is_none()
            && self.read_emulation.is_none()
            && self.weekdays_only.is_none()
            && self.weekend_damping_pct.is_none()
            && self.holiday_calendar.is_none()
            && self.warm_tracking_domain.is_none()
    }
}

/// Apply a patch to the row locked by [`settings`] in this transaction.
pub async fn patch_settings(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    current: SettingRow,
    patch: &SettingPatch,
) -> Result<SettingRow, DbError> {
    if patch.is_empty() {
        return Ok(current);
    }
    sqlx::query_as::<_, SettingRow>(concat!(
        "update warmup_setting set \
            pool_id = coalesce($3, pool_id), \
            ramp_start = coalesce($4, ramp_start), \
            increase_by_day = coalesce($5, increase_by_day), \
            daily_limit = coalesce($6, daily_limit), \
            disable_slow_warmup = coalesce($7, disable_slow_warmup), \
            reply_rate_pct = coalesce($8, reply_rate_pct), \
            open_rate_pct = coalesce($9, open_rate_pct), \
            spam_protection_pct = coalesce($10, spam_protection_pct), \
            mark_important_pct = coalesce($11, mark_important_pct), \
            read_emulation = coalesce($12, read_emulation), \
            weekdays_only = coalesce($13, weekdays_only), \
            weekend_damping_pct = coalesce($14, weekend_damping_pct), \
            holiday_calendar = case when $15 then $16 else holiday_calendar end, \
            warm_tracking_domain = coalesce($17, warm_tracking_domain), \
            updated_at = now() \
          where workspace_id = $1 and mailbox_id = $2 \
         returning ",
        setting_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(current.mailbox_id.as_uuid())
    .bind(patch.pool_id.map(|id| id.as_uuid()))
    .bind(patch.ramp_start)
    .bind(patch.increase_by_day)
    .bind(patch.daily_limit)
    .bind(patch.disable_slow_warmup)
    .bind(patch.reply_rate_pct)
    .bind(patch.open_rate_pct)
    .bind(patch.spam_protection_pct)
    .bind(patch.mark_important_pct)
    .bind(patch.read_emulation)
    .bind(patch.weekdays_only)
    .bind(patch.weekend_damping_pct)
    .bind(patch.holiday_calendar.is_some())
    .bind(patch.holiday_calendar.clone().flatten())
    .bind(patch.warm_tracking_domain)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Turn warmup on, attaching a pool.
///
/// The schema's `warmup_setting_enabled_needs_pool` constraint means "enabled
/// with no pool" is unrepresentable, so a mailbox can never be warming against
/// nothing.
pub async fn enable(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    pool: WarmupPoolId,
    at: DateTime<Utc>,
) -> Result<SettingRow, DbError> {
    settings(&mut *conn, workspace, mailbox).await?;
    sqlx::query_as::<_, SettingRow>(concat!(
        "update warmup_setting \
            set enabled = true, pool_id = $3, \
                started_at = coalesce(started_at, $4), \
                auto_disabled_at = null, auto_disabled_reason = null, updated_at = now() \
          where workspace_id = $1 and mailbox_id = $2 \
         returning ",
        setting_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(pool.as_uuid())
    .bind(at)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Turn warmup off, recording why.
pub async fn disable(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    auto_reason: Option<&str>,
    at: DateTime<Utc>,
) -> Result<SettingRow, DbError> {
    settings(&mut *conn, workspace, mailbox).await?;
    sqlx::query_as::<_, SettingRow>(concat!(
        "update warmup_setting \
            set enabled = false, \
                auto_disabled_at = case when $3::text is null then null else $4 end, \
                auto_disabled_reason = $3, updated_at = now() \
          where workspace_id = $1 and mailbox_id = $2 \
         returning ",
        setting_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(auto_reason)
    .bind(at)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One workspace's mailboxes with warmup enabled, for the daily planner.
///
/// # Why this takes a workspace
///
/// It used to read every workspace's enrolments in one statement under a bare
/// `WorkspaceScope::system()`, which returns **zero rows** as `outhey_app`:
/// both `warmup_setting_tenant` and `mailbox_tenant` are plain
/// `workspace_id = tp_current_workspace()`, and that scope leaves
/// `app.workspace_id` empty. The pairing tick found nobody enrolled, so no
/// pairing was ever planned, every enrolled mailbox stayed on ramp day one and
/// the readiness gate could never clear — with the tick reporting success
/// throughout. Only the shipped deployment's `rolbypassrls` superuser made the
/// old shape work.
///
/// The planner now enumerates `workspace` — the one table a bare system scope
/// can read — and calls this once per workspace under
/// `WorkspaceScope::system_for`. The triple still carries its workspace so the
/// caller's enqueue keeps its tenancy without a second lookup.
///
/// The join to `mailbox` is scoped by the same `$1` rather than left to the
/// policy alone: a `warmup_setting` row and its mailbox always share a
/// workspace, and saying so in the statement keeps the boundary readable
/// without depending on which scope the caller happened to apply.
pub async fn enabled_mailboxes(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    after: Option<MailboxId>,
    limit: i64,
) -> Result<Vec<(WorkspaceId, MailboxId, WarmupPoolId)>, DbError> {
    sqlx::query_as::<_, (WorkspaceId, MailboxId, WarmupPoolId)>(
        "select s.workspace_id, s.mailbox_id, s.pool_id \
           from warmup_setting s \
           join mailbox m on m.id = s.mailbox_id and m.workspace_id = s.workspace_id \
          where s.workspace_id = $1 and s.enabled and s.pool_id is not null \
            and m.deleted_at is null and m.retired_at is null and m.status = 'active' \
            and ($3::uuid is null or s.mailbox_id > $3) \
          order by s.mailbox_id limit $2",
    )
    .bind(workspace.as_uuid())
    .bind(limit)
    .bind(after)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── filter tags ─────────────────────────────────────────────────────────────

/// The current filter tag for a mailbox.
///
/// Versioned with an effective window rather than overwritten, because
/// regenerating a tag must not orphan mail already in flight: a message sent
/// under the old tag still has to be findable by the rescue poller.
pub async fn current_filter_tag(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<Option<(String, DateTime<Utc>)>, DbError> {
    sqlx::query_as::<_, (String, DateTime<Utc>)>(
        "select tag, effective_from from warmup_filter_tag \
          where workspace_id = $1 and mailbox_id = $2 and is_current",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Close the current tag and open a new one.
///
/// Two statements, one transaction: the partial unique index permits exactly
/// one current tag per mailbox, so the close must land first.
pub async fn rotate_filter_tag(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    tag: &str,
    by: Option<UserId>,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update warmup_filter_tag set is_current = false, effective_to = $3 \
          where workspace_id = $1 and mailbox_id = $2 and is_current",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(at)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "insert into warmup_filter_tag \
           (id, workspace_id, mailbox_id, tag, effective_from, regenerated_by) \
         values ($1,$2,$3,$4,$5,$6)",
    )
    .bind(WarmupFilterTagId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(tag)
    .bind(at)
    .bind(by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?;
    Ok(())
}

/// One provider's filter recipe, rendered with the mailbox's current tag.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct FilterRecipeRow {
    /// Which provider it is written for.
    pub provider: String,
    /// The recipe's headline.
    pub title: String,
    /// Ordered steps, each `{n, text, note?}`.
    pub steps: serde_json::Value,
    /// The rule text, with `{tag}` still to substitute.
    pub filter_query: String,
    /// The folder the rule should file into.
    pub target_folder: String,
    /// The caveat, e.g. "leave spam filtering alone".
    pub caveat: Option<String>,
}

/// The filter recipes this instance ships.
// outhey:cross-tenant-ok `warmup_filter_recipe` is a seeded instance catalogue
// registered in `rls_exempt_table`; it holds no tenant data.
pub async fn filter_recipes(
    conn: &mut PgConnection,
    provider: Option<&str>,
) -> Result<Vec<FilterRecipeRow>, DbError> {
    sqlx::query_as::<_, FilterRecipeRow>(
        "select distinct on (provider) provider, title, steps, filter_query, \
                target_folder, caveat \
           from warmup_filter_recipe \
          where active and ($1::text is null or provider = $1) \
          order by provider, version desc",
    )
    .bind(provider)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

// ── pairings ────────────────────────────────────────────────────────────────

/// One planned pairing for one day.
#[derive(Debug, Clone)]
pub struct NewPairing {
    /// The id.
    pub id: WarmupPairingId,
    /// The sender's workspace.
    pub workspace_id: WorkspaceId,
    /// The recipient's workspace, which may differ inside an instance pool.
    pub recipient_workspace_id: WorkspaceId,
    /// The pool.
    pub pool_id: WarmupPoolId,
    /// Who sends.
    pub sender_mailbox_id: MailboxId,
    /// Who receives.
    pub recipient_mailbox_id: MailboxId,
    /// The day.
    pub paired_on: NaiveDate,
    /// How many messages this pairing carries.
    pub planned_count: i16,
    /// Sender's ESP.
    pub sender_esp: Option<String>,
    /// Recipient's ESP.
    pub recipient_esp: Option<String>,
    /// Sender's domain.
    pub sender_domain: String,
    /// Recipient's domain. The schema refuses to let this equal the sender's.
    pub recipient_domain: String,
    /// How many times these two have paired before.
    pub pair_count_to_date: i32,
}

/// Store a day's pairings.
///
/// `on conflict do nothing` on `(pool_id, sender, recipient, day)`: replanning
/// a day that was already planned is idempotent, which is what makes the
/// planner safe to run twice.
pub async fn insert_pairings(
    conn: &mut PgConnection,
    pairings: &[NewPairing],
) -> Result<u64, DbError> {
    let mut written = 0_u64;
    for pairing in pairings {
        let result = sqlx::query(
            "insert into warmup_pairing \
               (id, workspace_id, recipient_workspace_id, pool_id, sender_mailbox_id, \
                recipient_mailbox_id, paired_on, planned_count, sender_esp, recipient_esp, \
                sender_domain, recipient_domain, pair_count_to_date) \
             values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) \
             on conflict (pool_id, sender_mailbox_id, recipient_mailbox_id, paired_on) \
             do nothing",
        )
        .bind(pairing.id.as_uuid())
        .bind(pairing.workspace_id.as_uuid())
        .bind(pairing.recipient_workspace_id.as_uuid())
        .bind(pairing.pool_id.as_uuid())
        .bind(pairing.sender_mailbox_id.as_uuid())
        .bind(pairing.recipient_mailbox_id.as_uuid())
        .bind(pairing.paired_on)
        .bind(pairing.planned_count)
        .bind(pairing.sender_esp.as_deref())
        .bind(pairing.recipient_esp.as_deref())
        .bind(&pairing.sender_domain)
        .bind(&pairing.recipient_domain)
        .bind(pairing.pair_count_to_date)
        .execute(&mut *conn)
        .await?;
        written = written.saturating_add(result.rows_affected());
    }
    Ok(written)
}

/// When each partner last paired with this sender, for the cooldown rule.
///
/// Returned as a map rather than checked per candidate, because the pairing
/// planner considers every member of the pool and one query beats N.
pub async fn recent_partners(
    conn: &mut PgConnection,
    sender: MailboxId,
    since: NaiveDate,
) -> Result<Vec<(MailboxId, NaiveDate)>, DbError> {
    // outhey:cross-tenant-ok an instance-scoped pool's partners span workspaces;
    // `warmup_pairing`'s read policy admits either side of the pair.
    sqlx::query_as::<_, (MailboxId, NaiveDate)>(
        "select recipient_mailbox_id, max(paired_on) \
           from warmup_pairing where sender_mailbox_id = $1 and paired_on >= $2 \
          group by recipient_mailbox_id",
    )
    .bind(sender.as_uuid())
    .bind(since)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// How many distinct partner domains this mailbox has engaged since `since`.
///
/// The evidence behind the `distinct_partner_domains` readiness gate: a pool
/// where every partner is on one domain is one relationship, not eight.
pub async fn distinct_partner_domains(
    conn: &mut PgConnection,
    sender: MailboxId,
    since: NaiveDate,
) -> Result<i64, DbError> {
    // outhey:cross-tenant-ok see `recent_partners`.
    let (count,): (i64,) = sqlx::query_as(
        "select count(distinct recipient_domain) from warmup_pairing \
          where sender_mailbox_id = $1 and paired_on >= $2",
    )
    .bind(sender.as_uuid())
    .bind(since)
    .fetch_one(conn)
    .await?;
    Ok(count)
}

// ── messages ────────────────────────────────────────────────────────────────

/// One warmup message to write.
#[derive(Debug, Clone)]
pub struct NewWarmupMessage {
    /// The id.
    pub id: WarmupMessageId,
    /// The sender's workspace.
    pub workspace_id: WorkspaceId,
    /// The recipient's workspace.
    pub recipient_workspace_id: WorkspaceId,
    /// The pool.
    pub pool_id: WarmupPoolId,
    /// The pairing this belongs to.
    pub pairing_id: Option<WarmupPairingId>,
    /// Who sent.
    pub sender_mailbox_id: MailboxId,
    /// Who received.
    pub recipient_mailbox_id: MailboxId,
    /// The thread root, which is this row's own id for a first message.
    pub thread_root_id: WarmupMessageId,
    /// The parent, for a reply.
    pub in_reply_to_id: Option<WarmupMessageId>,
    /// 1 for a first message.
    pub depth: i16,
    /// Our own `Message-ID`.
    pub message_id: String,
    /// The parent's `Message-ID`.
    pub parent_message_id: Option<String>,
    /// The filter tag in force when it was sent.
    pub filter_tag: String,
    /// The `X-TP-Warm` HMAC, which recognises our own traffic without content
    /// matching. Never signed into DKIM `h=`, never present on campaign mail.
    pub warm_header_hmac: String,
    /// Which subject template was used.
    pub subject_template_key: Option<String>,
    /// Which body template was used.
    pub body_template_key: Option<String>,
    /// Whether the tracking host rode along.
    pub carries_tracking_domain: bool,
    /// Which tracking host.
    pub tracking_domain_id: Option<TrackingDomainId>,
    /// When it went out.
    pub sent_at: DateTime<Utc>,
    /// `sent` | `failed` | `skipped`.
    pub send_status: String,
    /// The failure, when there was one.
    pub send_error: Option<serde_json::Value>,
    /// When the receiver side should look for it.
    pub next_probe_at: Option<DateTime<Utc>>,
}

/// Write a warmup message.
pub async fn insert_message(
    conn: &mut PgConnection,
    new: &NewWarmupMessage,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into warmup_message \
           (id, workspace_id, recipient_workspace_id, pool_id, pairing_id, \
            sender_mailbox_id, recipient_mailbox_id, thread_root_id, in_reply_to_id, depth, \
            message_id, parent_message_id, filter_tag, warm_header_hmac, \
            subject_template_key, body_template_key, carries_tracking_domain, \
            tracking_domain_id, sent_at, send_status, send_error, next_probe_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)",
    )
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(new.recipient_workspace_id.as_uuid())
    .bind(new.pool_id.as_uuid())
    .bind(new.pairing_id.map(|id| id.as_uuid()))
    .bind(new.sender_mailbox_id.as_uuid())
    .bind(new.recipient_mailbox_id.as_uuid())
    .bind(new.thread_root_id.as_uuid())
    .bind(new.in_reply_to_id.map(|id| id.as_uuid()))
    .bind(new.depth)
    .bind(&new.message_id)
    .bind(new.parent_message_id.as_deref())
    .bind(&new.filter_tag)
    .bind(&new.warm_header_hmac)
    .bind(new.subject_template_key.as_deref())
    .bind(new.body_template_key.as_deref())
    .bind(new.carries_tracking_domain)
    .bind(new.tracking_domain_id.map(|id| id.as_uuid()))
    .bind(new.sent_at)
    .bind(&new.send_status)
    .bind(new.send_error.as_ref())
    .bind(new.next_probe_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record where a warmup message landed.
///
/// `placement` is never guessed: it is the folder the receiving side actually
/// found the message in, over that mailbox's own IMAP or API connection.
pub async fn record_placement(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: WarmupMessageId,
    sent_at: DateTime<Utc>,
    placement: &str,
    folder: Option<&str>,
    authentication_results: Option<&str>,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update warmup_message \
            set placement = $4, placement_at = $7, placement_folder = $5, \
                authentication_results = coalesce($6, authentication_results), \
                next_probe_at = null \
          where recipient_workspace_id = $1 and id = $2 and sent_at = $3",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(sent_at)
    .bind(placement)
    .bind(folder)
    .bind(authentication_results)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record a successful rescue.
pub async fn record_rescue(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: WarmupMessageId,
    sent_at: DateTime<Utc>,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update warmup_message set rescued = true, rescued_at = $4 \
          where recipient_workspace_id = $1 and id = $2 and sent_at = $3 \
            and placement in ('spam','promotions','updates','social','other_folder')",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(sent_at)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// A delivered warmup message whose placement is still unknown.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct PendingPlacementRow {
    /// The message.
    pub id: WarmupMessageId,
    /// Its partition key.
    pub sent_at: DateTime<Utc>,
    /// The receiving workspace.
    pub recipient_workspace_id: WorkspaceId,
    /// The receiving mailbox.
    pub recipient_mailbox_id: MailboxId,
    /// Our own `Message-ID`, which is how the receiver finds it.
    pub message_id: String,
    /// The tag in force when it was sent, so a rotated tag still matches.
    pub filter_tag: String,
    /// How many times we have already looked.
    pub probe_attempts: i16,
}

/// Messages the rescue poller should look for.
// outhey:cross-tenant-ok the rescue poller runs instance-wide; every dispatched job
// carries the recipient's workspace.
pub async fn due_for_placement_probe(
    conn: &mut PgConnection,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<Vec<PendingPlacementRow>, DbError> {
    sqlx::query_as::<_, PendingPlacementRow>(
        "select id, sent_at, recipient_workspace_id, recipient_mailbox_id, message_id, \
                filter_tag, probe_attempts \
           from warmup_message \
          where placement = 'pending' and send_status = 'sent' \
            and next_probe_at is not null and next_probe_at <= $1 \
          order by next_probe_at limit $2",
    )
    .bind(now)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Push a placement probe out, having failed to find the message this time.
pub async fn defer_placement_probe(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: WarmupMessageId,
    sent_at: DateTime<Utc>,
    next_probe_at: Option<DateTime<Utc>>,
    give_up: bool,
) -> Result<(), DbError> {
    sqlx::query(
        "update warmup_message \
            set probe_attempts = probe_attempts + 1, \
                next_probe_at = $4, \
                placement = case when $5 then 'undelivered' else placement end, \
                placement_at = case when $5 then now() else placement_at end \
          where recipient_workspace_id = $1 and id = $2 and sent_at = $3",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(sent_at)
    .bind(next_probe_at)
    .bind(give_up)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record one attempted rescue action with the server's own answer.
#[allow(
    clippy::too_many_arguments,
    reason = "the audit row's own columns; this is the evidence trail behind \
              spam_protection_pct and it is written from exactly one place"
)]
pub async fn insert_rescue_action(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    message: WarmupMessageId,
    message_sent_at: DateTime<Utc>,
    recipient_mailbox: MailboxId,
    attempt_no: i16,
    action: &str,
    method: &str,
    found_in_folder: Option<&str>,
    ok: bool,
    server_response: Option<&str>,
    error: Option<&str>,
    latency_ms: Option<i32>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into warmup_rescue_action \
           (id, workspace_id, warmup_message_id, warmup_message_sent_at, \
            recipient_mailbox_id, attempt_no, action, method, found_in_folder, ok, \
            server_response, error, latency_ms) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)",
    )
    .bind(WarmupRescueActionId::new().as_uuid())
    .bind(workspace.as_uuid())
    .bind(message.as_uuid())
    .bind(message_sent_at)
    .bind(recipient_mailbox.as_uuid())
    .bind(attempt_no)
    .bind(action)
    .bind(method)
    .bind(found_in_folder)
    .bind(ok)
    .bind(server_response)
    .bind(error)
    .bind(latency_ms)
    .execute(conn)
    .await?;
    Ok(())
}

// ── analytics ───────────────────────────────────────────────────────────────

/// One day of warmup analytics for one mailbox.
///
/// `warmup_analytics` reads this table, never `warmup_message`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct DailyStatRow {
    /// The day.
    pub on_date: NaiveDate,
    /// Messages sent.
    pub sent: i32,
    /// Messages received.
    pub received: i32,
    /// Replies sent back.
    pub replied: i32,
    /// Landed in the inbox.
    pub landed_inbox: i32,
    /// Landed in spam.
    pub landed_spam: i32,
    /// Landed in a promotions-style tab.
    pub landed_promotions: i32,
    /// Landed somewhere else.
    pub landed_other: i32,
    /// Rescued out of spam.
    pub rescued_from_spam: i32,
    /// Never found.
    pub not_found: i32,
    /// Still being looked for.
    pub still_pending: i32,
    /// **`None` when nothing has resolved.** An unmeasured ratio is never
    /// rendered as a number.
    pub placement_ratio: Option<f64>,
    /// Pool size when this was computed, so the caveat can name the pool the
    /// number was measured against rather than today's pool.
    pub pool_participant_count: i32,
    /// Distinct providers in that pool.
    pub pool_provider_count: i32,
    /// Distinct domains in that pool.
    pub pool_domain_count: i32,
    /// Which cap bound the day's volume.
    pub volume_capped_by: Option<String>,
}

/// Recompute one day's rollup from the message rows.
///
/// Idempotent, so the nightly job and the incremental update on placement
/// resolution can both call it.
pub async fn recompute_daily_stat(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    on_date: NaiveDate,
    composition: PoolComposition,
    volume_capped_by: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into warmup_daily_stat \
           (workspace_id, mailbox_id, on_date, pool_id, sent, received, replied, \
            landed_inbox, landed_spam, landed_promotions, landed_other, rescued_from_spam, \
            not_found, still_pending, pool_participant_count, pool_provider_count, \
            pool_domain_count, volume_capped_by) \
         select $1, $2, $3, \
                (select pool_id from warmup_setting where mailbox_id = $2), \
                count(*) filter (where sender_mailbox_id = $2 and send_status = 'sent'), \
                count(*) filter (where recipient_mailbox_id = $2 and send_status = 'sent'), \
                count(*) filter (where recipient_mailbox_id = $2 and replied_at is not null), \
                count(*) filter (where sender_mailbox_id = $2 and placement = 'inbox'), \
                count(*) filter (where sender_mailbox_id = $2 and placement = 'spam'), \
                count(*) filter (where sender_mailbox_id = $2 and placement = 'promotions'), \
                count(*) filter (where sender_mailbox_id = $2 \
                                   and placement in ('updates','social','other_folder')), \
                count(*) filter (where sender_mailbox_id = $2 and rescued), \
                count(*) filter (where sender_mailbox_id = $2 and placement = 'undelivered'), \
                count(*) filter (where sender_mailbox_id = $2 and placement = 'pending'), \
                $4, $5, $6, $7 \
           from warmup_message \
          where sent_at >= $3::date and sent_at < ($3::date + 1) \
            and (sender_mailbox_id = $2 or recipient_mailbox_id = $2) \
         on conflict (mailbox_id, on_date) do update \
            set sent = excluded.sent, received = excluded.received, \
                replied = excluded.replied, landed_inbox = excluded.landed_inbox, \
                landed_spam = excluded.landed_spam, \
                landed_promotions = excluded.landed_promotions, \
                landed_other = excluded.landed_other, \
                rescued_from_spam = excluded.rescued_from_spam, \
                not_found = excluded.not_found, still_pending = excluded.still_pending, \
                pool_participant_count = excluded.pool_participant_count, \
                pool_provider_count = excluded.pool_provider_count, \
                pool_domain_count = excluded.pool_domain_count, \
                volume_capped_by = excluded.volume_capped_by, \
                computed_at = now()",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(on_date)
    .bind(i32::try_from(composition.participants).unwrap_or(i32::MAX))
    .bind(i32::try_from(composition.providers).unwrap_or(i32::MAX))
    .bind(i32::try_from(composition.domains).unwrap_or(i32::MAX))
    .bind(volume_capped_by)
    .execute(conn)
    .await?;
    Ok(())
}

/// A mailbox's warmup analytics series.
pub async fn daily_stats(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
    from: NaiveDate,
    to: NaiveDate,
) -> Result<Vec<DailyStatRow>, DbError> {
    sqlx::query_as::<_, DailyStatRow>(
        "select on_date, sent, received, replied, landed_inbox, landed_spam, \
                landed_promotions, landed_other, rescued_from_spam, not_found, \
                still_pending, placement_ratio::float8 as placement_ratio, \
                pool_participant_count, pool_provider_count, pool_domain_count, \
                volume_capped_by \
           from warmup_daily_stat \
          where workspace_id = $1 and mailbox_id = $2 and on_date between $3 and $4 \
          order by on_date",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .bind(from)
    .bind(to)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Cumulative warmup sends, for the `cumulative_pool_sends` readiness gate.
pub async fn cumulative_sends(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    mailbox: MailboxId,
) -> Result<i64, DbError> {
    let (count,): (Option<i64>,) = sqlx::query_as(
        "select sum(sent)::bigint from warmup_daily_stat \
          where workspace_id = $1 and mailbox_id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(mailbox.as_uuid())
    .fetch_one(conn)
    .await?;
    Ok(count.unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_provider_pool_is_concentrated_however_many_mailboxes_it_has() {
        // Six Google mailboxes on domains you own tell you very little about
        // how other providers will treat this mail. The widget has to say so.
        let composition = PoolComposition {
            participants: 6,
            providers: 1,
            domains: 6,
        };
        assert!(composition.is_concentrated());
    }

    #[test]
    fn a_single_domain_pool_is_concentrated_however_many_providers_it_has() {
        let composition = PoolComposition {
            participants: 4,
            providers: 3,
            domains: 1,
        };
        assert!(composition.is_concentrated());
    }

    #[test]
    fn a_mixed_pool_is_not_flagged() {
        let composition = PoolComposition {
            participants: 12,
            providers: 3,
            domains: 5,
        };
        assert!(!composition.is_concentrated());
    }

    #[test]
    fn an_empty_pool_is_concentrated_rather_than_silently_fine() {
        assert!(PoolComposition::default().is_concentrated());
    }

    #[test]
    fn an_empty_settings_patch_is_a_no_op() {
        assert!(SettingPatch::default().is_empty());
        let clearing = SettingPatch {
            holiday_calendar: Some(None),
            ..SettingPatch::default()
        };
        assert!(
            !clearing.is_empty(),
            "clearing the holiday calendar is a change, not an absence"
        );
    }

    #[test]
    fn warmup_sub_ids_are_distinct_and_chronological() {
        let first = WarmupMessageId::new();
        let second = WarmupMessageId::new();
        assert_ne!(first, second);
        assert!(first < second);
    }
}
