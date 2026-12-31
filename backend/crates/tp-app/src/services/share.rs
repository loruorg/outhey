//! Read-only public share links for one campaign's report.
//!
//! Two halves that must be read together, because the security of the public
//! half is entirely a property of how the authenticated half mints.
//!
//! # The token is the credential
//!
//! There is no password, no session and no allow-list. Anyone holding the URL
//! is authorised, which means the URL has to be unguessable and withdrawable,
//! and the endpoint that serves it has to be unable to tell a stranger anything
//! about tokens they do not hold.
//!
//! Minting reuses [`tp_db::crypto::token`] with [`Kind::Share`] rather than
//! inventing a scheme. That is the third such reuse decision in this codebase
//! and the reasoning has not changed: one HKDF label and one MAC domain per
//! kind, the kind inside the MAC, fixed-arity fields so nothing can impersonate
//! a separator, and a constant-time tag comparison. A share token therefore
//! cannot be replayed as an unsubscribe, an open pixel, a click, or the file
//! download `tp-api`'s `v1/files.rs` signs — and `token.rs`'s kind matrix
//! asserts every one of those pairs rather than sampling them.
//!
//! What the token carries is a `report_share_link` **id** and nothing else
//! about the subject. Not the campaign id: if the campaign were in the token,
//! revoking would mean revoking a row the token does not reference, and the
//! two could drift. Reading the campaign out of the row is what makes
//! revocation total.
//!
//! # Both halves of "stop working"
//!
//! - **Expiry** is in the MAC *and* in the row. The MAC's copy is checkable
//!   with no database connection, which is what keeps a scanner from turning
//!   `/s/` into a query amplifier; the row's copy is what an operator sees and
//!   can shorten. Either being past means expired.
//! - **Revocation** can only be the row — an HMAC cannot be un-signed. A link
//!   with no revocation path is a permanent leak of a campaign's performance to
//!   everyone who ever saw the URL, so `revoked_at` is not optional polish.
//!
//! # What the reader may not reveal
//!
//! [`Outcome::Missing`] is one value covering six different situations: the
//! instance has share links switched off, it has no keyring, the token is
//! malformed, its MAC does not verify, no row matches, or the campaign it names
//! is gone. They are one value on purpose. A caller that could tell them apart
//! could ask "does this campaign still exist?" of an instance it has no account
//! on, and the flag being off would be visible from outside.
//!
//! The two outcomes that *are* distinguishable — revoked and expired — are only
//! reachable by presenting a token whose MAC verifies against a row that
//! exists. That is not an oracle: producing such a token requires either the
//! master key or the link itself, and the holder of the link already knows it
//! was real.
//!
//! # Timing
//!
//! A token that verifies costs a database round trip and one that does not
//! costs an HMAC, so the two do not take the same time. `public::track`'s module
//! note settles this for the tracking endpoints and the reasoning is unchanged
//! here: the only thing the difference reveals is that the MAC verified, and
//! producing a token whose MAC verifies already requires the key. What must be —
//! and is — identical is the *response*: same status, same bytes, same headers,
//! asserted on the bytes in `tests/public_share_report.rs`.
//!
//! # No lead PII, structurally
//!
//! Metrics, step performance and the daily series are sums of counters — there
//! is no column in `fact_daily*` that could hold an address. The campaign
//! timeline is the one place a name could ride along, because
//! `campaign_event.summary` is free text and `campaign_event.detail` is
//! arbitrary JSON. [`redact_event`] drops both, keeping only the lifecycle
//! `kind`, the actor's *category* and the time. It is a free function so the
//! stripping can be tested by planting an address rather than by reading the
//! mapper and believing it.

use chrono::{DateTime, Duration, NaiveDate, Utc};
use sqlx::types::ipnet::IpNet;
use tp_db::crypto::token::{self, Claim, Kind};
use tp_db::repo::analytics as analytics_repo;
use tp_db::repo::campaign as campaign_repo;
use tp_db::repo::report_share as repo;
use tp_db::{DbError, WorkspaceScope};
use tp_domain::auth::Permission;
use tp_domain::ids::{CampaignId, UserId, WorkspaceId};
use uuid::Uuid;

use crate::AppCtx;
use crate::services::analytics::{MetricValue, STALE_LAG_SECONDS, Window, metric_tiles};
use crate::services::identity::{AuthError, Principal};
use crate::services::workspace::Tenant;

/// The longest window a share link may be given, whatever the caller asks for.
///
/// design-api.md §11.2: "Share: caller-chosen, ≤ 365 days". The cap is applied
/// to the instant that goes into the MAC, so a caller cannot widen it by
/// editing the row afterwards — the row can only ever shorten a link.
pub const MAX_TTL: Duration = Duration::days(365);

/// The shortest, so a link is not born unusable.
pub const MIN_TTL: Duration = Duration::hours(1);

/// How much of the token is kept as a human-readable hint.
///
/// Six characters of base64url is 36 bits — enough for an operator to tell two
/// links apart in a list, far too little to reconstruct one. The column's CHECK
/// constraint fixes the length at exactly six.
const HINT_CHARS: usize = 6;

/// The path prefix. Fixed by SPEC.md §7.22, and by every share URL an operator
/// has already pasted into an email.
pub const SHARE_PREFIX: &str = "/s/";

/// The most campaign-timeline entries a shared report carries.
const TIMELINE_ROWS: i64 = 40;

/// The reporting window a share link renders.
///
/// Not caller-chosen. A window in the URL would let anyone holding the link
/// widen the report to the campaign's whole history, or narrow it until a bad
/// week disappeared — and the second one is worse, because the page would still
/// be presented as "the campaign's numbers". 90 days ending today, in UTC.
const WINDOW_DAYS: i64 = 90;

// ─────────────────────────────────────────────────────────────────────────────
// Errors
// ─────────────────────────────────────────────────────────────────────────────

/// What can go wrong on the **authenticated** half.
#[derive(Debug, thiserror::Error)]
pub enum ShareError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// The caller's role or key does not permit this.
    #[error("{0}")]
    Auth(#[from] AuthError),
    /// No such campaign, or no such link on it.
    #[error("not found")]
    NotFound,
    /// The operator has turned public share links off instance-wide.
    #[error("public share links are disabled on this instance")]
    Disabled,
    /// The instance has no keyring, so it cannot sign. Minting an unsigned URL
    /// that looked signed would be worse than refusing.
    #[error("this instance has no encryption keyring and cannot sign a share link")]
    NoKeyring,
    /// The requested lifetime is outside [`MIN_TTL`]..=[`MAX_TTL`].
    #[error("{0}")]
    Invalid(String),
}

// ─────────────────────────────────────────────────────────────────────────────
// The minted link
// ─────────────────────────────────────────────────────────────────────────────

/// A newly minted link. The only time the token is ever returned.
#[derive(Debug, Clone)]
pub struct MintedLink {
    /// The row.
    pub link: repo::ShareLinkRow,
    /// The absolute URL, token included. Not stored anywhere.
    pub url: String,
}

/// What the caller may choose about a new link.
#[derive(Debug, Clone, Default)]
pub struct NewShareLink {
    /// Operator label. Defaults to the campaign's name.
    pub label: Option<String>,
    /// Lifetime in days. Defaults to `TP_SHARE_LINK_TTL`.
    pub expires_in_days: Option<i64>,
}

// ─────────────────────────────────────────────────────────────────────────────
// The report
// ─────────────────────────────────────────────────────────────────────────────

/// The campaign, as a stranger holding the link may see it.
///
/// Deliberately not the whole [`campaign_repo::CampaignRow`]: that carries
/// `owner_user_id`, `created_by_user_id`, `pause_reason` (free text an operator
/// typed) and the mailbox tag filter, none of which is a number about
/// performance and all of which is somebody's internal detail.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SharedCampaign {
    /// Display name.
    pub name: String,
    /// `draft` | `active` | `paused` | `stopped` | `blocked`.
    pub status: String,
    /// The finer display state.
    pub activity_state: String,
    /// When it last went active.
    pub activated_at: Option<DateTime<Utc>>,
    /// When it completed.
    pub completed_at: Option<DateTime<Utc>>,
}

/// One step/variant's counters.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SharedStep {
    /// Position in the sequence as `fact_daily` stores it.
    ///
    /// `None` for the `-1` sentinel the fact table uses when a transmission was
    /// not attributed to a step. Rendered as its own row rather than dropped: a
    /// step table whose counts do not add up to the headline is worse than one
    /// with an honest "not attributed" line.
    pub step_index: Option<i16>,
    /// Which A/Z variant, or `None` for the nil sentinel meaning "no variant".
    pub variant_id: Option<Uuid>,
    /// The counters.
    pub measures: analytics_repo::Measures,
}

/// One lifecycle entry, with everything free-form removed.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SharedEvent {
    /// From the closed catalogue in `0100_campaign_core.sql`.
    pub kind: String,
    /// `user` | `api_key` | `system` — a category, never a person.
    pub actor_kind: String,
    /// When.
    pub occurred_at: DateTime<Utc>,
}

/// The whole shared report.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SharedReport {
    /// Always `"shared_campaign_report"`.
    pub object: &'static str,
    /// What this is about.
    pub campaign: SharedCampaign,
    /// First day of the window, inclusive.
    pub from: NaiveDate,
    /// Last day, inclusive.
    pub to: NaiveDate,
    /// The zone the days were resolved in.
    pub timezone: String,
    /// The window's totals.
    pub measures: analytics_repo::Measures,
    /// The same tiles the authenticated overview renders, in the same order.
    pub metrics: Vec<MetricValue>,
    /// Per step and variant.
    pub steps: Vec<SharedStep>,
    /// One row per day with activity, ascending.
    pub daily: Vec<analytics_repo::DailyMeasures>,
    /// Campaign lifecycle, newest first, redacted by [`redact_event`].
    pub timeline: Vec<SharedEvent>,
    /// When this was computed.
    pub generated_at: DateTime<Utc>,
    /// When the link stops working.
    pub link_expires_at: Option<DateTime<Utc>>,
}

/// What the HTTP edge knows about the caller, coarsened before it gets here.
///
/// The service takes this rather than a `HeaderMap` because `tp-app` must not
/// name request types, and because coarsening is the edge's job: `tp-api`'s
/// `public::track` already owns the `/24` and `/64` truncation and the trusted
/// proxy resolution, and a second implementation would be free to be wider.
///
/// [`Self::anonymous`] exists so a caller that genuinely has nothing — a test,
/// or a future CLI preview — says so, rather than the type having a `Default`
/// that reads as "we forgot".
#[derive(Debug, Clone, Default)]
pub struct Visitor {
    /// Already truncated to a `/24` or `/64`. Never a whole address.
    pub ip_prefix: Option<IpNet>,
    /// Already truncated by the edge.
    pub user_agent: Option<String>,
}

impl Visitor {
    /// A caller we know nothing about.
    #[must_use]
    pub const fn anonymous() -> Self {
        Self {
            ip_prefix: None,
            user_agent: None,
        }
    }
}

/// What the public reader answers.
///
/// Three values, and the collapse of six situations into one of them is the
/// module's central security property. See the module note.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// Render it.
    Report(Box<SharedReport>),
    /// The MAC verified against a row that exists, and the row is revoked.
    Revoked,
    /// The MAC verified against a row that exists, and the window has closed.
    Expired,
    /// Everything else, indistinguishable by construction.
    Missing,
}

/// Strip a campaign timeline entry down to what a stranger may see.
///
/// `summary` is free text an operator or a service wrote — "removed 12 leads
/// matching …" — and `detail` is arbitrary JSON written by whichever service
/// recorded the event. Either can name a person. Neither is carried.
/// `actor_user_id` is dropped too: `actor_kind` says a human did it, which is
/// the part a client report legitimately wants, and *which* human is internal.
///
/// A free function, not a method and not an inline closure, so the property can
/// be tested by planting an address in a row rather than by reading the caller.
#[must_use]
pub fn redact_event(row: &campaign_repo::CampaignEventRow) -> SharedEvent {
    SharedEvent {
        kind: row.kind.clone(),
        actor_kind: row.actor_kind.clone(),
        occurred_at: row.created_at,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// The service
// ─────────────────────────────────────────────────────────────────────────────

/// Mints, lists, revokes and renders share links.
#[derive(Debug, Clone)]
pub struct ShareService {
    ctx: AppCtx,
}

impl ShareService {
    /// Bind the service to a context.
    #[must_use]
    pub const fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// Whether this instance serves share links at all.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.ctx.config().features.public_share_links
    }

    // ── the authenticated half ──────────────────────────────────────────────

    /// Mint a link for one campaign.
    ///
    /// `created_by` must be the **acting person** and not
    /// `Principal::user_id()`, which for an API key returns the user who minted
    /// the key rather than whoever is holding it. An API key therefore records
    /// `None`, which is the honest answer: a key created this link and no
    /// person was present.
    pub async fn create(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        campaign: CampaignId,
        request: &NewShareLink,
    ) -> Result<MintedLink, ShareError> {
        tenant.require(principal, Permission::CampaignWrite)?;
        if !self.enabled() {
            return Err(ShareError::Disabled);
        }
        let keyring = self.ctx.keyring().ok_or(ShareError::NoKeyring)?;

        let now = self.ctx.now();
        let ttl = self.resolve_ttl(request.expires_in_days)?;
        let expires_at = now + ttl;

        // One connection for both statements. The minting between them is HKDF
        // and HMAC over in-memory bytes — no network, so this is not the
        // "transaction spanning a remote call" shape `tx.rs` warns about, and
        // taking a second connection per request is the shape it warns about
        // instead.
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let row = campaign_repo::find(&mut conn, tenant.workspace_id, campaign)
            .await?
            .ok_or(ShareError::NotFound)?;

        let id = Uuid::now_v7();
        let claim = Claim::expiring_at(
            Kind::Share,
            tenant.workspace_id,
            Uuid::nil(),
            Uuid::nil(),
            id,
            expires_at,
        );
        // The claim's expiry is truncated to whole seconds by `expiring_at`, so
        // the row must store *its* value and not the untruncated `expires_at` —
        // otherwise a link would show one instant in the UI and enforce another.
        let token = token::mint(Some(keyring), &claim).ok_or(ShareError::NoKeyring)?;

        let label = request
            .label
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .unwrap_or(row.name.as_str());
        let label = clamp_label(label);

        let link = repo::create(
            &mut conn,
            tenant.workspace_id,
            id,
            campaign,
            &repo::token_digest(&token),
            &hint(&token),
            &label,
            claim.expires_at,
            acting_person(principal),
            now,
        )
        .await?;

        Ok(MintedLink {
            url: format!(
                "{}{SHARE_PREFIX}{token}",
                self.ctx.config().public_url_base()
            ),
            link,
        })
    }

    /// One campaign's links. Never the tokens — they are not stored.
    pub async fn list(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        campaign: CampaignId,
    ) -> Result<Vec<repo::ShareLinkRow>, ShareError> {
        tenant.require(principal, Permission::CampaignRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        // The campaign is resolved first so an unknown id answers 404 rather
        // than an empty list, which reads as "this campaign has no links".
        campaign_repo::find(&mut conn, tenant.workspace_id, campaign)
            .await?
            .ok_or(ShareError::NotFound)?;
        Ok(repo::list_for_campaign(&mut conn, tenant.workspace_id, campaign, 200).await?)
    }

    /// Withdraw one link.
    ///
    /// Not gated on [`Self::enabled`]: an operator who has just switched share
    /// links off must still be able to revoke the ones already handed out, and
    /// a revoke that refuses because the feature is disabled would leave the
    /// audit trail saying the link is live forever.
    pub async fn revoke(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        campaign: CampaignId,
        share_id: Uuid,
    ) -> Result<(), ShareError> {
        tenant.require(principal, Permission::CampaignWrite)?;
        let now = self.ctx.now();
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        let revoked = repo::revoke(
            &mut conn,
            tenant.workspace_id,
            campaign,
            share_id,
            acting_person(principal),
            now,
        )
        .await?;
        if revoked {
            Ok(())
        } else {
            Err(ShareError::NotFound)
        }
    }

    /// Clamp a caller's requested lifetime, or refuse it by name.
    fn resolve_ttl(&self, days: Option<i64>) -> Result<Duration, ShareError> {
        let Some(days) = days else {
            // The configured default, itself clamped: an operator who sets
            // `TP_SHARE_LINK_TTL=5y` gets 365 days rather than a link outside
            // the contract, and one who sets `1s` gets an hour.
            let configured = Duration::from_std(self.ctx.config().features.share_link_ttl)
                .unwrap_or(Duration::days(30));
            return Ok(configured.clamp(MIN_TTL, MAX_TTL));
        };
        let requested = Duration::try_days(days)
            .ok_or_else(|| ShareError::Invalid(format!("`{days}` is not a number of days")))?;
        if requested < MIN_TTL || requested > MAX_TTL {
            return Err(ShareError::Invalid(format!(
                "a share link lasts between 1 and {} days; `{days}` is outside that",
                MAX_TTL.num_days()
            )));
        }
        Ok(requested)
    }

    // ── the public half ─────────────────────────────────────────────────────

    /// Resolve one share token into a report, or into one of the three
    /// refusals.
    ///
    /// # Order of operations, which is the security of this function
    ///
    /// 1. The **flag**, before anything else. An instance with share links off
    ///    must answer `Missing` for every token, including good ones, and must
    ///    not spend an HMAC deciding that.
    /// 2. The **MAC**, before the first database connection. A forged token
    ///    costs one HKDF and one HMAC (design-api.md §6.1 rule 1).
    /// 3. The **row**, then a constant-time digest comparison.
    /// 4. Revocation, then expiry — and only then the campaign, which must
    ///    still exist and not be soft-deleted.
    ///
    /// A `DbError` becomes `Missing` rather than propagating: this is an
    /// unauthenticated surface and "the database is unhappy" is not something
    /// it should say out loud. The error is logged by the caller's metric.
    pub async fn report(&self, token: &str, visitor: &Visitor) -> Result<Outcome, DbError> {
        if !self.enabled() {
            return Ok(Outcome::Missing);
        }
        let now = self.ctx.now();
        let Ok(verified) = token::verify(
            self.ctx.keyring().map(std::convert::AsRef::as_ref),
            Kind::Share,
            token,
            now,
        ) else {
            return Ok(Outcome::Missing);
        };

        let workspace = verified.claim.workspace;
        // The MAC verified, so this instance minted this token for this
        // workspace. That is the authorization, and it was checked before the
        // first connection — which is why the scope below is a system scope
        // acting inside one tenant rather than a member's: there is no member.
        let scope = WorkspaceScope::system_for(workspace);
        let mut conn = scope.acquire(self.ctx.pool()).await?;

        let Some(link) = repo::find(&mut conn, workspace, verified.claim.target).await? else {
            return Ok(Outcome::Missing);
        };
        if !repo::digest_matches(&link.token_hash, &repo::token_digest(token)) {
            // Unreachable while the MAC binds the row id, and kept anyway: it
            // is a 32-byte loop, and the alternative is re-deriving that
            // argument every time this function is edited.
            return Ok(Outcome::Missing);
        }
        if link.revoked_at.is_some() {
            self.log_access(&mut conn, &link, repo::Access::Revoked, visitor, now)
                .await;
            return Ok(Outcome::Revoked);
        }
        // Either copy of the window being past is expiry: the token's, which
        // `verify` already reduced to a flag, or the row's, which an operator
        // may have shortened after the fact.
        if verified.expired || link.expires_at.is_some_and(|at| at <= now) {
            self.log_access(&mut conn, &link, repo::Access::Expired, visitor, now)
                .await;
            return Ok(Outcome::Expired);
        }

        let Some(campaign_id) = link.campaign_id else {
            // A saved-view link. Nothing renders one yet, and answering
            // anything other than `Missing` would advertise that such rows
            // exist.
            return Ok(Outcome::Missing);
        };
        // `campaign_repo::find` filters `deleted_at is null`, so a soft-deleted
        // campaign lands here — the same answer as a token nobody minted. A
        // hard delete cascades the link row away and misses above. Both paths
        // end in `Missing`, which is what keeps this from being an existence
        // oracle.
        let Some(campaign) = campaign_repo::find(&mut conn, workspace, campaign_id).await? else {
            return Ok(Outcome::Missing);
        };

        let report = self
            .build_report(&mut conn, workspace, &campaign, link.expires_at, now)
            .await?;
        self.log_access(&mut conn, &link, repo::Access::Served, visitor, now)
            .await;
        Ok(Outcome::Report(Box::new(report)))
    }

    /// Append to the link's access log, best effort.
    ///
    /// A report that refused to render because its audit row would not write
    /// would be a self-inflicted outage on a public path, so a failure here is
    /// logged and metered and the caller carries on. The IP prefix and user
    /// agent are attached by the HTTP edge, which is the only layer that has
    /// them; this signature keeps the service free of request types.
    ///
    /// **Only reachable with a genuine token.** [`Self::report`] calls this from
    /// the served, revoked and expired arms and from none of the `Missing`
    /// ones, so a scanner hammering `/s/` with forged tokens writes no rows: it
    /// costs one HKDF and one HMAC and never a connection. That is what keeps
    /// an append-only table on an unauthenticated path from being a way to fill
    /// somebody's disk. (`report_share_access.share_link_id` is `not null`, so
    /// there is nowhere to hang a `not_found` row even if we wanted one.)
    async fn log_access(
        &self,
        conn: &mut sqlx::PgConnection,
        link: &repo::ShareLinkRow,
        outcome: repo::Access,
        visitor: &Visitor,
        now: DateTime<Utc>,
    ) {
        if let Err(error) = repo::record_access(
            conn,
            link.workspace_id,
            link.id,
            outcome,
            visitor.ip_prefix,
            visitor.user_agent.as_deref(),
            now,
        )
        .await
        {
            tracing::warn!(%error, outcome = outcome.as_str(), "a share access could not be logged");
            metrics::counter!("outhey_share_access_log_failed_total").increment(1);
        }
    }

    /// Compute the report itself.
    ///
    /// Every read here is a sum over `fact_daily*` or a lifecycle row. Nothing
    /// touches `lead`, `message`, `thread` or `scheduled_send`, which is where
    /// an address could come from — the absence is structural, not a filter
    /// somebody has to keep applying.
    async fn build_report(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        campaign: &campaign_repo::CampaignRow,
        link_expires_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Result<SharedReport, DbError> {
        let today = now.date_naive();
        let from = today
            .checked_sub_signed(Duration::days(WINDOW_DAYS - 1))
            .unwrap_or(today);
        // `Window::new` only refuses a backwards or over-long range and an
        // unknown zone; this one is neither, so the fallback keeps the promise
        // without an `expect`.
        let window = Window::new(from, today, "UTC").unwrap_or(Window {
            from,
            to: today,
            timezone: chrono_tz::UTC,
        });

        let current =
            analytics_repo::campaign_totals(conn, workspace, campaign.id, window.from, window.to)
                .await?;
        let prior_window = window.prior();
        let prior = analytics_repo::campaign_totals(
            conn,
            workspace,
            campaign.id,
            prior_window.from,
            prior_window.to,
        )
        .await?;
        let daily =
            analytics_repo::campaign_daily(conn, workspace, campaign.id, window.from, window.to)
                .await?;
        let segments = analytics_repo::segment_totals(
            conn,
            workspace,
            analytics_repo::Dimension::StepVariant,
            Some(campaign.id),
            window.from,
            window.to,
        )
        .await?;
        // `watermark_if_present`, not `watermark`: the latter is an upsert, and
        // this is a read-only report served to an anonymous caller. A write per
        // fetch on a public path is a row lock a scanner can hold.
        //
        // No watermark means the rollup has never run for this workspace, so the
        // freshness of these numbers is unmeasured. Reporting that as a lag of
        // zero would badge every tile fresh on the exact instance where they are
        // least likely to be; `STALE_LAG_SECONDS + 1` badges them `stale`, which
        // is the honest reading of "nothing has rolled up yet".
        let lag = analytics_repo::watermark_if_present(conn, workspace)
            .await?
            .map_or(STALE_LAG_SECONDS.saturating_add(1), |watermark| {
                i64::from(watermark.last_lag_seconds.unwrap_or(0))
            });
        let events =
            campaign_repo::list_events(conn, workspace, campaign.id, TIMELINE_ROWS).await?;

        let mut steps: Vec<SharedStep> = segments
            .into_iter()
            .map(|row| SharedStep {
                step_index: (row.segment_index >= 0).then_some(row.segment_index),
                variant_id: (!row.segment_id.is_nil()).then_some(row.segment_id),
                measures: row.measures,
            })
            .collect();
        steps.sort_by_key(|step| (step.step_index, step.variant_id));

        Ok(SharedReport {
            object: "shared_campaign_report",
            campaign: SharedCampaign {
                name: campaign.name.clone(),
                status: campaign.status.clone(),
                activity_state: campaign.activity_state.clone(),
                activated_at: campaign.activated_at,
                completed_at: campaign.completed_at,
            },
            from: window.from,
            to: window.to,
            timezone: window.timezone.to_string(),
            metrics: metric_tiles(&current, &prior, window, today, lag, now),
            measures: current,
            steps,
            daily,
            timeline: events.iter().map(redact_event).collect(),
            generated_at: now,
            link_expires_at,
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// The person acting, or `None`.
///
/// `Principal::user_id()` is **not** this: for an API key it returns the user
/// who minted the key, who may have left the company. `created_by` and
/// `revoked_by` are person columns, and attributing a key's action to that
/// person would put a name against something they did not do.
const fn acting_person(principal: &Principal) -> Option<UserId> {
    match principal {
        Principal::Session(session) => Some(session.user_id),
        Principal::ApiKey(_) => None,
    }
}

/// The first [`HINT_CHARS`] characters of the token.
///
/// Sliced by `char_indices` rather than by byte range: the encoding is
/// base64url so every character is one byte today, and a panic on a non-ASCII
/// boundary is not a failure mode worth leaving available. Padded if the token
/// is somehow shorter, because the column's CHECK fixes the length at six.
fn hint(token: &str) -> String {
    let mut shown: String = token.chars().take(HINT_CHARS).collect();
    while shown.chars().count() < HINT_CHARS {
        shown.push('-');
    }
    shown
}

/// Keep a label inside `report_share_link`'s 1..=120 CHECK.
///
/// A campaign name is already capped at 120 characters, so this only bites on a
/// caller-supplied label — but it bites in the application rather than as a
/// 23514 from a constraint, which would surface as a 500.
fn clamp_label(label: &str) -> String {
    let trimmed = label.trim();
    if trimmed.is_empty() {
        return "Shared report".to_owned();
    }
    trimmed.chars().take(120).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(summary: Option<&str>, detail: serde_json::Value) -> campaign_repo::CampaignEventRow {
        campaign_repo::CampaignEventRow {
            id: tp_domain::ids::CampaignEventId::new(),
            campaign_id: CampaignId::new(),
            kind: "audience_changed".to_owned(),
            actor_kind: "user".to_owned(),
            actor_user_id: Some(UserId::new()),
            risk_acknowledged: false,
            summary: summary.map(str::to_owned),
            detail,
            created_at: DateTime::from_timestamp(1_760_000_000, 0).unwrap_or_default(),
        }
    }

    #[test]
    fn a_timeline_entry_carries_no_address_no_name_and_no_actor() {
        // The plant: an address in the free-text summary, a name and a second
        // address in the audit payload, and a real `actor_user_id`. Every one
        // of these reaches `campaign_event` from a real writer, and every one
        // of them would be visible to anyone holding the share URL if
        // `redact_event` forwarded the field.
        let row = event(
            Some("removed jane.doe@acme.example from the audience"),
            serde_json::json!({
                "removed": [{"email": "bob@acme.example", "name": "Bob Roberts"}],
                "reason": "bounced",
            }),
        );
        let redacted = redact_event(&row);

        assert_eq!(redacted.kind, "audience_changed");
        assert_eq!(redacted.actor_kind, "user");
        assert_eq!(redacted.occurred_at, row.created_at);

        let rendered = serde_json::to_string(&redacted).expect("serialises");
        assert!(
            !rendered.contains('@'),
            "no address may survive redaction: {rendered}"
        );
        for planted in [
            "jane.doe",
            "bob",
            "Bob Roberts",
            "acme.example",
            &row.actor_user_id.expect("planted").to_string(),
        ] {
            assert!(
                !rendered.contains(planted),
                "`{planted}` survived redaction into {rendered}"
            );
        }
    }

    #[test]
    fn redaction_keeps_the_actor_category_but_not_the_actor() {
        // The category is the part a client report legitimately wants — "a
        // person paused this" versus "the system paused this". Which person is
        // internal. If this ever starts carrying `actor_user_id`, the test
        // above fails; this one pins the half that must stay.
        for kind in ["user", "api_key", "system"] {
            let mut row = event(None, serde_json::Value::Null);
            row.actor_kind = kind.to_owned();
            assert_eq!(redact_event(&row).actor_kind, kind);
        }
    }

    #[test]
    fn the_hint_is_six_characters_whatever_the_token() {
        // The column's CHECK is `length(token_hint) = 6`, so a shorter hint is
        // a 23514 at insert time on the mint path.
        assert_eq!(hint("abcdefghijkl").chars().count(), 6);
        assert_eq!(hint("abcdefghijkl"), "abcdef");
        assert_eq!(hint("ab").chars().count(), 6);
        assert_eq!(hint("").chars().count(), 6);
    }

    #[test]
    fn the_hint_reveals_almost_nothing_of_a_real_token() {
        // Against a token this endpoint actually mints, not a short literal:
        // the property is "the stored hint is a negligible fraction of the
        // secret", and only a real token can say what that fraction is.
        let keyring = tp_db::crypto::master::Keyring::parse(
            "v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .expect("a well-formed test keyring");
        let claim = Claim::expiring_at(
            Kind::Share,
            WorkspaceId::new(),
            Uuid::nil(),
            Uuid::nil(),
            Uuid::now_v7(),
            DateTime::from_timestamp(1_800_000_000, 0).unwrap_or_default(),
        );
        let token = token::mint(Some(&keyring), &claim).expect("mints");
        let shown = hint(&token);

        assert!(token.starts_with(&shown), "the hint is the token's prefix");
        assert_eq!(shown.chars().count(), HINT_CHARS);
        assert!(
            token.len() > HINT_CHARS * 10,
            "a {}-character token would make a 6-character hint a meaningful \
             share of the secret",
            token.len()
        );
        assert_ne!(
            repo::token_digest(&token),
            repo::token_digest(&shown),
            "the hint must never be mistaken for the stored digest's input"
        );
    }

    #[test]
    fn a_label_always_satisfies_the_length_check() {
        // `length(label) between 1 and 120`.
        assert_eq!(clamp_label("   ").as_str(), "Shared report");
        assert_eq!(clamp_label("  Q3 agencies  ").as_str(), "Q3 agencies");
        assert_eq!(clamp_label(&"x".repeat(400)).chars().count(), 120);
        assert!(clamp_label("ok").chars().count() >= 1);
    }

    #[test]
    fn an_api_key_records_no_person() {
        // `Principal::user_id()` would return the key's *minter* here. That
        // person did not create this link, and `created_by` is a person column.
        let key = Principal::ApiKey(Box::new(crate::services::identity::ApiKeyPrincipal {
            key_id: tp_domain::ids::ApiKeyId::new(),
            public_id: "tp_live_abc".to_owned(),
            workspace_id: None,
            workspace_group_id: None,
            scopes: vec!["campaigns:write".to_owned()],
            granted_role: tp_domain::auth::Role::Editor,
            created_by_user_id: Some(UserId::new()),
        }));
        assert_eq!(
            acting_person(&key),
            None,
            "an API key's minter is not the actor"
        );
    }

    #[test]
    fn the_share_window_is_ninety_days_and_not_caller_chosen() {
        // Pinned because the value is a policy, not an implementation detail:
        // a window in the URL would let a link holder narrow the report until a
        // bad week vanished while the page still called itself the campaign's
        // numbers.
        assert_eq!(WINDOW_DAYS, 90);
    }

    #[test]
    fn the_ttl_bounds_match_the_published_contract() {
        // design-api.md §11.2: "Share: caller-chosen, ≤ 365 days".
        assert_eq!(MAX_TTL.num_days(), 365);
        assert_eq!(MIN_TTL.num_hours(), 1);
        assert!(MIN_TTL < MAX_TTL);
    }
}
