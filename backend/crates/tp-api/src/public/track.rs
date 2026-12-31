//! `GET /o/{token}.gif` open pixel and `GET /c/{token}` click redirect.
//!
//! The pixel returns the same 43-byte transparent GIF for every token — valid,
//! invalid or expired. The redirect is always 302, never 301: a cached
//! permanent redirect hides repeat clicks. The destination is stored
//! server-side, in `tracked_link`, which is what keeps the redirector from
//! being usable for phishing — no URL travels inside a token and none is read
//! from the query string.
//!
//! # Open tracking is off by default, and this module keeps it that way
//!
//! An open is recorded only when **both** switches say so: the campaign's
//! `campaign_policy.open_tracking` (default `false`) and the workspace's
//! `workspace_preference.disable_open_tracking_globally` (default `true`,
//! i.e. tracking disabled). A pixel fetched for a campaign that has not opted
//! in returns the image and writes nothing at all. Apple Mail Privacy
//! Protection pre-fetches images for every message a user receives and Gmail's
//! proxy fetches them once on delivery, so an "open" is a fetch by a machine
//! far more often than it is a person reading; the product says open rate is
//! unreliable and the default here is the same statement in code.
//!
//! # What this module refuses to guess
//!
//! `message_event.bot_reason` has an `apple_mpp` value. **This module never
//! emits it.** Apple's proxy fetches with an ordinary desktop user agent from
//! addresses we do not enumerate, so any claim to have detected it would be a
//! guess presented as a measurement. For the same reason a browser-shaped open
//! is classified `unknown` rather than `human`: we cannot tell a person from
//! Apple's proxy, and recording `human` would put a number on a dashboard that
//! nothing supports. A browser-shaped **click** is classified `human`, because
//! a proxy that pre-fetches images does not follow links.
//!
//! # Timing
//!
//! A token that verifies costs a database round trip and one that does not
//! costs an HMAC, so the two do not take the same time. That is not an
//! enumeration oracle: the only thing the difference reveals is that the MAC
//! verified, and producing a token whose MAC verifies already requires the key.
//! What must be — and is — identical is the *response*: same status, same
//! bytes, same headers.

use std::net::IpAddr;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use chrono::{DateTime, Utc};
use sha2::{Digest as _, Sha256};
use sqlx::types::ipnet::{IpNet, Ipv4Net, Ipv6Net};
use tp_db::repo::{campaign, event, scheduled_send};
use tp_db::{DbError, WorkspaceScope, scoped_transaction};
use tp_domain::ids::{CampaignId, EventId, LeadId, ScheduledSendId, WorkspaceId};
use uuid::Uuid;

use crate::AppState;
use crate::middleware::security_headers;

// ─────────────────────────────────────────────────────────────────────────────
// The shared signed token
// ─────────────────────────────────────────────────────────────────────────────

/// The signed token every public endpoint here verifies **before** it touches
/// the database.
///
/// The implementation lives in [`tp_db::crypto::token`], beside the [`Keyring`]
/// it derives from: `tp-app` renders MIME and has to mint, and it cannot depend
/// on `tp-api`. Re-exported under this path because it is the path every caller
/// and every test already names, and because a message already delivered
/// carries URLs this module still has to verify.
///
/// [`Keyring`]: tp_db::crypto::master::Keyring
pub use tp_db::crypto::token;

use tp_db::crypto::token::{Claim, Kind, Verified};

// ─────────────────────────────────────────────────────────────────────────────
// Routes
// ─────────────────────────────────────────────────────────────────────────────

/// The path prefix of the open pixel. Fixed: it appears in sent mail.
pub const OPEN_PREFIX: &str = "/o/";

/// The suffix the pixel URL carries, so it reads as an image to a mail client
/// that decides what to pre-fetch by extension.
pub const OPEN_SUFFIX: &str = ".gif";

/// The path prefix of the click redirect. Fixed: it appears in sent mail.
pub const CLICK_PREFIX: &str = "/c/";

/// Routes for this public surface.
///
/// The two are mounted separately because their response header profiles are
/// not the same, and the profile is attached here rather than in
/// [`crate::public::routes`] for the reason
/// [`crate::public::billing_crypto::routes`] attaches its body limit here: a
/// requirement declared next to the handler it belongs to cannot be lost by an
/// edit to a composition file.
///
/// `/o/` takes [`pixel_headers`]; `/c/` takes the public floor and nothing
/// else, because a `302` with no body needs no relaxation of it. Both sit
/// under [`crate::middleware::security_headers::public_floor`], applied at the
/// merge site.
///
/// [`pixel_headers`]: crate::middleware::security_headers::pixel_headers
pub fn routes() -> Router<AppState> {
    // One route, not two: a path segment may contain dots, so `{token}`
    // captures `abc.gif` whole and the handler strips the suffix. Mounting
    // `/o/{token}.gif` separately would leave `/o/{token}` a 404 and make
    // the two spellings distinguishable.
    let pixel = security_headers::applied(
        Router::new().route("/o/{token}", get(open_pixel)),
        security_headers::pixel_headers(),
    );
    pixel.merge(Router::new().route("/c/{token}", get(click_redirect)))
}

/// The path of an open pixel for one send: `/o/<token>.gif`.
///
/// `None` when the instance cannot sign, so a caller cannot accidentally embed
/// an unsigned URL.
#[must_use]
pub fn open_path(
    keyring: Option<&tp_db::crypto::master::Keyring>,
    workspace: WorkspaceId,
    send: ScheduledSendId,
    lead: LeadId,
    campaign: Option<CampaignId>,
    now: DateTime<Utc>,
) -> Option<String> {
    let claim = Claim::new(
        Kind::Open,
        workspace,
        send.as_uuid(),
        lead.as_uuid(),
        campaign.map_or_else(Uuid::nil, |id| id.as_uuid()),
        now,
    );
    let token = token::mint(keyring, &claim)?;
    Some(format!("{OPEN_PREFIX}{token}{OPEN_SUFFIX}"))
}

/// The path of a click redirect for one `tracked_link`: `/c/<token>`.
#[must_use]
pub fn click_path(
    keyring: Option<&tp_db::crypto::master::Keyring>,
    workspace: WorkspaceId,
    send: ScheduledSendId,
    lead: LeadId,
    tracked_link: Uuid,
    now: DateTime<Utc>,
) -> Option<String> {
    let claim = Claim::new(
        Kind::Click,
        workspace,
        send.as_uuid(),
        lead.as_uuid(),
        tracked_link,
        now,
    );
    let token = token::mint(keyring, &claim)?;
    Some(format!("{CLICK_PREFIX}{token}"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// `GET /o/{token}.gif`.
///
/// Always the same image, always `200`. Nothing about the response depends on
/// whether the token was good.
async fn open_pixel(
    State(state): State<AppState>,
    method: Method,
    Path(raw): Path<String>,
    headers: HeaderMap,
) -> Response {
    let token = raw.strip_suffix(OPEN_SUFFIX).unwrap_or(raw.as_str());
    if let Ok(verified) = token::verify(
        state.ctx.keyring().map(std::convert::AsRef::as_ref),
        Kind::Open,
        token,
        state.ctx.now(),
    ) {
        let evidence = Evidence::observe(&state.ctx, &method, &headers, Kind::Open);
        // Inline rather than spawned: an event we told the operator we record
        // must survive a shutdown that arrives a millisecond later.
        if let Err(error) = record_open(&state, &verified, &evidence).await {
            failed("opened", &error);
        }
    }
    pixel()
}

/// `GET /c/{token}`.
///
/// `302` to the stored destination, or the same `410` for every refusal —
/// forged, malformed, unknown link, or a destination whose scheme is not
/// something a browser should be sent to.
async fn click_redirect(
    State(state): State<AppState>,
    method: Method,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(verified) = token::verify(
        state.ctx.keyring().map(std::convert::AsRef::as_ref),
        Kind::Click,
        &token,
        state.ctx.now(),
    ) else {
        return gone();
    };

    let evidence = Evidence::observe(&state.ctx, &method, &headers, Kind::Click);
    let destination = match record_click(&state, &verified, &evidence).await {
        Ok(destination) => destination,
        Err(error) => {
            failed("clicked", &error);
            // A database that is down must not turn every link in every message
            // already delivered into a dead end that says so. It renders as the
            // same refusal as an unknown link.
            None
        }
    };

    destination
        .as_deref()
        .filter(|url| is_browser_scheme(url))
        .and_then(|url| HeaderValue::from_str(url).ok())
        .map_or_else(gone, redirect)
}

// ─────────────────────────────────────────────────────────────────────────────
// Responses
// ─────────────────────────────────────────────────────────────────────────────

/// A 1×1 fully transparent `GIF89a`: the smallest thing that is unambiguously an
/// image to every mail client.
const PIXEL: [u8; 43] = [
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, // "GIF89a"
    0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, // 1×1, global colour table
    0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, // two colours
    0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, // graphic control: index 0 transparent
    0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, // image descriptor
    0x02, 0x02, 0x44, 0x01, 0x00, // one pixel of LZW
    0x3B, // trailer
];

/// The caching directives every response here carries.
///
/// Without them a corporate proxy serves the second open from its cache and the
/// event never reaches us — and a cached `302` would hide every repeat click.
const NO_STORE: &str = "no-store, no-cache, must-revalidate, private";

/// The image, whatever happened.
fn pixel() -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/gif"),
            (header::CACHE_CONTROL, NO_STORE),
            (header::PRAGMA, "no-cache"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Body::from(PIXEL.to_vec()),
    )
        .into_response()
}

/// The one refusal the click redirect has.
fn gone() -> Response {
    (
        StatusCode::GONE,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, NO_STORE),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        "This link is no longer available.\n",
    )
        .into_response()
}

/// `302`, never `301`.
fn redirect(location: HeaderValue) -> Response {
    (
        StatusCode::FOUND,
        [
            (header::LOCATION, location),
            (header::CACHE_CONTROL, HeaderValue::from_static(NO_STORE)),
        ],
        Body::empty(),
    )
        .into_response()
}

/// Whether a stored destination is something a browser may be sent to.
///
/// `tracked_link.url` was written from a campaign body, so it is
/// author-controlled rather than trusted. `javascript:` and `data:` in a
/// `Location` are how a redirector becomes a cross-site scripting vector, and
/// no other scheme has any business here.
fn is_browser_scheme(url: &str) -> bool {
    let lower = url.trim().to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

/// One place where a failed write is reported, so both kinds report alike.
fn failed(kind: &'static str, error: &DbError) {
    tracing::warn!(%error, kind, "a tracking event could not be recorded");
    metrics::counter!("outhey_tracking_record_failed_total", "kind" => kind).increment(1);
}

// ─────────────────────────────────────────────────────────────────────────────
// What we keep about the fetch
// ─────────────────────────────────────────────────────────────────────────────

/// Everything recorded about the caller, and nothing more.
///
/// Never a raw address and never a raw user agent: `0122_engagement.sql` stores
/// a `/24` or `/64` prefix and a digest, which is enough to spot a scanner
/// hammering one range and not enough to profile a recipient.
#[derive(Debug, Clone)]
pub(crate) struct Evidence {
    ip_prefix: Option<IpNet>,
    pub(crate) user_agent_sha256: Option<Vec<u8>>,
    classified_as: &'static str,
    bot_reason: Option<&'static str>,
}

/// Substrings that name a machine outright.
///
/// Lowercased before matching. Deliberately short and boring: a long
/// almost-right list produces confident misclassification, and every event is
/// stored either way so a wrong label costs a filter rather than a data point.
const SCANNER_MARKERS: &[&str] = &[
    "bot",
    "crawler",
    "spider",
    "preview",
    "proofpoint",
    "mimecast",
    "barracuda",
    "symantec",
    "forcepoint",
    "googleimageproxy",
    "yahoomailproxy",
    "go-http-client",
    "curl/",
    "wget/",
    "python-requests",
    "okhttp",
    "java/",
    "libwww-perl",
    "headlesschrome",
];

/// How long after acceptance a fetch is too quick to be a person.
const TOO_SOON_SECONDS: i64 = 5;

impl Evidence {
    /// Read what the request tells us. No database, no guessing.
    pub(crate) fn observe(
        ctx: &tp_app::AppCtx,
        method: &Method,
        headers: &HeaderMap,
        kind: Kind,
    ) -> Self {
        let user_agent = headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::trim);

        let bot_reason = if method == Method::HEAD {
            // A mail client that HEADs the pixel is checking the link, not
            // showing it.
            Some("head_request")
        } else if headers.contains_key("sec-purpose") || headers.contains_key("purpose") {
            Some("prefetch")
        } else if user_agent.is_none_or(str::is_empty) {
            Some("empty_ua")
        } else if user_agent.is_some_and(is_scanner) {
            Some("known_scanner_ua")
        } else {
            None
        };

        let classified_as = match (bot_reason, kind) {
            (Some(_), _) => "machine",
            // See the module note: a browser-shaped open is indistinguishable
            // from Apple Mail Privacy Protection, so it is not called human.
            (None, Kind::Open) => "unknown",
            (None, _) => "human",
        };

        Self {
            ip_prefix: crate::middleware::auth::client_ip(headers, ctx).map(coarsen),
            user_agent_sha256: user_agent
                .filter(|value| !value.is_empty())
                .map(|value| Sha256::digest(value.as_bytes()).to_vec()),
            classified_as,
            bot_reason,
        }
    }

    /// The same evidence, with `too_soon` applied once the send time is known.
    ///
    /// Separate from [`Self::observe`] because it needs a row: the fetch itself
    /// cannot say how long ago the message was accepted.
    pub(crate) fn with_send_time(
        mut self,
        sent_at: Option<DateTime<Utc>>,
        now: DateTime<Utc>,
    ) -> Self {
        if self.bot_reason.is_none()
            && sent_at.is_some_and(|at| (now - at).num_seconds() < TOO_SOON_SECONDS)
        {
            self.bot_reason = Some("too_soon");
            self.classified_as = "machine";
        }
        self
    }

    /// The prefix as the `inet` column takes it, or SQL `null`.
    ///
    /// Bound as a typed `IpNet` rather than as text with a `::inet` cast: a
    /// cast on a bind parameter makes PostgreSQL infer the parameter as `inet`
    /// and then reject the text sqlx sends for it.
    pub(crate) fn ip_net(&self) -> Option<IpNet> {
        self.ip_prefix
    }
}

/// Whether a user agent names something that is not a person.
fn is_scanner(user_agent: &str) -> bool {
    let lower = user_agent.to_ascii_lowercase();
    SCANNER_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// The caller's address, coarsened to the prefix every log in this product
/// stores.
///
/// [`Evidence`] is the right thing for the engagement tables — it also carries
/// a user-agent digest and a bot classification, both of which are meaningless
/// outside open/click/unsubscribe. `report_share_access` wants only the prefix,
/// and this is the seam that lets it have one *without* a second definition of
/// how much of an address we keep. `coarsen` below is the single answer to that
/// question and it stays private.
pub(crate) fn client_ip_prefix(headers: &HeaderMap, ctx: &tp_app::AppCtx) -> Option<IpNet> {
    crate::middleware::auth::client_ip(headers, ctx).map(coarsen)
}

/// Reduce an address to the prefix the schema stores.
///
/// `/24` and `/64`, host bits zeroed. A `/32` would be the address itself under
/// another name.
fn coarsen(ip: IpAddr) -> IpNet {
    match ip {
        IpAddr::V4(v4) => Ipv4Net::new(v4, 24).map_or_else(
            // `new` refuses only a prefix longer than the address, which 24 is
            // not; the fallback keeps the promise without an `expect`.
            |_| IpNet::from(Ipv4Net::from(v4)),
            |net| IpNet::from(net.trunc()),
        ),
        IpAddr::V6(v6) => Ipv6Net::new(v6, 64).map_or_else(
            |_| IpNet::from(Ipv6Net::from(v6)),
            |net| IpNet::from(net.trunc()),
        ),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Recording
// ─────────────────────────────────────────────────────────────────────────────
//
// The SQL below writes `message_event` and stamps `campaign_lead` directly
// rather than through `tp_db::repo`, because no repository owns those two
// tables yet and `crates/tp-db` is outside this package's files. It is runtime
// `sqlx::query` with bound parameters — never the `query!` macro, which needs a
// live database at compile time — and it belongs in a `repo::engagement` module
// the moment one exists.

/// What the send row and the campaign's settings say about one fetch.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Context {
    pub(crate) campaign: Option<CampaignId>,
    pub(crate) lead: Option<LeadId>,
    pub(crate) send: Option<ScheduledSendId>,
    mailbox: Option<Uuid>,
    thread: Option<Uuid>,
    variant: Option<Uuid>,
    step_index: Option<i32>,
    message: Option<Uuid>,
    sent_at: Option<DateTime<Utc>>,
    open_tracking: bool,
    link_tracking: bool,
}

/// Resolve the claim into the row it names and the settings that govern it.
///
/// The `scheduled_send` row is authoritative for campaign, lead, mailbox and
/// variant; the token carries them only so that an opt-out still works after
/// retention has removed the send. Where the two disagree the row wins, because
/// the row is the one nobody outside this instance has ever held.
pub(crate) async fn context(
    conn: &mut sqlx::PgConnection,
    claim: &Claim,
) -> Result<Context, DbError> {
    let workspace = claim.workspace;
    let row = if claim.send.is_nil() {
        None
    } else {
        scheduled_send::find(conn, workspace, ScheduledSendId::from_uuid(claim.send)).await?
    };

    let campaign = row.as_ref().and_then(|row| row.campaign_id).or_else(|| {
        (claim.kind != Kind::Click && !claim.target.is_nil())
            .then(|| CampaignId::from_uuid(claim.target))
    });
    let lead = row
        .as_ref()
        .and_then(|row| row.lead_id)
        .or_else(|| (!claim.lead.is_nil()).then(|| LeadId::from_uuid(claim.lead)));

    // Absent policy is absent consent. A campaign with no policy row has not
    // switched anything on, and the defaults in `0100_campaign_core.sql` are
    // `false` for both.
    let policy = match campaign {
        Some(id) => campaign::find_policy(conn, workspace, id).await?,
        None => None,
    };
    let globally_disabled = open_tracking_disabled_globally(conn, workspace).await?;

    Ok(Context {
        campaign,
        lead,
        send: row.as_ref().map(|row| row.id),
        mailbox: row.as_ref().map(|row| row.mailbox_id.as_uuid()),
        thread: row
            .as_ref()
            .and_then(|row| row.thread_id.map(|id| id.as_uuid())),
        variant: row
            .as_ref()
            .and_then(|row| row.variant_id.map(|id| id.as_uuid())),
        step_index: row.as_ref().and_then(|row| row.step_index),
        message: row
            .as_ref()
            .and_then(|row| row.message_id.map(|id| id.as_uuid())),
        sent_at: row.as_ref().and_then(|row| row.sent_at),
        open_tracking: policy.as_ref().is_some_and(|policy| policy.open_tracking)
            && !globally_disabled,
        link_tracking: policy.is_some_and(|policy| policy.link_tracking),
    })
}

/// The workspace-wide kill switch for open tracking.
///
/// A workspace with no preference row has never chosen, and the column's
/// default is "disabled" — so absence reads as disabled, not as consent.
async fn open_tracking_disabled_globally(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
) -> Result<bool, DbError> {
    let row: Option<(bool,)> = sqlx::query_as(
        "select disable_open_tracking_globally from workspace_preference where workspace_id = $1",
    )
    .bind(workspace.as_uuid())
    .fetch_optional(conn)
    .await?;
    Ok(row.is_none_or(|(disabled,)| disabled))
}

/// Record one open, if the campaign and the workspace both allow it.
async fn record_open(
    state: &AppState,
    verified: &Verified,
    evidence: &Evidence,
) -> Result<(), DbError> {
    let claim = verified.claim;
    let key_id = verified.key_version.key_id();
    let expired = verified.expired;
    let now = state.ctx.now();
    let evidence = evidence.clone();
    let scope = WorkspaceScope::system_for(claim.workspace);

    scoped_transaction(state.ctx.pool(), &scope, move |conn| {
        let key_id = key_id.clone();
        let evidence = evidence.clone();
        Box::pin(async move {
            let context = context(conn, &claim).await?;
            if !context.open_tracking {
                // The default path. No row, no counter, no event: an instance
                // that has not opted in leaves no trace of the fetch.
                return Ok(());
            }
            let evidence = evidence.with_send_time(context.sent_at, now);

            insert_message_event(
                conn,
                claim.workspace,
                "opened",
                &context,
                &evidence,
                &key_id,
                expired,
                None,
                None,
                now,
            )
            .await?;
            stamp_first(conn, claim.workspace, &context, First::Opened, now).await?;
            append_event(conn, "email_opened", claim.workspace, &context, now, None).await
        })
    })
    .await
}

/// Resolve a click's destination, and record it when link tracking is on.
///
/// Returns the stored URL whatever the settings say. Link tracking can be
/// switched off after a message is delivered, and a link already in somebody's
/// inbox must keep working; what the switch governs is whether we *count* it.
async fn record_click(
    state: &AppState,
    verified: &Verified,
    evidence: &Evidence,
) -> Result<Option<String>, DbError> {
    let claim = verified.claim;
    let key_id = verified.key_version.key_id();
    let expired = verified.expired;
    let now = state.ctx.now();
    let evidence = evidence.clone();
    let scope = WorkspaceScope::system_for(claim.workspace);

    scoped_transaction(state.ctx.pool(), &scope, move |conn| {
        let key_id = key_id.clone();
        let evidence = evidence.clone();
        Box::pin(async move {
            let Some((url, link_index)) = tracked_link(conn, claim.workspace, claim.target).await?
            else {
                return Ok(None);
            };
            let context = context(conn, &claim).await?;
            if context.link_tracking {
                let evidence = evidence.with_send_time(context.sent_at, now);
                insert_message_event(
                    conn,
                    claim.workspace,
                    "clicked",
                    &context,
                    &evidence,
                    &key_id,
                    expired,
                    Some(link_index),
                    Some(claim.target),
                    now,
                )
                .await?;
                stamp_first(conn, claim.workspace, &context, First::Clicked, now).await?;
                // A click implies the message was opened, whatever the pixel
                // did or was blocked from doing.
                stamp_first(conn, claim.workspace, &context, First::Opened, now).await?;
                append_event(
                    conn,
                    "link_clicked",
                    claim.workspace,
                    &context,
                    now,
                    Some(link_index),
                )
                .await?;
            }
            Ok(Some(url))
        })
    })
    .await
}

/// The destination and slot of one tracked link.
async fn tracked_link(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    id: Uuid,
) -> Result<Option<(String, i32)>, DbError> {
    if id.is_nil() {
        return Ok(None);
    }
    sqlx::query_as::<_, (String, i32)>(
        "select url, link_index from tracked_link where workspace_id = $1 and id = $2",
    )
    .bind(workspace.as_uuid())
    .bind(id)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Append one row to the partitioned engagement log.
#[allow(
    clippy::too_many_arguments,
    reason = "one insert into a wide append-only table; a struct here would let a \
              call site omit the evidence that makes the row explainable later"
)]
pub(crate) async fn insert_message_event(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    kind: &str,
    context: &Context,
    evidence: &Evidence,
    key_id: &str,
    token_expired: bool,
    link_index: Option<i32>,
    tracked_link_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into message_event \
             (id, workspace_id, occurred_at, kind, scheduled_send_id, message_id, thread_id, \
              campaign_id, step_index, variant_id, mailbox_id, lead_id, classified_as, \
              bot_reason, link_index, tracked_link_id, ip_prefix, user_agent_sha256, \
              token_key_id, token_expired) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20)",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(now)
    .bind(kind)
    .bind(context.send.map(|id| id.as_uuid()))
    .bind(context.message)
    .bind(context.thread)
    .bind(context.campaign.map(|id| id.as_uuid()))
    .bind(context.step_index)
    .bind(context.variant)
    .bind(context.mailbox)
    .bind(context.lead.map(|id| id.as_uuid()))
    .bind(evidence.classified_as)
    .bind(evidence.bot_reason)
    .bind(link_index)
    .bind(tracked_link_id)
    .bind(evidence.ip_net())
    .bind(evidence.user_agent_sha256.clone())
    .bind(key_id)
    .bind(token_expired)
    .execute(conn)
    .await?;
    Ok(())
}

/// Which once-only stamp on the enrolment row is being set.
///
/// An enum rather than a column name, so no caller can ever pass a string that
/// reaches SQL: an identifier cannot be a bind parameter in PostgreSQL, and the
/// safe way to keep it out of the query text is to make it unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum First {
    Opened,
    Clicked,
}

/// Stamp a once-only first-event column on the enrolment row.
///
/// `where <column> is null` is what makes the rollup's `leads_*` measures
/// additive: a second open never moves the first one.
async fn stamp_first(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    context: &Context,
    which: First,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    let (Some(campaign), Some(lead)) = (context.campaign, context.lead) else {
        return Ok(());
    };
    let statement = match which {
        First::Opened => {
            "update campaign_lead set first_opened_at = $4 \
              where workspace_id = $1 and campaign_id = $2 and lead_id = $3 \
                and first_opened_at is null"
        }
        First::Clicked => {
            "update campaign_lead set first_clicked_at = $4 \
              where workspace_id = $1 and campaign_id = $2 and lead_id = $3 \
                and first_clicked_at is null"
        }
    };
    sqlx::query(statement)
        .bind(workspace.as_uuid())
        .bind(campaign.as_uuid())
        .bind(lead.as_uuid())
        .bind(now)
        .execute(conn)
        .await?;
    Ok(())
}

/// Append the domain event webhooks and automations subscribe to.
///
/// An unknown catalogue name writes nothing and is not an error — the endpoint
/// still succeeded, and a missing catalogue row is a deployment gap.
pub(crate) async fn append_event(
    conn: &mut sqlx::PgConnection,
    event_type: &str,
    workspace: WorkspaceId,
    context: &Context,
    now: DateTime<Utc>,
    link_index: Option<i32>,
) -> Result<(), DbError> {
    // The send is the subject when there is one, because it is the thing the
    // event is *about*; a token minted for a message whose send row retention
    // has since removed still names the person, so the lead is the fallback
    // rather than a reason to drop the event.
    let (resource_type, resource) = match (context.send, context.lead) {
        (Some(send), _) => ("scheduled_send", send.as_uuid()),
        (None, Some(lead)) => ("lead", lead.as_uuid()),
        (None, None) => return Ok(()),
    };

    let appended = event::append(
        conn,
        &event::NewEvent {
            id: EventId::new(),
            occurred_at: now,
            workspace_id: Some(workspace),
            event_type: event_type.to_owned(),
            resource_type: resource_type.to_owned(),
            resource_id: resource,
            campaign_id: context.campaign,
            lead_id: context.lead,
            mailbox_id: None,
            thread_id: None,
            // `Provider` is wrong and `User` is a lie: the cause is a fetch from
            // the internet that presented a token this instance minted.
            actor_kind: event::ActorKind::System,
            actor_user_id: None,
            actor_api_key_id: None,
            data: serde_json::json!({
                "campaign_id": context.campaign.map(|id| id.as_uuid()),
                "lead_id": context.lead.map(|id| id.as_uuid()),
                "scheduled_send_id": context.send.map(|id| id.as_uuid()),
                "link_index": link_index,
            }),
        },
    )
    .await?;
    if appended == event::Appended::UnknownType {
        tracing::warn!(event_type, "the webhook catalogue has no such event type");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // The token's own tests travel with it: they are in
    // `tp_db::crypto::token`, including the full kind-versus-kind matrix. What
    // is left here is what this module decides — the responses, the
    // classification, and the address coarsening.

    #[test]
    fn only_browser_schemes_are_redirected_to() {
        assert!(is_browser_scheme("https://example.com/x"));
        assert!(is_browser_scheme("HTTP://example.com"));
        assert!(!is_browser_scheme("javascript:alert(1)"));
        assert!(!is_browser_scheme("data:text/html,<script>"));
        assert!(!is_browser_scheme("//example.com"));
        assert!(!is_browser_scheme("file:///etc/passwd"));
    }

    #[test]
    fn an_address_is_coarsened_before_it_is_stored() {
        let v4 = coarsen("203.0.113.77".parse().expect("an address"));
        assert_eq!(v4.to_string(), "203.0.113.0/24");
        let v6 = coarsen("2001:db8:1:2:3:4:5:6".parse().expect("an address"));
        assert_eq!(v6.to_string(), "2001:db8:1:2::/64");
    }

    #[test]
    fn the_pixel_is_a_valid_transparent_gif() {
        assert_eq!(PIXEL.len(), 43);
        assert_eq!(PIXEL.first(), Some(&0x47));
        assert_eq!(PIXEL.last(), Some(&0x3B), "a GIF ends with its trailer");
    }

    #[tokio::test]
    async fn a_browser_shaped_open_is_never_called_human() {
        let state = crate::AppState {
            ctx: crate::test_support::ctx(),
            health: crate::health::HealthState { metrics: None },
            cursor_key: crate::extract::CursorKey::from_bytes([0; 32]),
            openapi: crate::openapi::OpenApiDocument::render(&crate::router::openapi_spec()),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            header::USER_AGENT,
            HeaderValue::from_static("Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15"),
        );

        let open = Evidence::observe(&state.ctx, &Method::GET, &headers, Kind::Open);
        assert_eq!(open.classified_as, "unknown");
        assert_eq!(open.bot_reason, None);

        let click = Evidence::observe(&state.ctx, &Method::GET, &headers, Kind::Click);
        assert_eq!(
            click.classified_as, "human",
            "an image proxy pre-fetches pictures; it does not follow links"
        );
    }

    #[tokio::test]
    async fn a_scanner_a_head_and_an_empty_agent_are_all_machines() {
        let state = crate::AppState {
            ctx: crate::test_support::ctx(),
            health: crate::health::HealthState { metrics: None },
            cursor_key: crate::extract::CursorKey::from_bytes([0; 32]),
            openapi: crate::openapi::OpenApiDocument::render(&crate::router::openapi_spec()),
        };

        let mut scanner = HeaderMap::new();
        scanner.insert(
            header::USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (Windows NT 5.1; rv:11.0) Gecko Firefox/11.0 \
                 (via ggpht.com GoogleImageProxy)",
            ),
        );
        let seen = Evidence::observe(&state.ctx, &Method::GET, &scanner, Kind::Open);
        assert_eq!(seen.bot_reason, Some("known_scanner_ua"));
        assert_eq!(seen.classified_as, "machine");

        let empty = Evidence::observe(&state.ctx, &Method::GET, &HeaderMap::new(), Kind::Click);
        assert_eq!(empty.bot_reason, Some("empty_ua"));

        let mut browser = HeaderMap::new();
        browser.insert(header::USER_AGENT, HeaderValue::from_static("Mozilla/5.0"));
        let head = Evidence::observe(&state.ctx, &Method::HEAD, &browser, Kind::Open);
        assert_eq!(head.bot_reason, Some("head_request"));
    }

    #[test]
    fn apple_mpp_is_never_claimed() {
        assert!(
            !SCANNER_MARKERS
                .iter()
                .any(|marker| marker.contains("apple")),
            "there is no honest user-agent signal for Mail Privacy Protection, and a \
             `bot_reason` of `apple_mpp` written on a guess is a fabricated measurement"
        );
    }

    #[test]
    fn a_fetch_moments_after_acceptance_is_a_machine() {
        let now = Utc::now();
        let evidence = Evidence {
            ip_prefix: None,
            user_agent_sha256: None,
            classified_as: "unknown",
            bot_reason: None,
        };
        let soon = evidence
            .clone()
            .with_send_time(Some(now - chrono::Duration::seconds(1)), now);
        assert_eq!(soon.bot_reason, Some("too_soon"));
        assert_eq!(soon.classified_as, "machine");

        let later = evidence.with_send_time(Some(now - chrono::Duration::hours(2)), now);
        assert_eq!(later.bot_reason, None);
    }
}
