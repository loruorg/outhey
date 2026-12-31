//! RFC 8058 one-click unsubscribe: `POST /u/{token}` and `GET /u/{token}`.
//!
//! # Why this is a compliance surface and not a convenience
//!
//! Every message this product sends carries `List-Unsubscribe` with an `https:`
//! URI **and** `List-Unsubscribe-Post: List-Unsubscribe=One-Click` — that pair
//! is what `crates/tp-mail/src/mime/build.rs` writes and what DKIM signs. Gmail
//! and Yahoo's bulk-sender rules require the advertised one-click endpoint to
//! work. A header pointing at a 404 is worse than no header at all: it is a
//! promise the sender is measured against and fails.
//!
//! # GET must not unsubscribe
//!
//! Scanners, link-preview bots and corporate mail gateways `GET` every URL in
//! every message. A `GET` that opted somebody out would manufacture phantom
//! opt-outs at the rate of one per security appliance. So `GET` renders a
//! confirmation page with a form, and the form's `POST` is the only thing that
//! writes. The `POST` carries **no CSRF token by specification** and must never
//! require one — a mail client is not a browser session.
//!
//! # Everything renders identically
//!
//! Good token, forged token, expired token, unknown lead, address already
//! suppressed: one page, `200`, same bytes. This endpoint is reachable by
//! anyone on the internet and it must never answer "is this address on your
//! list?". The refusal path never touches the database at all.
//!
//! # Idempotent, because a mail client may fire it twice
//!
//! Three of the four writes are idempotent by construction — the suppression
//! entry's partial unique indexes, `unsubscribe_dedupe_uidx` with `on conflict
//! do nothing`, and `campaign_lead`'s state guard. A second `POST` changes
//! nothing and still answers `200`.
//!
//! # What an unsubscribe actually is here
//!
//! A **suppression entry**, reason `unsubscribe`, scope `workspace`. That is
//! what makes it durable across campaigns rather than a flag on one enrolment
//! row, and `suppression_entry_removal_chk` means no operator can undo it. The
//! `unsubscribe` row beside it is the evidence — method, scope, whether the
//! token was late, a coarsened address — which is what answers a regulator's
//! "prove this person asked you to stop".
//!
//! # Ordering
//!
//! The suppression is written **first**, in its own transaction, before the
//! evidence row and before the campaign state. If the process dies between the
//! two, the person is opted out and the audit trail is thin; the other order
//! would leave a documented opt-out that the send path does not honour. Only
//! one of those two failures sends somebody another email.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use chrono::{DateTime, Utc};
use tp_app::services::suppression::{NewEntry, SuppressionError, SuppressionService};
use tp_db::crypto::token::{self, Claim, Kind, Verified};
use tp_db::repo::scheduled_send::SkipReason;
use tp_db::repo::{lead, scheduled_send};
use tp_db::{DbError, WorkspaceScope, scoped_transaction};
use tp_domain::ids::{LeadId, SuppressionEntryId, WorkspaceId};
use uuid::Uuid;

use crate::AppState;
use crate::middleware::security_headers;
use crate::public::track::{Context, Evidence, append_event, context, insert_message_event};

/// The path prefix. Fixed: it appears in the `List-Unsubscribe` header of every
/// message this product has ever sent.
pub const UNSUBSCRIBE_PREFIX: &str = "/u/";

/// The body RFC 8058 §3.1 says a one-click `POST` carries.
const ONE_CLICK_BODY: &str = "List-Unsubscribe=One-Click";

/// The largest body accepted.
///
/// RFC 8058's body is 26 bytes and our own form sends less. Anything larger is
/// not a mail client, and buffering it before deciding that would make an
/// unauthenticated endpoint a memory lever.
const MAX_BODY_BYTES: usize = 4 * 1024;

/// Routes for this public surface.
///
/// The hosted-page header profile is attached here rather than at the merge
/// site so it travels with the route. It is what makes this page unindexable
/// and unframeable and gives it a CSP with no `script-src` at all — see
/// [`crate::middleware::security_headers::hosted_page_headers`]. The
/// `<meta name="robots">` in the markup is not a substitute: a crawler that
/// reads headers and skips bodies never sees it.
pub fn routes() -> Router<AppState> {
    security_headers::applied(
        Router::new().route("/u/{token}", get(hosted_page).post(one_click)),
        security_headers::hosted_page_headers(),
    )
}

/// The `https:` path for a message's `List-Unsubscribe` header: `/u/<token>`.
///
/// `None` when the instance has no keyring. A caller that gets `None` must emit
/// **no** `List-Unsubscribe` `https:` URI rather than an unsigned one — a
/// header that points at a URL this instance cannot verify is the 404 this
/// module exists to prevent.
#[must_use]
pub fn unsubscribe_path(
    keyring: Option<&tp_db::crypto::master::Keyring>,
    workspace: WorkspaceId,
    lead: LeadId,
    campaign: Option<tp_domain::ids::CampaignId>,
    send: Option<tp_domain::ids::ScheduledSendId>,
    now: DateTime<Utc>,
) -> Option<String> {
    let claim = Claim::new(
        Kind::Unsubscribe,
        workspace,
        send.map_or_else(Uuid::nil, |id| id.as_uuid()),
        lead.as_uuid(),
        campaign.map_or_else(Uuid::nil, |id| id.as_uuid()),
        now,
    );
    let token = token::mint(keyring, &claim)?;
    Some(format!("{UNSUBSCRIBE_PREFIX}{token}"))
}

// ─────────────────────────────────────────────────────────────────────────────
// Handlers
// ─────────────────────────────────────────────────────────────────────────────

/// `GET /u/{token}` — the hosted page. Writes nothing.
///
/// Takes the token only so the route matches; it is deliberately **not**
/// verified here. Verifying it would tempt a later edit into rendering
/// something different for a bad one, and the page has nothing to say that
/// depends on the answer: it carries no address, no campaign name and no
/// sender, because a preview bot fetching this URL must learn nothing.
#[allow(
    clippy::unused_async,
    reason = "axum requires an async handler; this one genuinely has nothing to await"
)]
async fn hosted_page(Path(_token): Path<String>) -> Response {
    page(Stage::Confirm)
}

/// `POST /u/{token}` — RFC 8058 one-click, and the hosted form's submit.
///
/// Always `200`, always the same page. A failure to write is logged and
/// metered; it is never reported to the caller, because "that did not work"
/// from this endpoint is both useless to a recipient and informative to a
/// scanner.
async fn one_click(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if body.len() > MAX_BODY_BYTES {
        // Still the same page: a body this size is not a mail client, and a
        // distinct refusal would be one more thing to probe.
        return page(Stage::Done);
    }

    if let Ok(verified) = token::verify(
        state.ctx.keyring().map(std::convert::AsRef::as_ref),
        Kind::Unsubscribe,
        &token,
        state.ctx.now(),
    ) {
        let method = if is_one_click(&headers, &body) {
            "one_click_post"
        } else {
            "form_post"
        };
        let evidence = Evidence::observe(
            &state.ctx,
            &axum::http::Method::POST,
            &headers,
            Kind::Unsubscribe,
        );
        if let Err(error) = opt_out(&state, &verified, &evidence, method).await {
            tracing::error!(%error, "an opt-out could not be recorded");
            metrics::counter!("outhey_unsubscribe_failed_total").increment(1);
        } else {
            metrics::counter!("outhey_unsubscribe_total", "method" => method).increment(1);
        }
    }
    page(Stage::Done)
}

/// Whether this is RFC 8058 one-click rather than our own form.
///
/// Recorded, never required. A client that posts the right body and a client
/// that posts nothing both get an opt-out; the distinction goes in
/// `unsubscribe.method` so the evidence says which mechanism the person used.
fn is_one_click(headers: &HeaderMap, body: &[u8]) -> bool {
    let form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.split(';').next().is_some_and(|essence| {
                essence
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
        });
    if !form {
        return false;
    }
    let Ok(text) = std::str::from_utf8(body) else {
        return false;
    };
    text.split('&')
        .any(|pair| pair.trim().eq_ignore_ascii_case(ONE_CLICK_BODY))
}

// ─────────────────────────────────────────────────────────────────────────────
// The page
// ─────────────────────────────────────────────────────────────────────────────

/// Which of the two states the page is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// `GET`: ask, do not act.
    Confirm,
    /// `POST`: it is done — or the token was never ours, which reads the same.
    Done,
}

/// The hosted page.
///
/// No script, no external asset, no address, no branding. `action=""` posts to
/// the current URL, so the token is never interpolated into the markup and
/// there is nothing here to escape.
fn page(stage: Stage) -> Response {
    let body = match stage {
        Stage::Confirm => concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
            "<meta name=\"robots\" content=\"noindex,nofollow\">",
            "<title>Unsubscribe</title>",
            "<style>body{font:16px/1.5 system-ui,sans-serif;margin:0;padding:3rem 1.5rem;",
            "display:flex;justify-content:center}main{max-width:32rem}",
            "button{font:inherit;padding:.6rem 1.2rem;cursor:pointer}</style></head>",
            "<body><main><h1>Unsubscribe</h1>",
            "<p>Confirm below and we will stop emailing this address.</p>",
            "<form method=\"post\" action=\"\">",
            "<button type=\"submit\">Unsubscribe me</button></form>",
            "</main></body></html>\n"
        ),
        Stage::Done => concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
            "<meta name=\"robots\" content=\"noindex,nofollow\">",
            "<title>Unsubscribed</title>",
            "<style>body{font:16px/1.5 system-ui,sans-serif;margin:0;padding:3rem 1.5rem;",
            "display:flex;justify-content:center}main{max-width:32rem}</style></head>",
            "<body><main><h1>Unsubscribed</h1>",
            "<p>This address will not be emailed again. You can close this page.</p>",
            "</main></body></html>\n"
        ),
    };

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CACHE_CONTROL,
                "no-store, no-cache, must-revalidate, private",
            ),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

// ─────────────────────────────────────────────────────────────────────────────
// The write
// ─────────────────────────────────────────────────────────────────────────────

/// Anything that can go wrong once the token has verified.
///
/// Never rendered. It exists so the two failing subsystems are distinguishable
/// in the log, which is the only place the difference is any use.
#[derive(Debug, thiserror::Error)]
enum OptOutError {
    /// A query failed.
    #[error("database error")]
    Db(#[from] DbError),
    /// The suppression service refused or failed.
    #[error("suppression error")]
    Suppression(#[from] SuppressionError),
}

/// Honour one opt-out.
async fn opt_out(
    state: &AppState,
    verified: &Verified,
    evidence: &Evidence,
    method: &'static str,
) -> Result<(), OptOutError> {
    let claim = verified.claim;
    let workspace = claim.workspace;
    let now = state.ctx.now();
    // The token verified, so this instance minted it for this workspace. That
    // is the authorization, and it is checked before the first connection is
    // taken — which is why the scope below is a system scope rather than a
    // member's: there is no member. `tx.rs` names this case explicitly.
    let scope = WorkspaceScope::system_for(workspace);

    // ── The address ─────────────────────────────────────────────────────────
    // The token names a lead rather than carrying an address: an address inside
    // a URL leaks through referrers, proxies and screenshots, and it would make
    // the token forgeable into somebody else's opt-out by anyone who could
    // guess a colleague's email.
    if claim.lead.is_nil() {
        return Ok(());
    }
    let mut conn = scope.acquire(state.ctx.pool()).await?;
    let Some(row) = lead::find(&mut conn, workspace, LeadId::from_uuid(claim.lead)).await? else {
        // A lead erased under GDPR leaves no address to suppress. The tombstone
        // its erasure wrote already carries the digest, so the address stays
        // suppressed without this endpoint doing anything.
        return Ok(());
    };
    drop(conn);

    let (Some(address), Some(digest)) = (row.email.clone(), row.email_sha256.clone()) else {
        return Ok(());
    };

    // ── 1. The suppression, first and alone ─────────────────────────────────
    let entry = NewEntry {
        source: Some(method.to_owned()),
        evidence_ref: Some(evidence_ref(&claim)),
        ..NewEntry::address(address, "unsubscribe")
    };
    let suppression = SuppressionService::new(state.ctx.clone())
        .add(&scope, workspace, &entry, None)
        .await?;

    // ── 2. The evidence, the campaign state, and the event ──────────────────
    let expired = verified.expired;
    let key_id = verified.key_version.key_id();
    let evidence = evidence.clone();
    let entry_id = suppression.id;

    scoped_transaction(state.ctx.pool(), &scope, move |conn| {
        let evidence = evidence.clone();
        let key_id = key_id.clone();
        let digest = digest.clone();
        Box::pin(async move {
            let context = context(conn, &claim).await?;

            record_evidence(
                conn, workspace, &context, &digest, method, expired, entry_id, &evidence, now,
            )
            .await?;

            if let (Some(campaign), Some(lead)) = (context.campaign, context.lead) {
                // Terminal, and its own state: `unsubscribed` is not `stopped`,
                // so the funnel can tell "they asked us to stop" from "we
                // stopped". No stop reason is required for it.
                scheduled_send::terminate_lead(
                    conn,
                    workspace,
                    campaign,
                    lead,
                    "unsubscribed",
                    None,
                    now,
                )
                .await?;
                stamp_unsubscribed_at(conn, workspace, campaign, lead, now).await?;
                // Belt and braces beside the suppression: the send path checks
                // suppression again at send time, but a queued row left
                // `planned` shows up in the campaign's counts as work still to
                // do, which it is not.
                scheduled_send::cancel_pending_for_lead(
                    conn,
                    workspace,
                    campaign,
                    lead,
                    SkipReason::LeadUnsubscribed,
                )
                .await?;
            }

            insert_message_event(
                conn,
                workspace,
                "unsubscribed",
                &context,
                &evidence,
                &key_id,
                expired,
                None,
                None,
                now,
            )
            .await?;
            append_event(conn, "lead_unsubscribed", workspace, &context, now, None).await
        })
    })
    .await?;
    Ok(())
}

/// What the suppression entry points back at.
///
/// A send id when there is one, a campaign id otherwise: enough to find the
/// message that carried the link, and never an address.
fn evidence_ref(claim: &Claim) -> String {
    if claim.send.is_nil() {
        format!("campaign:{}", claim.target)
    } else {
        format!("scheduled_send:{}", claim.send)
    }
}

/// The audit row.
///
/// `on conflict do nothing` against `unsubscribe_dedupe_uidx`: a mail client
/// that fires the `POST` twice writes one row, which is what makes the endpoint
/// idempotent at the table and not merely at the handler.
#[allow(
    clippy::too_many_arguments,
    reason = "this row is the evidence a regulator is shown; a struct would let a call \
              site omit a field and leave the proof incomplete"
)]
async fn record_evidence(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    context: &Context,
    email_sha256: &[u8],
    method: &str,
    expired: bool,
    suppression: SuppressionEntryId,
    evidence: &Evidence,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "insert into unsubscribe \
             (id, workspace_id, lead_id, campaign_id, scheduled_send_id, email_sha256, method, \
              scope, token_valid, token_expired, late, user_agent_sha256, ip_prefix, \
              suppression_entry_id, occurred_at) \
         values ($1,$2,$3,$4,$5,$6,$7,'workspace',true,$8,$9,$10,$11,$12,$13) \
         on conflict do nothing",
    )
    .bind(Uuid::now_v7())
    .bind(workspace.as_uuid())
    .bind(context.lead.map(|id| id.as_uuid()))
    .bind(context.campaign.map(|id| id.as_uuid()))
    .bind(context.send.map(|id| id.as_uuid()))
    .bind(email_sha256)
    .bind(method)
    // `token_valid` is the literal `true` above: a token whose MAC did not
    // verify never reaches this function, so there is no false case to bind.
    .bind(expired)
    // Late is the same fact as expired, named the way the regulation names it.
    .bind(expired)
    .bind(evidence.user_agent_sha256.clone())
    .bind(evidence.ip_net())
    .bind(suppression.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

/// The once-only stamp on the enrolment row.
async fn stamp_unsubscribed_at(
    conn: &mut sqlx::PgConnection,
    workspace: WorkspaceId,
    campaign: tp_domain::ids::CampaignId,
    lead: tp_domain::ids::LeadId,
    now: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update campaign_lead set unsubscribed_at = $4 \
          where workspace_id = $1 and campaign_id = $2 and lead_id = $3 \
            and unsubscribed_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(campaign.as_uuid())
    .bind(lead.as_uuid())
    .bind(now)
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http::Request;
    use tower::ServiceExt as _;

    fn app() -> Router {
        crate::router(crate::test_support::ctx(), None)
    }

    async fn call(request: Request<Body>) -> (StatusCode, String) {
        let response = app()
            .oneshot(request)
            .await
            .expect("the router is infallible");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("the body reads");
        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn post(token: &str, content_type: Option<&str>, body: &'static str) -> Request<Body> {
        let mut builder = Request::builder().method("POST").uri(format!("/u/{token}"));
        if let Some(value) = content_type {
            builder = builder.header(header::CONTENT_TYPE, value);
        }
        builder
            .body(Body::from(body))
            .expect("a well-formed request")
    }

    #[tokio::test]
    async fn the_one_click_post_needs_no_session_and_no_csrf_token() {
        // The test context has no keyring, so the token cannot verify and no
        // database is reached — which is the point: the *response* is the same
        // 200 either way, and a mail client that sends no cookie is not turned
        // away.
        let (status, body) = call(post(
            "anything",
            Some("application/x-www-form-urlencoded"),
            ONE_CLICK_BODY,
        ))
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Unsubscribed"));
    }

    #[tokio::test]
    async fn a_forged_an_unknown_and_an_empty_token_render_identically() {
        let forged = call(post("AAAA", None, "")).await;
        let unknown = call(post("Zm9yZ2Vk", None, "")).await;
        let empty = call(post("x", None, "")).await;
        assert_eq!(forged, unknown);
        assert_eq!(unknown, empty);
        assert_eq!(forged.0, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_repeat_post_answers_the_same_way() {
        let first = call(post("AAAA", None, "")).await;
        let second = call(post("AAAA", None, "")).await;
        assert_eq!(first, second, "a mail client may fire one-click twice");
    }

    #[tokio::test]
    async fn the_get_page_asks_rather_than_acts() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/u/AAAA")
                    .body(Body::empty())
                    .expect("a well-formed request"),
            )
            .await
            .expect("the router is infallible");
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("the body reads");
        let html = String::from_utf8_lossy(&bytes);
        assert!(
            html.contains("<form method=\"post\""),
            "a preview bot must be shown a button, not an opt-out: {html}"
        );
        assert!(
            !html.contains("Unsubscribed<"),
            "the GET page must not claim the person has been unsubscribed"
        );
    }

    #[tokio::test]
    async fn the_route_exists_so_a_signed_header_never_points_at_a_404() {
        let (status, _) = call(post("AAAA", None, "")).await;
        assert_ne!(
            status,
            StatusCode::NOT_FOUND,
            "every List-Unsubscribe header this product emits points here"
        );
    }

    #[tokio::test]
    async fn an_oversized_body_is_answered_the_same_way_and_not_buffered_into_work() {
        let body = "x".repeat(MAX_BODY_BYTES + 1);
        let request = Request::builder()
            .method("POST")
            .uri("/u/AAAA")
            .body(Body::from(body))
            .expect("a well-formed request");
        let (status, page) = call(request).await;
        assert_eq!(status, StatusCode::OK);
        assert!(page.contains("Unsubscribed"));
    }

    #[test]
    fn one_click_is_recognised_only_with_the_right_media_type_and_body() {
        let mut form = HeaderMap::new();
        form.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        assert!(is_one_click(&form, ONE_CLICK_BODY.as_bytes()));
        assert!(is_one_click(&form, b"foo=bar&List-Unsubscribe=One-Click"));
        assert!(!is_one_click(&form, b"List-Unsubscribe=Yes"));
        assert!(!is_one_click(&HeaderMap::new(), ONE_CLICK_BODY.as_bytes()));

        let mut charset = HeaderMap::new();
        charset.insert(
            header::CONTENT_TYPE,
            header::HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
        );
        assert!(
            is_one_click(&charset, ONE_CLICK_BODY.as_bytes()),
            "a media type with parameters is compared by its essence"
        );
    }

    #[test]
    fn the_form_post_is_still_an_opt_out() {
        // Our own hosted form sends no body at all. It must still count — the
        // one-click marker chooses the `method` recorded, never whether the
        // person is honoured.
        assert!(!is_one_click(&HeaderMap::new(), b""));
    }

    #[test]
    fn the_minted_path_is_the_one_the_router_serves() {
        let keyring = tp_db::crypto::master::Keyring::parse(
            "v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        )
        .expect("a well-formed test keyring");
        let path = unsubscribe_path(
            Some(&keyring),
            WorkspaceId::new(),
            LeadId::new(),
            None,
            None,
            Utc::now(),
        )
        .expect("mints");
        assert!(path.starts_with(UNSUBSCRIBE_PREFIX));
        let token = path
            .strip_prefix(UNSUBSCRIBE_PREFIX)
            .expect("the prefix is there");
        assert!(
            token::verify(Some(&keyring), Kind::Unsubscribe, token, Utc::now()).is_ok(),
            "the header we sign must carry a token this endpoint accepts"
        );
        assert!(
            token::verify(Some(&keyring), Kind::Click, token, Utc::now()).is_err(),
            "and it must not double as a click token"
        );
        assert!(
            token::verify(Some(&keyring), Kind::Open, token, Utc::now()).is_err(),
            "nor as an open pixel; the full kind matrix is pinned in tp_db::crypto::token"
        );
    }

    #[test]
    fn an_instance_with_no_keyring_mints_no_header() {
        assert_eq!(
            unsubscribe_path(
                None,
                WorkspaceId::new(),
                LeadId::new(),
                None,
                None,
                Utc::now()
            ),
            None,
            "an unsigned URI in List-Unsubscribe is the 404 this module exists to prevent"
        );
    }

    #[test]
    fn the_evidence_reference_never_carries_an_address() {
        let claim = Claim::new(
            Kind::Unsubscribe,
            WorkspaceId::new(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Utc::now(),
        );
        let reference = evidence_ref(&claim);
        assert!(reference.starts_with("scheduled_send:"));
        assert!(!reference.contains('@'));
    }
}
