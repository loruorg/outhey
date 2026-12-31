//! `GET /s/{token}` — read-only shared campaign report.
//!
//! Aggregate metrics, step performance and timeline only. No lead PII. noindex
//! and rate-limited.
//!
//! # What the operator was promised
//!
//! `TP_ENABLE_PUBLIC_SHARE_LINKS` has defaulted to **true** since the flag
//! existed, `GET /system/config` reports it, and the settings screen renders it
//! as on. Until this module had a route, all of that was a claim about nothing:
//! `routes()` returned an empty `Router` and `/s/anything` was a 404 from the
//! application fallback.
//!
//! # The three refusals, and why two of them are visible
//!
//! [`tp_app::services::share`] owns the decision and the reasoning; this module
//! only renders it. In short: everything a stranger can reach without holding a
//! genuine token collapses into one `404` — the flag being off, no keyring, a
//! malformed token, a forged MAC, an unknown link, a deleted campaign. Revoked
//! and expired are `410`s, and they are only reachable by presenting a token
//! whose MAC verifies against a row that exists, which requires the link or the
//! master key.
//!
//! The distinction matters in the other direction too: a person the operator
//! deliberately gave a link to, whose link has since been turned off, is better
//! served by "this link was revoked" than by a 404 they will read as a bug and
//! email about.
//!
//! # Rate class
//!
//! `public`, declared at the merge site in [`crate::public`] and deliberately
//! not `tracking`. `tracking` is the loosest ceiling in design-api.md §3.1
//! because a dropped open pixel is a lost data point and corporate proxies
//! share addresses; nothing about that applies here. A share fetch runs five
//! aggregate reads and a write — it is squarely "an endpoint an anonymous
//! caller can reach that does real work", which is the definition of `public`.
//!
//! # noindex
//!
//! Both channels, because they fail differently. `X-Robots-Tag` covers the JSON
//! representation, which has no place to put a meta tag; `<meta name="robots">`
//! covers a crawler that reached the HTML through something that dropped the
//! header. `noarchive` is on both: a cached copy in a search index outlives
//! revocation, which would make the revoke button a lie.
//!
//! # The page is self-contained
//!
//! No script, no stylesheet, no font, no image, nothing fetched. Partly because
//! the CSP the router applies would refuse most of it, and partly because the
//! token is in the URL: every sub-resource request is a chance for the
//! credential to travel in a `Referer` to somewhere it should not.

use std::fmt::Write as _;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::get;
use tp_app::services::share::{Outcome, ShareService, SharedReport, Visitor};

use crate::AppState;
use crate::error::{ApiError, ErrorCode};
use crate::middleware::security_headers;

/// The path prefix. Fixed by SPEC.md §7.22 and by every share URL already
/// pasted into somebody's email.
pub const SHARE_PREFIX: &str = "/s/";

/// The longest user agent kept in the access log.
///
/// Long enough to name a browser or a scanner, short enough that a caller
/// cannot use the audit table as free storage on an unauthenticated path.
const MAX_USER_AGENT: usize = 300;

/// Routes for this public surface.
///
/// The hosted-page header profile is attached here rather than at the merge
/// site so it travels with the route. `X-Robots-Tag` is the part that matters
/// most: a share link is reachable without a credential by design, so nothing
/// else stops a crawler that finds one from putting a workspace's campaign
/// performance in a search index — and the `<meta name="robots">` in [`shell`]
/// covers neither the JSON representation nor a crawler that reads headers and
/// skips bodies. See
/// [`crate::middleware::security_headers::hosted_page_headers`].
pub fn routes() -> Router<AppState> {
    security_headers::applied(
        Router::new().route("/s/{token}", get(shared_report)),
        security_headers::hosted_page_headers(),
    )
}

/// `GET /s/{token}`.
async fn shared_report(
    State(state): State<AppState>,
    Path(token): Path<String>,
    headers: HeaderMap,
) -> Response {
    let wants_json = prefers_json(&headers);
    let service = ShareService::new(state.ctx.clone());

    let outcome = match service.report(&token, &visitor(&state, &headers)).await {
        Ok(outcome) => outcome,
        Err(error) => {
            // An unauthenticated surface does not say "the database is
            // unhappy". It says the same thing it says to every stranger, and
            // the truth goes to the log and a counter.
            tracing::error!(%error, "a shared report could not be read");
            metrics::counter!("outhey_share_report_failed_total").increment(1);
            Outcome::Missing
        }
    };

    metrics::counter!("outhey_share_report_total", "outcome" => label(&outcome)).increment(1);

    match outcome {
        Outcome::Report(report) => {
            if wants_json {
                json_report(&report)
            } else {
                html(StatusCode::OK, &page(&report))
            }
        }
        Outcome::Revoked => refusal(wants_json, ErrorCode::ShareRevoked),
        Outcome::Expired => refusal(wants_json, ErrorCode::TokenExpired),
        Outcome::Missing => refusal(wants_json, ErrorCode::NotFound),
    }
}

/// The metric label for one outcome. Never returned to the caller.
const fn label(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Report(_) => "served",
        Outcome::Revoked => "revoked",
        Outcome::Expired => "expired",
        Outcome::Missing => "missing",
    }
}

/// What the edge knows about the caller, already coarsened.
///
/// Reuses `public::track`'s observer rather than re-deriving the `/24` and
/// `/64` truncation and the trusted-proxy resolution. A second implementation
/// of "how much of an address do we keep" is a second implementation that can
/// be wider than the first.
fn visitor(state: &AppState, headers: &HeaderMap) -> Visitor {
    Visitor {
        ip_prefix: crate::public::track::client_ip_prefix(headers, &state.ctx),
        user_agent: headers
            .get(header::USER_AGENT)
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| value.chars().take(MAX_USER_AGENT).collect()),
    }
}

/// Whether the caller asked for the analytics payload rather than the page.
///
/// `application/json` has to be named explicitly. A browser sends
/// `text/html,…,*/*;q=0.8` and a `*/*` from `curl` means "whatever you have" —
/// neither is a request for JSON, and defaulting to it would hand a search
/// crawler a machine-readable copy of the report.
fn prefers_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| {
            accept.split(',').any(|entry| {
                entry
                    .split(';')
                    .next()
                    .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"))
            })
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// Rendering
// ─────────────────────────────────────────────────────────────────────────────

/// The headers every response from this route carries, whatever its status.
///
/// Identical across all four outcomes on purpose: a `Cache-Control` that
/// differed between "served" and "not found" would be a side channel, and a
/// cached 200 would outlive a revocation.
///
/// **Not here, and deliberately:** `Referrer-Policy` and `Content-Security-
/// Policy`. Both come from the public header stack — `no-referrer` from
/// [`crate::middleware::security_headers::public_floor`] and the page policy
/// from [`crate::middleware::security_headers::hosted_page_headers`], attached
/// to this module's route in [`routes`]. Restating either here would be a
/// second copy free to drift from the one that actually ships.
///
/// `X-Robots-Tag` *is* restated, and that one is deliberate too: it is the
/// header this route most needs, the layer sets the identical value, and a
/// response that carries it twice over is cheaper than one that carries it
/// never.
fn common_headers() -> [(header::HeaderName, &'static str); 4] {
    [
        (
            header::CACHE_CONTROL,
            "no-store, no-cache, must-revalidate, private",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (
            header::HeaderName::from_static("x-robots-tag"),
            "noindex, nofollow, noarchive, nosnippet",
        ),
        // The two representations of this URL differ by `Accept`, so any cache
        // between here and the reader has to key on it. Belt and braces beside
        // `no-store`, which already forbids storing either one.
        (header::VARY, "Accept"),
    ]
}

/// An HTML response with this module's headers.
fn html(status: StatusCode, body: &str) -> Response {
    (
        status,
        common_headers(),
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body.to_owned(),
    )
        .into_response()
}

/// The report as JSON.
fn json_report(report: &SharedReport) -> Response {
    match serde_json::to_vec(report) {
        Ok(bytes) => (
            StatusCode::OK,
            common_headers(),
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            bytes,
        )
            .into_response(),
        Err(error) => {
            tracing::error!(%error, "a shared report would not serialise");
            refusal(true, ErrorCode::NotFound)
        }
    }
}

/// A refusal, in whichever representation the caller asked for.
///
/// The JSON arm is the ordinary RFC 9457 problem document, so a script reading
/// share links gets the same `code`/`type`/`status` shape as everywhere else.
/// The HTML arm carries the same status and one sentence.
fn refusal(wants_json: bool, code: ErrorCode) -> Response {
    if wants_json {
        let mut response = ApiError::new(code).into_response();
        for (name, value) in common_headers() {
            if let Ok(value) = header::HeaderValue::from_str(value) {
                response.headers_mut().insert(name, value);
            }
        }
        return response;
    }
    let (status, heading, sentence) = match code {
        ErrorCode::ShareRevoked => (
            StatusCode::GONE,
            "Link revoked",
            "Whoever shared this report has turned the link off. Ask them for a new one.",
        ),
        ErrorCode::TokenExpired => (
            StatusCode::GONE,
            "Link expired",
            "This share link has passed its expiry date. Ask for a new one.",
        ),
        _ => (
            StatusCode::NOT_FOUND,
            "Not available",
            "There is nothing to show at this address.",
        ),
    };
    html(status, &shell(heading, &format!("<p>{sentence}</p>")))
}

/// The page skeleton: no script, no external asset, `noindex`.
///
/// `heading` and `inner` are both produced by this module from fixed strings or
/// from [`escape`]d values. Nothing a caller sends reaches either — the token
/// is never interpolated into the markup, which is why there is nothing on this
/// page for a crafted URL to influence.
fn shell(heading: &str, inner: &str) -> String {
    format!(
        concat!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">",
            "<meta name=\"robots\" content=\"noindex,nofollow,noarchive,nosnippet\">",
            "<title>{}</title>",
            "<style>",
            "body{{font:16px/1.5 system-ui,sans-serif;margin:0;padding:2.5rem 1.5rem;",
            "display:flex;justify-content:center;color:#16202b;background:#fbfcfd}}",
            "main{{max-width:52rem;width:100%}}",
            "h1{{font-size:1.5rem;margin:0 0 .25rem}}",
            "h2{{font-size:1rem;text-transform:uppercase;letter-spacing:.06em;",
            "color:#5b6b7c;margin:2rem 0 .5rem}}",
            "table{{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums}}",
            "th,td{{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #e3e8ed}}",
            "td.n,th.n{{text-align:right}}",
            "p.sub{{color:#5b6b7c;margin:0 0 1rem}}",
            "footer{{color:#5b6b7c;font-size:.85rem;margin-top:2.5rem}}",
            "</style></head><body><main><h1>{}</h1>{}</main></body></html>\n"
        ),
        escape(heading),
        escape(heading),
        inner
    )
}

/// Render one report.
fn page(report: &SharedReport) -> String {
    let mut body = String::new();

    let _ = write!(
        body,
        "<p class=\"sub\">{} · {} to {} ({})</p>",
        escape(&report.campaign.status),
        report.from,
        report.to,
        escape(&report.timezone),
    );

    body.push_str(
        "<h2>Metrics</h2><table><thead><tr><th>Metric</th><th>Value</th>\
                   <th>Reliability</th></tr></thead><tbody>",
    );
    for metric in &report.metrics {
        let _ = write!(
            body,
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            escape(metric.title),
            escape(&metric.formatted),
            escape(metric.reliability),
        );
    }
    body.push_str("</tbody></table>");

    body.push_str(
        "<h2>Step performance</h2><table><thead><tr><th>Step</th><th class=\"n\">Sent</th>\
         <th class=\"n\">Accepted</th><th class=\"n\">Replied</th>\
         <th class=\"n\">Bounced</th></tr></thead><tbody>",
    );
    if report.steps.is_empty() {
        body.push_str("<tr><td colspan=\"5\">No sends in this window.</td></tr>");
    }
    for step in &report.steps {
        let _ = write!(
            body,
            "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td>\
             <td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
            step.step_index.map_or_else(
                || "Not attributed".to_owned(),
                |index| format!("Step {index}")
            ),
            step.measures.attempted,
            step.measures.accepted,
            step.measures.leads_replied,
            step.measures.bounces_counted(),
        );
    }
    body.push_str("</tbody></table>");

    body.push_str(
        "<h2>Daily</h2><table><thead><tr><th>Day</th><th class=\"n\">Sent</th>\
         <th class=\"n\">Accepted</th><th class=\"n\">Replied</th></tr></thead><tbody>",
    );
    if report.daily.is_empty() {
        body.push_str("<tr><td colspan=\"4\">No activity in this window.</td></tr>");
    }
    for day in &report.daily {
        let _ = write!(
            body,
            "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td>\
             <td class=\"n\">{}</td></tr>",
            day.day, day.measures.attempted, day.measures.accepted, day.measures.leads_replied,
        );
    }
    body.push_str("</tbody></table>");

    body.push_str(
        "<h2>Timeline</h2><table><thead><tr><th>When</th><th>Event</th>\
                   <th>By</th></tr></thead><tbody>",
    );
    if report.timeline.is_empty() {
        body.push_str("<tr><td colspan=\"3\">Nothing recorded.</td></tr>");
    }
    for entry in &report.timeline {
        let _ = write!(
            body,
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            entry.occurred_at.format("%Y-%m-%d %H:%M UTC"),
            escape(&entry.kind),
            escape(&entry.actor_kind),
        );
    }
    body.push_str("</tbody></table>");

    let _ = write!(
        body,
        "<footer>Read-only shared report. Generated {}. No recipient details are \
         included.</footer>",
        report.generated_at.format("%Y-%m-%d %H:%M UTC")
    );

    shell(&report.campaign.name, &body)
}

/// Escape the five characters that can end an HTML context.
///
/// The campaign name and the metric titles are workspace-authored text, so they
/// are untrusted from this page's point of view even though nobody outside the
/// workspace wrote them: an operator who names a campaign `<script>…` must not
/// get script execution on a page they hand to a client.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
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

    async fn fetch(uri: &str, accept: Option<&str>) -> (StatusCode, HeaderMap, String) {
        let mut builder = Request::builder().uri(uri);
        if let Some(accept) = accept {
            builder = builder.header(header::ACCEPT, accept);
        }
        let response = app()
            .oneshot(builder.body(Body::empty()).expect("a well-formed request"))
            .await
            .expect("the router is infallible");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 4 * 1024 * 1024)
            .await
            .expect("the body reads");
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    #[tokio::test]
    async fn the_route_exists_and_is_not_the_application_fallback() {
        // The defect this module was opened for: `routes()` returned an empty
        // Router, so `/s/<anything>` fell through to the 404 that any unknown
        // path gets — while `TP_ENABLE_PUBLIC_SHARE_LINKS` defaulted to true
        // and the settings UI said the feature was on.
        //
        // The test context has no keyring, so the token cannot verify and the
        // answer is a 404 either way. What distinguishes "the route exists" is
        // the *shape* of the 404: this module's HTML page and its `X-Robots-Tag`
        // rather than the router's problem+json fallback.
        let (status, headers, body) = fetch("/s/anything", None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("text/html; charset=utf-8"),
            "the application fallback answers problem+json; this route answers a page"
        );
        assert!(body.contains("Not available"));
        assert!(headers.get("x-robots-tag").is_some());
    }

    #[tokio::test]
    async fn a_forged_an_unknown_and_an_empty_token_are_byte_identical() {
        // The whole enumeration property, asserted on the bytes rather than on
        // the status: three tokens that differ only in how wrong they are must
        // produce one response.
        let forged = fetch("/s/AAAA", None).await;
        let unknown = fetch("/s/Zm9yZ2Vk", None).await;
        let junk = fetch("/s/....", None).await;
        assert_eq!((forged.0, forged.2.clone()), (unknown.0, unknown.2.clone()));
        assert_eq!((unknown.0, unknown.2), (junk.0, junk.2));
        assert_eq!(forged.0, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn switching_the_flag_off_is_indistinguishable_from_an_unknown_token() {
        // The requirement in full: with `public_share_links = false` the route
        // must refuse, and the refusal must not be *observably different* from
        // the refusal an unknown token gets on an instance where the flag is
        // on. Comparing status, content type and body bytes is what makes that
        // an assertion rather than a hope.
        let mut off = crate::test_support::config();
        off.features.public_share_links = false;
        let disabled = crate::router::router(crate::test_support::ctx_with(off), None);
        let response = disabled
            .oneshot(
                Request::builder()
                    .uri("/s/AAAA")
                    .body(Body::empty())
                    .expect("a well-formed request"),
            )
            .await
            .expect("infallible");
        let status = response.status();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("the body reads");
        let body = String::from_utf8_lossy(&bytes).into_owned();

        let (on_status, on_headers, on_body) = fetch("/s/AAAA", None).await;
        assert_eq!(status, on_status);
        assert_eq!(
            content_type,
            on_headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        );
        assert_eq!(
            body, on_body,
            "an instance with share links off must not be identifiable from outside"
        );
    }

    #[tokio::test]
    async fn a_json_caller_gets_a_problem_document_and_keeps_the_noindex_header() {
        let (status, headers, body) = fetch("/s/AAAA", Some("application/json")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/problem+json; charset=utf-8")
        );
        let parsed: serde_json::Value = serde_json::from_str(&body).expect("valid json");
        assert_eq!(parsed["code"], "not_found");
        assert_eq!(
            headers
                .get("x-robots-tag")
                .and_then(|value| value.to_str().ok()),
            Some("noindex, nofollow, noarchive, nosnippet"),
            "the JSON representation has nowhere to put a meta tag, so the \
             header is the only noindex it has"
        );
    }

    #[tokio::test]
    async fn nothing_here_is_cached_by_anyone() {
        // A cached copy outlives revocation, which would make the revoke button
        // a lie. Asserted on the refusal too, because a differing Cache-Control
        // between outcomes would itself be a side channel.
        let (_, headers, _) = fetch("/s/AAAA", None).await;
        let cache = headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .expect("a cache directive");
        assert!(cache.contains("no-store"), "{cache}");
        assert!(cache.contains("private"), "{cache}");
    }

    #[test]
    fn json_is_only_served_when_it_is_asked_for_by_name() {
        let accept = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::ACCEPT,
                header::HeaderValue::from_str(value).expect("ascii"),
            );
            prefers_json(&headers)
        };
        assert!(accept("application/json"));
        assert!(accept("application/json; charset=utf-8"));
        assert!(accept("text/html, application/json;q=0.9"));
        assert!(
            !accept("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            "a browser's Accept must get the page"
        );
        assert!(
            !accept("*/*"),
            "curl's default is `whatever you have`, not a request for JSON — \
             and defaulting to JSON would hand a crawler the machine-readable copy"
        );
        assert!(!prefers_json(&HeaderMap::new()));
    }

    #[test]
    fn a_campaign_named_with_markup_cannot_execute_on_the_shared_page() {
        // The page is handed to somebody outside the workspace. An operator who
        // names a campaign `<script>` must not get script execution in their
        // client's browser — and a workspace member is not trusted with the
        // ability to script a page other people open.
        const HOSTILE: &str = "<script>alert('x')</script> & \"quoted\"";

        let escaped = escape(HOSTILE);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('"'));
        assert!(!escaped.contains('\''));
        assert!(escaped.contains("&lt;script&gt;"));
        assert!(escaped.contains("&amp;"));

        // Through the renderer, not only the helper. The campaign name reaches
        // the page twice — `<title>` and `<h1>` — and testing `escape` alone
        // would still pass if `shell` stopped calling it at either site.
        let rendered = shell(HOSTILE, "<p>body</p>");
        assert!(
            !rendered.contains("<script"),
            "the campaign name reached the page unescaped: {rendered}"
        );
        assert_eq!(
            rendered.matches("&lt;script&gt;").count(),
            2,
            "both the title and the heading must be escaped: {rendered}"
        );
    }

    #[test]
    fn the_shell_carries_a_robots_meta_tag_as_well_as_the_header() {
        let rendered = shell("Anything", "<p>body</p>");
        assert!(rendered.contains("name=\"robots\""));
        assert!(rendered.contains("noindex"));
        assert!(rendered.contains("noarchive"));
        assert!(
            !rendered.contains("<script"),
            "the page runs nothing and fetches nothing"
        );
        assert!(!rendered.contains("http://") && !rendered.contains("https://"));
    }

    #[test]
    fn the_prefix_the_service_mints_is_the_prefix_this_router_serves() {
        // A minting side and a serving side that disagree by one character is
        // the 404 this whole module exists to stop, and it would only show up
        // once somebody clicked a link in a real email.
        assert_eq!(SHARE_PREFIX, tp_app::services::share::SHARE_PREFIX);
        assert!(SHARE_PREFIX.starts_with('/') && SHARE_PREFIX.ends_with('/'));
    }
}
