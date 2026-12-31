//! What `/o/`, `/c/`, `/u/` and `/s/` actually put on the wire.
//!
//! # Why this file exists
//!
//! `middleware::security_headers` used to export a `tracking_headers()` that
//! **nothing called**. Its own unit test asserted that the tracking host "must
//! not advertise the API behind it" and passed, while every one of the four
//! public routes was in fact answering `X-Api-Version: v1` — because the
//! function was data nobody applied, and the four routes silently inherited the
//! *application* header set instead.
//!
//! That is the shape of the defect, so it is the shape of the test: every
//! assertion here reads a header off a real response from
//! [`tp_api::router`], the production entry point, and none of them calls the
//! header functions. A test that called `pixel_headers()` and checked its
//! contents would have passed on the day the bug was filed.
//!
//! # What each route needs, and why one shared set was never going to work
//!
//! | | `/o/` pixel | `/c/` redirect | `/u/` `/s/` pages |
//! |---|---|---|---|
//! | embedder | another origin's webmail | the browser navigates | the browser navigates |
//! | body | a 43-byte GIF | none, or one sentence | HTML with inline `<style>` |
//! | CORP | **`cross-origin`** or it does not load | irrelevant | `same-origin` |
//! | CSP | sealed | sealed | must permit inline style |
//! | robots | nothing indexes an image | nothing indexes a 302 | **`noindex`** |
//!
//! The two cells in bold are opposites of each other and of the application
//! set, and the CSP row is why a single `default-src 'none'` for all four would
//! have shipped two unstyled pages.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use axum::body::Body;
use http::{Request, StatusCode};
use tower::ServiceExt as _;

/// The sealed policy `/o/` and `/c/` carry.
const SEALED_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

/// The policy the two hosted pages carry.
const PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; \
                        frame-ancestors 'none'; base-uri 'none'";

/// The robots directive the two hosted pages carry.
const ROBOTS: &str = "noindex, nofollow, noarchive, nosnippet";

/// One response, reduced to what this file is about.
struct Answer {
    status: StatusCode,
    headers: http::HeaderMap,
}

impl Answer {
    fn get(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    }
}

/// Drive the **production** router. No handler, layer or header function is
/// called directly anywhere in this file.
async fn call(app: axum::Router, method: &str, path: &str) -> Answer {
    let response = app
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .body(Body::empty())
                .expect("a well-formed request"),
        )
        .await
        .expect("the router is infallible");
    Answer {
        status: response.status(),
        headers: response.headers().clone(),
    }
}

async fn fetch(method: &str, path: &str) -> Answer {
    call(
        tp_api::router(tp_api::test_support::ctx(), None),
        method,
        path,
    )
    .await
}

/// The same instance, but reached over `https` — which is the only condition
/// under which HSTS is emitted.
async fn fetch_https(path: &str) -> Answer {
    let mut config = tp_api::test_support::config();
    config.public_url = "https://mail.example.com".parse().expect("a valid URL");
    call(
        tp_api::router(tp_api::test_support::ctx_with(config), None),
        "GET",
        path,
    )
    .await
}

/// Every public path this file asserts on, with the method that reaches it.
const PUBLIC: [(&str, &str); 5] = [
    ("GET", "/o/aaaa.gif"),
    ("GET", "/c/aaaa"),
    ("GET", "/u/aaaa"),
    ("POST", "/u/aaaa"),
    ("GET", "/s/aaaa"),
];

// ─────────────────────────────────────────────────────────────────────────────
// Reachability: these really are the four public handlers, not the fallback
// ─────────────────────────────────────────────────────────────────────────────

/// If any of these fell through to the application 404 the header assertions
/// below would be asserting things about the fallback, and would keep passing
/// while the routes were gone.
#[tokio::test]
async fn the_four_routes_are_served_by_their_own_handlers() {
    let pixel = fetch("GET", "/o/aaaa.gif").await;
    assert_eq!(pixel.status, StatusCode::OK);
    assert_eq!(pixel.get("content-type").as_deref(), Some("image/gif"));

    let click = fetch("GET", "/c/aaaa").await;
    assert_eq!(
        click.status,
        StatusCode::GONE,
        "the click redirector answers 410 for an unknown token; the fallback answers 404"
    );

    let page = fetch("GET", "/u/aaaa").await;
    assert_eq!(page.status, StatusCode::OK);
    assert_eq!(
        page.get("content-type").as_deref(),
        Some("text/html; charset=utf-8")
    );

    let share = fetch("GET", "/s/aaaa").await;
    assert_eq!(
        share.get("content-type").as_deref(),
        Some("text/html; charset=utf-8"),
        "`/s/` fell through to the application fallback, which answers problem+json"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// The floor, on every public route
// ─────────────────────────────────────────────────────────────────────────────

/// The regression this whole file was opened for.
///
/// The application set carries `X-Api-Version: v1`. design-api.md §6 forbids a
/// host recipients' mail clients and scanners reach from advertising the API
/// behind it, and `public/mod.rs` has said so in a doc comment since WP-01 —
/// while all four routes shipped the header. Fails the moment the public
/// subtree is wrapped in `security_headers::headers()` again.
#[tokio::test]
async fn no_public_route_advertises_the_api_behind_it() {
    for (method, path) in PUBLIC {
        let answer = fetch(method, path).await;
        assert_eq!(
            answer.get("x-api-version"),
            None,
            "{method} {path} advertises the API version to a mail client"
        );
    }
    // Positive control: the same header, from the same router, on the
    // application surface — so this test cannot pass because the header stopped
    // existing everywhere.
    assert_eq!(
        fetch("GET", "/healthz")
            .await
            .get("x-api-version")
            .as_deref(),
        Some("v1"),
        "the application surface must still carry it (design-api.md §1.12)"
    );
}

/// An intermediary that caches an open serves the second one from its cache and
/// the event never reaches us; a cached `302` hides every repeat click. Both
/// the handler and the floor set this, so it survives either one being edited
/// away — which is the point of setting it twice.
#[tokio::test]
async fn nothing_public_may_be_stored_by_an_intermediary() {
    for (method, path) in PUBLIC {
        let cache = fetch(method, path)
            .await
            .get("cache-control")
            .unwrap_or_default();
        assert!(
            cache.contains("no-store") && cache.contains("no-cache"),
            "{method} {path} may be cached by a proxy: {cache:?}"
        );
    }
}

/// `no-referrer`, not the application's `strict-origin-when-cross-origin`.
///
/// `/u/<token>` identifies a lead and `/s/<token>` is a bearer credential for a
/// report, both in the path. Neither page has an outbound link or a subresource
/// today, so this is latent rather than live — but a policy that is only
/// correct as long as nobody adds an `<a href>` is not a policy.
#[tokio::test]
async fn no_public_route_leaks_its_own_url_in_a_referer() {
    for (method, path) in PUBLIC {
        assert_eq!(
            fetch(method, path).await.get("referrer-policy").as_deref(),
            Some("no-referrer"),
            "{method} {path}"
        );
    }
}

/// Every public URL is one we put in somebody's mail, so they are the URLs most
/// likely to be typed or pasted without a scheme. Splitting the public subtree
/// out of the application header stack must not have taken HSTS with it.
#[tokio::test]
async fn public_routes_still_carry_hsts_on_an_https_instance() {
    for path in ["/o/aaaa.gif", "/c/aaaa", "/u/aaaa", "/s/aaaa"] {
        assert_eq!(
            fetch_https(path).await.get("strict-transport-security"),
            Some("max-age=63072000; includeSubDomains".to_owned()),
            "{path}"
        );
    }
    // And still absent on the plain-HTTP instance every other test here uses:
    // sending it over `http://` can lock an operator out of their own instance.
    assert_eq!(
        fetch("GET", "/o/aaaa.gif")
            .await
            .get("strict-transport-security"),
        None
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// `/o/` — the one response that must be embeddable from another origin
// ─────────────────────────────────────────────────────────────────────────────

/// The open pixel is an `<img>` in a message rendered by somebody else's
/// webmail, so its embedder is *always* on another origin. The application set
/// says `Cross-Origin-Resource-Policy: same-origin`, which tells the browser to
/// refuse to deliver the image to that embedder. A blocked pixel is a request
/// that never happens and an open that is never recorded — a silent
/// under-count, with nothing in any log to say so.
#[tokio::test]
async fn the_open_pixel_may_be_embedded_from_another_origin() {
    let pixel = fetch("GET", "/o/aaaa.gif").await;
    assert_eq!(
        pixel.get("cross-origin-resource-policy").as_deref(),
        Some("cross-origin"),
        "`same-origin` here means a browser-rendered mail client never loads the \
         pixel and every open from it goes unrecorded"
    );
    // Positive control: `same-origin` is still right for the application, so
    // this is a deliberate per-surface difference rather than the header having
    // been dropped from the build.
    assert_eq!(
        fetch("GET", "/healthz")
            .await
            .get("cross-origin-resource-policy")
            .as_deref(),
        Some("same-origin")
    );
}

/// The pixel and the redirect are not documents and must never become ones.
#[tokio::test]
async fn the_pixel_and_the_redirect_take_the_sealed_policy() {
    for (method, path) in [("GET", "/o/aaaa.gif"), ("GET", "/c/aaaa")] {
        assert_eq!(
            fetch(method, path)
                .await
                .get("content-security-policy")
                .as_deref(),
            Some(SEALED_CSP),
            "{method} {path} carries a document policy it has no use for"
        );
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// `/u/` and `/s/` — anonymous documents
// ─────────────────────────────────────────────────────────────────────────────

/// Two failures at once, which is why the exact string is asserted:
///
/// - the *application* policy allows `script-src 'self'`, and these two pages
///   are the most exposed documents this product serves — anonymous, reachable
///   by anyone holding a URL out of somebody's mail;
/// - the sealed policy the old `tracking_headers()` carried has no `style-src`,
///   and both pages carry an inline `<style>` block and serve no stylesheet, so
///   applying it would have shipped two unstyled pages.
#[tokio::test]
async fn the_hosted_pages_permit_their_own_styling_and_no_script() {
    for (method, path) in [("GET", "/u/aaaa"), ("POST", "/u/aaaa"), ("GET", "/s/aaaa")] {
        let policy = fetch(method, path)
            .await
            .get("content-security-policy")
            .unwrap_or_default();
        assert_eq!(policy, PAGE_CSP, "{method} {path}");
        assert!(!policy.contains("script-src"), "{method} {path}");
    }
}

/// A share link is reachable without a credential by design. Nothing but this
/// header stops a crawler that finds one — in a referrer log, in a pasted
/// message, in a browser sync — from putting a workspace's campaign performance
/// in a search index.
///
/// `/u/` is asserted alongside it because it had *no* robots header at all
/// before this change: only a `<meta name="robots">`, which a crawler that
/// reads headers and skips bodies never sees, and which does not exist in the
/// JSON representation of `/s/`.
#[tokio::test]
async fn the_hosted_pages_are_unindexable_and_unframeable() {
    for (method, path) in [("GET", "/u/aaaa"), ("POST", "/u/aaaa"), ("GET", "/s/aaaa")] {
        let answer = fetch(method, path).await;
        assert_eq!(
            answer.get("x-robots-tag").as_deref(),
            Some(ROBOTS),
            "{method} {path}"
        );
        assert_eq!(
            answer.get("x-frame-options").as_deref(),
            Some("DENY"),
            "{method} {path}: one-click unsubscribe in an invisible iframe"
        );
        assert!(
            answer
                .get("content-security-policy")
                .is_some_and(|policy| policy.contains("frame-ancestors 'none'")),
            "{method} {path}: X-Frame-Options alone is not enough for a modern browser"
        );
    }
}

/// The JSON representation of a share report takes the same profile as the HTML
/// one. It is the representation a crawler is most likely to keep, and the
/// `<meta>` tag in the markup does not exist in it.
#[tokio::test]
async fn the_json_share_representation_takes_the_same_profile() {
    let request = Request::builder()
        .uri("/s/aaaa")
        .header(http::header::ACCEPT, "application/json")
        .body(Body::empty())
        .expect("a well-formed request");
    let response = tp_api::router(tp_api::test_support::ctx(), None)
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let headers = response.headers().clone();
    let get = |name: &str| {
        headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned)
    };
    assert!(
        get("content-type").is_some_and(|value| value.contains("json")),
        "the Accept header did not select the JSON arm"
    );
    assert_eq!(get("x-robots-tag").as_deref(), Some(ROBOTS));
    assert_eq!(get("content-security-policy").as_deref(), Some(PAGE_CSP));
    assert_eq!(get("x-api-version"), None);
}

// ─────────────────────────────────────────────────────────────────────────────
// The application surface is unchanged
// ─────────────────────────────────────────────────────────────────────────────

/// Splitting the public subtree out of the application header stack must not
/// have moved the application surface's own set, including on the two
/// responses generated by fallbacks rather than by a handler.
#[tokio::test]
async fn the_application_surface_keeps_the_application_set() {
    for (method, path) in [
        ("GET", "/healthz"),
        ("GET", "/no-such-route"),
        ("PUT", "/healthz"),
    ] {
        let answer = fetch(method, path).await;
        assert_eq!(
            answer.get("x-api-version").as_deref(),
            Some("v1"),
            "{method} {path}"
        );
        assert_eq!(
            answer.get("referrer-policy").as_deref(),
            Some("strict-origin-when-cross-origin"),
            "{method} {path}"
        );
        assert!(
            answer
                .get("content-security-policy")
                .is_some_and(|policy| policy.contains("default-src 'self'")),
            "{method} {path} lost the application CSP"
        );
    }
}

/// A 405 on a public path is generated by a fallback, not by the module's
/// handler, and is the response most likely to be left bare by a change to the
/// composition root.
#[tokio::test]
async fn a_405_on_a_public_path_is_still_sealed_and_still_says_nothing() {
    for path in ["/o/aaaa.gif", "/u/aaaa", "/s/aaaa"] {
        let answer = fetch("PUT", path).await;
        assert_eq!(answer.status, StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert_eq!(
            answer.get("content-type").as_deref(),
            Some("application/problem+json; charset=utf-8"),
            "{path}: the shared problem document, not axum's empty 405"
        );
        assert_eq!(answer.get("x-api-version"), None, "{path}");
        assert_eq!(
            answer.get("content-security-policy").as_deref(),
            Some(SEALED_CSP),
            "{path}"
        );
        assert_eq!(
            answer.get("referrer-policy").as_deref(),
            Some("no-referrer"),
            "{path}"
        );
    }
}
