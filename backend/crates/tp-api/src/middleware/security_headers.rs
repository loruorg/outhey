//! Security headers, set on every response.
//!
//! The exact set is design-backend.md §15.4 and design-api.md §1.12. Two of
//! them carry a note that belongs in the code rather than only in a document:
//!
//! - **`style-src 'unsafe-inline'`** is present because Tailwind injects styles
//!   at runtime. It is recorded here as a *known relaxation for the security
//!   pass to revisit*, not as an oversight.
//! - **The reply-rendering view is not covered by this CSP.** It is the only
//!   place untrusted HTML is displayed, and it gets a stricter per-route policy
//!   in a sandboxed iframe. A single global CSP that was loose enough for that
//!   view would be loose everywhere.

use axum::Router;
use axum::http::HeaderValue;
use http::header;
use tower_http::set_header::SetResponseHeaderLayer;

/// The application Content-Security-Policy.
///
/// `frame-ancestors 'none'`, `base-uri 'none'` and `object-src 'none'` are the
/// three that stop clickjacking, base-tag injection and plugin content — none
/// of which this product has any use for.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
     script-src 'self'; \
     style-src 'self' 'unsafe-inline'; \
     img-src 'self' data: blob:; \
     font-src 'self' data:; \
     connect-src 'self'; \
     frame-ancestors 'none'; \
     base-uri 'none'; \
     form-action 'self'; \
     object-src 'none'";

/// `Permissions-Policy`: the browser features this product never uses.
pub const PERMISSIONS_POLICY: &str =
    "geolocation=(), microphone=(), camera=(), payment=(), usb=(), interest-cohort=()";

/// HSTS: two years, subdomains included.
///
/// Only ever emitted when the public URL is `https`. Sending it over plain HTTP
/// is at best ignored and at worst locks an operator out of their own instance
/// after they try it on `http://` and then cannot reach it again.
pub const STRICT_TRANSPORT_SECURITY: &str = "max-age=63072000; includeSubDomains";

/// One header and its fixed value.
type HeaderPair = (header::HeaderName, HeaderValue);

/// Every security header, as name/value pairs.
///
/// Returned as data rather than as a pre-built layer stack so the router can
/// apply them, tests can assert on them, and the public tracking host can take
/// its own narrower subset.
#[must_use]
pub fn headers(https: bool) -> Vec<HeaderPair> {
    let mut pairs = vec![
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("strict-origin-when-cross-origin"),
        ),
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(CONTENT_SECURITY_POLICY),
        ),
        (
            header::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ),
        (
            header::HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("same-origin"),
        ),
        (
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static(PERMISSIONS_POLICY),
        ),
        // design-api.md §1.12: `v1`, always. A client can tell which surface it
        // reached without parsing the path.
        (
            header::HeaderName::from_static("x-api-version"),
            HeaderValue::from_static("v1"),
        ),
    ];

    if https {
        pairs.push((
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(STRICT_TRANSPORT_SECURITY),
        ));
    }
    pairs
}

// ─────────────────────────────────────────────────────────────────────────────
// The public surfaces
// ─────────────────────────────────────────────────────────────────────────────
//
// `/o/`, `/c/`, `/u/` and `/s/` are not one surface with one header set. The
// single `tracking_headers()` that used to live here was never applied to
// anything, and would have been wrong for three of the four if it had been:
// its `default-src 'none'` renders the unsubscribe and share pages unstyled,
// and it says nothing about the one header that decides whether the open pixel
// loads at all. What the four share is a *floor*; what each needs beyond it
// differs, and each difference is declared next to the route that needs it.

/// The caching directives every public response carries.
///
/// A proxy that serves a second open from its cache means the event never
/// reaches us and the campaign silently under-counts; a cached `302` hides
/// every repeat click. This is the one header on this list whose absence loses
/// data rather than weakening a defence.
pub const PUBLIC_CACHE_CONTROL: &str = "no-store, no-cache, must-revalidate, private";

/// A CSP for a response that is not a document and must never become one.
///
/// `default-src 'none'` is the whole policy: an image, a redirect and a problem
/// document need no resource of any kind. If a bug ever made one of these
/// routes answer HTML, this is what stops the HTML doing anything.
pub const SEALED_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

/// The CSP for the two hosted public pages, `/u/` and `/s/`.
///
/// Stricter than the application policy in the direction that matters — **no
/// script at all**, where the application policy allows `script-src 'self'` —
/// and no external asset of any kind. The one allowance is inline `style`,
/// because both pages carry a `<style>` block and serve no stylesheet;
/// [`SEALED_CSP`] alone would render them unstyled, which is the concrete
/// reason one shared public header set cannot be right. `form-action 'self'`
/// is for the one-click unsubscribe form, which posts to its own URL.
pub const PAGE_CSP: &str = "default-src 'none'; \
     style-src 'unsafe-inline'; \
     form-action 'self'; \
     frame-ancestors 'none'; \
     base-uri 'none'";

/// `X-Robots-Tag` for the two hosted public pages.
///
/// A share link's whole point is that it is reachable without a credential, so
/// nothing but this stops a crawler that finds one from putting a workspace's
/// campaign performance in a search index. The `<meta name="robots">` in the
/// markup covers neither the JSON representation of `/s/` nor a crawler that
/// reads headers and skips bodies.
pub const PUBLIC_ROBOTS: &str = "noindex, nofollow, noarchive, nosnippet";

/// HSTS as a pair, when this instance is served over `https`.
///
/// Split out of [`headers`] because the public subtree takes its own header
/// profile but wants this one unchanged: every URL in every message we send is
/// a public URL, and those are the ones most likely to be typed, pasted or
/// followed over plain HTTP.
#[must_use]
pub fn hsts(https: bool) -> Option<HeaderPair> {
    https.then(|| {
        (
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static(STRICT_TRANSPORT_SECURITY),
        )
    })
}

/// The floor under **every** public route, applied `if_not_present`.
///
/// Two things make this a floor rather than the policy:
///
/// 1. It is what a public route gets when it declares nothing, so a route added
///    later to one of the stub modules is sealed by default rather than bare.
///    Until this existed the public subtree simply inherited the *application*
///    header set, which is why `/o/` answered with `X-Api-Version: v1` —
///    advertising the API behind a host that recipients' mail clients and
///    scanners reach, which design-api.md §6 forbids in as many words.
/// 2. It is `if_not_present`, so a profile declared next to a route wins over
///    it. The application surface uses `overriding` for the opposite reason:
///    there, a handler must not be able to weaken the policy. Here the
///    per-route profile *is* the policy and this is the fallback.
///
/// `/c/` takes this and nothing else: a `302` with no body needs no relaxation
/// and no document policy.
#[must_use]
pub fn public_floor(https: bool) -> Vec<HeaderPair> {
    let mut pairs = vec![
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (
            header::CACHE_CONTROL,
            HeaderValue::from_static(PUBLIC_CACHE_CONTROL),
        ),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ),
        (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(SEALED_CSP),
        ),
    ];
    pairs.extend(hsts(https));
    pairs
}

/// `/o/` — the open pixel, the one public response that is deliberately a
/// **cross-origin subresource**.
///
/// `Cross-Origin-Resource-Policy: cross-origin` is the entire profile, and it
/// is a *relaxation* rather than a hardening. The application set says
/// `same-origin`, which tells a browser to refuse to deliver the response to
/// any embedder on another origin — and every embedder of this image is on
/// another origin, because it is an `<img>` in a message rendered by somebody
/// else's webmail. A blocked pixel is an open that is never recorded: the same
/// silent under-count [`PUBLIC_CACHE_CONTROL`] exists to prevent, arriving by a
/// different route.
///
/// Nothing else is added. `Cross-Origin-Opener-Policy` and `Permissions-Policy`
/// govern documents and are inert on a 43-byte GIF; carrying them would be a
/// couple of hundred bytes of noise on the highest-volume response this product
/// serves.
#[must_use]
pub fn pixel_headers() -> Vec<HeaderPair> {
    vec![(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("cross-origin"),
    )]
}

/// `/u/` and `/s/` — the two hosted public pages.
///
/// One profile for both, because they are the same kind of thing: an anonymous,
/// script-free, asset-free HTML page reached from a link in a message, which
/// must not be indexed and must not be framed. Two copies of one policy would
/// only be an invitation for them to drift.
///
/// What this adds over the floor is what a *document* reached by a stranger
/// needs: a policy that permits its own inline styling and nothing else, and a
/// robots header. What it removes from the application set is `X-Api-Version`,
/// and a `script-src` allowance neither page has any use for.
#[must_use]
pub fn hosted_page_headers() -> Vec<HeaderPair> {
    vec![
        (
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(PAGE_CSP),
        ),
        (
            header::HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static(PUBLIC_ROBOTS),
        ),
        (
            header::HeaderName::from_static("cross-origin-opener-policy"),
            HeaderValue::from_static("same-origin"),
        ),
        (
            header::HeaderName::from_static("cross-origin-resource-policy"),
            HeaderValue::from_static("same-origin"),
        ),
        (
            header::HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static(PERMISSIONS_POLICY),
        ),
    ]
}

/// A layer that sets one header, overriding whatever was there.
///
/// `overriding` rather than `if_not_present`: a handler that set a weaker
/// `X-Frame-Options` must not win over the policy.
#[must_use]
pub fn layer_for(pair: HeaderPair) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::overriding(pair.0, pair.1)
}

/// A layer that sets one header **only if nothing below it already did**.
///
/// The public floor's mechanism — see [`public_floor`] for why the public
/// subtree inverts the application surface's rule.
#[must_use]
pub fn floor_for(pair: HeaderPair) -> SetResponseHeaderLayer<HeaderValue> {
    SetResponseHeaderLayer::if_not_present(pair.0, pair.1)
}

/// Apply a set to a router as one *overriding* layer per header.
///
/// One layer each rather than one layer for the set, so a route may override an
/// individual header without replacing the whole thing.
pub fn applied<S>(router: Router<S>, pairs: Vec<HeaderPair>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    pairs
        .into_iter()
        .fold(router, |acc, pair| acc.layer(layer_for(pair)))
}

/// Apply a set to a router as one *`if_not_present`* layer per header.
pub fn floored<S>(router: Router<S>, pairs: Vec<HeaderPair>) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    pairs
        .into_iter()
        .fold(router, |acc, pair| acc.layer(floor_for(pair)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(https: bool) -> Vec<String> {
        headers(https)
            .into_iter()
            .map(|(name, _)| name.as_str().to_owned())
            .collect()
    }

    #[test]
    fn every_documented_header_is_present() {
        let names = names(true);
        for expected in [
            "x-content-type-options",
            "x-frame-options",
            "referrer-policy",
            "content-security-policy",
            "cross-origin-opener-policy",
            "cross-origin-resource-policy",
            "permissions-policy",
            "strict-transport-security",
            "x-api-version",
        ] {
            assert!(
                names.contains(&expected.to_owned()),
                "{expected} is missing"
            );
        }
    }

    #[test]
    fn hsts_is_only_sent_over_https() {
        // Over plain HTTP it is ignored at best; at worst an operator trying
        // the product on http:// cannot reach it again afterwards.
        assert!(!names(false).contains(&"strict-transport-security".to_owned()));
        assert!(names(true).contains(&"strict-transport-security".to_owned()));
    }

    #[test]
    fn the_csp_forbids_framing_base_tags_and_plugins() {
        assert!(CONTENT_SECURITY_POLICY.contains("frame-ancestors 'none'"));
        assert!(CONTENT_SECURITY_POLICY.contains("base-uri 'none'"));
        assert!(CONTENT_SECURITY_POLICY.contains("object-src 'none'"));
        assert!(CONTENT_SECURITY_POLICY.contains("form-action 'self'"));
    }

    #[test]
    fn the_csp_allows_no_inline_script_even_though_it_allows_inline_style() {
        // The relaxation is for Tailwind's runtime styles only. An inline
        // script allowance would give up XSS protection entirely.
        assert!(CONTENT_SECURITY_POLICY.contains("script-src 'self'"));
        assert!(!CONTENT_SECURITY_POLICY.contains("script-src 'self' 'unsafe-inline'"));
        assert!(!CONTENT_SECURITY_POLICY.contains("unsafe-eval"));
    }

    /// Every pair the public subtree can emit, floor and profiles together.
    fn all_public() -> Vec<HeaderPair> {
        let mut pairs = public_floor(true);
        pairs.extend(pixel_headers());
        pairs.extend(hosted_page_headers());
        pairs
    }

    #[test]
    fn no_public_surface_advertises_the_api_behind_it() {
        // design-api.md §6. This assertion existed before and passed while
        // `/o/` was in fact answering `X-Api-Version: v1`, because the set it
        // checked was applied to nothing. The response-level assertion lives in
        // `tests/public_header_profiles.rs`; this one only keeps the data
        // honest.
        assert!(
            !all_public()
                .iter()
                .any(|(name, _)| name.as_str() == "x-api-version"),
            "a public surface must not advertise the API behind it"
        );
    }

    #[test]
    fn the_public_floor_seals_and_stores_nothing() {
        let pairs = public_floor(false);
        let value = |wanted: &header::HeaderName| {
            pairs
                .iter()
                .find(|(name, _)| name == wanted)
                .and_then(|(_, value)| value.to_str().ok())
                .map(str::to_owned)
        };
        assert_eq!(
            value(&header::CACHE_CONTROL).as_deref(),
            Some(PUBLIC_CACHE_CONTROL),
            "a cached open pixel is an event that never reaches us"
        );
        assert_eq!(
            value(&header::REFERRER_POLICY).as_deref(),
            Some("no-referrer")
        );
        assert!(
            value(&header::CONTENT_SECURITY_POLICY)
                .is_some_and(|policy| policy.contains("default-src 'none'"))
        );
        assert!(
            !pairs
                .iter()
                .any(|(name, _)| name == header::STRICT_TRANSPORT_SECURITY),
            "HSTS over plain HTTP can lock an operator out of their own instance"
        );
        assert!(
            public_floor(true)
                .iter()
                .any(|(name, _)| name == header::STRICT_TRANSPORT_SECURITY)
        );
    }

    #[test]
    fn the_pixel_is_embeddable_cross_origin() {
        // `same-origin`, which is what the application set carries, tells a
        // browser to refuse to hand the image to an embedder on another origin
        // — and every embedder of this image is on another origin.
        let pairs = pixel_headers();
        let corp = pairs
            .iter()
            .find(|(name, _)| name.as_str() == "cross-origin-resource-policy")
            .and_then(|(_, value)| value.to_str().ok());
        assert_eq!(corp, Some("cross-origin"));
    }

    #[test]
    fn the_hosted_pages_allow_their_own_styling_and_no_script() {
        // `default-src 'none'` with no `style-src` is what the old shared
        // tracking set carried; applying it to `/u/` and `/s/` would have
        // stripped the styling off both pages.
        assert!(PAGE_CSP.contains("style-src 'unsafe-inline'"));
        assert!(!PAGE_CSP.contains("script-src"));
        assert!(PAGE_CSP.contains("default-src 'none'"));
        assert!(PAGE_CSP.contains("frame-ancestors 'none'"));
        assert!(PAGE_CSP.contains("form-action 'self'"));

        let pairs = hosted_page_headers();
        assert!(
            pairs
                .iter()
                .any(|(name, _)| name.as_str() == "x-robots-tag"),
            "a share link a crawler finds must not become a search result"
        );
    }

    #[test]
    fn header_values_are_all_valid_ascii() {
        for (name, value) in headers(true).into_iter().chain(all_public()) {
            assert!(
                value.to_str().is_ok(),
                "{name} carries a non-ASCII value and would be dropped"
            );
        }
    }
}
