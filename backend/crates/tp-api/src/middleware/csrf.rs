//! CSRF protection for cookie-authenticated routes.
//!
//! Applies only where a session cookie is the credential. A bearer token is not
//! ambiently attached by a browser, so a key-authenticated request needs no
//! CSRF token — and the RFC 8058 one-click unsubscribe POST carries no context
//! at all by specification and must never require one (design-api.md §6.4).
//!
//! # Three checks, and why one is not enough
//!
//! 1. **`Sec-Fetch-Site: cross-site` is refused outright.** Every current
//!    browser sends it and no attacker page can suppress it. It costs one header
//!    comparison and stops the whole class before anything else runs.
//! 2. **`Origin`, or `Referer` when `Origin` is absent, must be ours.** The
//!    allowed set is the instance's own public URL plus `TP_CORS_ALLOWED_ORIGINS`.
//!    A request with neither header is allowed to continue to check 3: some
//!    non-browser clients legitimately send neither, and they are exactly the
//!    clients that cannot be made to attach our cookie cross-origin anyway.
//! 3. **A double-submit token.** `X-CSRF-Token` must equal the value the session
//!    token implies, compared in constant time.
//!
//! Check 3 is the load-bearing one and the other two are defence in depth,
//! which is the right way round: `Sec-Fetch-Site` is absent on older clients and
//! `Origin` is absent on some navigations, so a design that relied on either
//! alone would have to choose between refusing real requests and admitting
//! forged ones.
//!
//! # Where the expected token comes from
//!
//! It is **derived from the session token** — `HMAC-SHA256(csrf_pepper, token)`,
//! base64url — rather than minted independently and stored. Two consequences
//! worth stating: a token lifted from one session does not validate against
//! another, and there is no third row that can fall out of step with the
//! session. See `tp_app::services::identity::IdentityService::csrf_token`.

use http::request::Parts;
use http::{Method, header};
use tp_app::AppCtx;
use tp_app::services::identity::IdentityService;

use crate::error::{ApiError, ErrorCode};

/// The header a client returns the token in.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Methods that do not change state and therefore need no token.
///
/// `HEAD` and `OPTIONS` are here for the same reason `GET` is; a route that
/// mutates on `GET` is a bug this list is not responsible for catching.
#[must_use]
pub fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Verify the CSRF token on a state-changing, cookie-authenticated request.
///
/// `session_token` is `None` for a bearer-authenticated request, which passes
/// through untouched.
pub fn verify(parts: &Parts, ctx: &AppCtx, session_token: Option<&str>) -> Result<(), ApiError> {
    let Some(token) = session_token else {
        return Ok(());
    };
    if is_safe_method(&parts.method) {
        return Ok(());
    }

    if cross_site(parts) {
        return Err(ApiError::with_detail(
            ErrorCode::CsrfFailed,
            "cross-site requests are not accepted on this endpoint",
        ));
    }
    if let Some(origin) = declared_origin(parts)
        && !origin_is_allowed(&origin, ctx)
    {
        return Err(ApiError::with_detail(
            ErrorCode::CsrfFailed,
            "the request origin is not allowed",
        ));
    }

    let presented = parts
        .headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| {
            ApiError::with_detail(
                ErrorCode::CsrfFailed,
                "this request needs an X-CSRF-Token header matching the tp_csrf cookie",
            )
        })?;

    if IdentityService::new(ctx.clone()).csrf_matches(token, presented) {
        Ok(())
    } else {
        Err(ApiError::with_detail(
            ErrorCode::CsrfFailed,
            "the X-CSRF-Token header does not match this session",
        ))
    }
}

/// Did the browser tell us this came from another site?
#[must_use]
pub fn cross_site(parts: &Parts) -> bool {
    parts
        .headers
        .get("sec-fetch-site")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("cross-site"))
}

/// The origin the request claims, from `Origin` or from `Referer`.
///
/// Normalised to scheme + authority, because `Referer` carries a full URL and
/// comparing it whole would never match.
#[must_use]
pub fn declared_origin(parts: &Parts) -> Option<String> {
    if let Some(origin) = parts
        .headers
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        // Firefox sends `Origin: null` for some navigations. It is not our
        // origin, and treating it as absent would skip the check.
        .filter(|value| !value.is_empty())
    {
        return Some(normalize_origin(origin));
    }
    let referer = parts
        .headers
        .get(header::REFERER)
        .and_then(|value| value.to_str().ok())?;
    let parsed = url::Url::parse(referer).ok()?;
    Some(normalize_origin(parsed.as_str()))
}

/// `scheme://host[:port]`, lowercased, with no trailing slash.
#[must_use]
pub fn normalize_origin(value: &str) -> String {
    url::Url::parse(value).map_or_else(
        |_| value.trim_end_matches('/').to_lowercase(),
        |parsed| {
            let mut origin = format!("{}://{}", parsed.scheme(), parsed.host_str().unwrap_or(""));
            if let Some(port) = parsed.port() {
                use std::fmt::Write as _;
                let _ = write!(origin, ":{port}");
            }
            origin.to_lowercase()
        },
    )
}

/// Is `origin` this instance's own, or one the operator allow-listed?
#[must_use]
pub fn origin_is_allowed(origin: &str, ctx: &AppCtx) -> bool {
    let config = ctx.config();
    if normalize_origin(config.public_url.as_str()) == origin {
        return true;
    }
    config
        .http
        .cors_allowed_origins
        .iter()
        .any(|allowed| normalize_origin(allowed) == origin)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    fn parts(method: Method, headers: &[(&str, &str)]) -> Parts {
        let mut builder = Request::builder().method(method).uri("/api/v1/members/1");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(()).expect("valid request").into_parts().0
    }

    fn ctx() -> AppCtx {
        crate::test_support::ctx()
    }

    fn token_and_expected() -> (String, String) {
        let token = tp_domain::auth::token::SessionToken::generate().expect("entropy");
        let expected = IdentityService::new(ctx()).csrf_token(token.expose());
        (token.expose().to_owned(), expected)
    }

    #[tokio::test]
    async fn a_safe_method_needs_no_token() {
        let (token, _) = token_and_expected();
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(verify(&parts(method, &[]), &ctx(), Some(&token)).is_ok());
        }
    }

    #[tokio::test]
    async fn a_bearer_authenticated_request_needs_no_token() {
        // A token is not ambiently attached by a browser, so there is nothing
        // to forge. Requiring one would break every integration for no benefit.
        assert!(verify(&parts(Method::DELETE, &[]), &ctx(), None).is_ok());
    }

    #[tokio::test]
    async fn a_state_changing_cookie_request_without_a_token_is_refused() {
        let (token, _) = token_and_expected();
        for method in [Method::POST, Method::PATCH, Method::PUT, Method::DELETE] {
            let rejected = verify(&parts(method.clone(), &[]), &ctx(), Some(&token))
                .expect_err("must be refused");
            assert_eq!(rejected.code(), ErrorCode::CsrfFailed, "{method}");
            assert_eq!(rejected.status(), http::StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn the_matching_token_is_accepted() {
        let (token, expected) = token_and_expected();
        assert!(
            verify(
                &parts(Method::POST, &[(CSRF_HEADER, &expected)]),
                &ctx(),
                Some(&token)
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn a_token_from_another_session_does_not_validate() {
        // The property a randomly minted CSRF cookie does not have: the value
        // is derived from the session token it belongs to.
        let (token, _) = token_and_expected();
        let (_, other_expected) = token_and_expected();
        let rejected = verify(
            &parts(Method::POST, &[(CSRF_HEADER, &other_expected)]),
            &ctx(),
            Some(&token),
        )
        .expect_err("must be refused");
        assert_eq!(rejected.code(), ErrorCode::CsrfFailed);
    }

    #[tokio::test]
    async fn a_truncated_or_padded_token_does_not_validate() {
        let (token, expected) = token_and_expected();
        for wrong in [
            String::new(),
            expected[..8].to_owned(),
            format!("{expected}x"),
            expected.to_uppercase(),
        ] {
            assert!(
                verify(
                    &parts(Method::POST, &[(CSRF_HEADER, &wrong)]),
                    &ctx(),
                    Some(&token)
                )
                .is_err(),
                "{wrong:?} was accepted"
            );
        }
    }

    #[tokio::test]
    async fn a_cross_site_request_is_refused_before_the_token_is_even_read() {
        let (token, expected) = token_and_expected();
        let rejected = verify(
            &parts(
                Method::POST,
                &[("sec-fetch-site", "cross-site"), (CSRF_HEADER, &expected)],
            ),
            &ctx(),
            Some(&token),
        )
        .expect_err("must be refused");
        assert_eq!(rejected.code(), ErrorCode::CsrfFailed);

        // Same-origin and same-site are fine.
        for value in ["same-origin", "same-site", "none"] {
            assert!(
                verify(
                    &parts(
                        Method::POST,
                        &[("sec-fetch-site", value), (CSRF_HEADER, &expected)]
                    ),
                    &ctx(),
                    Some(&token)
                )
                .is_ok(),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn a_foreign_origin_is_refused_even_with_the_right_token() {
        // The token cannot leak to another origin, but the check is cheap and
        // the failure mode it covers — a token echoed back by a mis-built
        // frontend — is real.
        let (token, expected) = token_and_expected();
        let rejected = verify(
            &parts(
                Method::POST,
                &[("origin", "https://evil.example"), (CSRF_HEADER, &expected)],
            ),
            &ctx(),
            Some(&token),
        )
        .expect_err("must be refused");
        assert_eq!(rejected.code(), ErrorCode::CsrfFailed);
    }

    #[tokio::test]
    async fn this_instances_own_origin_is_allowed_from_origin_or_referer() {
        let ctx = ctx();
        let own = normalize_origin(ctx.config().public_url.as_str());
        let (token, expected) = token_and_expected();

        assert!(
            verify(
                &parts(Method::POST, &[("origin", &own), (CSRF_HEADER, &expected)]),
                &ctx,
                Some(&token)
            )
            .is_ok()
        );
        // `Referer` carries a full URL; only its origin is compared.
        assert!(
            verify(
                &parts(
                    Method::POST,
                    &[
                        ("referer", &format!("{own}/app/settings/members")),
                        (CSRF_HEADER, &expected)
                    ]
                ),
                &ctx,
                Some(&token)
            )
            .is_ok()
        );
    }

    #[test]
    fn an_origin_is_compared_as_scheme_host_and_port() {
        // The scheme's default port is dropped, so `https://x` and
        // `https://x:443` are the same origin — which they are, and comparing
        // them as strings without this would refuse a legitimate request.
        assert_eq!(
            normalize_origin("https://Acme.Example:443/some/path?x=1"),
            "https://acme.example"
        );
        assert_eq!(
            normalize_origin("https://acme.example/"),
            "https://acme.example"
        );
        // A non-default port is part of the origin and is kept.
        assert_eq!(
            normalize_origin("http://localhost:8080/"),
            "http://localhost:8080"
        );
        // A different scheme is a different origin even on the same host.
        assert_ne!(
            normalize_origin("http://acme.example"),
            normalize_origin("https://acme.example")
        );
    }

    #[tokio::test]
    async fn an_allow_listed_origin_is_accepted() {
        let mut config = crate::test_support::config();
        config.http.cors_allowed_origins = vec!["https://app.acme.example".to_owned()];
        let ctx = crate::test_support::ctx_with(config);

        let token = tp_domain::auth::token::SessionToken::generate().expect("entropy");
        let expected = IdentityService::new(ctx.clone()).csrf_token(token.expose());
        assert!(
            verify(
                &parts(
                    Method::POST,
                    &[
                        ("origin", "https://app.acme.example"),
                        (CSRF_HEADER, &expected)
                    ]
                ),
                &ctx,
                Some(token.expose())
            )
            .is_ok()
        );
    }
}
