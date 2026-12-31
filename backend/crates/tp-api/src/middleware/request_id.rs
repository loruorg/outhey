//! Request identity — the first thing that happens to a request.
//!
//! Every response carries `X-Request-Id`, and every problem document carries
//! the same value in its `request_id` member. It is "the only thing an operator
//! needs to paste into a support conversation" (design-backend.md §13.3), which
//! is only true if it is genuinely on *every* response — including the 500 that
//! came out of a panic, and including responses produced by a rejection that no
//! handler ever saw.
//!
//! A client may supply its own, so a caller can correlate its logs with ours
//! (design-api.md §1.12). It is accepted only if it parses as a UUID; anything
//! else is discarded and replaced. That is deliberate — an id echoed into log
//! lines is an injection surface, and "trust it if it is a UUID" removes the
//! whole class.

use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use http::HeaderValue;
use tp_domain::ids::RequestId;

use crate::context::{RequestContext, scope};

/// The header, in and out.
pub const HEADER: &str = "x-request-id";

/// Mint or adopt the request id, publish the request context, echo the header.
///
/// Must sit **outside** the tracing layer, so the span it opens can carry the
/// id, and outside `CatchPanic`, so a panicking handler still produces a
/// traceable 500.
pub async fn middleware(mut request: Request, next: Next) -> Response {
    let request_id = request
        .headers()
        .get(HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<RequestId>().ok())
        .unwrap_or_else(RequestId::new);

    let context = RequestContext::new(request_id, request.method().as_str(), request.uri().path());

    // Also in the extensions, so a handler that wants it does not have to reach
    // for the task-local.
    request.extensions_mut().insert(request_id);

    let mut response = scope(context, next.run(request)).await;

    // `to_string` of a UUID is always a valid header value, but build it
    // fallibly rather than asserting: a failure here would be a missing header
    // on a response that otherwise succeeded, which is better than a panic.
    if let Ok(value) = HeaderValue::from_str(&request_id.to_string()) {
        response.headers_mut().insert(HEADER, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use http::StatusCode;
    use tower::ServiceExt as _;

    fn app() -> Router {
        Router::new()
            .route(
                "/echo",
                get(|| async { crate::context::current_request_id().to_string() }),
            )
            .layer(axum::middleware::from_fn(middleware))
    }

    async fn call(request: Request) -> (StatusCode, http::HeaderMap, String) {
        let response = app().oneshot(request).await.expect("infallible");
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .expect("body reads");
        (
            status,
            headers,
            String::from_utf8_lossy(&bytes).into_owned(),
        )
    }

    #[tokio::test]
    async fn a_request_with_no_id_gets_one() {
        let (status, headers, body) = call(
            Request::builder()
                .uri("/echo")
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await;

        assert_eq!(status, StatusCode::OK);
        let header = headers
            .get(HEADER)
            .and_then(|value| value.to_str().ok())
            .expect("the header is always set");
        assert_eq!(header, body, "the header and the handler must agree");
        assert!(header.parse::<RequestId>().is_ok());
    }

    #[tokio::test]
    async fn a_client_supplied_uuid_is_adopted() {
        let supplied = RequestId::new();
        let (_, headers, body) = call(
            Request::builder()
                .uri("/echo")
                .header(HEADER, supplied.to_string())
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await;

        assert_eq!(body, supplied.to_string());
        assert_eq!(
            headers.get(HEADER).and_then(|v| v.to_str().ok()),
            Some(supplied.to_string().as_str())
        );
    }

    #[tokio::test]
    async fn a_non_uuid_request_id_is_discarded_rather_than_echoed() {
        // An arbitrary client string ends up in log lines and in an audit
        // record. Accepting only UUIDs removes the injection surface.
        let (_, headers, body) = call(
            Request::builder()
                .uri("/echo")
                .header(HEADER, "'; drop table lead; --")
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await;

        let header = headers
            .get(HEADER)
            .and_then(|value| value.to_str().ok())
            .expect("a replacement id is set");
        assert!(header.parse::<RequestId>().is_ok());
        assert!(!header.contains("drop table"));
        assert_eq!(header, body);
    }

    #[tokio::test]
    async fn a_404_still_carries_a_request_id() {
        // The response no handler produced is the one most worth tracing.
        let (status, headers, _) = call(
            Request::builder()
                .uri("/nothing-here")
                .body(axum::body::Body::empty())
                .expect("valid request"),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(headers.get(HEADER).is_some());
    }

    #[tokio::test]
    async fn the_id_is_also_in_the_request_extensions() {
        let app = Router::new()
            .route(
                "/x",
                get(
                    |axum::extract::Extension(id): axum::extract::Extension<RequestId>| async move {
                        id.to_string()
                    },
                ),
            )
            .layer(axum::middleware::from_fn(middleware));

        let response = app
            .oneshot(
                Request::builder()
                    .uri("/x")
                    .body(axum::body::Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("infallible");
        assert_eq!(response.status(), StatusCode::OK);
    }
}
