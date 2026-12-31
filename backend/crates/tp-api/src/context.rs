//! Per-request context, available anywhere inside a request.
//!
//! The RFC 9457 problem document carries `request_id` and `instance` on **every**
//! response, including the ones produced by a handler that never saw the request
//! — a `?` on a `DbError` five calls deep, or a rejection from an extractor.
//! `IntoResponse` gets `self` and nothing else, so the values have to come from
//! somewhere ambient.
//!
//! A tokio task-local is that somewhere. The middleware in
//! [`crate::middleware::request_id`] enters the scope once, and everything the
//! request does runs inside it. The alternative — threading a `RequestId` into
//! every error type — makes the id optional in practice, and the one 500 you
//! most want to trace is the one that loses it.

use std::sync::Arc;

use tp_domain::ids::RequestId;

/// What every part of a request can see.
#[derive(Debug, Clone)]
pub struct RequestContext {
    /// Echoed in `X-Request-Id` and in the `request_id` member of every problem
    /// document. Quoting it in a bug report is enough for an operator to find
    /// the exact log line.
    pub request_id: RequestId,
    /// The request target, used as the problem document's `instance` member.
    /// Path only — a query string can contain a token.
    pub path: Arc<str>,
    /// The HTTP method, for the log line and for `Allow`-header decisions.
    pub method: Arc<str>,
}

impl RequestContext {
    /// Build a context for one request.
    #[must_use]
    pub fn new(request_id: RequestId, method: &str, path: &str) -> Self {
        Self {
            request_id,
            path: Arc::from(path),
            method: Arc::from(method),
        }
    }
}

tokio::task_local! {
    static CURRENT: RequestContext;
}

/// Run `future` with `context` visible to everything inside it.
pub async fn scope<F: Future>(context: RequestContext, future: F) -> F::Output {
    CURRENT.scope(context, future).await
}

/// The context for the request being handled, if there is one.
///
/// `None` outside a request — a background job, a unit test, a panic handler
/// that ran after the scope was torn down. Callers render `request_id` as a
/// fresh id in that case rather than omitting it, so the member is present on
/// every response as design-api.md §1.11 requires.
#[must_use]
pub fn current() -> Option<RequestContext> {
    CURRENT.try_with(Clone::clone).ok()
}

/// The current request id, or a fresh one.
///
/// A fresh id is honest: it is unique, it appears in this response, and it will
/// not correlate with a log line — which is exactly the situation. An absent
/// `request_id` member, or a hardcoded placeholder, would be worse.
#[must_use]
pub fn current_request_id() -> RequestId {
    current().map_or_else(RequestId::new, |context| context.request_id)
}

/// The current request path, for the problem document's `instance` member.
#[must_use]
pub fn current_path() -> Option<Arc<str>> {
    current().map(|context| context.path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_context_is_visible_inside_its_scope() {
        let id = RequestId::new();
        let context = RequestContext::new(id, "POST", "/api/v1/campaigns");
        let seen = scope(context, async { current().expect("in scope") }).await;
        assert_eq!(seen.request_id, id);
        assert_eq!(&*seen.path, "/api/v1/campaigns");
        assert_eq!(&*seen.method, "POST");
    }

    #[tokio::test]
    async fn there_is_no_context_outside_a_request() {
        assert!(current().is_none());
        assert!(current_path().is_none());
    }

    #[tokio::test]
    async fn a_request_id_is_always_available_even_outside_a_scope() {
        // The property that matters: `request_id` is on every response.
        let outside = current_request_id();
        let inside = scope(
            RequestContext::new(RequestId::new(), "GET", "/healthz"),
            async { current_request_id() },
        )
        .await;
        assert_ne!(outside, inside);
    }

    #[tokio::test]
    async fn nested_scopes_see_the_innermost_context() {
        let outer = RequestId::new();
        let inner = RequestId::new();
        let seen = scope(
            RequestContext::new(outer, "GET", "/outer"),
            scope(RequestContext::new(inner, "GET", "/inner"), async {
                current_request_id()
            }),
        )
        .await;
        assert_eq!(seen, inner);
    }

    #[tokio::test]
    async fn the_context_survives_an_await_point() {
        let id = RequestId::new();
        let seen = scope(RequestContext::new(id, "GET", "/x"), async {
            tokio::task::yield_now().await;
            current_request_id()
        })
        .await;
        assert_eq!(seen, id);
    }
}
