//! `GET /api/v1/events/stream` — server-sent events.
//!
//! Stub created by WP-01 so the module tree is complete (SPEC.md §5.0 rule 1).
//! The transport it sits on is real and already built:
//! [`tp_app::events::Bus`] fans out `NOTIFY` payloads to in-process
//! subscribers, and `Subscription::recv` surfaces lag as
//! `Received::Lagged` rather than dropping events silently.
//!
//! What remains, owned by WP-13 alongside the event catalogue:
//!
//! - the axum SSE handler and its 25-second heartbeat comment, which keeps
//!   intermediaries from closing an idle connection;
//! - the per-subscriber filter — **a workspace id in a channel is not
//!   authorization**; the subscriber's permission for the event *kind* is
//!   re-checked before every forward;
//! - turning `Received::Lagged` into one `{"type":"resync"}` event, because a
//!   stale inbox is worse than a refetch;
//! - the polling fallback (`GET /events?since_id=`), which
//!   design-api.md §10.3 requires to ship **at the same time**, not later: a
//!   deployment behind a response-buffering proxy breaks SSE, and the client
//!   must degrade automatically.
