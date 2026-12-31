//! SMTP reply interpretation. Pure: no sockets, no transport.
//!
//! Module registration is owned by WP-01 and is pre-written so no later
//! package edits this file (SPEC.md §5.0 rule 2). The submodules are owned by WP-05.

pub mod classify;
pub mod status;
