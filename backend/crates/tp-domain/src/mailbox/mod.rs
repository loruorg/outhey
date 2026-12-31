//! Mailbox provider taxonomy, state machine and limit arithmetic.
//!
//! Module registration is owned by WP-01 and is pre-written so no later
//! package edits this file (SPEC.md §5.0 rule 2). The submodules are owned by WP-06.

pub mod limits;
pub mod provider;
pub mod state;
