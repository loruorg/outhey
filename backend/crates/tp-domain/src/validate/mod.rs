//! Input validation that is genuinely pure: syntax, not existence.
//!
//! Module registration is owned by WP-01 and is pre-written so no later
//! package edits this file (SPEC.md §5.0 rule 2). The submodules are owned by WP-05.

pub mod email_addr;
pub mod header_injection;
pub mod rfc5322;
