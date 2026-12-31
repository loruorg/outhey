//! Mailbox rotation: the published rule set, applied identically everywhere.
//!
//! Module registration is owned by WP-01 and is pre-written so no later
//! package edits this file (SPEC.md §5.0 rule 2). The submodules are owned by WP-09.

pub mod constraints;
pub mod credit;
pub mod esp;
