//! Record parsing and explainable signals. Every function here is pure.
//!
//! Module registration is owned by WP-01 and is pre-written so no later
//! package edits this file (SPEC.md §5.0 rule 2). The submodules are owned by WP-05.

pub mod dkim;
pub mod dmarc;
pub mod findings;
pub mod mta_sts;
pub mod score;
pub mod spf;
