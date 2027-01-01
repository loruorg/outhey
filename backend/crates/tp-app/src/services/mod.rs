//! Use cases — the layer allowed to combine persistence with mail transport.
//!
//! Module registration is owned by WP-01 and pre-written so no later package
//! edits this file (SPEC.md §5.0 rule 2). Each submodule is owned by the
//! package that owns its use case.

pub mod agent;
// WP-11. Prompts, versions, generations and briefs, plus the bring-your-own-key
// model client they sit behind.
pub mod ai;
pub mod analytics;
pub mod audit;
pub mod billing;
pub mod bootstrap;
pub mod campaign;
pub mod capacity;
pub mod contact_tools;
pub mod crm;
pub mod crm_sync;
pub mod domain;
pub mod identity;
pub mod imap;
pub mod import;
pub mod inbox;
pub mod lead;
pub mod mailbox;
pub mod mailbox_oauth;
pub mod message;
pub mod notification;
// WP-13. Declared plainly rather than attached with `#[path]` from a file this
// package does own: three complete subsystems in this repo were invisible to the
// binary because they were attached that way, and a module the compiler cannot
// see is a feature that does not exist.
pub mod retention;
pub mod segment;
pub mod sending;
pub mod sequence;
// Public campaign-report share links. `TP_ENABLE_PUBLIC_SHARE_LINKS` has
// defaulted to **true** since the flag was added and the settings UI reports it
// as on, while `public/share.rs` served an empty router and the two tables
// migration 0143 created had no Rust caller at all. A flag that says yes over a
// feature that does not exist is the same defect as the `#[path]`-attached
// modules above, arriving from the opposite direction.
pub mod share;
pub mod subsequence;
pub mod suppression;
pub mod tracking_domain;
pub mod verification;
pub mod warmup;
pub mod warmup_log;
pub mod webhook;
pub mod workspace;
