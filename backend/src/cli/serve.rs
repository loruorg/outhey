//! `outhey serve` — the HTTP API only.
//!
//! Same code path as `run`, with the worker role left out. An operator who
//! outgrows the single container scales by running one `serve` and N `worker`
//! containers against the same database: no configuration changes, no leader
//! election, no extra service (design-backend.md §5.4).

use anyhow::Result;
use tp_db::Roles;

use crate::config::Effective;

/// Run the HTTP server without workers.
pub(crate) fn execute(effective: Effective) -> Result<i32> {
    super::run::execute(effective, Roles::SERVE)
}
