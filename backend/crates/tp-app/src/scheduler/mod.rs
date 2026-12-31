//! The scheduler: tick, planning, rotation application.
//!
//! Module registration is owned by WP-01 and pre-written so no later package
//! edits this file (SPEC.md §5.0 rule 2). Owned by WP-03 (the tick and its
//! advisory lock) and WP-08/WP-09 (planning and rotation).
//!
//! The tick is idempotent and guarded by a session advisory lock at
//! `(classid 0x7470, objid 1)`, so running it in several processes is safe and
//! `TP_SCHEDULER_ENABLED` almost never needs changing (design-backend.md §5.5).

pub mod lock;
// The ramp's producer. `mailbox_allowance` had no writer on any path a running
// instance takes, so `accrued_ramp_days` was 0 for every mailbox for ever and
// every ramp sat on day 1. Declared plainly here for the same reason as the
// module below it.
pub mod mailbox_allowance;
// The inbound producer. `mailbox.sync` had no producer at all: the IDLE
// supervisor can enqueue one and nothing constructs an IDLE supervisor, so no
// reply, bounce or complaint could reach this instance. Declared plainly here
// — a module the binary cannot see is a module that never runs.
pub mod mailbox_sync;
pub mod plan;
pub mod rotation;
pub mod tick;

pub use lock::{CLASSID, SessionLock};
pub use tick::{Scheduler, TickError, TickHandler, TickRegistry};
