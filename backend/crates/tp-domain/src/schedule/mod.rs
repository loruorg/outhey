//! When a send may happen. The scheduler's arithmetic, testable against `TestClock`.
//!
//! Module registration is owned by WP-01 and is pre-written so no later
//! package edits this file (SPEC.md §5.0 rule 2). The submodules are owned by WP-08.

pub mod holiday;
pub mod slot;
pub mod timezone;
pub mod window;
