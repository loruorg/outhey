//! Roles, scopes and permission checks. Pure decisions, no lookups.
//!
//! Everything an authorization decision needs, with nothing that could reach a
//! database or a clock. That constraint is what makes the RBAC matrix
//! exhaustively testable ([`permission`]), the TOTP drift window deterministic
//! ([`totp`]), and the lockout ladder assertable to the second ([`lockout`]).
//!
//! # What lives here and what does not
//!
//! Here: the shapes and the rules. A credential's format ([`token`]), the
//! matrix ([`permission`], [`role`]), the API-key scope catalogue ([`scope`]),
//! password policy ([`password`]), TOTP ([`totp`]), session arithmetic
//! ([`session`]), the lockout ladder ([`lockout`]).
//!
//! Not here: anything holding key material. The Argon2id hash and the peppered
//! session digest live in `tp-db`, which is where `argon2` and the master key
//! are (design-backend.md §4.4). This module tells that code what a token looks
//! like; it never learns the pepper.
//!
//! Module registration was pre-written by WP-01 with three submodules
//! (SPEC.md §5.0 rule 2); WP-04 owns this whole subtree and added the rest.

pub mod lockout;
pub mod password;
pub mod permission;
pub mod role;
pub mod scope;
pub mod session;
pub mod token;
pub mod totp;

pub use lockout::{Policy as LockoutPolicy, State as LockoutState, SubjectKind};
pub use password::Policy as PasswordPolicy;
pub use permission::{Permission, allows};
pub use role::Role;
pub use scope::{ScopeInfo, grants};
pub use session::{Deadlines, Lifetime, RevocationReason, RotationReason};
pub use token::{ApiKeyToken, KeyEnvironment, LinkToken, SessionToken};
pub use totp::Totp;
