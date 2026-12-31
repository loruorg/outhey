//! Envelope encryption: XChaCha20-Poly1305, HKDF-SHA256, DEK per row.
//!
//! Module registration is owned by WP-01 and pre-written so no later package
//! edits this file (SPEC.md §5.0 rule 2). Submodules are owned by WP-02.
//!
//! [`token`] is the one member that is not about data at rest: it is the signed
//! capability token the public tracking and unsubscribe endpoints verify. It
//! lives here because it derives from [`master::Keyring`] and because both the
//! crate that mints (`tp-app`, rendering MIME) and the crate that verifies
//! (`tp-api`) depend on this one — see that module's note.

pub mod dek;
pub mod envelope;
pub mod master;
pub mod rotate;
pub mod token;
