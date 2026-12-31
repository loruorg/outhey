//! DKIM: signing outbound mail, generating keys, and rendering the DNS record.
//!
//! Verification of *inbound* DKIM is deliberately absent. It belongs to the
//! receiving MTA, and re-verifying a signature we did not receive over the wire
//! — from a copy fetched over IMAP, after the provider has already rewritten
//! headers — produces failures that mean nothing. What we read instead is the
//! `Authentication-Results` header the receiving server wrote, which
//! `crate::mime::parse` extracts.

pub mod keygen;
pub mod published;
pub mod sign;

pub use keygen::{
    DkimRecord, GeneratedKey, KeyAlgorithm, generate_dual, generate_ed25519, generate_rsa, segment,
};
pub use sign::{SignerOptions, SigningKey, sign, sign_with_all};
