//! OAuth 2 for Google and Microsoft mailboxes.
//!
//! Both providers have made app passwords hard or impossible, so OAuth is not a
//! nicety — it is the only way a self-hosted install can send from a Gmail or
//! Microsoft 365 mailbox at all.
//!
//! The shape is the same for both: [`client::OAuthClient`] does the RFC 6749
//! work, and [`google`] / [`microsoft`] supply the endpoints, scopes and the
//! provider-specific consent parameters that decide whether a refresh token is
//! ever issued.

pub mod client;
pub mod google;
pub mod microsoft;
pub mod token;

pub use client::{OAuthClient, ProviderConfig, pkce_pair};
pub use token::{EXPIRY_SKEW, TokenError, TokenSet};
