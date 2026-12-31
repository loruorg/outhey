//! Mail transport and authentication: SMTP, IMAP, MIME, DKIM, DNS.
//!
//! Layering rule: this crate does NOT depend on `tp-db`. It speaks to mail
//! servers and DNS, and returns values; persistence is somebody else's job.
//!
//! # What lives here
//!
//! | Module | Responsibility |
//! |---|---|
//! | [`egress`] | The SSRF guard. Every socket this crate opens goes through it. |
//! | [`dns`] | `hickory-resolver` plumbing and the record fetchers for SPF/DKIM/DMARC/MTA-STS/TLS-RPT. |
//! | [`smtp`] | `AsyncSmtpConnection`-level sending with a full, credential-redacted transcript. |
//! | [`imap`] | UID-incremental fetch, IDLE, SPECIAL-USE folder discovery. |
//! | [`mime`] | Build with `mail-builder`, parse with `mail-parser`, sanitise with `ammonia`. |
//! | [`dkim`] | Signing, key generation, TXT-record rendering. |
//! | [`oauth`] | Google and Microsoft token exchange and refresh. |
//!
//! # The two rules that matter
//!
//! 1. **No socket is opened without [`egress::EgressGuard`].** Not one. A host
//!    string that reached a `TcpStream::connect` without passing the guard is a
//!    server-side request forgery waiting to happen, and this product's core
//!    feature is "connect to the mail server the user typed".
//! 2. **A failure must leave evidence.** An SMTP send records the whole
//!    conversation — every command, every response line, every enhanced status
//!    code — with credentials redacted at construction time, never at display
//!    time. `design-backend.md` §10.1 calls the transcript the product's
//!    headline feature; a `Result<(), Error>` cannot be one.
#![forbid(unsafe_code)]
// Tests may `expect`, index and panic: an assertion that cannot fail loudly is
// not an assertion. The workspace denies all three in shipping code.
#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::float_cmp,
    )
)]

pub mod dkim;
pub mod dns;
pub mod egress;
pub mod error;
pub mod imap;
pub mod mime;
pub mod oauth;
pub mod smtp;

pub use error::{MailError, Result};

// ── Re-exports ──────────────────────────────────────────────────────────────
// The envelope and address types cross this crate's public API — `SmtpConnection::send`
// takes a `lettre::address::Envelope` — so a caller that does not itself depend
// on `lettre` still has to be able to name one. Re-exporting is the alternative
// to every consumer adding a dependency it does not otherwise want, and to
// wrapping a perfectly good type for the sake of it.
pub use lettre;
pub use mail_parser;
