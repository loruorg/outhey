//! SMTP sending, driven at the connection level so failure leaves evidence.
//!
//! The entry point is [`SmtpTransport::connect`], which returns an
//! [`SmtpConnection`]. Every failure path — a refused destination, a rejected
//! `AUTH`, a `550` at `RCPT TO`, a `421` mid-`DATA` — produces an
//! [`SmtpTranscript`] that names what was said and what came back.

pub mod auth;
pub mod pool;
pub mod probe;
pub mod stream;
pub mod tls;
pub mod transcript;
pub mod transport;

pub use auth::{SmtpCredentials, password, xoauth2};
pub use pool::{PoolLimits, SmtpPool};
pub use probe::{SmtpProbe, probe};
pub use tls::TlsSettings;
pub use transcript::{
    Direction, Exchange, Recorder, SmtpTranscript, TlsInfo, TranscriptHandle, WireLine,
    redact_command,
};
pub use transport::{
    ConnectError, RejectedRecipient, Security, SendOutcome, SmtpConnection, SmtpEndpoint,
    SmtpTransport,
};
