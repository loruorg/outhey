//! MIME: build outbound, parse and sanitise inbound.
//!
//! The asymmetry is deliberate. Outbound building is strict — a header value
//! containing CRLF is refused, not escaped — because we control the inputs and
//! a rejected build is a bug we can fix. Inbound parsing is permissive — every
//! malformed shape produces *something* — because we control nothing and a
//! parser that refuses hostile input just means the message is invisible
//! instead of safe.

pub mod build;
pub mod parse;
pub mod sanitize;
pub mod tracking;

pub use build::{
    Attachment, Mailbox, OneClickUnsubscribe, OutboundMessage, mint_message_id, trim_references,
};
pub use parse::{ParsedAddress, ParsedAttachment, ParsedMessage, safe_filename};
pub use sanitize::{Profile, Sanitized, Sanitizer, to_text};
pub use tracking::{
    FoundLink, MAX_TRACKED_LINKS, Rewritten, embed_pixel, find_links, rewrite_links,
};
