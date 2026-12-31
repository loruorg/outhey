//! IMAP: incremental fetch, live notification, folder discovery and the actions
//! that warmup depends on.
//!
//! Two rules run through the whole module:
//!
//! 1. **Headers before bodies.** Most mail in a cold-email mailbox is
//!    irrelevant, and `BODY.PEEK[HEADER]` costs a fraction of `BODY.PEEK[]`.
//! 2. **Never set `\Seen` by accident.** Every fetch uses `BODY.PEEK`. Marking
//!    a user's unread mail as read because we synced it is unforgivable, and it
//!    is one character away at every call site.

pub mod actions;
pub mod fetch;
pub mod folders;
pub mod idle;
pub mod session;

pub use fetch::{FetchPlan, HeaderSummary, Remap, SyncCursor};
pub use folders::{FolderInfo, Role, SpecialFolders};
pub use idle::{EventSource, IdleWatcher, MailboxEvent, supports_idle};
pub use session::{ImapCredentials, ImapEndpoint, ImapSession, Security, password, xoauth2};
