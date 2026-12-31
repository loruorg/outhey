//! Moving, flagging and appending messages.
//!
//! Three features depend on this module and nothing else does:
//!
//! * **Warmup rescue** — find our own warmup mail in the spam folder, mark it
//!   read and important, and move it to the inbox. That action is most of what
//!   makes warmup work, because a receiving provider learns from it directly.
//! * **The Sent-folder probe** — after an SMTP send, confirm the provider
//!   actually filed the message. A send that succeeded at SMTP and never
//!   appeared in Sent is a provider silently dropping mail, which is otherwise
//!   invisible.
//! * **Seeding warmup threads** with `APPEND`.

use std::fmt;

use futures::TryStreamExt as _;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::{MailError, Result};
use crate::imap::fetch::compact_sequence_set;
use crate::imap::session::ImapSession;

/// Move messages to another mailbox.
///
/// Uses RFC 6851 `UID MOVE` when the server has it, and falls back to the
/// `COPY` + `\Deleted` + `UID EXPUNGE` dance otherwise. The fallback matters:
/// `UID MOVE` is not universal, and a warmup rescue that silently does nothing
/// on Dovecot would be very hard to notice.
pub async fn move_messages<S>(
    session: &mut ImapSession<S>,
    uids: &[u32],
    destination: &str,
    supports_move: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    if uids.is_empty() {
        return Ok(());
    }
    let set = compact_sequence_set(uids);

    if supports_move {
        return session
            .inner()
            .uid_mv(&set, destination)
            .await
            .map_err(|err| MailError::Imap(format!("UID MOVE {set} -> {destination}: {err}")));
    }

    session
        .inner()
        .uid_copy(&set, destination)
        .await
        .map_err(|err| MailError::Imap(format!("UID COPY {set} -> {destination}: {err}")))?;
    session
        .inner()
        .uid_store(&set, "+FLAGS (\\Deleted)")
        .await
        .map_err(|err| MailError::Imap(format!("UID STORE \\Deleted: {err}")))
        .map(drop_stream)?;
    // UID EXPUNGE (RFC 4315) removes only the messages we just marked. A bare
    // EXPUNGE would delete anything else in the mailbox already flagged
    // `\Deleted` — including mail the user flagged themselves.
    let expunged = session
        .inner()
        .uid_expunge(&set)
        .await
        .map_err(|err| MailError::Imap(format!("UID EXPUNGE {set}: {err}")))?;
    let _: Vec<u32> = expunged
        .try_collect()
        .await
        .map_err(|err| MailError::Imap(format!("UID EXPUNGE {set}: {err}")))?;
    Ok(())
}

/// Add flags to messages.
pub async fn add_flags<S>(session: &mut ImapSession<S>, uids: &[u32], flags: &[&str]) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    store_flags(session, uids, flags, true).await
}

/// Remove flags from messages.
pub async fn remove_flags<S>(
    session: &mut ImapSession<S>,
    uids: &[u32],
    flags: &[&str],
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    store_flags(session, uids, flags, false).await
}

async fn store_flags<S>(
    session: &mut ImapSession<S>,
    uids: &[u32],
    flags: &[&str],
    add: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    if uids.is_empty() || flags.is_empty() {
        return Ok(());
    }
    for flag in flags {
        // A flag reaches the server inside a command line, so a value carrying
        // a space, a parenthesis or a CRLF would be a new command.
        if flag.is_empty()
            || flag
                .chars()
                .any(|c| c.is_whitespace() || c == '(' || c == ')' || c == '"' || c.is_control())
        {
            return Err(MailError::Imap(format!(
                "`{flag}` is not a valid IMAP flag"
            )));
        }
    }
    let set = compact_sequence_set(uids);
    let operation = if add {
        "+FLAGS.SILENT"
    } else {
        "-FLAGS.SILENT"
    };
    let query = format!("{operation} ({})", flags.join(" "));
    session
        .inner()
        .uid_store(&set, &query)
        .await
        .map_err(|err| MailError::Imap(format!("UID STORE {query}: {err}")))
        .map(drop_stream)
}

/// Mark messages read.
pub async fn mark_seen<S>(session: &mut ImapSession<S>, uids: &[u32]) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    add_flags(session, uids, &["\\Seen"]).await
}

/// The warmup rescue: mark a message read and important, then move it out of
/// spam.
///
/// Order matters. Flag first, move second: a `UID MOVE` invalidates the UIDs,
/// so flagging afterwards would need a re-fetch to find the message again.
pub async fn rescue_from_spam<S>(
    session: &mut ImapSession<S>,
    uids: &[u32],
    inbox: &str,
    supports_move: bool,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    add_flags(session, uids, &["\\Seen", "\\Flagged"]).await?;
    move_messages(session, uids, inbox, supports_move).await
}

/// Append a message to a mailbox — used to seed warmup threads and to prove a
/// mailbox is writable during the connection self-test.
pub async fn append<S>(
    session: &mut ImapSession<S>,
    mailbox: &str,
    body: &[u8],
    flags: &[&str],
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    for flag in flags {
        if flag.is_empty()
            || flag
                .chars()
                .any(|c| c.is_whitespace() || c == '(' || c == ')' || c == '"' || c.is_control())
        {
            return Err(MailError::Imap(format!(
                "`{flag}` is not a valid IMAP flag"
            )));
        }
    }
    let rendered = (!flags.is_empty()).then(|| format!("({})", flags.join(" ")));
    session
        .inner()
        .append(mailbox, rendered.as_deref(), None, body)
        .await
        .map_err(|err| MailError::Imap(format!("APPEND {mailbox}: {err}")))
}

/// Does the server support RFC 6851 `MOVE`?
#[must_use]
pub fn supports_move(capabilities: &[String]) -> bool {
    capabilities
        .iter()
        .any(|capability| capability.eq_ignore_ascii_case("MOVE"))
}

/// Does the server support RFC 4315 `UIDPLUS`, and therefore `UID EXPUNGE`?
///
/// Without it the `COPY` fallback has to use a bare `EXPUNGE`, which can delete
/// messages the *user* flagged. A caller that finds this false should prefer
/// leaving the original in place over risking that.
#[must_use]
pub fn supports_uidplus(capabilities: &[String]) -> bool {
    capabilities
        .iter()
        .any(|capability| capability.eq_ignore_ascii_case("UIDPLUS"))
}

/// `uid_store` returns a stream of updated fetches we do not need, because
/// `.SILENT` asked the server not to send them.
fn drop_stream<T>(_stream: T) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_detection_is_case_insensitive() {
        assert!(supports_move(&["move".to_owned()]));
        assert!(supports_uidplus(&["UIDPLUS".to_owned()]));
        assert!(!supports_move(&["IMAP4REV1".to_owned()]));
    }
}
