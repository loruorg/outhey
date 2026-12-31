//! UID-incremental fetch, and surviving a `UIDVALIDITY` change.
//!
//! # The cursor
//!
//! A mailbox is identified by `(UIDVALIDITY, UID)`. RFC 3501 §2.3.1.1
//! guarantees UIDs strictly increase within one `UIDVALIDITY` epoch, so
//! "everything since last time" is `UID FETCH <last+1>:*` — one command,
//! no matter how large the mailbox.
//!
//! # When `UIDVALIDITY` changes
//!
//! The server is telling us every UID it ever gave us is meaningless. The naive
//! response is to re-download the mailbox, which for a 50 000-message account is
//! hours of transfer and a burst of provider throttling — and it happens for
//! mundane reasons: a Dovecot index rebuild, a migration between mail servers, a
//! restore from backup.
//!
//! The messages themselves have not changed. So [`FetchPlan::Revalidate`] does
//! this instead:
//!
//! 1. `UID FETCH 1:* (UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])` — headers
//!    only, a few dozen bytes per message rather than kilobytes.
//! 2. Match each `Message-ID` against the ones already stored.
//! 3. Re-map the known ones to their new UIDs; download bodies **only** for
//!    `Message-ID`s never seen.
//!
//! A mailbox that did not actually change transfers nothing but headers.
//!
//! # Headers before bodies, always
//!
//! Even in the ordinary incremental case. Most messages arriving in a cold-email
//! mailbox are irrelevant — newsletters, internal mail, calendar invites — and
//! deciding from `From`, `Subject`, `In-Reply-To` and `References` costs a
//! fraction of a body.

use std::collections::HashMap;
use std::fmt;

use futures::TryStreamExt as _;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::{MailError, Result};
use crate::imap::session::ImapSession;

/// Where the last sync got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SyncCursor {
    /// The `UIDVALIDITY` this cursor's UIDs belong to.
    pub uid_validity: u32,
    /// The highest UID already ingested.
    pub last_seen_uid: u32,
}

impl SyncCursor {
    /// A cursor for a mailbox never synced.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            uid_validity: 0,
            last_seen_uid: 0,
        }
    }

    /// Has this mailbox been synced before?
    #[must_use]
    pub const fn is_initial(self) -> bool {
        self.uid_validity == 0
    }
}

/// What the next sync should do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchPlan {
    /// Nothing new.
    UpToDate,
    /// Fetch this UID range — `"1234:*"`.
    Incremental {
        /// The `UID FETCH` sequence set.
        range: String,
    },
    /// First sync of this mailbox: fetch the most recent `limit` messages.
    ///
    /// Deliberately not "everything". A new mailbox with 80 000 messages is
    /// not 80 000 replies to our campaigns, and the initial import should not
    /// take a day before the product does anything useful.
    Initial {
        /// The `UID FETCH` sequence set.
        range: String,
        /// How many messages that is capped at.
        limit: u32,
    },
    /// `UIDVALIDITY` changed: re-map by `Message-ID` before downloading
    /// anything.
    Revalidate {
        /// The new `UIDVALIDITY`.
        uid_validity: u32,
        /// The UID range to fetch headers for.
        range: String,
    },
}

impl FetchPlan {
    /// The `UID FETCH` sequence set, when there is one.
    #[must_use]
    pub fn range(&self) -> Option<&str> {
        match self {
            Self::UpToDate => None,
            Self::Incremental { range }
            | Self::Initial { range, .. }
            | Self::Revalidate { range, .. } => Some(range),
        }
    }

    /// Does this plan need the `Message-ID` re-mapping pass?
    #[must_use]
    pub const fn needs_revalidation(&self) -> bool {
        matches!(self, Self::Revalidate { .. })
    }
}

/// How many messages an initial sync pulls.
pub const INITIAL_SYNC_LIMIT: u32 = 500;

/// Decide what to fetch.
///
/// `uid_next` is the mailbox's `UIDNEXT` from `SELECT`; a server that does not
/// report it forces the open-ended `last+1:*` form, which is correct but
/// transfers one extra round trip when there is nothing new.
#[must_use]
pub fn plan(cursor: SyncCursor, uid_validity: Option<u32>, uid_next: Option<u32>) -> FetchPlan {
    let Some(uid_validity) = uid_validity else {
        // No UIDVALIDITY means no UIDs, which means no incremental sync is
        // possible at all. Treat it as a first sync every time rather than
        // pretending a cursor means something.
        return FetchPlan::Initial {
            range: format!("1:{INITIAL_SYNC_LIMIT}"),
            limit: INITIAL_SYNC_LIMIT,
        };
    };

    if cursor.is_initial() {
        let range = match uid_next {
            Some(next) if next > INITIAL_SYNC_LIMIT => {
                format!("{}:*", next.saturating_sub(INITIAL_SYNC_LIMIT))
            }
            _ => "1:*".to_owned(),
        };
        return FetchPlan::Initial {
            range,
            limit: INITIAL_SYNC_LIMIT,
        };
    }

    if cursor.uid_validity != uid_validity {
        return FetchPlan::Revalidate {
            uid_validity,
            range: "1:*".to_owned(),
        };
    }

    if let Some(next) = uid_next
        && next <= cursor.last_seen_uid.saturating_add(1)
    {
        return FetchPlan::UpToDate;
    }
    FetchPlan::Incremental {
        range: format!("{}:*", cursor.last_seen_uid.saturating_add(1)),
    }
}

/// The header-only view of one message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderSummary {
    /// The message's UID.
    pub uid: u32,
    /// The raw header block.
    pub headers: Vec<u8>,
    /// The size in octets from `RFC822.SIZE`, when the server reported it.
    pub size: Option<u32>,
    /// The IMAP flags.
    pub flags: Vec<String>,
}

/// The outcome of a `UIDVALIDITY` re-map.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Remap {
    /// `Message-ID` → new UID, for messages already stored.
    pub known: HashMap<String, u32>,
    /// UIDs whose `Message-ID` we have never seen; only these need bodies.
    pub unknown: Vec<u32>,
    /// The highest UID observed, for the new cursor.
    pub highest_uid: u32,
}

impl Remap {
    /// The cursor to store after the re-map.
    #[must_use]
    pub const fn cursor(&self, uid_validity: u32) -> SyncCursor {
        SyncCursor {
            uid_validity,
            last_seen_uid: self.highest_uid,
        }
    }

    /// How much work the re-map avoided.
    #[must_use]
    pub fn reused(&self) -> usize {
        self.known.len()
    }
}

/// The fetch item list for headers.
///
/// `BODY.PEEK` rather than `BODY`: `BODY` sets `\Seen`, and marking a user's
/// unread mail as read because we synced it is unforgivable.
pub const HEADER_ITEMS: &str = "(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[HEADER])";

/// The minimal item list for the `UIDVALIDITY` re-map: just enough to identify
/// a message.
pub const REMAP_ITEMS: &str = "(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])";

/// The item list for a full message.
pub const BODY_ITEMS: &str = "(UID FLAGS RFC822.SIZE INTERNALDATE BODY.PEEK[])";

/// Select a mailbox and return `(uid_validity, uid_next, exists)`.
pub async fn select<S>(
    session: &mut ImapSession<S>,
    mailbox: &str,
) -> Result<(Option<u32>, Option<u32>, u32)>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    let selected = session
        .inner()
        .select(mailbox)
        .await
        .map_err(|err| MailError::Imap(format!("SELECT {mailbox}: {err}")))?;
    Ok((selected.uid_validity, selected.uid_next, selected.exists))
}

/// Fetch header blocks for a UID range.
pub async fn fetch_headers<S>(
    session: &mut ImapSession<S>,
    range: &str,
) -> Result<Vec<HeaderSummary>>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    let stream = session
        .inner()
        .uid_fetch(range, HEADER_ITEMS)
        .await
        .map_err(|err| MailError::Imap(format!("UID FETCH {range}: {err}")))?;
    let fetches: Vec<async_imap::types::Fetch> = stream
        .try_collect()
        .await
        .map_err(|err| MailError::Imap(format!("UID FETCH {range}: {err}")))?;

    Ok(fetches
        .iter()
        .filter_map(|fetch| {
            Some(HeaderSummary {
                uid: fetch.uid?,
                headers: fetch.header().unwrap_or_default().to_vec(),
                size: fetch.size,
                flags: fetch.flags().map(|flag| format!("{flag:?}")).collect(),
            })
        })
        .collect())
}

/// Fetch whole messages for specific UIDs.
///
/// Takes a slice rather than a range string so the caller cannot accidentally
/// ask for `1:*` after deciding it only wanted three messages.
pub async fn fetch_bodies<S>(
    session: &mut ImapSession<S>,
    uids: &[u32],
) -> Result<Vec<(u32, Vec<u8>)>>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    if uids.is_empty() {
        return Ok(Vec::new());
    }
    let set = compact_sequence_set(uids);
    let stream = session
        .inner()
        .uid_fetch(&set, BODY_ITEMS)
        .await
        .map_err(|err| MailError::Imap(format!("UID FETCH {set}: {err}")))?;
    let fetches: Vec<async_imap::types::Fetch> = stream
        .try_collect()
        .await
        .map_err(|err| MailError::Imap(format!("UID FETCH {set}: {err}")))?;

    Ok(fetches
        .iter()
        .filter_map(|fetch| Some((fetch.uid?, fetch.body()?.to_vec())))
        .collect())
}

/// Re-map a mailbox after a `UIDVALIDITY` change.
///
/// `known_message_ids` is what we already have stored. Everything matching is
/// re-pointed at its new UID; everything else goes in
/// [`Remap::unknown`] for a body fetch.
pub async fn revalidate<S>(
    session: &mut ImapSession<S>,
    range: &str,
    known_message_ids: &std::collections::HashSet<String, impl std::hash::BuildHasher>,
) -> Result<Remap>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    let stream = session
        .inner()
        .uid_fetch(range, REMAP_ITEMS)
        .await
        .map_err(|err| MailError::Imap(format!("UID FETCH {range}: {err}")))?;
    let fetches: Vec<async_imap::types::Fetch> = stream
        .try_collect()
        .await
        .map_err(|err| MailError::Imap(format!("UID FETCH {range}: {err}")))?;

    let mut remap = Remap::default();
    for fetch in &fetches {
        let Some(uid) = fetch.uid else {
            continue;
        };
        remap.highest_uid = remap.highest_uid.max(uid);
        match fetch.header().and_then(message_id_from_headers) {
            Some(id) if known_message_ids.contains(&id) => {
                remap.known.insert(id, uid);
            }
            _ => remap.unknown.push(uid),
        }
    }
    Ok(remap)
}

/// Pull `Message-ID` out of a raw header block.
///
/// Hand-rolled rather than running the full MIME parser: this runs once per
/// message during a re-map of a large mailbox, and the whole point of the
/// re-map is that it is cheap.
#[must_use]
pub fn message_id_from_headers(headers: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(headers);
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("message-id") {
            let id = value.trim().trim_start_matches('<').trim_end_matches('>');
            if !id.is_empty() {
                return Some(id.to_owned());
            }
        }
    }
    None
}

/// Collapse a UID list into the shortest `UID FETCH` sequence set.
///
/// `[1,2,3,7,9,10]` becomes `1:3,7,9:10`. Not cosmetic: IMAP command lines have
/// practical length limits and a thousand comma-separated UIDs exceeds them on
/// several servers.
#[must_use]
pub fn compact_sequence_set(uids: &[u32]) -> String {
    let mut sorted: Vec<u32> = uids.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut parts: Vec<String> = Vec::new();
    let mut iter = sorted.into_iter();
    let Some(first) = iter.next() else {
        return String::new();
    };
    let mut start = first;
    let mut end = first;
    for uid in iter {
        if uid == end.saturating_add(1) {
            end = uid;
        } else {
            parts.push(render_span(start, end));
            start = uid;
            end = uid;
        }
    }
    parts.push(render_span(start, end));
    parts.join(",")
}

fn render_span(start: u32, end: u32) -> String {
    if start == end {
        start.to_string()
    } else {
        format!("{start}:{end}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn a_first_sync_takes_only_the_recent_tail() {
        let plan = plan(SyncCursor::empty(), Some(42), Some(80_000));
        match plan {
            FetchPlan::Initial { range, limit } => {
                assert_eq!(limit, INITIAL_SYNC_LIMIT);
                assert_eq!(range, "79500:*", "80 000 messages is not 80 000 replies");
            }
            other => panic!("expected an initial plan, got {other:?}"),
        }
    }

    #[test]
    fn a_small_new_mailbox_is_fetched_whole() {
        let plan = plan(SyncCursor::empty(), Some(42), Some(12));
        assert_eq!(plan.range(), Some("1:*"));
    }

    #[test]
    fn an_unchanged_mailbox_needs_no_fetch() {
        let cursor = SyncCursor {
            uid_validity: 42,
            last_seen_uid: 100,
        };
        assert_eq!(plan(cursor, Some(42), Some(101)), FetchPlan::UpToDate);
    }

    #[test]
    fn new_mail_is_fetched_from_the_cursor() {
        let cursor = SyncCursor {
            uid_validity: 42,
            last_seen_uid: 100,
        };
        assert_eq!(
            plan(cursor, Some(42), Some(105)),
            FetchPlan::Incremental {
                range: "101:*".into()
            }
        );
    }

    #[test]
    fn a_uidvalidity_change_revalidates_instead_of_redownloading() {
        let cursor = SyncCursor {
            uid_validity: 42,
            last_seen_uid: 40_000,
        };
        let plan = plan(cursor, Some(43), Some(40_100));
        assert!(
            plan.needs_revalidation(),
            "re-downloading 40 000 messages after an index rebuild is not acceptable"
        );
        match plan {
            FetchPlan::Revalidate {
                uid_validity,
                range,
            } => {
                assert_eq!(uid_validity, 43);
                assert_eq!(
                    range, "1:*",
                    "headers for everything, bodies for nothing yet"
                );
            }
            other => panic!("expected revalidation, got {other:?}"),
        }
    }

    #[test]
    fn a_server_without_uidvalidity_never_pretends_to_be_incremental() {
        let cursor = SyncCursor {
            uid_validity: 42,
            last_seen_uid: 100,
        };
        assert!(matches!(
            plan(cursor, None, Some(105)),
            FetchPlan::Initial { .. }
        ));
    }

    #[test]
    fn revalidation_reuses_known_message_ids() {
        // The unit under test here is the bookkeeping, exercised directly
        // because the network half needs a server.
        let mut known = HashSet::new();
        known.insert("a@acme.com".to_owned());
        known.insert("b@acme.com".to_owned());

        let mut remap = Remap::default();
        for (uid, id) in [(7_u32, "a@acme.com"), (8, "b@acme.com"), (9, "new@x.com")] {
            remap.highest_uid = remap.highest_uid.max(uid);
            if known.contains(id) {
                remap.known.insert(id.to_owned(), uid);
            } else {
                remap.unknown.push(uid);
            }
        }
        assert_eq!(remap.reused(), 2);
        assert_eq!(remap.unknown, vec![9]);
        assert_eq!(remap.cursor(43).last_seen_uid, 9);
        assert_eq!(remap.cursor(43).uid_validity, 43);
    }

    #[test]
    fn message_ids_are_extracted_from_a_raw_header_block() {
        let headers = b"From: a@b.c\r\nMessage-ID: <abc123@acme.com>\r\nSubject: x\r\n";
        assert_eq!(
            message_id_from_headers(headers),
            Some("abc123@acme.com".to_owned())
        );
        assert_eq!(message_id_from_headers(b"From: a@b.c\r\n"), None);
        assert_eq!(message_id_from_headers(b"Message-ID: <>\r\n"), None);
    }

    #[test]
    fn header_fetches_never_set_the_seen_flag() {
        for items in [HEADER_ITEMS, REMAP_ITEMS, BODY_ITEMS] {
            assert!(
                items.contains("BODY.PEEK"),
                "{items} would mark the user's unread mail as read"
            );
        }
    }

    #[test]
    fn sequence_sets_are_compacted() {
        assert_eq!(compact_sequence_set(&[1, 2, 3, 7, 9, 10]), "1:3,7,9:10");
        assert_eq!(compact_sequence_set(&[5]), "5");
        assert_eq!(compact_sequence_set(&[]), "");
        assert_eq!(
            compact_sequence_set(&[3, 1, 2, 2]),
            "1:3",
            "sorted and deduped"
        );
    }
}
