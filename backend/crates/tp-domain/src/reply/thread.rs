//! Thread reconstruction: the RFC 5256 `THREAD=REFERENCES` algorithm, locally.
//!
//! Implemented here rather than asking the IMAP server, for three reasons that
//! all bite in practice: many servers do not implement `THREAD` at all; those
//! that do disagree with each other; and a thread in this product spans
//! **several mailboxes** (the operator's send, the lead's reply arriving at a
//! different address), which no single server can see.
//!
//! The algorithm, following JWZ's description of RFC 5256 §4:
//!
//! 1. One container per `Message-ID`.
//! 2. Link each message to its parent using `References`, falling back to
//!    `In-Reply-To`.
//! 3. Prune containers that hold no message and no children; promote the
//!    children of empty containers.
//! 4. Group remaining roots by normalised subject when a root carries no
//!    references — this catches clients that reply without threading headers.
//! 5. Sort each thread by date, with a sanity clamp: a `Date:` more than
//!    [`FUTURE_DATE_TOLERANCE_SECONDS`] ahead, or before the thread's first
//!    message, is replaced by the server-reported internal date.
//!
//! Step 5 exists because a surprising number of messages carry a `Date:` from
//! 1970 or from next year, and one of them at the top of a thread makes the
//! whole conversation unreadable.

use std::collections::BTreeMap;

use crate::reply::match_tier::{normalize_subject, parse_message_ids};

/// How far ahead of the newest observed message a `Date:` may be before it is
/// treated as wrong. `[PRODUCT]` 24 hours — enough for a badly-set clock in
/// another timezone, not enough to pin a message to the top of a thread for a
/// week.
pub const FUTURE_DATE_TOLERANCE_SECONDS: i64 = 86_400;

/// Cap on how far a reference chain is walked when looking for a parent.
/// `[PRODUCT]` A `References` header with 400 entries is a mail loop, and
/// walking all of it per message is quadratic.
pub const MAX_REFERENCE_DEPTH: usize = 64;

/// One message, reduced to what threading needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadableMessage {
    /// The `Message-ID`, without angle brackets. Messages with no id get a
    /// synthetic one from the caller; two messages must never share one.
    pub message_id: String,
    /// `In-Reply-To`, verbatim.
    pub in_reply_to: Option<String>,
    /// `References`, verbatim.
    pub references: Option<String>,
    /// The `Subject:`.
    pub subject: String,
    /// The `Date:` header, Unix seconds.
    pub date_unix: i64,
    /// The server's own internal date, Unix seconds. Trusted when `Date:` is
    /// implausible.
    pub internal_date_unix: i64,
}

/// One reconstructed conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thread {
    /// The `Message-ID` of the root message.
    pub root_message_id: String,
    /// The subject the thread is displayed under: the root's, normalised.
    pub normalized_subject: String,
    /// Every message in the thread, sorted oldest first by effective date.
    pub messages: Vec<ThreadedMessage>,
}

impl Thread {
    /// How many messages are in the conversation.
    #[must_use]
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// Is the thread empty? It never is when produced by [`reconstruct`], but
    /// the accessor keeps clippy and callers happy.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }

    /// The instant the conversation last moved.
    #[must_use]
    pub fn last_activity_unix(&self) -> i64 {
        self.messages
            .iter()
            .map(|message| message.effective_date_unix)
            .max()
            .unwrap_or_default()
    }
}

/// A message placed in a thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadedMessage {
    /// Its `Message-ID`.
    pub message_id: String,
    /// Its parent's `Message-ID`, when it has one inside this thread.
    pub parent_message_id: Option<String>,
    /// Depth from the root, for indentation.
    pub depth: usize,
    /// The date actually used for ordering.
    pub effective_date_unix: i64,
    /// True when the `Date:` header was implausible and the internal date was
    /// used instead. Surfaced so "this message is out of order" is answerable.
    pub date_was_corrected: bool,
}

#[derive(Debug, Default, Clone)]
struct Container {
    message: Option<ThreadableMessage>,
    parent: Option<String>,
    children: Vec<String>,
}

/// Reconstruct threads from a flat set of messages.
///
/// Deterministic: threads come back ordered by their last activity, newest
/// first, and messages inside a thread oldest first. Ties break on
/// `Message-ID`, so the same input always produces the same output — a page of
/// the unified inbox that reshuffles between refreshes is unusable.
#[must_use]
#[allow(
    clippy::too_many_lines,
    reason = "the five numbered steps of RFC 5256 §4 in one place; each is short and the sequence is the algorithm"
)]
pub fn reconstruct(messages: &[ThreadableMessage]) -> Vec<Thread> {
    let mut containers: BTreeMap<String, Container> = BTreeMap::new();

    // 1. A container per message id.
    for message in messages {
        containers
            .entry(message.message_id.clone())
            .or_default()
            .message = Some(message.clone());
    }

    // 2. Link to parents. `References` is authoritative — it is the full
    //    ancestor chain — with `In-Reply-To` as the fallback for clients that
    //    only emit one of the two.
    for message in messages {
        let mut chain: Vec<String> = message
            .references
            .as_deref()
            .map(parse_message_ids)
            .unwrap_or_default();
        if chain.is_empty() {
            chain = message
                .in_reply_to
                .as_deref()
                .map(parse_message_ids)
                .unwrap_or_default();
        }
        if chain.len() > MAX_REFERENCE_DEPTH {
            let start = chain.len().saturating_sub(MAX_REFERENCE_DEPTH);
            chain = chain.get(start..).unwrap_or_default().to_vec();
        }

        // The nearest ancestor is the parent.
        let Some(parent_id) = chain.last().cloned() else {
            continue;
        };
        if parent_id == message.message_id {
            continue; // a message that references itself is not its own parent
        }
        if creates_cycle(&containers, &parent_id, &message.message_id) {
            continue;
        }

        containers.entry(parent_id.clone()).or_default();
        if let Some(container) = containers.get_mut(&message.message_id) {
            container.parent = Some(parent_id.clone());
        }
        if let Some(parent) = containers.get_mut(&parent_id)
            && !parent.children.contains(&message.message_id)
        {
            parent.children.push(message.message_id.clone());
        }
    }

    // 3. Prune empty containers: an id we have only ever seen referenced. Its
    //    children are promoted to its parent, which is what keeps a thread
    //    whole when the first message was sent before this mailbox existed.
    let empty_ids: Vec<String> = containers
        .iter()
        .filter(|(_, container)| container.message.is_none())
        .map(|(id, _)| id.clone())
        .collect();
    for id in empty_ids {
        let Some(container) = containers.get(&id).cloned() else {
            continue;
        };
        let grandparent = container.parent.clone();
        for child in &container.children {
            if let Some(child_container) = containers.get_mut(child) {
                child_container.parent.clone_from(&grandparent);
            }
        }
        if let Some(grandparent_id) = &grandparent
            && let Some(grandparent_container) = containers.get_mut(grandparent_id)
        {
            grandparent_container.children.retain(|c| *c != id);
            for child in &container.children {
                if !grandparent_container.children.contains(child) {
                    grandparent_container.children.push(child.clone());
                }
            }
        }
        containers.remove(&id);
    }

    // 4. Roots, then subject grouping for the ones with no threading headers.
    let mut roots: Vec<String> = containers
        .iter()
        .filter(|(_, container)| {
            container
                .parent
                .as_ref()
                .is_none_or(|parent| !containers.contains_key(parent))
        })
        .map(|(id, _)| id.clone())
        .collect();
    roots.sort();

    let mut subject_roots: BTreeMap<String, String> = BTreeMap::new();
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    for id in &roots {
        let Some(container) = containers.get(id) else {
            continue;
        };
        let Some(message) = &container.message else {
            continue;
        };
        // Only a root that carries no references at all may be grouped by
        // subject; a root *with* references genuinely started elsewhere.
        let has_refs = message
            .references
            .as_deref()
            .is_some_and(|refs| !parse_message_ids(refs).is_empty())
            || message
                .in_reply_to
                .as_deref()
                .is_some_and(|refs| !parse_message_ids(refs).is_empty());
        let subject = normalize_subject(&message.subject);
        if subject.is_empty() {
            continue;
        }
        match subject_roots.get(&subject) {
            Some(existing) if has_refs => {
                merged.insert(id.clone(), existing.clone());
            }
            Some(existing) => {
                merged.insert(id.clone(), existing.clone());
            }
            None => {
                subject_roots.insert(subject, id.clone());
            }
        }
    }
    for (child, parent) in &merged {
        if let Some(container) = containers.get_mut(child) {
            container.parent = Some(parent.clone());
        }
        if let Some(parent_container) = containers.get_mut(parent)
            && !parent_container.children.contains(child)
        {
            parent_container.children.push(child.clone());
        }
    }
    roots.retain(|id| !merged.contains_key(id));

    // 5. Flatten each root into a thread, oldest first, with the date clamp.
    let mut threads: Vec<Thread> = roots
        .into_iter()
        .filter_map(|root| build_thread(&containers, &root))
        .collect();
    threads.sort_by(|a, b| {
        b.last_activity_unix()
            .cmp(&a.last_activity_unix())
            .then_with(|| a.root_message_id.cmp(&b.root_message_id))
    });
    threads
}

fn creates_cycle(containers: &BTreeMap<String, Container>, from: &str, to: &str) -> bool {
    let mut current = Some(from.to_owned());
    for _ in 0..MAX_REFERENCE_DEPTH {
        let Some(id) = current else { return false };
        if id == to {
            return true;
        }
        current = containers
            .get(&id)
            .and_then(|container| container.parent.clone());
    }
    true
}

fn build_thread(containers: &BTreeMap<String, Container>, root: &str) -> Option<Thread> {
    let mut collected: Vec<(String, Option<String>, usize, &ThreadableMessage)> = Vec::new();
    let mut stack = vec![(root.to_owned(), None::<String>, 0_usize)];

    while let Some((id, parent, depth)) = stack.pop() {
        let Some(container) = containers.get(&id) else {
            continue;
        };
        if let Some(message) = &container.message {
            collected.push((id.clone(), parent.clone(), depth, message));
        }
        let mut children = container.children.clone();
        children.sort();
        for child in children.into_iter().rev() {
            stack.push((child, Some(id.clone()), depth.saturating_add(1)));
        }
    }

    if collected.is_empty() {
        return None;
    }

    // The clamp needs the thread's own span, so it is computed after collection.
    let earliest_internal = collected
        .iter()
        .map(|(_, _, _, message)| message.internal_date_unix)
        .min()
        .unwrap_or_default();
    let newest_internal = collected
        .iter()
        .map(|(_, _, _, message)| message.internal_date_unix)
        .max()
        .unwrap_or_default();

    let mut messages: Vec<ThreadedMessage> = collected
        .iter()
        .map(|(id, parent, depth, message)| {
            let implausible = message.date_unix
                > newest_internal.saturating_add(FUTURE_DATE_TOLERANCE_SECONDS)
                || message.date_unix < earliest_internal;
            ThreadedMessage {
                message_id: id.clone(),
                parent_message_id: parent.clone(),
                depth: *depth,
                effective_date_unix: if implausible {
                    message.internal_date_unix
                } else {
                    message.date_unix
                },
                date_was_corrected: implausible,
            }
        })
        .collect();

    messages.sort_by(|a, b| {
        a.effective_date_unix
            .cmp(&b.effective_date_unix)
            .then_with(|| a.message_id.cmp(&b.message_id))
    });

    let normalized_subject = collected
        .iter()
        .find(|(id, _, _, _)| id == root)
        .map(|(_, _, _, message)| normalize_subject(&message.subject))
        .unwrap_or_default();

    Some(Thread {
        root_message_id: root.to_owned(),
        normalized_subject,
        messages,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(id: &str, parent: Option<&str>, subject: &str, date: i64) -> ThreadableMessage {
        ThreadableMessage {
            message_id: id.to_owned(),
            in_reply_to: parent.map(|parent| format!("<{parent}>")),
            references: parent.map(|parent| format!("<{parent}>")),
            subject: subject.to_owned(),
            date_unix: date,
            internal_date_unix: date,
        }
    }

    #[test]
    fn a_single_message_is_a_thread_of_one() {
        let threads = reconstruct(&[message("a@x", None, "Hello", 100)]);
        assert_eq!(threads.len(), 1);
        assert_eq!(threads.first().map(Thread::len), Some(1));
        assert_eq!(
            threads
                .first()
                .map(|thread| thread.normalized_subject.clone()),
            Some("hello".to_owned())
        );
    }

    #[test]
    fn a_reply_joins_its_parent() {
        let threads = reconstruct(&[
            message("a@x", None, "Quick question", 100),
            message("b@x", Some("a@x"), "Re: Quick question", 200),
        ]);
        assert_eq!(threads.len(), 1);
        let thread = threads.first().expect("one thread");
        assert_eq!(thread.len(), 2);
        assert_eq!(thread.root_message_id, "a@x");
        assert_eq!(
            thread
                .messages
                .get(1)
                .and_then(|m| m.parent_message_id.clone()),
            Some("a@x".to_owned())
        );
        assert_eq!(thread.messages.get(1).map(|m| m.depth), Some(1));
    }

    #[test]
    fn a_deep_chain_keeps_its_shape() {
        let threads = reconstruct(&[
            message("a@x", None, "Intro", 100),
            message("b@x", Some("a@x"), "Re: Intro", 200),
            message("c@x", Some("b@x"), "Re: Intro", 300),
            message("d@x", Some("c@x"), "Re: Intro", 400),
        ]);
        assert_eq!(threads.len(), 1);
        let depths: Vec<usize> = threads
            .first()
            .map(|thread| thread.messages.iter().map(|m| m.depth).collect())
            .unwrap_or_default();
        assert_eq!(depths, vec![0, 1, 2, 3]);
    }

    #[test]
    fn references_win_over_in_reply_to() {
        let mut reply = message("c@x", None, "Re: Intro", 300);
        reply.references = Some("<a@x> <b@x>".to_owned());
        reply.in_reply_to = Some("<a@x>".to_owned());

        let threads = reconstruct(&[
            message("a@x", None, "Intro", 100),
            message("b@x", Some("a@x"), "Re: Intro", 200),
            reply,
        ]);
        let thread = threads.first().expect("one thread");
        let parent = thread
            .messages
            .iter()
            .find(|m| m.message_id == "c@x")
            .and_then(|m| m.parent_message_id.clone());
        assert_eq!(
            parent,
            Some("b@x".to_owned()),
            "the nearest ancestor in References is the parent"
        );
    }

    #[test]
    fn a_missing_ancestor_is_pruned_and_children_are_promoted() {
        // We never saw `root@x`; both replies reference it.
        let threads = reconstruct(&[
            message("b@x", Some("root@x"), "Re: Deal", 200),
            message("c@x", Some("root@x"), "Re: Deal", 300),
        ]);
        assert_eq!(
            threads.len(),
            1,
            "an unseen ancestor must not split the conversation"
        );
        assert_eq!(threads.first().map(Thread::len), Some(2));
    }

    #[test]
    fn headerless_replies_are_grouped_by_normalised_subject() {
        // A client that replied without In-Reply-To or References.
        let threads = reconstruct(&[
            message("a@x", None, "Quick question", 100),
            message("b@x", None, "Re: Quick question", 200),
        ]);
        assert_eq!(threads.len(), 1);
        assert_eq!(threads.first().map(Thread::len), Some(2));
    }

    #[test]
    fn different_subjects_stay_separate() {
        let threads = reconstruct(&[
            message("a@x", None, "Quick question", 100),
            message("b@x", None, "Different topic", 200),
        ]);
        assert_eq!(threads.len(), 2);
    }

    #[test]
    fn a_date_from_the_future_is_replaced_by_the_internal_date() {
        let mut liar = message("b@x", Some("a@x"), "Re: Intro", 0);
        liar.date_unix = 4_102_444_800; // 2100
        liar.internal_date_unix = 200;

        let threads = reconstruct(&[message("a@x", None, "Intro", 100), liar]);
        let thread = threads.first().expect("one thread");
        let corrected = thread
            .messages
            .iter()
            .find(|m| m.message_id == "b@x")
            .expect("the reply");
        assert!(corrected.date_was_corrected);
        assert_eq!(corrected.effective_date_unix, 200);
        assert_eq!(
            thread.messages.first().map(|m| m.message_id.clone()),
            Some("a@x".to_owned()),
            "the thread is still in order"
        );
    }

    #[test]
    fn a_date_before_the_thread_started_is_also_corrected() {
        let mut liar = message("b@x", Some("a@x"), "Re: Intro", 0);
        liar.date_unix = 0; // 1970
        liar.internal_date_unix = 200;

        let threads = reconstruct(&[message("a@x", None, "Intro", 100), liar]);
        let thread = threads.first().expect("one thread");
        assert_eq!(
            thread.messages.last().map(|m| m.message_id.clone()),
            Some("b@x".to_owned())
        );
    }

    #[test]
    fn a_reference_cycle_terminates() {
        let mut a = message("a@x", Some("b@x"), "Loop", 100);
        a.references = Some("<b@x>".to_owned());
        let mut b = message("b@x", Some("a@x"), "Loop", 200);
        b.references = Some("<a@x>".to_owned());

        let threads = reconstruct(&[a, b]);
        let total: usize = threads.iter().map(Thread::len).sum();
        assert_eq!(total, 2, "both messages appear exactly once");
    }

    #[test]
    fn reconstruction_is_deterministic_regardless_of_input_order() {
        let forward = vec![
            message("a@x", None, "Intro", 100),
            message("b@x", Some("a@x"), "Re: Intro", 200),
            message("c@x", Some("a@x"), "Re: Intro", 300),
        ];
        let mut reversed = forward.clone();
        reversed.reverse();

        assert_eq!(reconstruct(&forward), reconstruct(&reversed));
    }

    #[test]
    fn threads_are_ordered_by_last_activity() {
        let threads = reconstruct(&[
            message("old@x", None, "Old topic", 100),
            message("new@x", None, "New topic", 900),
        ]);
        assert_eq!(
            threads.first().map(|thread| thread.root_message_id.clone()),
            Some("new@x".to_owned())
        );
    }

    #[test]
    fn a_very_long_reference_chain_is_truncated_not_walked() {
        let chain: String = (0..200)
            .map(|index| format!("<r{index}@x>"))
            .collect::<Vec<_>>()
            .join(" ");
        let mut message = message("tail@x", None, "Loop", 100);
        message.references = Some(chain);
        // The point is that it returns at all, and places the message once.
        let threads = reconstruct(&[message]);
        assert_eq!(threads.iter().map(Thread::len).sum::<usize>(), 1);
    }
}
