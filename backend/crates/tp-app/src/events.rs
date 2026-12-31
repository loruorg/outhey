//! The in-process event bus.
//!
//! `PRODUCT.md` requires live inbox and activity updates with no pub/sub
//! broker. The mechanism (design-backend.md §15.3):
//!
//! ```text
//! Postgres NOTIFY 'tp_event' ──► one PgListener task per process
//!                                      │
//!                                      ▼
//!                    tokio::sync::broadcast::Sender<EventNotice>
//!                                      │
//!                      ┌───────────────┼───────────────┐
//!                      ▼               ▼               ▼
//!               SSE conn (ws A)  SSE conn (ws A)  SSE conn (ws B)
//! ```
//!
//! # What WP-01 owns here
//!
//! The **transport**: the notice envelope, the broadcast fan-out, and the
//! lag-to-resync rule. The `NOTIFY` payload shape is fixed here because two
//! packages have to agree on it — WP-03 writes it from the queue, WP-13 reads
//! it into webhooks — and a shape that is negotiated later is a shape that
//! disagrees.
//!
//! WP-13 owns the **catalogue**: which event kinds exist, and what each means.
//! [`EventNotice::kind`] is a `String` for exactly that reason.
//!
//! # Two rules that are part of the design, not implementation detail
//!
//! 1. **Never put message content in a `NOTIFY`.** The payload is a workspace
//!    id, a kind and an id; the client refetches. Postgres caps a notification
//!    at 8000 bytes and, more importantly, a notification is not access-checked
//!    — it fans out to every process, and only the subscriber-side filter
//!    decides who may see what.
//! 2. **A workspace id in a channel is not authorization.** The SSE layer
//!    re-checks the subscriber's permission for the event kind before
//!    forwarding. This bus deliberately offers no "subscribe to workspace X"
//!    API that would make skipping that check convenient.

use tokio::sync::broadcast;

/// The `NOTIFY` channel every event is published on.
pub const NOTIFY_CHANNEL: &str = "tp_event";

/// One event, as it travels between processes and to subscribers.
///
/// Field names are single letters because this is serialised into a Postgres
/// `NOTIFY` payload, which is capped at 8000 bytes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EventNotice {
    /// Workspace the event belongs to. `None` for instance-wide events.
    #[serde(rename = "w", skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<uuid::Uuid>,
    /// Event kind, e.g. `message.received`. Catalogue owned by WP-13.
    #[serde(rename = "k")]
    pub kind: String,
    /// The id of the thing the event is about. The client refetches with it.
    #[serde(rename = "id", skip_serializing_if = "Option::is_none")]
    pub subject_id: Option<uuid::Uuid>,
}

impl EventNotice {
    /// An event about one workspace resource.
    #[must_use]
    pub fn new(workspace_id: uuid::Uuid, kind: impl Into<String>, subject_id: uuid::Uuid) -> Self {
        Self {
            workspace_id: Some(workspace_id),
            kind: kind.into(),
            subject_id: Some(subject_id),
        }
    }

    /// Tell every subscriber to refetch.
    ///
    /// Emitted when a subscriber lagged, and when `PgListener` reconnects —
    /// notifications during the gap are gone, because `NOTIFY` is not durable.
    /// Showing a stale inbox is worse than paying for a refetch.
    #[must_use]
    pub fn resync() -> Self {
        Self {
            workspace_id: None,
            kind: "resync".to_owned(),
            subject_id: None,
        }
    }

    /// Is this the resync signal?
    #[must_use]
    pub fn is_resync(&self) -> bool {
        self.kind == "resync"
    }

    /// The `NOTIFY` payload.
    ///
    /// `Err` only if the kind contains something unserialisable, which cannot
    /// happen for a `String`; the signature returns `Result` so a caller in a
    /// `?` chain does not need an `unwrap` the workspace lints forbid.
    pub fn to_payload(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Parse a `NOTIFY` payload.
    pub fn from_payload(payload: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(payload)
    }
}

/// What a subscriber received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// An event.
    Event(Box<EventNotice>),
    /// This subscriber fell behind and `skipped` events were dropped. The
    /// correct response is to refetch, not to pretend nothing happened.
    Lagged {
        /// How many events were missed.
        skipped: u64,
    },
    /// The bus is gone — the process is shutting down.
    Closed,
}

/// The fan-out.
///
/// Cheap to clone; every clone publishes to the same subscribers.
#[derive(Debug, Clone)]
pub struct Bus {
    sender: broadcast::Sender<EventNotice>,
}

impl Bus {
    /// A bus buffering `capacity` events per subscriber.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let (sender, _) = broadcast::channel(capacity.max(1));
        Self { sender }
    }

    /// Publish to every subscriber in this process.
    ///
    /// Returns how many subscribers received it. Zero is not an error — an
    /// instance with no open SSE connection is the normal case, and the event
    /// log in Postgres, not this channel, is the durable record.
    pub fn publish(&self, notice: EventNotice) -> usize {
        self.sender.send(notice).unwrap_or(0)
    }

    /// Subscribe. Filtering by workspace, and re-checking permission for the
    /// event kind, is the subscriber's job — see the module docs.
    #[must_use]
    pub fn subscribe(&self) -> Subscription {
        Subscription {
            receiver: self.sender.subscribe(),
        }
    }

    /// How many subscribers are currently attached.
    #[must_use]
    pub fn subscriber_count(&self) -> usize {
        self.sender.receiver_count()
    }
}

/// One subscriber's end of the bus.
#[derive(Debug)]
pub struct Subscription {
    receiver: broadcast::Receiver<EventNotice>,
}

impl Subscription {
    /// Wait for the next event.
    ///
    /// Lag is surfaced rather than hidden: a slow client gets
    /// [`Received::Lagged`], the SSE layer turns that into one `resync` event,
    /// and the client refetches.
    pub async fn recv(&mut self) -> Received {
        match self.receiver.recv().await {
            Ok(notice) => Received::Event(Box::new(notice)),
            Err(broadcast::error::RecvError::Lagged(skipped)) => Received::Lagged { skipped },
            Err(broadcast::error::RecvError::Closed) => Received::Closed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (uuid::Uuid, uuid::Uuid) {
        (uuid::Uuid::now_v7(), uuid::Uuid::now_v7())
    }

    #[tokio::test]
    async fn a_published_event_reaches_every_subscriber() {
        let bus = Bus::new(8);
        let mut first = bus.subscribe();
        let mut second = bus.subscribe();
        let (workspace, message) = ids();

        assert_eq!(bus.subscriber_count(), 2);
        assert_eq!(
            bus.publish(EventNotice::new(workspace, "message.received", message)),
            2
        );

        for subscription in [&mut first, &mut second] {
            match subscription.recv().await {
                Received::Event(notice) => {
                    assert_eq!(notice.kind, "message.received");
                    assert_eq!(notice.workspace_id, Some(workspace));
                    assert_eq!(notice.subject_id, Some(message));
                }
                other => panic!("expected an event, got {other:?}"),
            }
        }
    }

    #[test]
    fn publishing_with_no_subscribers_is_not_an_error() {
        let bus = Bus::new(8);
        let (workspace, id) = ids();
        assert_eq!(
            bus.publish(EventNotice::new(workspace, "lead.created", id)),
            0
        );
    }

    #[tokio::test]
    async fn a_slow_subscriber_is_told_it_lagged_rather_than_losing_events_silently() {
        let bus = Bus::new(2);
        let mut slow = bus.subscribe();
        let (workspace, id) = ids();
        for _ in 0..8 {
            bus.publish(EventNotice::new(workspace, "email.sent", id));
        }
        match slow.recv().await {
            Received::Lagged { skipped } => assert!(skipped > 0),
            other => panic!("expected a lag notice, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_closed_bus_reports_closed() {
        let bus = Bus::new(4);
        let mut subscription = bus.subscribe();
        drop(bus);
        assert_eq!(subscription.recv().await, Received::Closed);
    }

    #[test]
    fn the_payload_is_the_three_short_keys_and_nothing_else() {
        // The shape WP-03 writes and WP-13 reads. Adding a field here without
        // agreeing it is how a NOTIFY payload starts carrying content.
        let (workspace, id) = ids();
        let payload = EventNotice::new(workspace, "message.received", id)
            .to_payload()
            .expect("serialises");
        let value: serde_json::Value = serde_json::from_str(&payload).expect("valid json");
        let object = value.as_object().expect("an object");
        assert_eq!(object.len(), 3);
        assert!(object.contains_key("w") && object.contains_key("k") && object.contains_key("id"));
        assert!(
            payload.len() < 8000,
            "a NOTIFY payload above 8000 bytes is refused by PostgreSQL"
        );
    }

    #[test]
    fn a_payload_round_trips() {
        let (workspace, id) = ids();
        let original = EventNotice::new(workspace, "campaign.launched", id);
        let payload = original.to_payload().expect("serialises");
        assert_eq!(
            EventNotice::from_payload(&payload).expect("parses"),
            original
        );
    }

    #[test]
    fn resync_carries_no_workspace_and_is_recognisable() {
        let resync = EventNotice::resync();
        assert!(resync.is_resync());
        assert_eq!(resync.workspace_id, None);
        assert_eq!(resync.subject_id, None);
        let payload = resync.to_payload().expect("serialises");
        assert_eq!(payload, r#"{"k":"resync"}"#);
    }
}
