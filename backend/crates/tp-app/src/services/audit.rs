//! One audit entry per security-relevant action, carrying its request id.
//!
//! # Why this module is four helpers and not a framework
//!
//! `tp_db::repo::audit` already owns the shape of an entry and the append that
//! lets the chain trigger assign `seq`, `prev_hash` and `hash` under a row lock.
//! What it cannot own is the *request*: the client address, the user agent, and
//! the `X-Request-Id` that makes a log line and an audit entry joinable. Those
//! arrive at the HTTP edge, and threading them into every call site by hand is
//! how one of them eventually gets dropped on the one action that mattered.
//!
//! So: [`RequestMeta`] carries the three, [`RequestMeta::stamp`] puts them on an
//! entry, and [`append`] writes it **inside the caller's transaction**. That last
//! part is the rule. An audit entry committed separately from the change it
//! records is a lie waiting for a crash.
//!
//! # What gets audited
//!
//! design-ops-security.md §10.6: every authentication outcome, every credential
//! change, every membership or role change, every key mint or revocation, and
//! every *refused* attempt at one of those. The refusals are the point — "who
//! tried to read the audit log and was told no" is the question an incident
//! actually asks, which is why [`tp_db::repo::audit::Outcome::Denied`] exists.

use std::net::IpAddr;

use sqlx::types::ipnet::IpNet;
use sqlx::{PgConnection, PgPool};
use tp_db::DbError;
use tp_db::WorkspaceScope;
use tp_db::repo::audit::{self, ActorKind, AuditEntry, ChainDefect};
use tp_domain::ids::{RequestId, UserId, WorkspaceId};

/// The longest user agent kept. Long enough for every real browser, short
/// enough that a hostile 8 KiB header does not become 8 KiB of audit row.
pub const MAX_USER_AGENT: usize = 512;

/// What an audit entry needs from the request that caused it.
#[derive(Debug, Clone, Default)]
pub struct RequestMeta {
    /// Echoed in `X-Request-Id`; joins the entry to the log line.
    pub request_id: Option<RequestId>,
    /// The client address, already resolved through `TP_TRUSTED_PROXIES`.
    pub ip: Option<IpAddr>,
    /// The client user agent, truncated.
    pub user_agent: Option<String>,
}

impl RequestMeta {
    /// Start from a request id.
    #[must_use]
    pub fn new(request_id: RequestId) -> Self {
        Self {
            request_id: Some(request_id),
            ip: None,
            user_agent: None,
        }
    }

    /// Attach the client address.
    #[must_use]
    pub const fn with_ip(mut self, ip: Option<IpAddr>) -> Self {
        self.ip = ip;
        self
    }

    /// Attach the user agent, truncated to [`MAX_USER_AGENT`] characters.
    ///
    /// Truncated on a **character** boundary: a byte-wise `truncate` on a
    /// multi-byte sequence panics, and the workspace forbids that.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: Option<&str>) -> Self {
        self.user_agent = user_agent.map(truncate_user_agent);
        self
    }

    /// The address as the `inet` column wants it: a `/32` or `/128` host route.
    #[must_use]
    pub fn ip_net(&self) -> Option<IpNet> {
        self.ip.map(host_net)
    }

    /// Put the request's details on an entry.
    #[must_use]
    pub fn stamp(&self, entry: AuditEntry) -> AuditEntry {
        entry.with_request(
            self.request_id.unwrap_or_default(),
            self.ip_net(),
            self.user_agent.clone(),
        )
    }
}

/// A single address as a host-route `IpNet`.
///
/// `inet` in PostgreSQL stores an address with an optional prefix; a bare host
/// is the full-length prefix, which is what `From<IpAddr>` produces.
#[must_use]
pub fn host_net(ip: IpAddr) -> IpNet {
    match ip {
        IpAddr::V4(v4) => IpNet::from(sqlx::types::ipnet::Ipv4Net::from(v4)),
        IpAddr::V6(v6) => IpNet::from(sqlx::types::ipnet::Ipv6Net::from(v6)),
    }
}

/// Truncate a user agent without splitting a character.
#[must_use]
pub fn truncate_user_agent(value: &str) -> String {
    value.chars().take(MAX_USER_AGENT).collect()
}

/// Append an entry inside the caller's transaction.
pub async fn append(conn: &mut PgConnection, entry: &AuditEntry) -> Result<i64, DbError> {
    audit::append(conn, entry).await
}

/// A workspace-scoped entry taken by a user, with the request stamped on.
#[must_use]
pub fn user_action(
    workspace: WorkspaceId,
    actor: UserId,
    actor_label: &str,
    action: &str,
    meta: &RequestMeta,
) -> AuditEntry {
    meta.stamp(AuditEntry::new(workspace, actor, action).by(actor_label))
}

/// An instance-level entry — the identity actions that happen before, or
/// outside, any workspace: a login, a password reset, a first-run bootstrap.
///
/// These carry `workspace_id = null`, which puts them on the instance chain.
/// Tenants never see them; the operator reads them through the analytics role
/// or `outhey audit export`.
#[must_use]
pub fn instance_action(action: &str, meta: &RequestMeta) -> AuditEntry {
    meta.stamp(AuditEntry::instance(ActorKind::User, action))
}

// ── verification ────────────────────────────────────────────────────────────

/// How many entries back [`verify_recent`] walks when nothing says otherwise.
///
/// Bounded on purpose. `audit_log_entry` is retained for fourteen months by
/// default, and "is the chain intact" asked of the whole of it is a scan of the
/// whole of it. A thousand entries covers everything written under any burst
/// worth investigating, and costs an index range scan.
pub const VERIFY_WINDOW: i64 = 1_000;

/// What a verification found.
#[derive(Debug, Clone)]
pub struct ChainVerdict {
    /// The chain: `None` is the instance chain.
    pub chain: Option<WorkspaceId>,
    /// The highest `seq` on the chain, or `None` when it has no entries yet.
    pub length: Option<i64>,
    /// The `seq` the walk started at.
    pub checked_from: i64,
    /// Empty when the chain is intact.
    pub defects: Vec<ChainDefect>,
}

impl ChainVerdict {
    /// True when nothing was found.
    #[must_use]
    pub fn is_intact(&self) -> bool {
        self.defects.is_empty()
    }

    /// How many entries the walk covered.
    #[must_use]
    pub fn checked(&self) -> i64 {
        self.length.map_or(0, |last| {
            last.saturating_sub(self.checked_from)
                .saturating_add(1)
                .max(0)
        })
    }
}

/// Walk the tail of a chain and report anything wrong with it.
///
/// The chain is taken from `scope` rather than passed alongside it, so the only
/// chain a caller can verify is the one their scope already lets them read:
/// [`WorkspaceScope::system`] verifies the instance chain,
/// [`WorkspaceScope::authorized`] verifies that workspace's. There is no
/// argument to get wrong.
///
/// The work happens in `tp_audit_chain_defects` — see
/// [`tp_db::repo::audit::chain_defects`] for the three defect kinds and why the
/// hash is recomputed by the same function that wrote it.
pub async fn verify_recent(
    pool: &PgPool,
    scope: WorkspaceScope,
    window: i64,
) -> Result<ChainVerdict, DbError> {
    let chain = scope.workspace_id();
    let mut conn = scope.acquire(pool).await?;

    let length = audit::chain_length(&mut conn, chain).await?;
    // `seq` starts at 1, so the tail of an N-entry chain starts at N-window+1
    // and never below 1.
    let checked_from = length.map_or(1, |last| {
        last.saturating_sub(window.max(1)).max(0).saturating_add(1)
    });
    let defects = audit::chain_defects(&mut conn, chain, checked_from, window.max(1)).await?;

    Ok(ChainVerdict {
        chain,
        length,
        checked_from,
        defects,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_address_becomes_a_host_route() {
        let v4 = host_net("203.0.113.9".parse().expect("valid"));
        assert_eq!(v4.prefix_len(), 32);
        assert_eq!(v4.to_string(), "203.0.113.9/32");

        let v6 = host_net("2001:db8::1".parse().expect("valid"));
        assert_eq!(v6.prefix_len(), 128);
    }

    #[test]
    fn a_hostile_user_agent_is_bounded_and_never_split_mid_character() {
        // 8 KiB of a two-byte character: a byte-wise truncate here would panic,
        // and the workspace denies panics in shipping code.
        let hostile = "é".repeat(8192);
        let meta = RequestMeta::default().with_user_agent(Some(&hostile));
        let stored = meta.user_agent.expect("present");
        assert_eq!(stored.chars().count(), MAX_USER_AGENT);
        assert!(stored.is_char_boundary(stored.len()));
    }

    #[test]
    fn an_absent_user_agent_stays_absent_rather_than_becoming_empty() {
        let meta = RequestMeta::default().with_user_agent(None);
        assert!(meta.user_agent.is_none());
    }

    #[test]
    fn an_entry_always_carries_a_request_id_even_outside_a_request() {
        // The `request_id` member is on every response, so it must be on every
        // entry too; a `None` becomes a fresh id rather than a null column.
        let entry = RequestMeta::default().stamp(AuditEntry::new(
            WorkspaceId::new(),
            UserId::new(),
            "session.login",
        ));
        assert!(entry.request_id.is_some());
        assert!(entry.ip.is_none());
    }

    #[test]
    fn the_request_details_reach_the_entry() {
        let id = RequestId::new();
        let meta = RequestMeta::new(id)
            .with_ip(Some("198.51.100.7".parse().expect("valid")))
            .with_user_agent(Some("curl/8"));
        let entry = user_action(
            WorkspaceId::new(),
            UserId::new(),
            "ana@example.com",
            "member.role_changed",
            &meta,
        );
        assert_eq!(entry.request_id, Some(id));
        assert_eq!(
            entry.ip.map(|net| net.to_string()),
            Some("198.51.100.7/32".to_owned())
        );
        assert_eq!(entry.user_agent.as_deref(), Some("curl/8"));
        assert_eq!(entry.actor_label.as_deref(), Some("ana@example.com"));
        assert_eq!(entry.action, "member.role_changed");
    }

    #[test]
    fn an_instance_entry_is_on_the_instance_chain() {
        let entry = instance_action("auth.login_failed", &RequestMeta::default());
        assert!(entry.workspace_id.is_none());
    }
}
