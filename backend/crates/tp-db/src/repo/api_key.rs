//! Queries and row structs for the `api_key` aggregate.
//!
//! # Why the digest here is a plain SHA-256
//!
//! It is the opposite choice from [`super::session`], and design-schema.md C-13
//! makes it deliberately:
//!
//! > **API keys go the other way**: SHA-256 of the presented key … the secret
//! > is 256 bits of CSPRNG output, so there is no dictionary to slow down, and
//! > this check runs on every API request rather than once per session.
//!
//! An Argon2 pass per API request would add tens of milliseconds to every call
//! an integration makes, to defend against a dictionary attack on a value that
//! has no dictionary. A pepper would help against a dump — but the key id is in
//! the same dump, and the lookup is by key id, so the attacker who has the row
//! still needs the 256-bit secret. The cost is real and the benefit is not.
//!
//! # The lookup is one indexed equality, never a scan
//!
//! The presented key carries its own row id: `tp_<env>_<26-char Crockford
//! base32 of the uuid>_<secret>`. Split on `_`, look the `public_id` up in its
//! unique index, then compare digests in constant time. No scan over live keys,
//! no per-row hash — which is what makes rate limiting per key affordable.
//!
//! # Rolling
//!
//! `POST /api_keys/{id}/roll` mints a new secret **on the same row** and keeps
//! the old one accepted until `previous_secret_expires_at`, so a deploy can
//! overlap. The key id embedded in already-deployed credentials keeps
//! resolving, which is the whole reason the id is in the key text.

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use sha2::{Digest as _, Sha256};
use sqlx::PgConnection;
use subtle::ConstantTimeEq as _;
use tp_domain::auth::Role;
use tp_domain::ids::{ApiKeyId, UserId, WorkspaceGroupId, WorkspaceId};

use crate::error::DbError;

use super::session::DIGEST_LEN;

/// `sha256(full_key)` — the `api_key.secret_sha256` value.
///
/// Over the **whole** key text, not just the secret segment, so the digest
/// covers the environment and the key id too. Two rows that somehow shared a
/// secret segment still could not authenticate as each other.
#[must_use]
pub fn secret_digest(presented: &[u8]) -> [u8; DIGEST_LEN] {
    Sha256::digest(presented).into()
}

/// Constant-time digest comparison.
///
/// A short-circuiting `==` on a digest is a timing oracle when the attacker
/// controls the request rate, which for an API key they always do.
#[must_use]
pub fn digests_match(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// The `api_key` row.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ApiKeyRow {
    /// Primary key. Also the value encoded into the key text.
    pub id: ApiKeyId,
    /// Set for a workspace-bound key. Exactly one of this and
    /// `workspace_group_id` is non-null, enforced by a check constraint.
    pub workspace_id: Option<WorkspaceId>,
    /// Set for an agency, group-bound key.
    pub workspace_group_id: Option<WorkspaceGroupId>,
    /// Crockford base32 of `id`, the indexed lookup key.
    pub public_id: String,
    /// `live` or `test`.
    pub environment: String,
    /// The twelve characters the UI displays.
    pub secret_prefix: String,
    /// Operator-visible name, unique per workspace among live keys.
    pub name: String,
    /// What this key is for. Shown in the audit log.
    pub description: Option<String>,
    /// `sha256(full_key)`.
    pub secret_sha256: Vec<u8>,
    /// The previous secret, during a roll's grace window.
    pub previous_secret_sha256: Option<Vec<u8>>,
    /// When the grace window closes.
    pub previous_secret_expires_at: Option<DateTime<Utc>>,
    /// The granted scopes, validated against `api_scope` by a constraint
    /// trigger — an unknown scope is SQLSTATE 23514, not a silent no-op.
    pub scopes: Vec<String>,
    /// The creator's role at creation. The `∩` in `scopes ∩ role`.
    pub granted_role: Role,
    /// Set when a role change downgraded the effective scopes.
    pub scopes_downgraded_at: Option<DateTime<Utc>>,
    /// Up to 20 CIDRs. Empty means no restriction.
    pub ip_allowlist: Vec<IpNet>,
    /// Who minted it.
    pub created_by_user_id: Option<UserId>,
    /// Optional expiry.
    pub expires_at: Option<DateTime<Utc>>,
    /// Throttled to one write per minute per key.
    pub last_used_at: Option<DateTime<Utc>>,
    /// Revoked, and when.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Disabled rather than revoked — restorable, and visible in the audit log.
    /// Set when the member who created it is removed from the workspace.
    pub disabled_at: Option<DateTime<Utc>>,
    /// Created.
    pub created_at: DateTime<Utc>,
    /// Last modified.
    pub updated_at: DateTime<Utc>,
}

/// Which secret on the row a presented key matched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretMatch {
    /// The current secret.
    Current,
    /// The previous one, inside its grace window.
    Previous,
    /// Neither.
    None,
}

impl ApiKeyRow {
    /// Can this key authenticate at all, ignoring the secret?
    ///
    /// Revocation, disablement and expiry are all "no", and all render
    /// identically as `401 invalid_api_key`: telling a caller *why* their key
    /// is dead tells an attacker their guess named a real key.
    #[must_use]
    pub fn is_usable(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none()
            && self.disabled_at.is_none()
            && self.expires_at.is_none_or(|expiry| expiry > now)
    }

    /// Which of the row's secrets the presented key matches.
    ///
    /// Both are always compared, so the time taken does not reveal whether a
    /// roll is in progress.
    #[must_use]
    pub fn match_secret(&self, presented: &[u8], now: DateTime<Utc>) -> SecretMatch {
        let digest = secret_digest(presented);
        let current = digests_match(&self.secret_sha256, &digest);

        let previous_live = self
            .previous_secret_expires_at
            .is_some_and(|expiry| expiry > now);
        let previous = match &self.previous_secret_sha256 {
            Some(stored) => digests_match(stored, &digest) && previous_live,
            None => false,
        };

        if current {
            SecretMatch::Current
        } else if previous {
            SecretMatch::Previous
        } else {
            SecretMatch::None
        }
    }

    /// Is `address` inside this key's allowlist?
    ///
    /// An empty allowlist means "anywhere", which is the default. A key
    /// presented from outside its list is `401 ip_not_allowed`, never `403` —
    /// a `403` would confirm the key is real.
    #[must_use]
    pub fn ip_allowed(&self, address: Option<std::net::IpAddr>) -> bool {
        if self.ip_allowlist.is_empty() {
            return true;
        }
        // A key with an allowlist presented by a client whose address we could
        // not determine fails closed. The alternative is an allowlist that a
        // misconfigured proxy silently switches off.
        let Some(address) = address else {
            return false;
        };
        self.ip_allowlist.iter().any(|net| net.contains(&address))
    }
}

/// The columns every `api_key` read selects.
macro_rules! api_key_columns {
    () => {
        "id, workspace_id, workspace_group_id, public_id, environment, secret_prefix, name, \
         description, secret_sha256, previous_secret_sha256, previous_secret_expires_at, \
         scopes, granted_role, scopes_downgraded_at, ip_allowlist, created_by_user_id, \
         expires_at, last_used_at, revoked_at, disabled_at, created_at, updated_at"
    };
}

/// The authentication path: one indexed equality on `public_id`.
///
/// Returns the row whatever its state — revoked, disabled, expired — because
/// the caller has to do the constant-time secret comparison **before** it
/// branches on state, or the response time distinguishes "revoked key, right
/// secret" from "revoked key, wrong secret".
pub async fn find_by_public_id(
    conn: &mut PgConnection,
    public_id: &str,
) -> Result<Option<ApiKeyRow>, DbError> {
    sqlx::query_as::<_, ApiKeyRow>(concat!(
        "select ",
        api_key_columns!(),
        " from api_key where public_id = $1"
    ))
    .bind(public_id)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Read one key inside its workspace.
pub async fn find_in_workspace(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ApiKeyId,
) -> Result<Option<ApiKeyRow>, DbError> {
    sqlx::query_as::<_, ApiKeyRow>(concat!(
        "select ",
        api_key_columns!(),
        " from api_key where workspace_id = $1 and id = $2"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// List a workspace's keys, newest first.
pub async fn list_for_workspace(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    include_revoked: bool,
    limit: i64,
) -> Result<Vec<ApiKeyRow>, DbError> {
    sqlx::query_as::<_, ApiKeyRow>(concat!(
        "select ",
        api_key_columns!(),
        " from api_key \
          where workspace_id = $1 and ($2 or revoked_at is null) \
          order by created_at desc limit $3"
    ))
    .bind(workspace.as_uuid())
    .bind(include_revoked)
    .bind(limit)
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// What minting a key needs.
#[derive(Debug, Clone)]
pub struct NewApiKey {
    /// Minted first, because it is encoded into the key text.
    pub id: ApiKeyId,
    /// The workspace this key is bound to.
    pub workspace_id: WorkspaceId,
    /// Crockford base32 of `id`.
    pub public_id: String,
    /// `live` or `test`.
    pub environment: String,
    /// The twelve displayed characters.
    pub secret_prefix: String,
    /// Operator-visible name.
    pub name: String,
    /// What it is for.
    pub description: Option<String>,
    /// `sha256(full_key)`.
    pub secret_sha256: [u8; DIGEST_LEN],
    /// Already validated against the catalogue and against the creator's role.
    pub scopes: Vec<String>,
    /// The creator's role, snapshotted.
    pub granted_role: Role,
    /// Up to 20 CIDRs.
    pub ip_allowlist: Vec<IpNet>,
    /// Who minted it.
    pub created_by_user_id: UserId,
    /// Optional expiry.
    pub expires_at: Option<DateTime<Utc>>,
}

/// Insert a key.
///
/// A duplicate name surfaces as [`DbError::Conflict`] on
/// `api_key_name_per_workspace_key`; an unknown scope as [`DbError::Check`]
/// from the `api_key_scopes_known` constraint trigger.
pub async fn insert(conn: &mut PgConnection, key: &NewApiKey) -> Result<ApiKeyRow, DbError> {
    sqlx::query_as::<_, ApiKeyRow>(concat!(
        "insert into api_key \
           (id, workspace_id, public_id, environment, secret_prefix, name, description, \
            secret_sha256, scopes, granted_role, ip_allowlist, created_by_user_id, expires_at) \
         values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
         returning ",
        api_key_columns!()
    ))
    .bind(key.id.as_uuid())
    .bind(key.workspace_id.as_uuid())
    .bind(&key.public_id)
    .bind(&key.environment)
    .bind(&key.secret_prefix)
    .bind(&key.name)
    .bind(&key.description)
    .bind(key.secret_sha256.as_slice())
    .bind(&key.scopes)
    .bind(key.granted_role)
    .bind(&key.ip_allowlist)
    .bind(key.created_by_user_id.as_uuid())
    .bind(key.expires_at)
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// Mint a new secret on the same row, keeping the old one for `grace_seconds`.
///
/// Same row, so already-deployed credentials carrying this key id keep
/// resolving; a caller presenting the old secret is accepted until the grace
/// window closes.
pub async fn roll(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ApiKeyId,
    new_digest: &[u8; DIGEST_LEN],
    new_prefix: &str,
    grace_seconds: i64,
) -> Result<Option<ApiKeyRow>, DbError> {
    sqlx::query_as::<_, ApiKeyRow>(concat!(
        "update api_key set \
            previous_secret_sha256 = secret_sha256, \
            previous_secret_expires_at = now() + make_interval(secs => $4::double precision), \
            secret_sha256 = $3, \
            secret_prefix = $5, \
            rolled_at = now(), \
            roll_count = roll_count + 1 \
          where workspace_id = $1 and id = $2 and revoked_at is null \
         returning ",
        api_key_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(new_digest.as_slice())
    .bind(
        #[expect(
            clippy::cast_precision_loss,
            reason = "grace_seconds is bounded to 0..=604800 by the handler; \
                      f64 represents every integer in that range exactly"
        )]
        {
            grace_seconds as f64
        },
    )
    .bind(new_prefix)
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Update the mutable fields of a key.
///
/// `expires_at` is a `PATCH` tri-state: the outer `None` means "not in the
/// request", `Some(None)` means "clear it", `Some(Some(t))` means "set it".
/// That is three distinct requests and the type says so.
#[allow(
    clippy::option_option,
    reason = "PATCH tri-state: absent / explicit null / value"
)]
pub async fn update(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ApiKeyId,
    name: Option<&str>,
    scopes: Option<&[String]>,
    ip_allowlist: Option<&[IpNet]>,
    expires_at: Option<Option<DateTime<Utc>>>,
) -> Result<Option<ApiKeyRow>, DbError> {
    sqlx::query_as::<_, ApiKeyRow>(concat!(
        "update api_key set \
            name = coalesce($3, name), \
            scopes = coalesce($4, scopes), \
            ip_allowlist = coalesce($5, ip_allowlist), \
            expires_at = case when $6 then $7 else expires_at end \
          where workspace_id = $1 and id = $2 and revoked_at is null \
         returning ",
        api_key_columns!()
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(name)
    .bind(scopes)
    .bind(ip_allowlist)
    .bind(expires_at.is_some())
    .bind(expires_at.flatten())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Revoke a key. Immediate — the next request fails.
pub async fn revoke(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ApiKeyId,
    reason: &str,
    by: Option<UserId>,
) -> Result<bool, DbError> {
    let affected = sqlx::query(
        "update api_key \
            set revoked_at = now(), revocation_reason = $3, revoked_by_user_id = $4, \
                previous_secret_sha256 = null, previous_secret_expires_at = null \
          where workspace_id = $1 and id = $2 and revoked_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(reason)
    .bind(by.map(|id| id.as_uuid()))
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected == 1)
}

/// Disable every key a departing member created.
///
/// Disabled, not deleted: restorable if the removal was a mistake, and visible
/// in the audit log either way (design-api.md §4.4).
pub async fn disable_for_removed_member(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user_id: UserId,
) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update api_key \
            set disabled_at = now(), disabled_reason = 'creator removed from workspace' \
          where workspace_id = $1 and created_by_user_id = $2 \
            and revoked_at is null and disabled_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(user_id.as_uuid())
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected)
}

/// Re-snapshot `granted_role` after the creator's role changed.
///
/// design-api.md §2.4: "Demoting a user does **not** silently retain their
/// keys' power: a nightly job and every role-change transaction re-evaluate and
/// downgrade key scopes." The scopes stay on the row — they are what the owner
/// asked for — and the effective permission narrows because
/// `tp_domain::auth::scope::grants` intersects them with this column.
/// `scopes_downgraded_at` is stamped only when the role actually fell, so the
/// UI can say "this key does less than it used to, and here is when".
pub async fn resnapshot_granted_role(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    user_id: UserId,
    role: Role,
) -> Result<u64, DbError> {
    let affected = sqlx::query(
        "update api_key set \
            granted_role = $3, \
            scopes_downgraded_at = case when $3 < granted_role then now() \
                                        else scopes_downgraded_at end \
          where workspace_id = $1 and created_by_user_id = $2 \
            and revoked_at is null and granted_role is distinct from $3",
    )
    .bind(workspace.as_uuid())
    .bind(user_id.as_uuid())
    .bind(role)
    .execute(conn)
    .await?
    .rows_affected();
    Ok(affected)
}

/// Record use, at most once a minute per key.
///
/// The `last_used_at` guard is in the `where` clause rather than in the
/// caller: the throttle has to hold across every process, and a per-process
/// cache would let N replicas write N times a minute.
pub async fn record_use(
    conn: &mut PgConnection,
    id: ApiKeyId,
    ip: Option<IpNet>,
) -> Result<(), DbError> {
    sqlx::query(
        "update api_key \
            set last_used_at = now(), last_used_ip = $2, request_count = request_count + 1 \
          where id = $1 \
            and (last_used_at is null or last_used_at < now() - interval '60 seconds')",
    )
    .bind(id.as_uuid())
    .bind(ip)
    .execute(conn)
    .await?;
    Ok(())
}

/// One row of the seeded `api_scope` catalogue, for `GET /api_keys/scopes`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ScopeRow {
    /// `resource:action`.
    pub name: String,
    /// The resource half.
    pub resource: String,
    /// The action half.
    pub action: String,
    /// What holding it grants.
    pub description: String,
    /// What it implies.
    pub implies: Vec<String>,
    /// Worth a second look before granting.
    pub is_dangerous: bool,
}

/// Read the seeded catalogue.
///
/// The table is the authority the constraint trigger checks against, so this
/// returns what a key may actually be given — not what
/// `tp_domain::auth::scope::CATALOGUE` believes. A drift between the two is a
/// deployment bug worth being able to see.
pub async fn list_scopes(conn: &mut PgConnection) -> Result<Vec<ScopeRow>, DbError> {
    sqlx::query_as::<_, ScopeRow>(
        "select name, resource, action, description, implies, is_dangerous \
           from api_scope order by sort_order, name",
    )
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tp_domain::auth::token::{ApiKeyToken, KeyEnvironment};

    fn row(secret: &ApiKeyToken) -> ApiKeyRow {
        ApiKeyRow {
            id: secret.key_id(),
            workspace_id: Some(WorkspaceId::new()),
            workspace_group_id: None,
            public_id: secret.public_id().to_owned(),
            environment: secret.environment().as_str().to_owned(),
            secret_prefix: secret.display_prefix(),
            name: "deploy".to_owned(),
            description: None,
            secret_sha256: secret_digest(secret.as_bytes()).to_vec(),
            previous_secret_sha256: None,
            previous_secret_expires_at: None,
            scopes: vec!["campaigns:read".to_owned()],
            granted_role: Role::Admin,
            scopes_downgraded_at: None,
            ip_allowlist: Vec::new(),
            created_by_user_id: Some(UserId::new()),
            expires_at: None,
            last_used_at: None,
            revoked_at: None,
            disabled_at: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000, 0).expect("valid instant")
    }

    #[test]
    fn the_presented_key_names_its_own_row_so_the_lookup_is_one_index_probe() {
        let id = ApiKeyId::new();
        let key = ApiKeyToken::generate(id, KeyEnvironment::Live).expect("entropy");
        let stored = row(&key);

        // The `public_id` the caller presents is the one on the row: no scan,
        // no per-row hash.
        let parsed = ApiKeyToken::parse(key.expose()).expect("round trip");
        assert_eq!(parsed.public_id(), stored.public_id);
        assert_eq!(parsed.key_id(), stored.id);
    }

    #[test]
    fn the_right_secret_matches_and_a_wrong_one_does_not() {
        let key = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        let stored = row(&key);

        assert_eq!(
            stored.match_secret(key.as_bytes(), now()),
            SecretMatch::Current
        );

        let other = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        assert_eq!(
            stored.match_secret(other.as_bytes(), now()),
            SecretMatch::None
        );
    }

    #[test]
    fn a_secret_replayed_against_another_row_does_not_match() {
        // The digest covers the whole key text, key id included. Two rows that
        // somehow shared a secret segment still cannot authenticate as each
        // other.
        let a = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        let stored = row(&a);
        let forged = format!(
            "tp_live_{}_{}",
            tp_domain::auth::token::encode_crockford(ApiKeyId::new().as_uuid()),
            a.secret_segment()
        );
        assert_eq!(
            stored.match_secret(forged.as_bytes(), now()),
            SecretMatch::None
        );
    }

    #[test]
    fn a_test_key_does_not_authenticate_as_a_live_one() {
        // The environment is inside the digest input, so the same id and the
        // same secret in the other environment is a different key.
        let id = ApiKeyId::new();
        let live = ApiKeyToken::generate(id, KeyEnvironment::Live).expect("entropy");
        let stored = row(&live);
        let masqueraded = live.expose().replacen("tp_live_", "tp_test_", 1);
        assert_eq!(
            stored.match_secret(masqueraded.as_bytes(), now()),
            SecretMatch::None
        );
    }

    #[test]
    fn a_rolled_key_accepts_the_old_secret_until_the_grace_window_closes() {
        let old = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        let new = ApiKeyToken::generate(old.key_id(), KeyEnvironment::Live).expect("entropy");

        let mut stored = row(&old);
        stored.previous_secret_sha256 = Some(stored.secret_sha256.clone());
        stored.previous_secret_expires_at = Some(now() + chrono::Duration::hours(1));
        stored.secret_sha256 = secret_digest(new.as_bytes()).to_vec();

        assert_eq!(
            stored.match_secret(new.as_bytes(), now()),
            SecretMatch::Current
        );
        assert_eq!(
            stored.match_secret(old.as_bytes(), now()),
            SecretMatch::Previous,
            "a deploy mid-rollout must keep working"
        );
        // After the window, the old secret is simply wrong.
        let later = now() + chrono::Duration::hours(2);
        assert_eq!(
            stored.match_secret(old.as_bytes(), later),
            SecretMatch::None
        );
        assert_eq!(
            stored.match_secret(new.as_bytes(), later),
            SecretMatch::Current
        );
    }

    #[test]
    fn a_revoked_disabled_or_expired_key_is_unusable_and_all_three_look_alike() {
        let key = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");

        let mut revoked = row(&key);
        revoked.revoked_at = Some(now());
        let mut disabled = row(&key);
        disabled.disabled_at = Some(now());
        let mut expired = row(&key);
        expired.expires_at = Some(now() - chrono::Duration::seconds(1));

        for stored in [&revoked, &disabled, &expired] {
            assert!(!stored.is_usable(now()));
            // The secret still matches — the caller must compare first and
            // branch on state second, or the timing distinguishes the cases.
            assert_eq!(
                stored.match_secret(key.as_bytes(), now()),
                SecretMatch::Current
            );
        }
        assert!(row(&key).is_usable(now()));
        // An expiry in the future is fine.
        let mut later = row(&key);
        later.expires_at = Some(now() + chrono::Duration::days(1));
        assert!(later.is_usable(now()));
    }

    #[test]
    fn an_empty_allowlist_means_anywhere() {
        let key = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        let stored = row(&key);
        assert!(stored.ip_allowed(Some("203.0.113.9".parse().expect("valid"))));
        assert!(stored.ip_allowed(None));
    }

    #[test]
    fn an_allowlist_admits_only_what_it_lists_and_fails_closed_on_an_unknown_address() {
        let key = ApiKeyToken::generate(ApiKeyId::new(), KeyEnvironment::Live).expect("entropy");
        let mut stored = row(&key);
        stored.ip_allowlist = vec![
            "203.0.113.0/24".parse().expect("valid"),
            "2001:db8::/32".parse().expect("valid"),
        ];

        assert!(stored.ip_allowed(Some("203.0.113.9".parse().expect("valid"))));
        assert!(stored.ip_allowed(Some("2001:db8::1".parse().expect("valid"))));
        assert!(!stored.ip_allowed(Some("198.51.100.7".parse().expect("valid"))));
        assert!(
            !stored.ip_allowed(None),
            "a key with an allowlist must not be usable when the address is unknown — \
             otherwise a misconfigured proxy silently switches the allowlist off"
        );
    }

    #[test]
    fn digest_comparison_rejects_a_truncated_digest() {
        let full = secret_digest(b"anything");
        assert!(digests_match(&full, &full));
        assert!(!digests_match(&full[..16], &full));
        assert!(!digests_match(&[], &full));
    }

    #[test]
    fn the_digest_is_a_plain_sha256_of_the_whole_key() {
        // design-schema.md C-13: API keys deliberately do not use the session
        // pepper. This asserts the choice, so a well-meaning change to add one
        // fails a test that explains why.
        let expected: [u8; 32] = Sha256::digest(b"tp_live_x_y").into();
        assert_eq!(secret_digest(b"tp_live_x_y"), expected);
    }

    #[test]
    fn every_api_key_column_the_row_struct_declares_is_selected() {
        for column in [
            "id",
            "workspace_id",
            "workspace_group_id",
            "public_id",
            "environment",
            "secret_prefix",
            "name",
            "description",
            "secret_sha256",
            "previous_secret_sha256",
            "previous_secret_expires_at",
            "scopes",
            "granted_role",
            "scopes_downgraded_at",
            "ip_allowlist",
            "created_by_user_id",
            "expires_at",
            "last_used_at",
            "revoked_at",
            "disabled_at",
            "created_at",
            "updated_at",
        ] {
            assert!(
                api_key_columns!().contains(column),
                "{column} is missing from api_key_columns!()"
            );
        }
    }
}
