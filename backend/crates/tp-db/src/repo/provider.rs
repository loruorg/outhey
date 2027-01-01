//! Queries and row structs for the `provider_tenant` aggregate.
//!
//! A **provider tenant** is one Google Workspace or Microsoft 365 tenant, N per
//! workspace (design-ux-flows §2.4.1). It exists because the honest scope of
//! "bulk OAuth" is per tenant: a nine-domain cold estate is very often several
//! tenants bought in batches, and a product that models one tenant per
//! workspace makes the second batch unrepresentable.
//!
//! Covers `provider_tenant` and `provider_tenant_credential`.
//!
//! # The constraint worth naming
//!
//! `provider_tenant_privileged_needs_ack`: a tenant using domain-wide
//! delegation or application permissions **cannot reach `connected`** without
//! `blast_radius_ack_at`. Those credentials can read every mailbox in the
//! tenant, and "the operator was shown what this can do, and said yes" is a
//! column rather than a screen somebody may have skipped.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_domain::ids::{ProviderTenantId, UserId, WorkspaceId};

use crate::error::DbError;
use crate::repo::domain::SealedSecret;
use crate::sub_id;

sub_id!(
    /// One secret belonging to a provider tenant.
    ProviderTenantCredentialId
);

/// How this tenant's mailboxes are authorised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TenantMechanism {
    /// Every user consents individually. The only mechanism with no blast
    /// radius beyond the mailbox that consented.
    PerUserOauth,
    /// A service account impersonates any user in the tenant.
    DomainWideDelegation,
    /// An app registration holds tenant-wide application permissions.
    ApplicationPermissions,
}

impl TenantMechanism {
    /// The database spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PerUserOauth => "per_user_oauth",
            Self::DomainWideDelegation => "domain_wide_delegation",
            Self::ApplicationPermissions => "application_permissions",
        }
    }

    /// Parse the database spelling.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "per_user_oauth" => Some(Self::PerUserOauth),
            "domain_wide_delegation" => Some(Self::DomainWideDelegation),
            "application_permissions" => Some(Self::ApplicationPermissions),
            _ => None,
        }
    }

    /// Does connecting with this mechanism require an acknowledged blast radius?
    ///
    /// The database enforces it too. This is here so the API can refuse with a
    /// named code before the insert, rather than surfacing a check violation.
    #[must_use]
    pub const fn requires_blast_radius_ack(self) -> bool {
        !matches!(self, Self::PerUserOauth)
    }

    /// One sentence naming what the credential can reach. Rendered verbatim on
    /// the acknowledgement screen — a vague warning is not an acknowledgement.
    #[must_use]
    pub const fn blast_radius(self) -> &'static str {
        match self {
            Self::PerUserOauth => {
                "Each mailbox consents for itself. This grant reaches only the mailbox \
                 that authorised it."
            }
            Self::DomainWideDelegation => {
                "This service account can impersonate ANY user in the tenant, including \
                 users you never connect here, without their consent and without further \
                 prompting."
            }
            Self::ApplicationPermissions => {
                "This app registration can read and send mail for EVERY mailbox in the \
                 tenant unless you scope it with an application access policy."
            }
        }
    }
}

/// One row of `provider_tenant`.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProviderTenantRow {
    /// Primary key.
    pub id: ProviderTenantId,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// `google_workspace` | `microsoft_365`.
    pub kind: String,
    /// Operator-chosen name.
    pub display_name: String,
    /// The tenant's primary domain.
    pub primary_domain: Option<String>,
    /// Azure tenant GUID or Google customer id.
    pub external_tenant_id: Option<String>,
    /// How mailboxes are authorised.
    pub mechanism: String,
    /// `unconfigured` | `awaiting_admin` | `verifying` | `connected` | `error` | `revoked`.
    pub connect_state: String,
    /// Why it is in that state.
    pub connect_state_reason: Option<String>,
    /// What we asked for.
    pub requested_scopes: Vec<String>,
    /// What we actually got. The difference is the whole diagnostic.
    pub granted_scopes: Vec<String>,
    /// How many users the directory reports.
    pub user_count: Option<i32>,
    /// When the directory was last enumerated.
    pub last_directory_sync_at: Option<DateTime<Utc>>,
    /// Which mechanism this tenant actually uses to scope app permissions.
    /// **Detected, never assumed** — pinning the generated one-liner to a
    /// deprecating cmdlet fails silently on new tenants.
    pub access_policy_mechanism: Option<String>,
    /// The group the access policy is scoped to.
    pub access_policy_group: Option<String>,
    /// Named tenant traps, recorded rather than collapsed into "auth failed".
    pub detected_traps: Vec<String>,
    /// Whether SMTP client submission is on, off org-wide, or off per mailbox.
    pub smtp_client_auth_state: Option<String>,
    /// When a human acknowledged what the credential can reach.
    pub blast_radius_ack_at: Option<DateTime<Utc>>,
    /// The last failure, structured.
    pub last_error: Option<serde_json::Value>,
    /// When it last verified.
    pub last_verified_at: Option<DateTime<Utc>>,
    /// Row creation.
    pub created_at: DateTime<Utc>,
    /// Last mutation.
    pub updated_at: DateTime<Utc>,
}

/// The columns a tenant read selects.
macro_rules! tenant_columns {
    () => {
        "id, workspace_id, kind, display_name, primary_domain, external_tenant_id, \
         mechanism, connect_state, connect_state_reason, requested_scopes, granted_scopes, \
         user_count, last_directory_sync_at, access_policy_mechanism, access_policy_group, \
         detected_traps, smtp_client_auth_state, blast_radius_ack_at, last_error, \
         last_verified_at, created_at, updated_at"
    };
}

/// What [`insert`] writes.
#[derive(Debug, Clone)]
pub struct NewProviderTenant {
    /// The id.
    pub id: ProviderTenantId,
    /// The workspace.
    pub workspace_id: WorkspaceId,
    /// `google_workspace` | `microsoft_365`.
    pub kind: String,
    /// Operator-chosen name.
    pub display_name: String,
    /// The tenant's primary domain.
    pub primary_domain: Option<String>,
    /// How mailboxes will be authorised.
    pub mechanism: TenantMechanism,
    /// What we intend to ask for.
    pub requested_scopes: Vec<String>,
    /// Who added it.
    pub created_by: Option<UserId>,
}

/// Register a provider tenant.
pub async fn insert(
    conn: &mut PgConnection,
    new: &NewProviderTenant,
) -> Result<ProviderTenantRow, DbError> {
    sqlx::query_as::<_, ProviderTenantRow>(concat!(
        "insert into provider_tenant \
           (id, workspace_id, kind, display_name, primary_domain, mechanism, \
            requested_scopes, created_by) \
         values ($1,$2,$3,$4,$5,$6,$7,$8) returning ",
        tenant_columns!()
    ))
    .bind(new.id.as_uuid())
    .bind(new.workspace_id.as_uuid())
    .bind(&new.kind)
    .bind(&new.display_name)
    .bind(new.primary_domain.as_deref())
    .bind(new.mechanism.as_str())
    .bind(&new.requested_scopes)
    .bind(new.created_by.map(|id| id.as_uuid()))
    .fetch_one(conn)
    .await
    .map_err(DbError::from)
}

/// One tenant by id.
pub async fn find(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderTenantId,
) -> Result<Option<ProviderTenantRow>, DbError> {
    sqlx::query_as::<_, ProviderTenantRow>(concat!(
        "select ",
        tenant_columns!(),
        " from provider_tenant where workspace_id = $1 and id = $2 and deleted_at is null"
    ))
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .fetch_optional(conn)
    .await
    .map_err(DbError::from)
}

/// Every tenant in a workspace.
pub async fn list(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
) -> Result<Vec<ProviderTenantRow>, DbError> {
    sqlx::query_as::<_, ProviderTenantRow>(concat!(
        "select ",
        tenant_columns!(),
        " from provider_tenant where workspace_id = $1 and deleted_at is null \
          order by lower(display_name)"
    ))
    .bind(workspace.as_uuid())
    .fetch_all(conn)
    .await
    .map_err(DbError::from)
}

/// Record what the tenant actually granted, and what we detected about it.
///
/// `granted_scopes` is stored separately from `requested_scopes` because the
/// difference between them is the diagnostic: a consent screen that silently
/// dropped `offline_access` produces a mailbox that authenticates today and
/// dies in an hour with no refresh token.
#[allow(
    clippy::too_many_arguments,
    reason = "the connect result's own columns, written once at the end of a consent flow"
)]
pub async fn record_connect_result(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderTenantId,
    connect_state: &str,
    reason: Option<&str>,
    granted_scopes: &[String],
    external_tenant_id: Option<&str>,
    detected_traps: &[String],
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update provider_tenant \
            set connect_state = $3, connect_state_reason = $4, granted_scopes = $5, \
                external_tenant_id = coalesce($6, external_tenant_id), \
                detected_traps = $7, \
                last_verified_at = case when $3 = 'connected' then $8 else last_verified_at end, \
                updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(connect_state)
    .bind(reason)
    .bind(granted_scopes)
    .bind(external_tenant_id)
    .bind(detected_traps)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record that a human acknowledged the credential's blast radius.
///
/// Without this the database refuses to let a privileged mechanism reach
/// `connected`, so this is not a formality that a later refactor can drop.
pub async fn acknowledge_blast_radius(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderTenantId,
    by: UserId,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update provider_tenant set blast_radius_ack_at = $4, blast_radius_ack_by = $3, \
                updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(by.as_uuid())
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record which access-policy mechanism this tenant actually supports.
///
/// `New-ApplicationAccessPolicy` is being superseded by Exchange Online RBAC
/// for Applications. Generating a one-liner against the deprecating cmdlet
/// fails silently on a new tenant, so the mechanism is detected and stored
/// rather than assumed at render time.
pub async fn record_access_policy_mechanism(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderTenantId,
    mechanism: &str,
    group: Option<&str>,
) -> Result<(), DbError> {
    sqlx::query(
        "update provider_tenant set access_policy_mechanism = $3, \
                access_policy_group = coalesce($4, access_policy_group), updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(mechanism)
    .bind(group)
    .execute(conn)
    .await?;
    Ok(())
}

/// Record a directory enumeration.
pub async fn record_directory_sync(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    id: ProviderTenantId,
    user_count: i32,
    cursor: Option<&str>,
    at: DateTime<Utc>,
) -> Result<(), DbError> {
    sqlx::query(
        "update provider_tenant set user_count = $3, directory_sync_cursor = $4, \
                last_directory_sync_at = $5, updated_at = now() \
          where workspace_id = $1 and id = $2 and deleted_at is null",
    )
    .bind(workspace.as_uuid())
    .bind(id.as_uuid())
    .bind(user_count)
    .bind(cursor)
    .bind(at)
    .execute(conn)
    .await?;
    Ok(())
}

/// Store a tenant-level secret, superseding the live one for that purpose.
pub async fn store_credential(
    conn: &mut PgConnection,
    id: ProviderTenantCredentialId,
    workspace: WorkspaceId,
    tenant: ProviderTenantId,
    purpose: &str,
    secret: &SealedSecret,
    fingerprint_sha256: Option<&str>,
    expires_at: Option<DateTime<Utc>>,
) -> Result<(), DbError> {
    sqlx::query(
        "update provider_tenant_credential set status = 'superseded' \
          where workspace_id = $1 and provider_tenant_id = $2 and purpose = $3 \
            and status = 'active'",
    )
    .bind(workspace.as_uuid())
    .bind(tenant.as_uuid())
    .bind(purpose)
    .execute(&mut *conn)
    .await?;

    sqlx::query(
        "insert into provider_tenant_credential \
           (id, workspace_id, provider_tenant_id, purpose, secret_ciphertext, secret_nonce, \
            secret_key_id, secret_alg, fingerprint_sha256, expires_at) \
         values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)",
    )
    .bind(id.as_uuid())
    .bind(workspace.as_uuid())
    .bind(tenant.as_uuid())
    .bind(purpose)
    .bind(&secret.ciphertext)
    .bind(&secret.nonce)
    .bind(&secret.key_id)
    .bind(&secret.alg)
    .bind(fingerprint_sha256)
    .bind(expires_at)
    .execute(conn)
    .await?;
    Ok(())
}

/// The live secret for one tenant purpose.
///
/// **The only reader of `provider_tenant_credential.secret_ciphertext`.**
pub async fn active_credential(
    conn: &mut PgConnection,
    workspace: WorkspaceId,
    tenant: ProviderTenantId,
    purpose: &str,
) -> Result<Option<SealedSecret>, DbError> {
    let row: Option<(Vec<u8>, Vec<u8>, String, String)> = sqlx::query_as(
        "select secret_ciphertext, secret_nonce, secret_key_id, secret_alg \
           from provider_tenant_credential \
          where workspace_id = $1 and provider_tenant_id = $2 and purpose = $3 \
            and status = 'active'",
    )
    .bind(workspace.as_uuid())
    .bind(tenant.as_uuid())
    .bind(purpose)
    .fetch_optional(conn)
    .await?;
    Ok(row.map(|(ciphertext, nonce, key_id, alg)| SealedSecret {
        ciphertext,
        nonce,
        key_id,
        alg,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_per_user_consent_avoids_the_acknowledgement() {
        assert!(!TenantMechanism::PerUserOauth.requires_blast_radius_ack());
        assert!(TenantMechanism::DomainWideDelegation.requires_blast_radius_ack());
        assert!(TenantMechanism::ApplicationPermissions.requires_blast_radius_ack());
    }

    #[test]
    fn every_mechanism_round_trips_through_its_database_spelling() {
        for mechanism in [
            TenantMechanism::PerUserOauth,
            TenantMechanism::DomainWideDelegation,
            TenantMechanism::ApplicationPermissions,
        ] {
            assert_eq!(TenantMechanism::parse(mechanism.as_str()), Some(mechanism));
        }
        assert_eq!(TenantMechanism::parse("service_account"), None);
    }

    #[test]
    fn the_privileged_blast_radius_names_what_the_credential_reaches() {
        // A vague warning is not an acknowledgement. Both privileged strings
        // must say that the reach is the whole tenant, in words.
        let dwd = TenantMechanism::DomainWideDelegation.blast_radius();
        assert!(dwd.contains("ANY user"));
        let app = TenantMechanism::ApplicationPermissions.blast_radius();
        assert!(app.contains("EVERY mailbox"));
        assert!(
            TenantMechanism::PerUserOauth
                .blast_radius()
                .contains("only the mailbox")
        );
    }
}
