//! Workspace and member lifecycle, roles, invitations — and the resolution
//! that turns an authenticated caller plus a requested workspace into a
//! [`tp_db::WorkspaceScope`].
//!
//! # [`WorkspaceService::resolve`] is the boundary
//!
//! Everything else in this file is ordinary CRUD. `resolve` is not: it is the
//! request-level half of tenant isolation, and the only place in the product
//! where a client-supplied workspace uuid is allowed to become a scope. The
//! type-level and query-level halves already exist — `WorkspaceScope` applies
//! the `app.workspace_id` setting every RLS policy reads, and `tp_db::pool`
//! clears it on connect and on release — but neither of them can know whether
//! *this caller* may act for *this workspace*.
//!
//! Its contract, from design-backend.md §6.5 and design-api.md §2.5:
//!
//! 1. Resolve the workspace: the explicit one, else a workspace-bound key's own,
//!    else the session's `active_workspace_id`, else the user's
//!    `last_active_workspace_id`.
//! 2. Verify membership, and take the **greater** of the direct and group roles.
//! 3. Only then construct `WorkspaceScope::authorized`.
//!
//! A workspace the caller cannot see is `404`, never `403` — a `403` confirms
//! it exists. A group-scoped key with no `X-Workspace-Id` is
//! `400 workspace_required`; an `X-Workspace-Id` that disagrees with a
//! workspace-bound key is `403 workspace_mismatch`.
//!
//! # The check runs on a scope of its own
//!
//! `member_tenant_or_self` admits `user_id = tp_current_user()`, and
//! `workspace_member_visible` admits a workspace the caller is a live member of.
//! So the resolution itself runs on [`tp_db::WorkspaceScope::user`] — a scope
//! with a user and no workspace, which can see the caller's own memberships and
//! nothing else. That is how the bootstrapping problem is closed without a
//! privileged read.

use chrono::{DateTime, Utc};
use sqlx::PgConnection;
use tp_db::repo::workspace::invite::{InviteFilter, InviteRefusal, InviteRow};
use tp_db::repo::workspace::member::MemberRow;
use tp_db::repo::workspace::{SecurityPreferences, WorkspaceRow};
use tp_db::repo::{
    api_key, billing as billing_repo, session as session_repo, user as user_repo,
    workspace as workspace_repo,
};
use tp_db::{Actor, DbError, WorkspaceScope};
use tp_domain::auth::session::RevocationReason;
use tp_domain::auth::token::{ApiKeyToken, KeyEnvironment, LinkToken};
use tp_domain::auth::{Permission, Role, allows, scope as scope_rules};
use tp_domain::ids::{ApiKeyId, InviteId, MemberId, UserId, WorkspaceId};

use crate::AppCtx;
use crate::entitlement::enforce;
use crate::services::audit::{self, RequestMeta};
use crate::services::billing::{BillingError, BillingService};
use crate::services::identity::{AuthError, ClientInfo, Principal, SessionPrincipal};
use crate::services::webhook::{Emission, emit};

/// Default invitation lifetime, in days (design-api.md §4.4.2).
pub const DEFAULT_INVITE_DAYS: i64 = 7;
/// The bounds `expires_in_days` accepts.
pub const INVITE_DAYS_RANGE: std::ops::RangeInclusive<i64> = 1..=30;
/// Default grace before a scheduled workspace deletion runs.
pub const DEFAULT_DELETE_AFTER_DAYS: i32 = 7;

/// The most outstanding invitations the seat guard will count.
///
/// A workspace with more open invitations than this is already far past every
/// seat ceiling in the catalogue, so stopping the count here changes no
/// decision and bounds the read.
const MAX_COUNTED_INVITES: i64 = 1_000;

/// Turn an entitlement refusal into the `402`-shaped domain error the edge
/// renders.
///
/// [`AuthError`] has no quota variant and lives in a module this one does not
/// own; `whole_request` with a stable code is the honest mapping, and the
/// refusal's own `Display` already names the metric, the ceiling and what is in
/// use.
fn quota_refusal(error: BillingError) -> AuthError {
    match error {
        BillingError::Db(error) => AuthError::Db(error),
        other => AuthError::Domain(tp_domain::error::DomainError::whole_request(
            "quota_exceeded",
            other.to_string(),
        )),
    }
}

/// An authorised request, scoped to one workspace.
///
/// Holding one of these is proof that the check happened: the only constructor
/// is [`WorkspaceService::resolve`], and `scope` is the value every repository
/// call in the request must run under.
#[derive(Debug, Clone)]
pub struct Tenant {
    /// The workspace this request acts for.
    pub workspace_id: WorkspaceId,
    /// The caller's effective role: `max(direct, group)`.
    pub role: Role,
    /// The scope to open transactions with.
    pub scope: WorkspaceScope,
    /// The workspace's security preferences, already read — the MFA gate needs
    /// `require_mfa` and the invite path needs `admins_can_invite_admins`.
    pub preferences: SecurityPreferences,
}

impl Tenant {
    /// Refuse unless the caller's role holds `permission`.
    ///
    /// For a key, **both** halves must pass: the key must carry a scope for the
    /// permission, and the role snapshotted into `api_key.granted_role` must
    /// hold it too — so demoting the creator cannot leave a key stronger than
    /// the person who minted it (design-api.md §2.4).
    pub fn require(&self, principal: &Principal, permission: Permission) -> Result<(), AuthError> {
        if !allows(self.role, permission) {
            return Err(AuthError::InsufficientRole {
                required: permission.minimum_role().unwrap_or(Role::Owner),
            });
        }
        let Principal::ApiKey(key) = principal else {
            return Ok(());
        };
        match key_access(permission) {
            // design-api.md §2.6: the credential-minting surface is session
            // only, so an API key can never escalate into a login or delete the
            // workspace it lives in. `401`, not `403`: the honest statement is
            // "this credential cannot be used here", not "you lack a scope".
            KeyAccess::SessionOnly => Err(AuthError::Unauthenticated),
            KeyAccess::Scope(required) => {
                if allows(key.granted_role, permission) && scope_rules::holds(&key.scopes, required)
                {
                    Ok(())
                } else {
                    Err(AuthError::InsufficientScope { required })
                }
            }
        }
    }

    /// Refuse unless the second factor is fresh, when this workspace enforces
    /// one.
    ///
    /// design-api.md §2.6: `members:write`, `api_keys:write`,
    /// `mailboxes:connect`, `billing:write` and workspace deletion all require
    /// `mfa_satisfied_at` within fifteen minutes. A key-authenticated request is
    /// exempt — a key is not a person and cannot present a second factor.
    pub fn require_fresh_mfa(
        &self,
        principal: &Principal,
        now: DateTime<Utc>,
    ) -> Result<(), AuthError> {
        if !self.preferences.require_mfa {
            return Ok(());
        }
        match principal {
            Principal::ApiKey(_) => Ok(()),
            Principal::Session(session) if session.mfa_is_fresh(now) => Ok(()),
            Principal::Session(_) => Err(AuthError::ReauthRequired),
        }
    }
}

/// Whether an API key can reach a permission at all, and under which scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAccess {
    /// The scope a key must hold.
    Scope(&'static str),
    /// No key may do this, whatever scopes it carries.
    SessionOnly,
}

/// The scope a key needs for `permission`.
///
/// The catalogue in `tp_domain::auth::scope` is the authority and is consulted
/// first. Two groups of permissions are not in it, for two different reasons,
/// and both are spelled out here rather than left to a `None` that reads as an
/// oversight:
///
/// - **Session-only** (design-api.md §2.6). Deleting a workspace and moving
///   ownership are the two actions an API key must never be able to take: a key
///   is a credential the workspace's own admin minted, and letting one delete
///   the workspace makes key theft terminal.
/// - **Covered by a broader scope.** design-api.md §2.3 puts invitations under
///   `members:read`/`members:write` and resource transfer under
///   `workspaces:write`, but the catalogue's entries name only the member and
///   workspace permissions. Mapping them here keeps the two documents in
///   agreement without a second source of truth for what a scope grants.
#[must_use]
pub fn key_access(permission: Permission) -> KeyAccess {
    if let Some(scope) = scope_rules::CATALOGUE
        .iter()
        .find(|scope| scope.permission == permission)
    {
        return KeyAccess::Scope(scope.name);
    }
    match permission {
        Permission::InviteRead => KeyAccess::Scope("members:read"),
        Permission::InviteWrite => KeyAccess::Scope("members:write"),
        Permission::ResourceTransfer => KeyAccess::Scope("workspaces:write"),
        // `WorkspaceDelete` and `OwnershipTransfer` land here too. design-api.md
        // §2.6 closes them to every key by policy rather than by omission, and
        // `deleting_a_workspace_and_moving_ownership_are_closed_to_every_key`
        // fails the moment that stops being true — which is a stronger guarantee
        // than naming them in an arm the compiler already knows is unreachable.
        _ => KeyAccess::SessionOnly,
    }
}

/// Refuse a scope set the caller does not itself hold.
///
/// design-api.md §2.3: "a key can never be given a scope you do not hold",
/// which is why minting is `403 scope_escalation` rather than a silent
/// narrowing. For a **session** the role is the whole answer, and
/// [`scope_rules::escalations`] is it.
///
/// For an **API key** the role is not the whole answer, and this is the half
/// that used to be missing. `Tenant::role` for a key principal is
/// `api_key.granted_role` — the *creating user's* role, snapshotted — and it
/// says nothing about the narrow scope set the key was actually issued with.
/// Checking it alone let a key carrying only `api_keys:write` mint, or PATCH
/// itself into, one carrying `leads:export`: the deliberate narrowing an
/// operator applied when they issued the key would last exactly one request.
/// So a key's grant is bounded twice — by its creator's role *and* by its own
/// scopes — which is what makes `api_keys:write` a key-management scope rather
/// than a wildcard.
fn refuse_escalation(
    principal: &Principal,
    role: Role,
    requested: &[String],
) -> Result<(), AuthError> {
    let mut escalations = scope_rules::escalations(requested, role);
    if let Some(key) = principal.as_api_key() {
        for name in requested {
            if !scope_rules::holds(&key.scopes, name) && !escalations.contains(name) {
                escalations.push(name.clone());
            }
        }
    }
    if escalations.is_empty() {
        Ok(())
    } else {
        Err(AuthError::ScopeEscalation {
            scopes: escalations,
        })
    }
}

/// Workspace, member and invitation use cases.
#[derive(Debug, Clone)]
pub struct WorkspaceService {
    ctx: AppCtx,
}

impl WorkspaceService {
    /// Build one.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    fn now(&self) -> DateTime<Utc> {
        self.ctx.now()
    }

    // ── The tenancy boundary ────────────────────────────────────────────────

    /// Turn a principal plus a requested workspace into a [`Tenant`].
    ///
    /// **A request must never reach a repository without one of these.**
    pub async fn resolve(
        &self,
        principal: &Principal,
        requested: Option<WorkspaceId>,
    ) -> Result<Tenant, AuthError> {
        match principal {
            Principal::Session(session) => {
                let workspace = requested
                    .or(session.active_workspace_id)
                    .ok_or(AuthError::WorkspaceRequired)?;
                let mut tenant = self
                    .resolve_for_user(session.user_id, workspace, principal.actor())
                    .await?;
                if self.oidc_admin(session).await? {
                    tenant.role = Role::max_of(tenant.role, Role::Admin);
                }
                Ok(tenant)
            }
            Principal::ApiKey(key) => match (key.workspace_id, key.workspace_group_id) {
                (Some(bound), _) => {
                    // A mismatched header is `403`, not `404`: the caller
                    // already proved they hold a key for *some* workspace, so
                    // there is nothing left to conceal.
                    if requested.is_some_and(|asked| asked != bound) {
                        return Err(AuthError::WorkspaceMismatch);
                    }
                    self.tenant_for_key(bound, key.granted_role, principal.actor())
                        .await
                }
                (None, Some(group)) => {
                    // A group key must name its workspace on every request; the
                    // alternative is an agency key that silently acts on
                    // whichever client it saw last.
                    let workspace = requested.ok_or(AuthError::WorkspaceRequired)?;
                    let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
                    let row = workspace_repo::find(&mut conn, workspace)
                        .await?
                        .ok_or(AuthError::NotFound)?;
                    if row.group_id != Some(group) {
                        return Err(AuthError::NotFound);
                    }
                    drop(conn);
                    let mut tenant = self
                        .tenant_for_key(workspace, key.granted_role, principal.actor())
                        .await?;
                    tenant.scope = tenant.scope.with_group(group);
                    Ok(tenant)
                }
                (None, None) => Err(AuthError::InvalidApiKey),
            },
        }
    }

    /// The session path: membership is read, and it is read **per request**.
    ///
    /// design-ops-security.md §10.3.3 is explicit that entitlements are never
    /// cached in the session. A role cached at login is a demotion that does not
    /// take effect until the user next logs out.
    async fn resolve_for_user(
        &self,
        user_id: UserId,
        workspace: WorkspaceId,
        actor: Actor,
    ) -> Result<Tenant, AuthError> {
        let mut conn = WorkspaceScope::user(user_id)
            .acquire(self.ctx.pool())
            .await?;
        let found = workspace_repo::member::role_of(&mut conn, workspace, user_id).await?;
        drop(conn);

        // Not a member, suspended member, or no such workspace: one answer.
        let role = found.ok_or(AuthError::NotFound)?;

        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let preferences = workspace_repo::security_preferences(&mut conn, workspace).await?;
        workspace_repo::member::touch_activity(&mut conn, workspace, user_id).await?;
        drop(conn);

        Ok(Tenant {
            workspace_id: workspace,
            role,
            scope,
            preferences,
        })
    }

    /// The key path: the key's binding *is* the membership check, and its
    /// snapshotted role is the role.
    async fn tenant_for_key(
        &self,
        workspace: WorkspaceId,
        role: Role,
        actor: Actor,
    ) -> Result<Tenant, AuthError> {
        let scope = WorkspaceScope::authorized(workspace, actor);
        let mut conn = scope.acquire(self.ctx.pool()).await?;
        let target = workspace_repo::find(&mut conn, workspace).await?;
        if target.is_none_or(|row| row.suspended_at.is_some()) {
            return Err(AuthError::NotFound);
        }
        let preferences = workspace_repo::security_preferences(&mut conn, workspace).await?;
        drop(conn);
        Ok(Tenant {
            workspace_id: workspace,
            role,
            scope,
            preferences,
        })
    }

    // ── Workspaces ──────────────────────────────────────────────────────────

    async fn oidc_admin(&self, session: &SessionPrincipal) -> Result<bool, AuthError> {
        let Some(settings) = self
            .ctx
            .config()
            .security
            .oidc
            .as_ref()
            .filter(|settings| !settings.admin_groups.is_empty())
        else {
            return Ok(false);
        };
        let mut conn = WorkspaceScope::user(session.user_id)
            .acquire(self.ctx.pool())
            .await?;
        Ok(tp_db::repo::oidc::grants_admin(
            &mut conn,
            session.session_id,
            session.user_id,
            &settings.issuer_url,
            &settings.admin_groups,
        )
        .await?)
    }

    /// Use the same effective role for workspace controls and authorization.
    pub async fn list_for_session(
        &self,
        session: &SessionPrincipal,
        limit: i64,
    ) -> Result<Vec<(WorkspaceRow, Role, Option<DateTime<Utc>>)>, AuthError> {
        let mut rows = self.list_for_user(session.user_id, limit).await?;
        if self.oidc_admin(session).await? {
            for (_, role, _) in &mut rows {
                *role = Role::max_of(*role, Role::Admin);
            }
        }
        Ok(rows)
    }

    /// Every workspace a user belongs to, for the switcher.
    ///
    /// Runs before a workspace is selected, which is why it needs
    /// [`WorkspaceScope::user`] rather than an authorized scope.
    pub async fn list_for_user(
        &self,
        user_id: UserId,
        limit: i64,
    ) -> Result<Vec<(WorkspaceRow, Role, Option<DateTime<Utc>>)>, AuthError> {
        let mut conn = WorkspaceScope::user(user_id)
            .acquire(self.ctx.pool())
            .await?;
        let rows = workspace_repo::list_for_user(&mut conn, user_id, limit).await?;
        Ok(rows
            .into_iter()
            .map(|row| (row.workspace, row.role, row.last_active_at))
            .collect())
    }

    /// Read the active workspace.
    pub async fn get(&self, tenant: &Tenant) -> Result<WorkspaceRow, AuthError> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        workspace_repo::find(&mut conn, tenant.workspace_id)
            .await?
            .ok_or(AuthError::NotFound)
    }

    /// How many live members the workspace has.
    pub async fn member_count(&self, tenant: &Tenant) -> Result<i64, AuthError> {
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(workspace_repo::member::count(&mut conn, tenant.workspace_id).await?)
    }

    /// The workspace whose plan covers a new one, or a refusal when no plan has room for it.
    ///
    /// Only a workspace that the user owns can pay, and the one they used last comes first. Returns
    /// `None` with billing off, and for a first workspace, which gets a plan of its own.
    async fn payer_for_new_workspace(
        &self,
        user_id: UserId,
    ) -> Result<Option<WorkspaceId>, AuthError> {
        if !BillingService::new(self.ctx.clone()).enabled() {
            return Ok(None);
        }
        let now = self.now();
        let mut conn = WorkspaceScope::user(user_id)
            .acquire(self.ctx.pool())
            .await?;
        let mut owned: Vec<_> = workspace_repo::member::workspaces_of(&mut conn, user_id)
            .await?
            .into_iter()
            .filter(|(_, role, _)| *role == Role::Owner)
            .collect();
        drop(conn);
        owned.sort_by_key(|(_, _, last_active)| std::cmp::Reverse(*last_active));

        let mut refusal = None;
        for (workspace, _, _) in &owned {
            let mut conn = WorkspaceScope::system_for(*workspace)
                .acquire(self.ctx.pool())
                .await?;
            let payer = billing_repo::plan_workspace(&mut conn, *workspace).await?;
            // The owner of a client workspace cannot spend the plan of the agency that made it.
            if payer != *workspace {
                continue;
            }
            WorkspaceScope::system().apply(&mut conn, false).await?;
            let covered = billing_repo::covered_workspaces(&mut conn, payer).await?;
            WorkspaceScope::system_for(payer)
                .apply(&mut conn, false)
                .await?;
            let covered = u64::try_from(covered).unwrap_or(u64::MAX);
            match enforce::workspaces(&mut conn, true, payer, now, covered, 1).await {
                Ok(_) => return Ok(Some(payer)),
                Err(BillingError::Db(error)) => return Err(AuthError::Db(error)),
                // A plan that is full says more than a workspace without one.
                Err(error) => {
                    if refusal.is_none() || matches!(error, BillingError::QuotaExceeded { .. }) {
                        refusal = Some(error);
                    }
                }
            }
        }
        refusal.map_or(Ok(None), |error| Err(quota_refusal(error)))
    }

    /// Create a workspace, with the caller as its owner.
    ///
    /// The plan of another workspace of the same owner covers it when that plan has room. Two
    /// workspaces that are made in the same instant can land one above the limit.
    pub async fn create(
        &self,
        user_id: UserId,
        actor_label: &str,
        name: &str,
        timezone: Option<&str>,
        meta: &RequestMeta,
    ) -> Result<WorkspaceRow, AuthError> {
        let name = name.trim();
        if name.is_empty() {
            return Err(AuthError::Domain(tp_domain::error::DomainError::field(
                "/name",
                "required",
                "a workspace needs a name",
            )));
        }
        let payer = self.payer_for_new_workspace(user_id).await?;
        let workspace_id = WorkspaceId::new();
        let zone = timezone
            .unwrap_or(&self.ctx.config().features.default_timezone)
            .to_owned();

        let scope = WorkspaceScope::authorized(workspace_id, Actor::User(user_id));
        let mut tx = scope.begin(self.ctx.pool()).await?;
        require_known_zone(&mut tx, &zone).await?;
        let slug = free_slug(&mut tx, name).await?;
        let row =
            workspace_repo::insert(&mut tx, workspace_id, name, &slug, &zone, user_id).await?;
        workspace_repo::member::insert(
            &mut tx,
            MemberId::new(),
            workspace_id,
            user_id,
            Role::Owner,
            None,
            None,
        )
        .await?;
        workspace_repo::ensure_preferences(&mut tx, workspace_id).await?;
        if let Some(payer) = payer {
            billing_repo::cover_workspace(&mut tx, workspace_id, payer).await?;
        }
        audit::append(
            &mut tx,
            &audit::user_action(
                workspace_id,
                user_id,
                actor_label,
                "workspace.created",
                meta,
            )
            .target("workspace", workspace_id.as_uuid(), Some(name.to_owned())),
        )
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Update the mutable workspace fields.
    pub async fn update(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        change: WorkspaceChange,
        meta: &RequestMeta,
    ) -> Result<WorkspaceRow, AuthError> {
        tenant.require(principal, Permission::WorkspaceWrite)?;
        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let before = workspace_repo::find(&mut tx, tenant.workspace_id)
            .await?
            .ok_or(AuthError::NotFound)?;
        if let Some(zone) = change.timezone.as_deref() {
            require_known_zone(&mut tx, zone).await?;
        }
        let after = workspace_repo::update(
            &mut tx,
            tenant.workspace_id,
            change.name.as_deref(),
            change.timezone.as_deref(),
            change.language.as_deref(),
            change.default_opportunity_value_amount,
            change.default_opportunity_currency.as_deref(),
        )
        .await?
        .ok_or(AuthError::NotFound)?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "workspace.updated",
            meta,
            (
                "workspace",
                tenant.workspace_id.as_uuid(),
                Some(after.name.clone()),
            ),
            Some(serde_json::json!({ "name": before.name, "timezone": before.timezone })),
            Some(serde_json::json!({ "name": after.name, "timezone": after.timezone })),
        )
        .await?;
        tx.commit().await?;
        Ok(after)
    }

    /// Schedule the workspace for deletion. Owner only, session only.
    pub async fn schedule_deletion(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        confirm_name: &str,
        delete_after_days: Option<i32>,
        meta: &RequestMeta,
    ) -> Result<DateTime<Utc>, AuthError> {
        tenant.require(principal, Permission::WorkspaceDelete)?;
        tenant.require_fresh_mfa(principal, self.now())?;

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let row = workspace_repo::find(&mut tx, tenant.workspace_id)
            .await?
            .ok_or(AuthError::NotFound)?;
        if row.name != confirm_name {
            tx.rollback().await.ok();
            return Err(AuthError::Domain(tp_domain::error::DomainError::field(
                "/confirm_name",
                "mismatch",
                "the confirmation must match the workspace name exactly",
            )));
        }
        // Deleting the workspace would leave a subscription that charges a card for nothing.
        if billing_repo::get_subscription(&mut tx, tenant.workspace_id)
            .await?
            .is_some_and(|plan| {
                plan.provider == "stripe" && plan.status != "canceled" && !plan.cancel_at_period_end
            })
        {
            tx.rollback().await.ok();
            return Err(AuthError::Conflict(
                "Cancel the plan under Billing before you delete this workspace.",
            ));
        }
        let days = delete_after_days
            .unwrap_or(DEFAULT_DELETE_AFTER_DAYS)
            .clamp(0, 30);
        let scheduled = workspace_repo::schedule_deletion(
            &mut tx,
            tenant.workspace_id,
            actor_user(principal)?,
            days,
            None,
        )
        .await?
        .ok_or(AuthError::Conflict("deletion is already scheduled"))?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "workspace.deletion_scheduled",
            meta,
            ("workspace", tenant.workspace_id.as_uuid(), Some(row.name)),
            None,
            Some(serde_json::json!({ "scheduled_deletion_at": scheduled })),
        )
        .await?;
        tx.commit().await?;
        Ok(scheduled)
    }

    /// Call a scheduled deletion off.
    pub async fn cancel_deletion(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        meta: &RequestMeta,
    ) -> Result<WorkspaceRow, AuthError> {
        tenant.require(principal, Permission::WorkspaceDelete)?;
        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let row = workspace_repo::cancel_deletion(&mut tx, tenant.workspace_id)
            .await?
            .ok_or(AuthError::Conflict("no deletion is scheduled"))?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "workspace.deletion_cancelled",
            meta,
            (
                "workspace",
                tenant.workspace_id.as_uuid(),
                Some(row.name.clone()),
            ),
            None,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Move ownership to another live member.
    ///
    /// Explicit, never a side effect of a role change, so the audit log always
    /// carries a deliberate transfer.
    pub async fn transfer_ownership(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        new_owner: UserId,
        meta: &RequestMeta,
    ) -> Result<(), AuthError> {
        tenant.require(principal, Permission::OwnershipTransfer)?;
        tenant.require_fresh_mfa(principal, self.now())?;
        let from = actor_user(principal)?;
        if from == new_owner {
            return Err(AuthError::Conflict("that member is already the owner"));
        }

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let moved = workspace_repo::member::transfer_ownership(
            &mut tx,
            tenant.workspace_id,
            from,
            new_owner,
        )
        .await?;
        if !moved {
            tx.rollback().await.ok();
            return Err(AuthError::NotFound);
        }
        // Both parties' effective permissions just changed, and design-api.md
        // §2.4 requires key scopes to be re-evaluated in the same transaction.
        api_key::resnapshot_granted_role(&mut tx, tenant.workspace_id, from, Role::Admin).await?;
        api_key::resnapshot_granted_role(&mut tx, tenant.workspace_id, new_owner, Role::Owner)
            .await?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "workspace.ownership_transferred",
            meta,
            ("user", new_owner.as_uuid(), None),
            Some(serde_json::json!({ "owner_user_id": from })),
            Some(serde_json::json!({ "owner_user_id": new_owner })),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // ── Members ─────────────────────────────────────────────────────────────

    /// The workspace's live members.
    pub async fn list_members(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        role: Option<Role>,
        query: Option<&str>,
        limit: i64,
    ) -> Result<Vec<MemberRow>, AuthError> {
        tenant.require(principal, Permission::MemberRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(
            workspace_repo::member::list(&mut conn, tenant.workspace_id, role, query, limit)
                .await?,
        )
    }

    /// One member.
    pub async fn get_member(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: MemberId,
    ) -> Result<MemberRow, AuthError> {
        tenant.require(principal, Permission::MemberRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        workspace_repo::member::find(&mut conn, tenant.workspace_id, id)
            .await?
            .ok_or(AuthError::NotFound)
    }

    /// Change a member's role.
    ///
    /// Refuses `owner` in either direction: ownership moves only through
    /// [`Self::transfer_ownership`]. Re-snapshots the member's keys in the same
    /// transaction, so a demotion narrows what their keys can do immediately
    /// rather than at the next nightly sweep.
    pub async fn set_member_role(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: MemberId,
        role: Role,
        meta: &RequestMeta,
    ) -> Result<MemberRow, AuthError> {
        tenant.require(principal, Permission::MemberWrite)?;
        tenant.require_fresh_mfa(principal, self.now())?;
        if matches!(role, Role::Owner) {
            return Err(AuthError::Conflict(
                "ownership moves through transfer_ownership, not a role change",
            ));
        }
        // The same ceiling the invitation path applies. Without it,
        // `admins_can_invite_admins = false` is only a speed bump: an admin
        // invites at a role they may grant and then promotes, which is two
        // requests rather than one and lands in the same place.
        if !tenant
            .role
            .may_grant(role, tenant.preferences.admins_can_invite_admins)
        {
            return Err(AuthError::InsufficientRole {
                required: Role::Owner,
            });
        }

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let before = workspace_repo::member::find(&mut tx, tenant.workspace_id, id)
            .await?
            .ok_or(AuthError::NotFound)?;
        if matches!(before.role, Role::Owner) {
            tx.rollback().await.ok();
            return Err(AuthError::Conflict(
                "a workspace must keep at least one owner",
            ));
        }
        if !workspace_repo::member::set_role(&mut tx, tenant.workspace_id, id, role).await? {
            tx.rollback().await.ok();
            return Err(AuthError::Conflict(
                "a workspace must keep at least one owner",
            ));
        }
        api_key::resnapshot_granted_role(&mut tx, tenant.workspace_id, before.user_id, role)
            .await?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "member.role_changed",
            meta,
            ("member", id.as_uuid(), Some(before.user_email.clone())),
            Some(serde_json::json!({ "role": before.role })),
            Some(serde_json::json!({ "role": role })),
        )
        .await?;
        tx.commit().await?;

        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        workspace_repo::member::find(&mut conn, tenant.workspace_id, id)
            .await?
            .ok_or(AuthError::NotFound)
    }

    /// Remove a member.
    ///
    /// Their sessions **on this workspace** are revoked and the keys they
    /// created are disabled — disabled rather than deleted, so a mistaken
    /// removal is restorable and the change stays visible in the audit log.
    pub async fn remove_member(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: MemberId,
        meta: &RequestMeta,
    ) -> Result<(), AuthError> {
        tenant.require(principal, Permission::MemberWrite)?;
        tenant.require_fresh_mfa(principal, self.now())?;
        let by = actor_user(principal)?;

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let member = workspace_repo::member::find(&mut tx, tenant.workspace_id, id)
            .await?
            .ok_or(AuthError::NotFound)?;
        let Some(removed_user) =
            workspace_repo::member::remove(&mut tx, tenant.workspace_id, id, by).await?
        else {
            tx.rollback().await.ok();
            return Err(AuthError::Conflict(
                "a workspace must keep at least one owner",
            ));
        };
        api_key::disable_for_removed_member(&mut tx, tenant.workspace_id, removed_user).await?;
        workspace_repo::invite::revoke_pending_for_email(
            &mut tx,
            tenant.workspace_id,
            &user_repo::normalize_email(&member.user_email),
            Some(by),
        )
        .await?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "member.removed",
            meta,
            ("member", id.as_uuid(), Some(member.user_email.clone())),
            Some(serde_json::json!({ "role": member.role })),
            None,
        )
        .await?;
        tx.commit().await?;

        // The session revocation is outside the tenant scope because
        // `session_self` is keyed on the *session owner*, not on the workspace.
        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        session_repo::revoke_for_member_removal(
            &mut tx,
            removed_user,
            tenant.workspace_id,
            Some(by),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    // ── Invitations ─────────────────────────────────────────────────────────

    /// Send an invitation. Returns the row and the token for the email.
    pub async fn create_invite(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        email: &str,
        role: Role,
        message: Option<&str>,
        expires_in_days: Option<i64>,
        meta: &RequestMeta,
    ) -> Result<(InviteRow, LinkToken), AuthError> {
        tenant.require(principal, Permission::InviteWrite)?;
        tenant.require_fresh_mfa(principal, self.now())?;
        let by = actor_user(principal)?;

        // `owner` is never invitable, and an admin may only mint another admin
        // when the workspace allows it.
        if !tenant
            .role
            .may_grant(role, tenant.preferences.admins_can_invite_admins)
        {
            return Err(AuthError::InsufficientRole {
                required: Role::Owner,
            });
        }

        let days = expires_in_days
            .unwrap_or(DEFAULT_INVITE_DAYS)
            .clamp(*INVITE_DAYS_RANGE.start(), *INVITE_DAYS_RANGE.end());
        let token = LinkToken::generate().map_err(|_| AuthError::Internal("no entropy"))?;
        let invite_id = InviteId::new();

        let now = self.now();
        let billing_enabled = BillingService::new(self.ctx.clone()).enabled();
        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;

        // ── the seat ceiling ────────────────────────────────────────────────
        //
        // Charged to the invitation rather than to the acceptance, so an admin
        // finds out now instead of the invitee discovering it after following a
        // link. Pending invitations count: five open invitations on a one-seat
        // plan is five people about to be turned away.
        //
        // In this transaction, so the count and the insert cannot disagree.
        if billing_enabled {
            let members = workspace_repo::member::count(&mut tx, tenant.workspace_id).await?;
            let pending = workspace_repo::invite::list(
                &mut tx,
                tenant.workspace_id,
                InviteFilter::Pending,
                MAX_COUNTED_INVITES,
            )
            .await?
            .len();
            let pending = i64::try_from(pending).unwrap_or(MAX_COUNTED_INVITES);
            let seats_taken = u64::try_from(members.saturating_add(pending).max(0)).unwrap_or(0);
            enforce::members(&mut tx, true, tenant.workspace_id, now, seats_taken, 1)
                .await
                .map_err(quota_refusal)?;
        }

        workspace_repo::invite::insert(
            &mut tx,
            invite_id,
            tenant.workspace_id,
            email,
            role,
            message,
            &session_repo::link_digest(token.as_bytes()),
            by,
            now + chrono::Duration::days(days),
        )
        .await
        .map_err(|error| match error {
            DbError::Conflict { .. } => AuthError::Conflict("an invitation is already pending"),
            other => AuthError::Db(other),
        })?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "invite.created",
            meta,
            ("invite", invite_id.as_uuid(), Some(email.to_owned())),
            None,
            Some(serde_json::json!({ "email": email, "role": role })),
        )
        .await?;
        let row = workspace_repo::invite::find(&mut tx, tenant.workspace_id, invite_id)
            .await?
            .ok_or(AuthError::NotFound)?;
        emit(
            &mut tx,
            tenant.workspace_id,
            tp_db::repo::event::ActorKind::User,
            &Emission {
                event_type: "member_invited".to_owned(),
                // `member`, not `invite`. `event.resource_type` is a closed,
                // webhook-facing vocabulary (0140) and `invite` has never been
                // in it, so this write failed its CHECK and rolled the whole
                // transaction back — **every invitation, on every instance**,
                // and on a self-host with billing off there is not even a seat
                // guard upstream to refuse it first. The invitation, the audit
                // entry and the event commit together, so the failure was total
                // and silent: `POST /v1/members/invites` returned a 500 and no
                // row survived.
                //
                // `member` is the catalogue's word for a person in a workspace,
                // it is what the sibling `member_joined` emission below already
                // uses, and `webhook_event_type` (0153) declares one schema —
                // `MemberEvent` — for both. `resource_id` stays the invitation:
                // there is no member yet, and the id a consumer can act on is
                // the one it can look up.
                resource_type: "member".to_owned(),
                resource_id: invite_id.as_uuid(),
                campaign_id: None,
                // The address and the role. **Never the token** — an invitation
                // token in a webhook body is a workspace membership handed to
                // whoever runs the endpoint.
                data: serde_json::json!({
                    "id": invite_id,
                    "email": email,
                    "role": role,
                    "expires_at": row.expires_at,
                }),
                previous: None,
            },
            now,
        )
        .await?;
        tx.commit().await?;
        Ok((row, token))
    }

    /// The workspace's invitations.
    pub async fn list_invites(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        filter: InviteFilter,
        limit: i64,
    ) -> Result<Vec<InviteRow>, AuthError> {
        tenant.require(principal, Permission::InviteRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(workspace_repo::invite::list(&mut conn, tenant.workspace_id, filter, limit).await?)
    }

    /// Re-issue an invitation's token and push its expiry out.
    ///
    /// A resend **replaces** the token: leaving the old link working would mean
    /// two live credentials for one invitation, only one of which the admin
    /// knows about.
    pub async fn resend_invite(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: InviteId,
        meta: &RequestMeta,
    ) -> Result<(InviteRow, LinkToken), AuthError> {
        tenant.require(principal, Permission::InviteWrite)?;
        let token = LinkToken::generate().map_err(|_| AuthError::Internal("no entropy"))?;

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let row = workspace_repo::invite::resend(
            &mut tx,
            tenant.workspace_id,
            id,
            &session_repo::link_digest(token.as_bytes()),
            self.now() + chrono::Duration::days(DEFAULT_INVITE_DAYS),
        )
        .await?
        .ok_or(AuthError::NotFound)?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "invite.resent",
            meta,
            ("invite", id.as_uuid(), Some(row.email.clone())),
            None,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok((row, token))
    }

    /// Withdraw an invitation.
    pub async fn revoke_invite(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: InviteId,
        meta: &RequestMeta,
    ) -> Result<(), AuthError> {
        tenant.require(principal, Permission::InviteWrite)?;
        let by = actor_user(principal)?;
        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        if !workspace_repo::invite::revoke(&mut tx, tenant.workspace_id, id, by).await? {
            tx.rollback().await.ok();
            return Err(AuthError::NotFound);
        }
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "invite.revoked",
            meta,
            ("invite", id.as_uuid(), None),
            None,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The pre-login lookup: what workspace is this link for?
    ///
    /// Runs with no workspace in context — the person following the link may
    /// not have an account yet — which is why it needs the system scope. The
    /// row it returns must not be trusted for anything but this invitation.
    pub async fn lookup_invite(&self, presented: &str) -> Result<InviteRow, AuthError> {
        let token = LinkToken::parse(presented).ok_or(AuthError::InvalidToken)?;
        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        let row = workspace_repo::invite::find_by_token_digest(
            &mut conn,
            &session_repo::link_digest(token.as_bytes()),
        )
        .await?
        .ok_or(AuthError::NotFound)?;
        match row.usable(self.now()) {
            Ok(()) => Ok(row),
            Err(InviteRefusal::Expired) => Err(AuthError::TokenExpired),
            Err(InviteRefusal::AlreadyAccepted | InviteRefusal::Revoked) => {
                Err(AuthError::Conflict("that invitation is no longer open"))
            }
        }
    }

    /// Accept an invitation as an existing, logged-in user.
    ///
    /// The address must match: an invitation is addressed to a person, and
    /// letting somebody else redeem it would make a leaked link a membership.
    pub async fn accept_invite(
        &self,
        presented: &str,
        user_id: UserId,
        user_email: &str,
        client: &ClientInfo,
    ) -> Result<(WorkspaceId, Role), AuthError> {
        let row = self.lookup_invite(presented).await?;
        if user_repo::normalize_email(user_email) != row.email_normalized {
            return Err(AuthError::Conflict(
                "that invitation was sent to a different address",
            ));
        }

        let mut tx = WorkspaceScope::system().begin(self.ctx.pool()).await?;
        self.join_invite(&mut tx, &row, presented, user_id, client)
            .await?;
        tx.commit().await?;
        Ok((row.workspace_id, row.role))
    }

    /// Consume the exact token that was checked, even if a resend races this request.
    pub(super) async fn join_invite(
        &self,
        tx: &mut PgConnection,
        row: &InviteRow,
        presented: &str,
        user_id: UserId,
        client: &ClientInfo,
    ) -> Result<(), AuthError> {
        let now = self.now();
        let billing_enabled = BillingService::new(self.ctx.clone()).enabled();
        WorkspaceScope::authorized(row.workspace_id, Actor::User(user_id))
            .apply(tx, true)
            .await?;
        let digest = session_repo::link_digest(presented.as_bytes());
        if !workspace_repo::invite::accept(tx, row.id, user_id, now, &digest).await? {
            return Err(AuthError::Conflict("that invitation is no longer open"));
        }
        // Checked again here, not only at invitation: the plan may have changed
        // between the two, and this is the transaction that actually creates the
        // seat. Two invitees accepting simultaneously on a one-seat plan both
        // read the count under this transaction, so only one lands.
        if billing_enabled {
            let members = workspace_repo::member::count(tx, row.workspace_id).await?;
            let taken = u64::try_from(members.max(0)).unwrap_or(0);
            enforce::members(tx, true, row.workspace_id, now, taken, 1)
                .await
                .map_err(quota_refusal)?;
        }
        workspace_repo::member::insert(
            tx,
            MemberId::new(),
            row.workspace_id,
            user_id,
            row.role,
            row.invited_by_user_id,
            Some(row.id),
        )
        .await
        .map_err(|error| match error {
            DbError::Conflict { .. } => AuthError::Conflict("already a member of this workspace"),
            other => AuthError::Db(other),
        })?;
        // `emit` before `audit::append`, not after. The audit insert takes
        // `audit_chain_head` for this workspace `for update` and holds it until
        // this transaction commits, so anything issued between the two is a
        // round trip every other writer on the chain spends waiting. Both land
        // in the same transaction either way, so the order costs nothing.
        emit(
            tx,
            row.workspace_id,
            tp_db::repo::event::ActorKind::User,
            &Emission {
                event_type: "member_joined".to_owned(),
                resource_type: "member".to_owned(),
                resource_id: user_id.as_uuid(),
                campaign_id: None,
                data: serde_json::json!({
                    "user_id": user_id,
                    "invite_id": row.id,
                    "email": row.email,
                    "role": row.role,
                }),
                previous: None,
            },
            now,
        )
        .await?;
        audit::append(
            tx,
            &audit::user_action(
                row.workspace_id,
                user_id,
                &row.email,
                "invite.accepted",
                &client.meta(),
            )
            .target("invite", row.id.as_uuid(), Some(row.email.clone())),
        )
        .await?;
        user_repo::mark_email_verified(tx, user_id).await?;
        user_repo::set_last_active_workspace(tx, user_id, row.workspace_id).await?;
        Ok(())
    }

    // ── API keys ────────────────────────────────────────────────────────────

    /// The workspace's keys. Never the secret — there is no endpoint that
    /// reveals one after creation.
    pub async fn list_api_keys(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        include_revoked: bool,
        limit: i64,
    ) -> Result<Vec<api_key::ApiKeyRow>, AuthError> {
        tenant.require(principal, Permission::ApiKeyRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(
            api_key::list_for_workspace(&mut conn, tenant.workspace_id, include_revoked, limit)
                .await?,
        )
    }

    /// One key.
    pub async fn get_api_key(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: ApiKeyId,
    ) -> Result<api_key::ApiKeyRow, AuthError> {
        tenant.require(principal, Permission::ApiKeyRead)?;
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        api_key::find_in_workspace(&mut conn, tenant.workspace_id, id)
            .await?
            .ok_or(AuthError::NotFound)
    }

    /// Mint a key. The full secret is returned **once**, here and nowhere else.
    ///
    /// A key can never be given a scope its creator does not hold — that would
    /// make key minting a privilege-escalation primitive (design-api.md §2.3).
    pub async fn create_api_key(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        request: NewApiKeyRequest,
        meta: &RequestMeta,
    ) -> Result<(api_key::ApiKeyRow, ApiKeyToken), AuthError> {
        tenant.require(principal, Permission::ApiKeyWrite)?;
        tenant.require_fresh_mfa(principal, self.now())?;
        let by = actor_user(principal)?;

        scope_rules::validate_all(request.scopes.iter().map(String::as_str)).map_err(
            |unknown| {
                let mut errors = tp_domain::error::ValidationErrors::default();
                for scope in unknown {
                    errors.push(tp_domain::error::FieldError::new(
                        "/scopes",
                        "unknown_scope",
                        format!("`{}` is not a known scope", scope.value),
                    ));
                }
                AuthError::Domain(tp_domain::error::DomainError::Validation(errors))
            },
        )?;
        refuse_escalation(principal, tenant.role, &request.scopes)?;

        let id = ApiKeyId::new();
        let token = ApiKeyToken::generate(id, request.environment)
            .map_err(|_| AuthError::Internal("no entropy for a key"))?;

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let row = api_key::insert(
            &mut tx,
            &api_key::NewApiKey {
                id,
                workspace_id: tenant.workspace_id,
                public_id: token.public_id().to_owned(),
                environment: request.environment.as_str().to_owned(),
                secret_prefix: token.display_prefix(),
                name: request.name.clone(),
                description: request.description.clone(),
                secret_sha256: api_key::secret_digest(token.as_bytes()),
                scopes: request.scopes.clone(),
                // Snapshotted, so demoting the creator narrows the key rather
                // than leaving it stronger than the person who minted it.
                granted_role: tenant.role,
                ip_allowlist: request.ip_allowlist.clone(),
                created_by_user_id: by,
                expires_at: request.expires_at,
            },
        )
        .await
        .map_err(|error| match error {
            DbError::Conflict { .. } => AuthError::Conflict("that key name is already in use"),
            DbError::Check { .. } => AuthError::Conflict("that scope set is not accepted"),
            other => AuthError::Db(other),
        })?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "api_key.created",
            meta,
            ("api_key", id.as_uuid(), Some(request.name)),
            None,
            // The scopes and the prefix, never the secret. The audit log is
            // append-only; a secret written here is a secret forever.
            Some(serde_json::json!({
                "scopes": request.scopes,
                "secret_prefix": token.display_prefix(),
            })),
        )
        .await?;
        emit(
            &mut tx,
            tenant.workspace_id,
            tp_db::repo::event::ActorKind::User,
            &Emission {
                event_type: "api_key_created".to_owned(),
                resource_type: "api_key".to_owned(),
                resource_id: id.as_uuid(),
                campaign_id: None,
                // The prefix, the scopes and the environment. **Never the
                // secret**, for the same reason the audit log never holds one:
                // a delivery is retried, logged and replayable.
                data: serde_json::json!({
                    "id": id,
                    "name": row.name,
                    "environment": row.environment,
                    "secret_prefix": token.display_prefix(),
                    "scopes": row.scopes,
                }),
                previous: None,
            },
            self.now(),
        )
        .await?;
        tx.commit().await?;
        Ok((row, token))
    }

    /// Update the mutable fields of a key.
    pub async fn update_api_key(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: ApiKeyId,
        change: ApiKeyChange,
        meta: &RequestMeta,
    ) -> Result<api_key::ApiKeyRow, AuthError> {
        tenant.require(principal, Permission::ApiKeyWrite)?;
        tenant.require_fresh_mfa(principal, self.now())?;

        if let Some(scopes) = &change.scopes {
            refuse_escalation(principal, tenant.role, scopes)?;
        }

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let row = api_key::update(
            &mut tx,
            tenant.workspace_id,
            id,
            change.name.as_deref(),
            change.scopes.as_deref(),
            change.ip_allowlist.as_deref(),
            change.expires_at,
        )
        .await?
        .ok_or(AuthError::NotFound)?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "api_key.updated",
            meta,
            ("api_key", id.as_uuid(), Some(row.name.clone())),
            None,
            Some(serde_json::json!({ "scopes": row.scopes })),
        )
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Mint a new secret on the same row, keeping the old one for a grace
    /// window so a deploy can overlap.
    pub async fn roll_api_key(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: ApiKeyId,
        grace_seconds: i64,
        meta: &RequestMeta,
    ) -> Result<(api_key::ApiKeyRow, ApiKeyToken), AuthError> {
        tenant.require(principal, Permission::ApiKeyWrite)?;
        tenant.require_fresh_mfa(principal, self.now())?;
        let grace = grace_seconds.clamp(0, 604_800);

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        let existing = api_key::find_in_workspace(&mut tx, tenant.workspace_id, id)
            .await?
            .ok_or(AuthError::NotFound)?;
        // A roll hands the caller a working secret for `existing`, so rolling a
        // key is exactly as powerful as holding it. A key may therefore roll
        // only what it could have minted — rolling its own secret, the deploy
        // case this endpoint exists for, is unaffected.
        refuse_escalation(principal, tenant.role, &existing.scopes)?;
        let environment = match existing.environment.as_str() {
            "test" => KeyEnvironment::Test,
            _ => KeyEnvironment::Live,
        };
        // The **same** id, so already-deployed credentials carrying it keep
        // resolving — which is the whole reason the id is in the key text.
        let token = ApiKeyToken::generate(id, environment)
            .map_err(|_| AuthError::Internal("no entropy for a key"))?;
        let row = api_key::roll(
            &mut tx,
            tenant.workspace_id,
            id,
            &api_key::secret_digest(token.as_bytes()),
            &token.display_prefix(),
            grace,
        )
        .await?
        .ok_or(AuthError::NotFound)?;
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "api_key.rolled",
            meta,
            ("api_key", id.as_uuid(), Some(row.name.clone())),
            None,
            Some(serde_json::json!({ "grace_seconds": grace })),
        )
        .await?;
        tx.commit().await?;
        Ok((row, token))
    }

    /// Revoke a key. Immediate — the next request with it fails.
    pub async fn revoke_api_key(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        id: ApiKeyId,
        meta: &RequestMeta,
    ) -> Result<(), AuthError> {
        tenant.require(principal, Permission::ApiKeyWrite)?;
        tenant.require_fresh_mfa(principal, self.now())?;
        // `api_key.revoked_by_user_id` is a foreign key into `app_user`: it says
        // **a person revoked this key**. `principal.user_id()` returns an API
        // key's *minter*, so a key revoking a key recorded the minter as the
        // revoker — someone who may have left the company, named in the record
        // of a security action they did not take.
        //
        // Null for a key. `audit_change` below still records that the revocation
        // happened and which key did it, so nothing is lost — it is moved to the
        // column that can carry it truthfully.
        let by = match principal {
            Principal::Session(session) => Some(session.user_id),
            Principal::ApiKey(_) => None,
        };

        let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
        if !api_key::revoke(&mut tx, tenant.workspace_id, id, "revoked by an admin", by).await? {
            tx.rollback().await.ok();
            return Err(AuthError::NotFound);
        }
        self.audit_change(
            &mut tx,
            tenant,
            principal,
            "api_key.revoked",
            meta,
            ("api_key", id.as_uuid(), None),
            None,
            None,
        )
        .await?;
        emit(
            &mut tx,
            tenant.workspace_id,
            tp_db::repo::event::ActorKind::User,
            &Emission {
                event_type: "api_key_revoked".to_owned(),
                resource_type: "api_key".to_owned(),
                resource_id: id.as_uuid(),
                campaign_id: None,
                data: serde_json::json!({
                    "id": id,
                    "reason": "revoked by an admin",
                }),
                previous: None,
            },
            self.now(),
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The seeded scope catalogue.
    ///
    /// Read from `api_scope` rather than from `tp_domain::auth::scope::CATALOGUE`
    /// because the table is what the constraint trigger checks against — it is
    /// what a key may actually be given. A drift between the two is a deployment
    /// bug worth being able to see.
    pub async fn list_scopes(&self) -> Result<Vec<api_key::ScopeRow>, AuthError> {
        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        Ok(api_key::list_scopes(&mut conn).await?)
    }

    // ── Audit-log reads ─────────────────────────────────────────────────────

    /// Read the workspace's audit log.
    pub async fn audit_log(
        &self,
        tenant: &Tenant,
        principal: &Principal,
        query: &tp_db::repo::audit::AuditQuery,
    ) -> Result<Vec<tp_db::repo::audit::AuditLogRow>, AuthError> {
        // A refused audit read is itself worth recording — "who tried to read
        // the log and was told no" is the question an incident asks.
        if let Err(error) = tenant.require(principal, Permission::AuditRead) {
            self.note_denial(tenant, principal, "audit_log.read").await;
            return Err(error);
        }
        let mut conn = tenant.scope.acquire(self.ctx.pool()).await?;
        Ok(tp_db::repo::audit::list(&mut conn, tenant.workspace_id, query).await?)
    }

    /// Record a refused attempt. Best effort — a lost denial record is a log
    /// line, not a different HTTP status.
    async fn note_denial(&self, tenant: &Tenant, principal: &Principal, action: &str) {
        // Built from the credential's **variant**, not from whether
        // `user_id()` happened to return something.
        //
        // Two bugs lived in that `let Some(user) = … else { return }`. A key
        // minted by a person took the `Some` branch and the denial was filed
        // against **the minter** — a refused privileged action attributed to
        // someone who was not there, in the record an incident review reads
        // first. And a key with no creator took the `else` branch and the
        // denial was **dropped entirely**, losing exactly what this function
        // exists to capture: an instance-provisioned credential being refused.
        //
        // `via_api_key` sets `actor_kind`, `actor_id` and the public id
        // together, which is why `audit_change` was already correct and this
        // was not — it never called it.
        let mut entry = match principal {
            Principal::Session(session) => audit::user_action(
                tenant.workspace_id,
                session.user_id,
                &principal.label(),
                action,
                &RequestMeta::default(),
            ),
            Principal::ApiKey(key) => RequestMeta::default()
                .stamp(
                    tp_db::repo::audit::AuditEntry::instance(
                        tp_db::repo::audit::ActorKind::ApiKey,
                        action,
                    )
                    .in_workspace(tenant.workspace_id),
                )
                .via_api_key(key.key_id.as_uuid(), key.public_id.clone()),
        };
        entry = entry.denied("insufficient role");
        let result = async {
            let mut tx = tenant.scope.begin(self.ctx.pool()).await?;
            audit::append(&mut tx, &entry).await?;
            tx.commit().await.map_err(DbError::from)
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, action, "a denial could not be recorded");
        }
    }

    /// Append a workspace-scoped audit entry inside the caller's transaction.
    // An audit entry is genuinely eight independent facts; a parameter struct
    // here would be a rename, not a simplification.
    async fn audit_change(
        &self,
        conn: &mut PgConnection,
        tenant: &Tenant,
        principal: &Principal,
        action: &str,
        meta: &RequestMeta,
        target: (&str, uuid::Uuid, Option<String>),
        before: Option<serde_json::Value>,
        after: Option<serde_json::Value>,
    ) -> Result<(), AuthError> {
        let (kind, id, label) = target;
        let mut entry = match principal.user_id() {
            Some(user) => {
                audit::user_action(tenant.workspace_id, user, &principal.label(), action, meta)
            }
            None => meta.stamp(tp_db::repo::audit::AuditEntry::instance(
                tp_db::repo::audit::ActorKind::ApiKey,
                action,
            )),
        }
        .target(kind, id, label)
        .changes(before, after);
        if let Principal::ApiKey(key) = principal {
            entry = entry.via_api_key(key.key_id.as_uuid(), key.public_id.clone());
        }
        audit::append(conn, &entry).await?;
        Ok(())
    }
}

/// What minting a key needs, after the edge has parsed it.
#[derive(Debug, Clone)]
pub struct NewApiKeyRequest {
    /// Operator-visible name, unique per workspace among live keys.
    pub name: String,
    /// What the key is for. Shown in the audit log.
    pub description: Option<String>,
    /// `live` or `test`.
    pub environment: KeyEnvironment,
    /// Requested scopes, still to be checked against the creator's role.
    pub scopes: Vec<String>,
    /// Up to twenty CIDRs. Empty means anywhere.
    pub ip_allowlist: Vec<sqlx::types::ipnet::IpNet>,
    /// Optional expiry.
    pub expires_at: Option<DateTime<Utc>>,
}

/// The mutable fields of a key. `None` means "unchanged".
#[derive(Debug, Clone, Default)]
pub struct ApiKeyChange {
    /// New name.
    pub name: Option<String>,
    /// New scope set.
    pub scopes: Option<Vec<String>>,
    /// New allowlist.
    pub ip_allowlist: Option<Vec<sqlx::types::ipnet::IpNet>>,
    /// Doubly optional: clearing the expiry and leaving it alone are different
    /// requests.
    #[allow(
        clippy::option_option,
        reason = "PATCH tri-state: absent / explicit null / value"
    )]
    pub expires_at: Option<Option<DateTime<Utc>>>,
}

/// The fields `PATCH /workspaces/{id}` may change. `None` means "unchanged",
/// which is what a JSON `PATCH` means.
#[derive(Debug, Clone, Default)]
pub struct WorkspaceChange {
    /// Display name.
    pub name: Option<String>,
    /// IANA zone.
    pub timezone: Option<String>,
    /// Two-letter language.
    pub language: Option<String>,
    /// Default deal value, in minor units.
    pub default_opportunity_value_amount: Option<i64>,
    /// ISO 4217, lowercase.
    pub default_opportunity_currency: Option<String>,
}

/// Refuse a zone that the daily numbers cannot use.
async fn require_known_zone(conn: &mut PgConnection, zone: &str) -> Result<(), AuthError> {
    if workspace_repo::is_known_zone(conn, zone).await? {
        return Ok(());
    }
    Err(AuthError::Domain(tp_domain::error::DomainError::field(
        "/timezone",
        "unknown_timezone",
        "Use an IANA time zone, such as Europe/Paris.",
    )))
}

/// The user behind a request, for the columns that need one.
///
/// A key-authenticated request reaching an owner-only action is refused before
/// this is reached; the error exists so the function is total.
fn actor_user(principal: &Principal) -> Result<UserId, AuthError> {
    principal.user_id().ok_or(AuthError::Unauthenticated)
}

/// A slug that is free right now. The unique index is the real enforcement.
async fn free_slug(conn: &mut PgConnection, name: &str) -> Result<String, AuthError> {
    let base = workspace_repo::slugify(name).unwrap_or_else(|| "workspace".to_owned());
    if workspace_repo::slug_is_free(&mut *conn, &base).await? {
        return Ok(base);
    }
    for suffix in 2..=64_u32 {
        let trimmed: String = base.chars().take(52).collect();
        let candidate = format!("{}-{suffix}", trimmed.trim_end_matches('-'));
        if workspace_repo::slug_is_free(&mut *conn, &candidate).await? {
            return Ok(candidate);
        }
    }
    Ok(format!(
        "w-{}",
        tp_domain::auth::token::encode_crockford(uuid::Uuid::now_v7())
            .chars()
            .take(20)
            .collect::<String>()
            .to_lowercase()
    ))
}

/// The revocation reason a role change implies for the sessions it invalidates.
///
/// Exposed so a future privilege-change sweep uses the same value the schema's
/// check constraint lists.
#[must_use]
pub const fn privilege_change_revocation() -> RevocationReason {
    RevocationReason::MemberRemoved
}

#[cfg(test)]
mod tests {
    use super::*;
    use tp_domain::ids::ApiKeyId;

    fn session_principal(user: UserId) -> Principal {
        Principal::Session(Box::new(crate::services::identity::SessionPrincipal {
            session_id: tp_domain::ids::SessionId::new(),
            user_id: user,
            user_name: "Ana".to_owned(),
            user_email: "ana@example.com".to_owned(),
            is_instance_admin: false,
            active_workspace_id: None,
            mfa_satisfied_at: None,
            elevated_until: None,
        }))
    }

    fn key_principal(scopes: &[&str], role: Role) -> Principal {
        Principal::ApiKey(Box::new(crate::services::identity::ApiKeyPrincipal {
            key_id: ApiKeyId::new(),
            public_id: "01J9X0H7K3Q8M2N5P6R7S8T9V0".to_owned(),
            workspace_id: Some(WorkspaceId::new()),
            workspace_group_id: None,
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            granted_role: role,
            created_by_user_id: Some(UserId::new()),
        }))
    }

    fn tenant(role: Role, require_mfa: bool) -> Tenant {
        let workspace = WorkspaceId::new();
        Tenant {
            workspace_id: workspace,
            role,
            scope: WorkspaceScope::authorized(workspace, Actor::User(UserId::new())),
            preferences: SecurityPreferences {
                require_mfa,
                admins_can_invite_admins: true,
                allowed_email_domains: Vec::new(),
            },
        }
    }

    #[test]
    fn a_key_may_not_mint_a_scope_it_does_not_itself_hold() {
        // `granted_role` is the *creating user's* role, so the role check alone
        // passes for every scope an owner could grant. Without the second
        // bound, a key issued with only `api_keys:write` could mint — or PATCH
        // itself into — one carrying `leads:export`, and the narrowing the
        // operator applied when they issued it would last one request.
        let key = key_principal(&["api_keys:write"], Role::Owner);
        let refused = refuse_escalation(&key, Role::Owner, &["leads:export".to_owned()])
            .expect_err("must be refused");
        assert!(matches!(
            refused,
            AuthError::ScopeEscalation { ref scopes } if scopes == &["leads:export".to_owned()]
        ));

        // What it does hold is fine, implications included.
        assert!(refuse_escalation(&key, Role::Owner, &["api_keys:write".to_owned()]).is_ok());
        assert!(refuse_escalation(&key, Role::Owner, &["api_keys:read".to_owned()]).is_ok());

        // A session is bounded by its role alone, which is the whole answer for
        // a human: there is no narrower grant to intersect with.
        let session = session_principal(UserId::new());
        assert!(refuse_escalation(&session, Role::Owner, &["leads:export".to_owned()]).is_ok());
        assert!(refuse_escalation(&session, Role::Viewer, &["leads:export".to_owned()]).is_err());
    }

    #[test]
    fn the_rbac_matrix_is_enforced_exhaustively_for_a_session() {
        // Every (role, permission) pair, against the pure matrix. A guard that
        // disagreed with `tp_domain::auth::allows` anywhere would be a silent
        // privilege escalation or a silent lockout.
        let principal = session_principal(UserId::new());
        for role in Role::ALL {
            let tenant = tenant(role, false);
            for permission in Permission::ALL {
                let verdict = tenant.require(&principal, *permission);
                assert_eq!(
                    verdict.is_ok(),
                    allows(role, *permission),
                    "{role} / {permission}"
                );
                if let Err(AuthError::InsufficientRole { required }) = verdict {
                    assert!(
                        allows(required, *permission),
                        "the role named in the refusal must actually hold the permission"
                    );
                    assert!(required > role, "the refusal must name a higher role");
                }
            }
        }
    }

    #[test]
    fn a_viewer_may_work_the_inbox_and_may_not_touch_anything_that_sends() {
        // The parity target's VA role, stated as the product states it.
        let viewer = tenant(Role::Viewer, false);
        let principal = session_principal(UserId::new());
        for allowed in [
            Permission::InboxRead,
            Permission::InboxWrite,
            Permission::InboxSend,
            Permission::MailboxRead,
            Permission::MailboxSettingsWrite,
            Permission::AnalyticsRead,
            Permission::WorkspaceRead,
            Permission::MemberRead,
        ] {
            assert!(viewer.require(&principal, allowed).is_ok(), "{allowed}");
        }
        for refused in [
            Permission::CampaignWrite,
            Permission::CampaignLaunch,
            Permission::LeadWrite,
            Permission::LeadExport,
            Permission::MailboxConnect,
            Permission::MemberWrite,
            Permission::ApiKeyWrite,
            Permission::AuditRead,
            Permission::BillingRead,
            Permission::WorkspaceDelete,
        ] {
            assert!(viewer.require(&principal, refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn an_admin_may_not_delete_the_workspace_or_move_ownership() {
        let admin = tenant(Role::Admin, false);
        let principal = session_principal(UserId::new());
        assert!(
            admin
                .require(&principal, Permission::WorkspaceDelete)
                .is_err()
        );
        assert!(
            admin
                .require(&principal, Permission::OwnershipTransfer)
                .is_err()
        );
        // Everything else administrative is theirs.
        assert!(admin.require(&principal, Permission::MemberWrite).is_ok());
        assert!(admin.require(&principal, Permission::BillingWrite).is_ok());
        assert!(admin.require(&principal, Permission::AuditRead).is_ok());
    }

    #[test]
    fn a_key_needs_both_a_scope_and_a_role_that_holds_the_permission() {
        let tenant = tenant(Role::Owner, false);

        // The role is high enough and the scope is present.
        let good = key_principal(&["campaigns:write"], Role::Admin);
        assert!(tenant.require(&good, Permission::CampaignWrite).is_ok());
        // `write` implies `read` on the same resource.
        assert!(tenant.require(&good, Permission::CampaignRead).is_ok());
        // But `campaigns:launch` is a separate scope, deliberately.
        assert!(matches!(
            tenant.require(&good, Permission::CampaignLaunch),
            Err(AuthError::InsufficientScope { .. })
        ));

        // The scope is present and the snapshotted role is not: demoting the
        // creator must narrow the key, not leave it stronger than the person.
        let demoted = key_principal(&["members:write"], Role::Editor);
        assert!(matches!(
            tenant.require(&demoted, Permission::MemberWrite),
            Err(AuthError::InsufficientScope { .. })
        ));

        // A key with zero scopes is legal and useless.
        let inert = key_principal(&[], Role::Owner);
        for permission in Permission::ALL {
            assert!(tenant.require(&inert, *permission).is_err(), "{permission}");
        }
    }

    #[test]
    fn a_keys_workspace_role_still_caps_it() {
        // The key's snapshotted role is `owner`, but the *tenant's* role is what
        // the workspace grants; both are checked, and the weaker wins.
        let viewer_workspace = tenant(Role::Viewer, false);
        let key = key_principal(&["campaigns:write"], Role::Owner);
        assert!(matches!(
            viewer_workspace.require(&key, Permission::CampaignWrite),
            Err(AuthError::InsufficientRole { .. })
        ));
    }

    #[test]
    fn a_refusal_names_a_scope_that_exists_in_the_catalogue() {
        let tenant = tenant(Role::Owner, false);
        let inert = key_principal(&[], Role::Owner);
        for permission in Permission::ALL {
            if let Err(AuthError::InsufficientScope { required }) =
                tenant.require(&inert, *permission)
            {
                assert!(
                    scope_rules::lookup(required).is_some(),
                    "{permission} named `{required}`, which is not in the catalogue"
                );
            }
        }
    }

    #[test]
    fn deleting_a_workspace_and_moving_ownership_are_closed_to_every_key() {
        // design-api.md §2.6. A key is a credential the workspace's own admin
        // minted; letting one delete the workspace makes key theft terminal.
        let tenant = tenant(Role::Owner, false);
        let omnipotent = key_principal(&scope_rules::grantable_by(Role::Owner), Role::Owner);
        for closed in [Permission::WorkspaceDelete, Permission::OwnershipTransfer] {
            assert_eq!(key_access(closed), KeyAccess::SessionOnly);
            assert!(
                matches!(
                    tenant.require(&omnipotent, closed),
                    Err(AuthError::Unauthenticated)
                ),
                "{closed} must be closed to a key holding every scope there is"
            );
        }
    }

    #[test]
    fn invitations_ride_on_the_members_scopes_as_the_contract_says() {
        // design-api.md §2.3: `members:read`/`members:write` grant "Members,
        // invites, roles". The catalogue names only the member permissions, so
        // the mapping is stated here rather than left as an unreachable route.
        let tenant = tenant(Role::Admin, false);
        assert_eq!(
            key_access(Permission::InviteWrite),
            KeyAccess::Scope("members:write")
        );
        let key = key_principal(&["members:write"], Role::Admin);
        assert!(tenant.require(&key, Permission::InviteWrite).is_ok());
        assert!(tenant.require(&key, Permission::InviteRead).is_ok());

        let read_only = key_principal(&["members:read"], Role::Admin);
        assert!(read_only.as_api_key().is_some());
        assert!(tenant.require(&read_only, Permission::InviteRead).is_ok());
        assert!(matches!(
            tenant.require(&read_only, Permission::InviteWrite),
            Err(AuthError::InsufficientScope {
                required: "members:write"
            })
        ));
    }

    #[test]
    fn the_mfa_gate_applies_only_where_the_workspace_enforces_it() {
        let now = chrono::DateTime::from_timestamp(1_700_000_000, 0).expect("valid instant");
        let stale = session_principal(UserId::new());

        // Off: no gate.
        assert!(
            tenant(Role::Owner, false)
                .require_fresh_mfa(&stale, now)
                .is_ok()
        );
        // On, and the factor was never satisfied.
        assert!(matches!(
            tenant(Role::Owner, true).require_fresh_mfa(&stale, now),
            Err(AuthError::ReauthRequired)
        ));

        // On, and it was satisfied fourteen minutes ago.
        let fresh = Principal::Session(Box::new(crate::services::identity::SessionPrincipal {
            session_id: tp_domain::ids::SessionId::new(),
            user_id: UserId::new(),
            user_name: "Ana".to_owned(),
            user_email: "ana@example.com".to_owned(),
            is_instance_admin: false,
            active_workspace_id: None,
            mfa_satisfied_at: Some(now - chrono::Duration::minutes(14)),
            elevated_until: None,
        }));
        assert!(
            tenant(Role::Owner, true)
                .require_fresh_mfa(&fresh, now)
                .is_ok()
        );

        // A key is exempt: it is not a person and cannot present a factor.
        let key = key_principal(&["members:write"], Role::Owner);
        assert!(
            tenant(Role::Owner, true)
                .require_fresh_mfa(&key, now)
                .is_ok()
        );
    }

    #[test]
    fn every_permission_is_either_scoped_or_deliberately_session_only() {
        // Guards against a permission being added with no scope covering it and
        // silently becoming unreachable by any key. A new one has to be listed
        // in `key_access`, which forces the decision to be made rather than
        // defaulted into.
        const DELIBERATELY_CLOSED: [Permission; 2] =
            [Permission::WorkspaceDelete, Permission::OwnershipTransfer];
        for permission in Permission::ALL {
            match key_access(*permission) {
                KeyAccess::Scope(name) => assert!(
                    scope_rules::lookup(name).is_some(),
                    "{permission} maps to `{name}`, which is not in the catalogue"
                ),
                KeyAccess::SessionOnly => assert!(
                    DELIBERATELY_CLOSED.contains(permission),
                    "{permission} is unreachable by any key; either give it a scope \
                     or add it to the session-only list with a reason"
                ),
            }
        }
    }
}
