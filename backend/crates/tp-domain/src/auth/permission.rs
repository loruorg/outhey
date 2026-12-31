//! The RBAC matrix: (role × capability) → allowed.
//!
//! This is the whole authorization decision for session-authenticated
//! requests, and it is pure: no lookup, no clock, no database. Everything a
//! route needs to know is [`allows`]`(role, permission)`.
//!
//! # Why this file is shaped the way it is
//!
//! design-backend.md §11.7 requires the matrix to be "exhaustive over both
//! enums with no `_` arm, so adding a `Permission` is a compile error until
//! every role has an explicit answer". [`allows`] matches exhaustively on
//! [`Permission`] and answers each arm with a literal list of roles — never
//! `role >= Role::Admin`. A comparison would be shorter and would hide the
//! answer: the reason a `viewer` may reply in the inbox but not launch a
//! campaign is a product decision, and it should read as one line per decision
//! rather than be inferred from an ordering.
//!
//! The source of truth is the table in design-api.md §2.4, reproduced here so
//! a reviewer can diff code against document without leaving the file:
//!
//! | Capability area | `owner` | `admin` | `editor` | `viewer` |
//! | --- | --- | --- | --- | --- |
//! | Delete workspace, transfer ownership | ✔ | — | — | — |
//! | Billing (read + write) | ✔ | ✔ | — | — |
//! | Members, invites, roles | ✔ | ✔ | — | — |
//! | Workspace settings, preferences, branding | ✔ | ✔ | — | — |
//! | Integrations, API keys, webhooks | ✔ | ✔ | — | — |
//! | Audit log | ✔ | ✔ | — | — |
//! | Campaigns, sequences, schedules (CRUD + launch) | ✔ | ✔ | ✔ | — |
//! | Leads, lists, custom fields, import/export | ✔ | ✔ | ✔ | — |
//! | Suppression list | ✔ | ✔ | ✔ | read |
//! | Mailboxes — connect / delete | ✔ | ✔ | ✔ | — |
//! | Mailboxes — per-mailbox settings | ✔ | ✔ | ✔ | ✔ |
//! | Unified inbox — read, reply, classify, note, assign | ✔ | ✔ | ✔ | ✔ |
//! | CRM deals and tasks | ✔ | ✔ | ✔ | read |
//! | Analytics | ✔ | ✔ | ✔ | ✔ |
//! | AI agents config | ✔ | ✔ | ✔ | — |
//! | Jobs / queue | ✔ | ✔ | ✔ | read |
//!
//! The document's "Members, invites, roles" row is split into four permissions
//! here, because its own endpoint table grants them differently: `GET /members`
//! is `S:viewer` — a member may see who their colleagues are — while every
//! write, and the whole `/invites` surface, is `S:admin`.

use super::role::Role;

/// One authorization decision the product can be asked to make.
///
/// Named after the capability, not the endpoint: several routes share
/// [`Permission::CampaignWrite`], and a route needing its own permission would
/// be a sign the capability was not thought through.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Permission {
    // ── Workspace lifecycle ─────────────────────────────────────────────────
    /// Read the workspace object, its preferences and its branding.
    WorkspaceRead,
    /// Rename the workspace, change its timezone, preferences or branding.
    WorkspaceWrite,
    /// Schedule the workspace for deletion, or cancel that.
    WorkspaceDelete,
    /// Hand ownership to another member.
    OwnershipTransfer,
    /// Move mailboxes and campaigns to another workspace.
    ResourceTransfer,

    // ── People ──────────────────────────────────────────────────────────────
    /// List members and read one. `S:viewer` per design-api.md §4.4.
    MemberRead,
    /// Change a member's role, or remove them.
    MemberWrite,
    /// List outstanding invitations.
    InviteRead,
    /// Create, resend or revoke an invitation.
    InviteWrite,

    // ── Credentials and integrations ────────────────────────────────────────
    /// List API keys and read one (never the secret).
    ApiKeyRead,
    /// Mint, edit, roll or revoke an API key.
    ApiKeyWrite,
    /// Read webhook endpoints and their deliveries.
    WebhookRead,
    /// Create, edit, delete or replay a webhook.
    WebhookWrite,
    /// Read third-party connections.
    IntegrationRead,
    /// Connect or disconnect a third-party integration.
    IntegrationWrite,
    /// Read automation workflows and their runs.
    AutomationRead,
    /// Create or edit an automation.
    AutomationWrite,

    // ── Money ───────────────────────────────────────────────────────────────
    /// Read subscription, usage and invoices.
    BillingRead,
    /// Start a checkout, change the plan, open the billing portal.
    BillingWrite,

    // ── Evidence ────────────────────────────────────────────────────────────
    /// Read and export the workspace audit log.
    AuditRead,

    // ── Sending infrastructure ──────────────────────────────────────────────
    /// See the mailbox list, its health signals and its settings.
    MailboxRead,
    /// Change per-mailbox settings: sender name, signature, limits, tags.
    /// The one write a `viewer` holds, per the parity target's VA role.
    MailboxSettingsWrite,
    /// Connect a new mailbox — the one action that introduces new sending
    /// capability into the workspace — or delete one.
    MailboxConnect,
    /// Read sending domains, DNS checks and tracking domains.
    DomainRead,
    /// Add a domain, rotate a DKIM key, attach a tracking domain.
    DomainWrite,
    /// Read warmup settings, pools and warmup analytics.
    WarmupRead,
    /// Change warmup settings — part of the per-mailbox settings a VA owns.
    WarmupWrite,
    /// Read inbox-placement tests.
    PlacementRead,
    /// Run an inbox-placement test.
    PlacementWrite,

    // ── The product's actual work ───────────────────────────────────────────
    /// Read campaigns, sequences, variants and schedules.
    CampaignRead,
    /// Create or edit a campaign, its steps and its variants.
    CampaignWrite,
    /// Activate, pause, resume or stop a campaign, or send a test email.
    /// Separate from [`Permission::CampaignWrite`]: building a campaign is not
    /// sending one.
    CampaignLaunch,
    /// Read leads, lists, segments, custom fields and labels.
    LeadRead,
    /// Create, edit, import, merge, assign or delete leads.
    LeadWrite,
    /// Emit lead PII in bulk — CSV export, workspace export, DSAR export.
    LeadExport,
    /// Read the suppression list.
    SuppressionRead,
    /// Add to, or remove from, the suppression list.
    SuppressionWrite,
    /// Read threads and messages in the unified inbox.
    InboxRead,
    /// Classify, label, note, assign, snooze — everything but sending.
    InboxWrite,
    /// Reply, forward, compose or schedule a message. Puts words in the
    /// operator's name in front of a prospect, so it is its own permission.
    InboxSend,
    /// Read pipelines, deals and tasks.
    CrmRead,
    /// Create or edit a deal or task.
    CrmWrite,
    /// Read every analytics surface.
    AnalyticsRead,
    /// Read AI agents, briefs and knowledge bases.
    AgentRead,
    /// Configure an AI agent, or approve its drafts.
    AgentWrite,
    /// Call a generation endpoint.
    AiInvoke,
    /// Call lead search, enrichment or verification.
    EnrichmentInvoke,
    /// Read the job list and the dead-letter queue.
    JobRead,
    /// Cancel or retry a job.
    JobWrite,
}

impl Permission {
    /// Every permission. Used by the matrix tests and by the docs generator.
    pub const ALL: &'static [Self] = &[
        Self::WorkspaceRead,
        Self::WorkspaceWrite,
        Self::WorkspaceDelete,
        Self::OwnershipTransfer,
        Self::ResourceTransfer,
        Self::MemberRead,
        Self::MemberWrite,
        Self::InviteRead,
        Self::InviteWrite,
        Self::ApiKeyRead,
        Self::ApiKeyWrite,
        Self::WebhookRead,
        Self::WebhookWrite,
        Self::IntegrationRead,
        Self::IntegrationWrite,
        Self::AutomationRead,
        Self::AutomationWrite,
        Self::BillingRead,
        Self::BillingWrite,
        Self::AuditRead,
        Self::MailboxRead,
        Self::MailboxSettingsWrite,
        Self::MailboxConnect,
        Self::DomainRead,
        Self::DomainWrite,
        Self::WarmupRead,
        Self::WarmupWrite,
        Self::PlacementRead,
        Self::PlacementWrite,
        Self::CampaignRead,
        Self::CampaignWrite,
        Self::CampaignLaunch,
        Self::LeadRead,
        Self::LeadWrite,
        Self::LeadExport,
        Self::SuppressionRead,
        Self::SuppressionWrite,
        Self::InboxRead,
        Self::InboxWrite,
        Self::InboxSend,
        Self::CrmRead,
        Self::CrmWrite,
        Self::AnalyticsRead,
        Self::AgentRead,
        Self::AgentWrite,
        Self::AiInvoke,
        Self::EnrichmentInvoke,
        Self::JobRead,
        Self::JobWrite,
    ];

    /// A stable `snake_case` name, used in `403` bodies and in the audit log.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::WorkspaceRead => "workspace_read",
            Self::WorkspaceWrite => "workspace_write",
            Self::WorkspaceDelete => "workspace_delete",
            Self::OwnershipTransfer => "ownership_transfer",
            Self::ResourceTransfer => "resource_transfer",
            Self::MemberRead => "member_read",
            Self::MemberWrite => "member_write",
            Self::InviteRead => "invite_read",
            Self::InviteWrite => "invite_write",
            Self::ApiKeyRead => "api_key_read",
            Self::ApiKeyWrite => "api_key_write",
            Self::WebhookRead => "webhook_read",
            Self::WebhookWrite => "webhook_write",
            Self::IntegrationRead => "integration_read",
            Self::IntegrationWrite => "integration_write",
            Self::AutomationRead => "automation_read",
            Self::AutomationWrite => "automation_write",
            Self::BillingRead => "billing_read",
            Self::BillingWrite => "billing_write",
            Self::AuditRead => "audit_read",
            Self::MailboxRead => "mailbox_read",
            Self::MailboxSettingsWrite => "mailbox_settings_write",
            Self::MailboxConnect => "mailbox_connect",
            Self::DomainRead => "domain_read",
            Self::DomainWrite => "domain_write",
            Self::WarmupRead => "warmup_read",
            Self::WarmupWrite => "warmup_write",
            Self::PlacementRead => "placement_read",
            Self::PlacementWrite => "placement_write",
            Self::CampaignRead => "campaign_read",
            Self::CampaignWrite => "campaign_write",
            Self::CampaignLaunch => "campaign_launch",
            Self::LeadRead => "lead_read",
            Self::LeadWrite => "lead_write",
            Self::LeadExport => "lead_export",
            Self::SuppressionRead => "suppression_read",
            Self::SuppressionWrite => "suppression_write",
            Self::InboxRead => "inbox_read",
            Self::InboxWrite => "inbox_write",
            Self::InboxSend => "inbox_send",
            Self::CrmRead => "crm_read",
            Self::CrmWrite => "crm_write",
            Self::AnalyticsRead => "analytics_read",
            Self::AgentRead => "agent_read",
            Self::AgentWrite => "agent_write",
            Self::AiInvoke => "ai_invoke",
            Self::EnrichmentInvoke => "enrichment_invoke",
            Self::JobRead => "job_read",
            Self::JobWrite => "job_write",
        }
    }

    /// The weakest role that holds this permission.
    ///
    /// For the `403 insufficient_role` body, which names the role the caller
    /// would need. Derived from [`allows`] rather than declared separately, so
    /// the two cannot drift.
    #[must_use]
    pub fn minimum_role(self) -> Option<Role> {
        Role::ALL.into_iter().find(|role| allows(*role, self))
    }
}

impl core::fmt::Display for Permission {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Does `role` hold `permission`?
///
/// Exhaustive over [`Permission`] with no `_` arm: adding a permission fails to
/// compile until somebody decides who holds it. Each arm names its roles
/// literally rather than comparing against the ordering.
#[must_use]
pub const fn allows(role: Role, permission: Permission) -> bool {
    use Permission as P;
    use Role::{Admin, Editor, Owner, Viewer};

    match permission {
        // Owner only. Deleting the workspace and moving ownership are the two
        // actions an admin must not be able to take against the owner.
        P::WorkspaceDelete | P::OwnershipTransfer => matches!(role, Owner),

        // Owner and admin: the administrative surface.
        P::WorkspaceWrite
        | P::ResourceTransfer
        | P::MemberWrite
        | P::InviteRead
        | P::InviteWrite
        | P::ApiKeyRead
        | P::ApiKeyWrite
        | P::WebhookRead
        | P::WebhookWrite
        | P::IntegrationRead
        | P::IntegrationWrite
        | P::BillingRead
        | P::BillingWrite
        | P::AuditRead => matches!(role, Owner | Admin),

        // Owner, admin and editor: the operational surface. A viewer may not
        // build or launch anything that sends.
        P::CampaignRead
        | P::CampaignWrite
        | P::CampaignLaunch
        | P::LeadRead
        | P::LeadWrite
        | P::LeadExport
        | P::SuppressionWrite
        | P::MailboxConnect
        | P::DomainWrite
        | P::PlacementWrite
        | P::CrmWrite
        | P::AgentRead
        | P::AgentWrite
        | P::AiInvoke
        | P::EnrichmentInvoke
        | P::AutomationRead
        | P::AutomationWrite
        | P::JobWrite => matches!(role, Owner | Admin | Editor),

        // Everyone, the VA included: read the workspace, work the inbox, tune a
        // mailbox, read the numbers.
        P::WorkspaceRead
        | P::MemberRead
        | P::MailboxRead
        | P::MailboxSettingsWrite
        | P::DomainRead
        | P::WarmupRead
        | P::WarmupWrite
        | P::PlacementRead
        | P::SuppressionRead
        | P::InboxRead
        | P::InboxWrite
        | P::InboxSend
        | P::CrmRead
        | P::AnalyticsRead
        | P::JobRead => matches!(role, Owner | Admin | Editor | Viewer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Render the matrix the way design-api.md §2.4 prints it, so a change to
    /// who can do what shows up as a reviewable diff.
    fn matrix() -> String {
        use std::fmt::Write as _;
        let mut out = String::from("permission             owner admin editor viewer\n");
        for permission in Permission::ALL {
            let _ = write!(out, "{:<22}", permission.as_str());
            for role in [Role::Owner, Role::Admin, Role::Editor, Role::Viewer] {
                out.push_str(if allows(role, *permission) {
                    "   yes"
                } else {
                    "    no"
                });
            }
            out.push('\n');
        }
        out
    }

    #[test]
    fn the_matrix_is_stable() {
        insta::with_settings!({snapshot_path => "snapshots"}, {
            insta::assert_snapshot!("rbac_matrix", matrix());
        });
    }

    #[test]
    fn every_permission_appears_exactly_once_in_all() {
        let mut seen = std::collections::BTreeSet::new();
        for permission in Permission::ALL {
            assert!(
                seen.insert(permission.as_str()),
                "{permission} is listed twice in Permission::ALL"
            );
        }
        assert_eq!(seen.len(), Permission::ALL.len());
    }

    #[test]
    fn an_owner_holds_every_permission() {
        for permission in Permission::ALL {
            assert!(
                allows(Role::Owner, *permission),
                "an owner must hold {permission}"
            );
        }
    }

    #[test]
    fn permissions_are_monotone_in_role() {
        // The property the whole matrix rests on: a stronger role never holds
        // fewer permissions. Without it, `at_least(Role::Admin)` on a route
        // would be a lie and `Role::max_of` could silently demote somebody.
        for permission in Permission::ALL {
            let mut held = false;
            for role in Role::ALL {
                let now = allows(role, *permission);
                assert!(
                    !held || now,
                    "{permission} is held by a role weaker than {role} but not by {role}"
                );
                held |= now;
            }
        }
    }

    #[test]
    fn neither_a_viewer_nor_an_editor_reaches_the_administrative_surface() {
        for permission in [
            Permission::WorkspaceDelete,
            Permission::OwnershipTransfer,
            Permission::WorkspaceWrite,
            Permission::MemberWrite,
            Permission::InviteRead,
            Permission::InviteWrite,
            Permission::ApiKeyRead,
            Permission::ApiKeyWrite,
            Permission::BillingRead,
            Permission::BillingWrite,
            Permission::AuditRead,
            Permission::WebhookWrite,
            Permission::IntegrationWrite,
        ] {
            assert!(
                !allows(Role::Viewer, permission),
                "viewer holds {permission}"
            );
            assert!(
                !allows(Role::Editor, permission),
                "editor holds {permission}"
            );
        }
    }

    #[test]
    fn a_viewer_cannot_make_anything_send() {
        for permission in [
            Permission::CampaignWrite,
            Permission::CampaignLaunch,
            Permission::LeadWrite,
            Permission::LeadExport,
            Permission::MailboxConnect,
        ] {
            assert!(
                !allows(Role::Viewer, permission),
                "viewer holds {permission}"
            );
        }
    }

    #[test]
    fn a_viewer_is_exactly_the_parity_targets_va_role() {
        // Work the inbox, tune a mailbox, read the numbers.
        for permission in [
            Permission::InboxRead,
            Permission::InboxWrite,
            Permission::InboxSend,
            Permission::MailboxRead,
            Permission::MailboxSettingsWrite,
            Permission::WarmupWrite,
            Permission::AnalyticsRead,
            Permission::SuppressionRead,
            Permission::CrmRead,
            Permission::MemberRead,
        ] {
            assert!(
                allows(Role::Viewer, permission),
                "viewer lacks {permission}"
            );
        }
    }

    #[test]
    fn an_admin_cannot_delete_the_workspace_or_take_it_over() {
        assert!(!allows(Role::Admin, Permission::WorkspaceDelete));
        assert!(!allows(Role::Admin, Permission::OwnershipTransfer));
        assert!(allows(Role::Owner, Permission::WorkspaceDelete));
        assert!(allows(Role::Owner, Permission::OwnershipTransfer));
    }

    #[test]
    fn an_editor_cannot_touch_money_people_or_credentials() {
        for permission in [
            Permission::BillingRead,
            Permission::BillingWrite,
            Permission::MemberWrite,
            Permission::ApiKeyWrite,
            Permission::AuditRead,
        ] {
            assert!(
                !allows(Role::Editor, permission),
                "editor holds {permission}"
            );
        }
    }

    #[test]
    fn minimum_role_agrees_with_the_matrix() {
        for permission in Permission::ALL {
            let minimum = permission
                .minimum_role()
                .expect("every permission is held by at least the owner");
            assert!(allows(minimum, *permission));
            for role in Role::ALL {
                assert_eq!(
                    allows(role, *permission),
                    role >= minimum,
                    "{permission} at {role}"
                );
            }
        }
    }
}
