//! The `resource:verb` scope catalogue carried by an `api_key`.
//!
//! Scopes are the API-key half of authorization; [`super::permission`] is the
//! session half. They are deliberately different shapes:
//!
//! - A **role** is coarse and hierarchical, because a person's job is coarse.
//! - A **scope** is narrow and non-hierarchical, because an integration should
//!   be able to read campaigns without being able to launch them.
//!
//! When a key is presented, **both** apply. design-api.md §2.4: "An API key's
//! effective permission is `scopes ∩ (permissions of the creating user's role
//! at creation time)`, snapshotted." The intersection is computed by
//! [`grants`], which is why `api_key.granted_role` exists as a column.
//!
//! The catalogue below is the one in design-api.md §2.3, and it is also seeded
//! into the `api_scope` table — `0010_access_api_key.sql` carries a constraint
//! trigger that refuses to store a scope name the table does not know, so a
//! typo here becomes a `23514` rather than a key with a scope that matches
//! nothing.

use super::permission::Permission;
use super::role::Role;

/// One entry of the scope catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeInfo {
    /// The `resource:action` name, exactly as it is stored and presented.
    pub name: &'static str,
    /// The resource half.
    pub resource: &'static str,
    /// The action half.
    pub action: &'static str,
    /// What holding it grants, for `GET /api_keys/scopes`.
    pub description: &'static str,
    /// Scopes this one implies. `write` implies `read` on the same resource;
    /// nothing implies a `connect`, `launch`, `send`, `export` or `invoke`
    /// scope, and no scope implies another resource's scope.
    pub implies: &'static [&'static str],
    /// Worth a second look in the UI before it is granted.
    pub is_dangerous: bool,
    /// The permission a caller must hold for a key to exercise this scope.
    /// The `∩` in `scopes ∩ role`.
    pub permission: Permission,
}

macro_rules! scope {
    ($name:literal, $resource:literal, $action:literal, $permission:expr, $implies:expr, $dangerous:literal, $description:literal) => {
        ScopeInfo {
            name: $name,
            resource: $resource,
            action: $action,
            description: $description,
            implies: $implies,
            is_dangerous: $dangerous,
            permission: $permission,
        }
    };
}

/// The whole catalogue, in the order `GET /api_keys/scopes` returns it.
pub const CATALOGUE: &[ScopeInfo] = &[
    scope!(
        "workspaces:read",
        "workspaces",
        "read",
        Permission::WorkspaceRead,
        &[],
        false,
        "Workspace object, preferences, branding, groups."
    ),
    scope!(
        "workspaces:write",
        "workspaces",
        "write",
        Permission::WorkspaceWrite,
        &["workspaces:read"],
        false,
        "Change workspace settings, preferences and branding."
    ),
    scope!(
        "members:read",
        "members",
        "read",
        Permission::MemberRead,
        &[],
        false,
        "Members, invites and roles."
    ),
    scope!(
        "members:write",
        "members",
        "write",
        Permission::MemberWrite,
        &["members:read"],
        true,
        "Invite, change roles and remove members."
    ),
    scope!(
        "mailboxes:read",
        "mailboxes",
        "read",
        Permission::MailboxRead,
        &[],
        false,
        "Mailboxes, aliases, per-mailbox settings and health."
    ),
    scope!(
        "mailboxes:write",
        "mailboxes",
        "write",
        Permission::MailboxSettingsWrite,
        &["mailboxes:read"],
        false,
        "Per-mailbox settings, pause and resume, test connection."
    ),
    scope!(
        "mailboxes:connect",
        "mailboxes",
        "connect",
        Permission::MailboxConnect,
        &[],
        true,
        "Connect a mailbox. The one scope that introduces new sending capability."
    ),
    scope!(
        "warmup:read",
        "warmup",
        "read",
        Permission::WarmupRead,
        &[],
        false,
        "Warmup settings, pool membership and warmup analytics."
    ),
    scope!(
        "warmup:write",
        "warmup",
        "write",
        Permission::WarmupWrite,
        &["warmup:read"],
        false,
        "Change warmup settings and pool membership."
    ),
    scope!(
        "domains:read",
        "domains",
        "read",
        Permission::DomainRead,
        &[],
        false,
        "Domains, DNS checks, tracking domains and deliverability reports."
    ),
    scope!(
        "domains:write",
        "domains",
        "write",
        Permission::DomainWrite,
        &["domains:read"],
        false,
        "Add domains, rotate DKIM keys, manage tracking domains."
    ),
    scope!(
        "campaigns:read",
        "campaigns",
        "read",
        Permission::CampaignRead,
        &[],
        false,
        "Campaigns, steps, variants, schedules and subsequences."
    ),
    scope!(
        "campaigns:write",
        "campaigns",
        "write",
        Permission::CampaignWrite,
        &["campaigns:read"],
        false,
        "Build and edit campaigns. Does not start sending."
    ),
    scope!(
        "campaigns:launch",
        "campaigns",
        "launch",
        Permission::CampaignLaunch,
        &[],
        true,
        "Activate, resume or stop a campaign, and send test emails."
    ),
    scope!(
        "leads:read",
        "leads",
        "read",
        Permission::LeadRead,
        &[],
        false,
        "Leads, lists, segments, custom fields and labels."
    ),
    scope!(
        "leads:write",
        "leads",
        "write",
        Permission::LeadWrite,
        &["leads:read"],
        false,
        "Create, edit, import, move, merge and assign leads."
    ),
    scope!(
        "leads:export",
        "leads",
        "export",
        Permission::LeadExport,
        &[],
        true,
        "Emit lead PII in bulk. The scope an auditor asks about."
    ),
    scope!(
        "suppression:read",
        "suppression",
        "read",
        Permission::SuppressionRead,
        &[],
        false,
        "Suppression entries."
    ),
    scope!(
        "suppression:write",
        "suppression",
        "write",
        Permission::SuppressionWrite,
        &["suppression:read"],
        false,
        "Add suppression entries."
    ),
    scope!(
        "suppression:unsuppress",
        "suppression",
        "unsuppress",
        Permission::SuppressionWrite,
        &[],
        true,
        "Remove a suppression entry. Never permitted for complaints or unsubscribes."
    ),
    scope!(
        "inbox:read",
        "inbox",
        "read",
        Permission::InboxRead,
        &[],
        false,
        "Threads, messages, read state, notes, assignment and reminders."
    ),
    scope!(
        "inbox:write",
        "inbox",
        "write",
        Permission::InboxWrite,
        &["inbox:read"],
        false,
        "Classify, label, note, assign and snooze."
    ),
    scope!(
        "inbox:send",
        "inbox",
        "send",
        Permission::InboxSend,
        &[],
        true,
        "Reply, forward, compose and schedule. Sends mail in the operator's name."
    ),
    scope!(
        "crm:read",
        "crm",
        "read",
        Permission::CrmRead,
        &[],
        false,
        "Pipelines, deals and tasks."
    ),
    scope!(
        "crm:write",
        "crm",
        "write",
        Permission::CrmWrite,
        &["crm:read"],
        false,
        "Create and edit deals and tasks."
    ),
    scope!(
        "analytics:read",
        "analytics",
        "read",
        Permission::AnalyticsRead,
        &[],
        false,
        "Every analytics and activity-stream endpoint."
    ),
    scope!(
        "webhooks:read",
        "webhooks",
        "read",
        Permission::WebhookRead,
        &[],
        false,
        "Webhook endpoints and deliveries."
    ),
    scope!(
        "webhooks:write",
        "webhooks",
        "write",
        Permission::WebhookWrite,
        &["webhooks:read"],
        false,
        "Create, edit and replay webhooks."
    ),
    scope!(
        "automations:read",
        "automations",
        "read",
        Permission::AutomationRead,
        &[],
        false,
        "Automation workflows and runs."
    ),
    scope!(
        "automations:write",
        "automations",
        "write",
        Permission::AutomationWrite,
        &["automations:read"],
        false,
        "Create and edit automations."
    ),
    scope!(
        "integrations:read",
        "integrations",
        "read",
        Permission::IntegrationRead,
        &[],
        false,
        "Third-party connections and field mappings."
    ),
    scope!(
        "integrations:write",
        "integrations",
        "write",
        Permission::IntegrationWrite,
        &["integrations:read"],
        true,
        "Connect and disconnect third-party integrations."
    ),
    scope!(
        "agents:read",
        "agents",
        "read",
        Permission::AgentRead,
        &[],
        false,
        "AI agents, knowledge bases and approvals."
    ),
    scope!(
        "agents:write",
        "agents",
        "write",
        Permission::AgentWrite,
        &["agents:read"],
        false,
        "Configure agents and approve their drafts."
    ),
    scope!(
        "ai:invoke",
        "ai",
        "invoke",
        Permission::AiInvoke,
        &[],
        false,
        "The generation endpoints. Consumes AI credits on a billed instance."
    ),
    scope!(
        "enrichment:invoke",
        "enrichment",
        "invoke",
        Permission::EnrichmentInvoke,
        &[],
        false,
        "Lead search, enrichment and verification. Consumes credits or third-party spend."
    ),
    scope!(
        "placement:read",
        "placement",
        "read",
        Permission::PlacementRead,
        &[],
        false,
        "Inbox-placement tests."
    ),
    scope!(
        "placement:write",
        "placement",
        "write",
        Permission::PlacementWrite,
        &["placement:read"],
        false,
        "Run an inbox-placement test."
    ),
    scope!(
        "billing:read",
        "billing",
        "read",
        Permission::BillingRead,
        &[],
        false,
        "Subscription, usage and invoices."
    ),
    scope!(
        "billing:write",
        "billing",
        "write",
        Permission::BillingWrite,
        &["billing:read"],
        true,
        "Change the plan and start a checkout."
    ),
    scope!(
        "audit:read",
        "audit",
        "read",
        Permission::AuditRead,
        &[],
        false,
        "The workspace audit log."
    ),
    scope!(
        "jobs:read",
        "jobs",
        "read",
        Permission::JobRead,
        &[],
        false,
        "Job list, queue depth and the dead-letter queue."
    ),
    scope!(
        "jobs:write",
        "jobs",
        "write",
        Permission::JobWrite,
        &["jobs:read"],
        false,
        "Cancel and retry jobs."
    ),
    scope!(
        "system:read",
        "system",
        "read",
        Permission::WorkspaceRead,
        &[],
        false,
        "Instance information, doctor output and queue depth."
    ),
    scope!(
        "api_keys:read",
        "api_keys",
        "read",
        Permission::ApiKeyRead,
        &[],
        false,
        "List API keys. Never the secret."
    ),
    scope!(
        "api_keys:write",
        "api_keys",
        "write",
        Permission::ApiKeyWrite,
        &["api_keys:read"],
        true,
        "Mint, roll and revoke API keys — never with a scope the caller lacks."
    ),
    scope!(
        "config:apply",
        "config",
        "apply",
        Permission::WorkspaceWrite,
        &[],
        true,
        "Apply a configuration-as-code plan."
    ),
];

/// A scope name this build does not know.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{value}` is not a known scope")]
pub struct UnknownScope {
    /// What was requested. Not a secret; echoed so the client can fix it.
    pub value: String,
}

/// Look a scope up by name.
#[must_use]
pub fn lookup(name: &str) -> Option<&'static ScopeInfo> {
    CATALOGUE.iter().find(|scope| scope.name == name)
}

/// Reject any name the catalogue does not carry.
///
/// Returned as `422 unknown_scope` (design-api.md §4.5.1). Every offending name
/// is reported, not just the first — a client fixing one typo at a time across
/// six round trips is a bad API.
pub fn validate_all<'a, I>(names: I) -> Result<(), Vec<UnknownScope>>
where
    I: IntoIterator<Item = &'a str>,
{
    let unknown: Vec<UnknownScope> = names
        .into_iter()
        .filter(|name| lookup(name).is_none())
        .map(|name| UnknownScope {
            value: name.to_owned(),
        })
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(unknown)
    }
}

/// Expand a set of granted scopes with everything they imply.
///
/// `campaigns:write` in, `campaigns:write` + `campaigns:read` out. One level is
/// enough — the catalogue has no chains, and [`implications_are_one_level_deep`]
/// keeps it that way.
///
/// [`implications_are_one_level_deep`]: #
#[must_use]
pub fn expand(granted: &[String]) -> Vec<&'static str> {
    let mut out: Vec<&'static str> = Vec::new();
    for name in granted {
        let Some(info) = lookup(name) else { continue };
        if !out.contains(&info.name) {
            out.push(info.name);
        }
        for implied in info.implies {
            if !out.contains(implied) {
                out.push(implied);
            }
        }
    }
    out
}

/// Does a key holding `granted` satisfy `required`?
///
/// Implications are honoured, so a key with `campaigns:write` passes a
/// `campaigns:read` check without the client having to list both.
#[must_use]
pub fn holds(granted: &[String], required: &str) -> bool {
    expand(granted).contains(&required)
}

/// The full authorization decision for a request presenting an API key.
///
/// `scopes ∩ (permissions of the creating user's role at creation time)`,
/// exactly as design-api.md §2.4 specifies. Both halves must pass:
///
/// - the key must carry a scope whose [`ScopeInfo::permission`] is the one the
///   route needs, and
/// - the role snapshotted into `api_key.granted_role` must itself hold that
///   permission — so demoting the creator cannot leave a key stronger than the
///   person who minted it.
#[must_use]
pub fn grants(granted: &[String], granted_role: Role, permission: Permission) -> bool {
    if !super::permission::allows(granted_role, permission) {
        return false;
    }
    let available = expand(granted);
    CATALOGUE
        .iter()
        .any(|scope| scope.permission == permission && available.contains(&scope.name))
}

/// The scopes a principal holding `role` may put on a key it mints.
///
/// A key can never be given a scope its creator does not hold: that would make
/// key minting a privilege-escalation primitive (design-api.md §2.3,
/// `403 scope_escalation`).
#[must_use]
pub fn grantable_by(role: Role) -> Vec<&'static str> {
    CATALOGUE
        .iter()
        .filter(|scope| super::permission::allows(role, scope.permission))
        .map(|scope| scope.name)
        .collect()
}

/// The scopes in `requested` that `role` may not grant.
///
/// Empty means the request is legal. Names, not booleans, because the `403`
/// body has to say which scope was the problem.
#[must_use]
pub fn escalations(requested: &[String], role: Role) -> Vec<String> {
    let allowed = grantable_by(role);
    requested
        .iter()
        .filter(|name| !allowed.contains(&name.as_str()))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_catalogue_name_matches_the_schemas_shape() {
        // 0010_access_api_key.sql: check (name ~ '^[a-z_]+:[a-z_]+$'), and the
        // name is always exactly resource + ':' + action.
        for scope in CATALOGUE {
            assert_eq!(
                scope.name,
                format!("{}:{}", scope.resource, scope.action),
                "{} does not match its resource/action split",
                scope.name
            );
            assert!(
                scope
                    .name
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_' || c == ':'),
                "{} would fail the schema CHECK",
                scope.name
            );
        }
    }

    #[test]
    fn scope_names_are_unique() {
        let mut seen = std::collections::BTreeSet::new();
        for scope in CATALOGUE {
            assert!(seen.insert(scope.name), "{} appears twice", scope.name);
        }
    }

    #[test]
    fn every_implication_names_a_real_scope_and_is_one_level_deep() {
        for scope in CATALOGUE {
            for implied in scope.implies {
                let target = lookup(implied)
                    .unwrap_or_else(|| panic!("{} implies unknown {implied}", scope.name));
                assert!(
                    target.implies.is_empty(),
                    "{} implies {} which itself implies something; `expand` walks one level only",
                    scope.name,
                    implied
                );
                assert_eq!(
                    target.resource, scope.resource,
                    "a scope may only imply one on the same resource"
                );
            }
        }
    }

    #[test]
    fn write_implies_read_on_the_same_resource() {
        for scope in CATALOGUE {
            if scope.action != "write" {
                continue;
            }
            let read = format!("{}:read", scope.resource);
            if lookup(&read).is_some() {
                assert!(
                    scope.implies.contains(&read.as_str()),
                    "{} must imply {read}",
                    scope.name
                );
            }
        }
    }

    #[test]
    fn the_separated_scopes_imply_nothing() {
        // design-api.md §2.3: connect / launch / send / export are deliberately
        // standalone. If any of them ever became implied by a `write` scope, an
        // integration that could build a campaign could also start sending it.
        for name in [
            "mailboxes:connect",
            "campaigns:launch",
            "inbox:send",
            "leads:export",
            "suppression:unsuppress",
        ] {
            let scope = lookup(name).expect("catalogued");
            assert!(scope.implies.is_empty(), "{name} implies something");
            for other in CATALOGUE {
                assert!(
                    !other.implies.contains(&name),
                    "{} implies {name}",
                    other.name
                );
            }
        }
    }

    #[test]
    fn an_unknown_scope_is_reported_by_name() {
        let error = validate_all(["campaigns:read", "campaigns:destroy", "nope"])
            .expect_err("two names are unknown");
        assert_eq!(
            error.iter().map(|e| e.value.as_str()).collect::<Vec<_>>(),
            ["campaigns:destroy", "nope"]
        );
        assert!(validate_all(["campaigns:read", "leads:write"]).is_ok());
    }

    #[test]
    fn holding_write_satisfies_a_read_check() {
        let granted = vec!["campaigns:write".to_owned()];
        assert!(holds(&granted, "campaigns:write"));
        assert!(holds(&granted, "campaigns:read"));
        assert!(!holds(&granted, "campaigns:launch"));
        assert!(!holds(&granted, "leads:read"));
    }

    #[test]
    fn expansion_never_duplicates_and_ignores_unknown_names() {
        let granted = vec![
            "campaigns:write".to_owned(),
            "campaigns:read".to_owned(),
            "not_a_scope".to_owned(),
        ];
        let expanded = expand(&granted);
        assert_eq!(expanded, ["campaigns:write", "campaigns:read"]);
    }

    #[test]
    fn a_key_is_the_intersection_of_its_scopes_and_its_creators_role() {
        let granted = vec!["members:write".to_owned()];

        // An admin minted it: both halves pass.
        assert!(grants(&granted, Role::Admin, Permission::MemberWrite));

        // The creator was demoted to editor. The scope is still on the row, and
        // the key is still refused — this is the check that makes the snapshot
        // in `api_key.granted_role` worth storing.
        assert!(!grants(&granted, Role::Editor, Permission::MemberWrite));

        // A scope it does not hold is refused even for an owner.
        assert!(!grants(&granted, Role::Owner, Permission::BillingWrite));
    }

    #[test]
    fn a_key_with_no_scopes_authenticates_and_is_refused_everywhere() {
        // design-api.md §2.3: "A key with zero scopes is legal and useless."
        let none: Vec<String> = Vec::new();
        for permission in Permission::ALL {
            assert!(!grants(&none, Role::Owner, *permission));
        }
    }

    #[test]
    fn no_role_may_grant_a_scope_it_does_not_hold() {
        for role in Role::ALL {
            for name in grantable_by(role) {
                let scope = lookup(name).expect("catalogued");
                assert!(super::super::permission::allows(role, scope.permission));
            }
        }
        // A viewer cannot mint an admin-grade key.
        let escalated = escalations(
            &["members:write".to_owned(), "inbox:read".to_owned()],
            Role::Viewer,
        );
        assert_eq!(escalated, ["members:write"]);
        assert!(escalations(&["inbox:read".to_owned()], Role::Viewer).is_empty());
    }

    #[test]
    fn an_owner_may_grant_every_scope_in_the_catalogue() {
        assert_eq!(grantable_by(Role::Owner).len(), CATALOGUE.len());
    }

    #[test]
    fn every_scope_maps_to_a_permission_that_some_role_holds() {
        for scope in CATALOGUE {
            assert!(
                scope.permission.minimum_role().is_some(),
                "{} maps to an unreachable permission",
                scope.name
            );
        }
    }
}
