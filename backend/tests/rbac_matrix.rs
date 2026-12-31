//! The authorization matrix, exhaustively, as pure logic.
//!
//! No database, no HTTP, no clock. Every decision this file asserts is one the
//! product makes on every request, and the reason they are testable this way is
//! that `tp_domain::auth` was built with no I/O in it — the whole point of that
//! constraint was to make "who may do what" a table somebody can read and a
//! test can enumerate, rather than behaviour that emerges from six layers.
//!
//! Four properties, and each of them is a real bug class:
//!
//! 1. **The matrix is total and stable.** Every `(role, permission)` pair has
//!    an answer, and the answer a route guard gives matches the answer the
//!    matrix gives. A guard that disagreed anywhere is either a privilege
//!    escalation or a silent lockout.
//! 2. **A key's power is `scopes ∩ role`.** Both halves must pass. Demoting the
//!    person who minted a key narrows the key; it does not leave it stronger
//!    than they are (design-api.md §2.4).
//! 3. **The credential-minting surface is closed to keys.** No scope set opens
//!    workspace deletion or ownership transfer (design-api.md §2.6).
//! 4. **A refusal names something true.** The role in an
//!    `insufficient_role` genuinely holds the permission and is genuinely
//!    higher than the caller's; the scope in an `insufficient_scope` genuinely
//!    exists in the catalogue.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use tp_app::services::identity::{ApiKeyPrincipal, Principal, SessionPrincipal};
use tp_app::services::workspace::{KeyAccess, Tenant, key_access};
use tp_db::repo::workspace::SecurityPreferences;
use tp_db::{Actor, WorkspaceScope};
use tp_domain::auth::{Permission, Role, allows, scope as scope_rules};
use tp_domain::ids::{ApiKeyId, SessionId, UserId, WorkspaceId};

/// The two permissions no API key may ever exercise (design-api.md §2.6).
const SESSION_ONLY: [Permission; 2] = [Permission::WorkspaceDelete, Permission::OwnershipTransfer];

fn session() -> Principal {
    Principal::Session(Box::new(SessionPrincipal {
        session_id: SessionId::new(),
        user_id: UserId::new(),
        user_name: "Ana Rocha".to_owned(),
        user_email: "ana@acme.example".to_owned(),
        is_instance_admin: false,
        active_workspace_id: None,
        mfa_satisfied_at: None,
        elevated_until: None,
    }))
}

fn key(scopes: &[&str], granted_role: Role) -> Principal {
    Principal::ApiKey(Box::new(ApiKeyPrincipal {
        key_id: ApiKeyId::new(),
        public_id: "01J9X0H7K3Q8M2N5P6R7S8T9V0".to_owned(),
        workspace_id: Some(WorkspaceId::new()),
        workspace_group_id: None,
        scopes: scopes.iter().map(|name| (*name).to_owned()).collect(),
        granted_role,
        created_by_user_id: Some(UserId::new()),
    }))
}

fn tenant(role: Role) -> Tenant {
    let workspace = WorkspaceId::new();
    Tenant {
        workspace_id: workspace,
        role,
        scope: WorkspaceScope::authorized(workspace, Actor::User(UserId::new())),
        preferences: SecurityPreferences::default(),
    }
}

#[test]
fn every_role_and_permission_pair_has_the_answer_the_matrix_gives() {
    let principal = session();
    let mut checked = 0_usize;
    for role in Role::ALL {
        let tenant = tenant(role);
        for permission in Permission::ALL {
            assert_eq!(
                tenant.require(&principal, *permission).is_ok(),
                allows(role, *permission),
                "the route guard and the matrix disagree on {role} / {permission}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 4 * Permission::ALL.len());
    assert!(
        checked >= 4 * 40,
        "the matrix has shrunk; a permission was removed without a decision"
    );
}

#[test]
fn the_roles_are_a_ladder_and_nothing_is_granted_out_of_order() {
    // A stronger role holds everything a weaker one does. Without this the
    // ordering in the `workspace_role` enum — which `greatest(direct, group)`
    // depends on — would be decorative.
    for permission in Permission::ALL {
        let holders: Vec<Role> = Role::ALL
            .into_iter()
            .filter(|role| allows(*role, *permission))
            .collect();
        assert!(
            !holders.is_empty(),
            "{permission} is held by nobody, so it is unreachable"
        );
        let weakest = holders[0];
        for role in Role::ALL {
            assert_eq!(
                allows(role, *permission),
                role >= weakest,
                "{permission} is not held monotonically: {role} vs {weakest}"
            );
        }
    }
}

#[test]
fn a_viewer_is_exactly_the_parity_targets_va_role() {
    // "Work the inbox, adjust mailbox settings, see the numbers, touch nothing
    // that sends" (design-api.md §2.4).
    let tenant = tenant(Role::Viewer);
    let principal = session();

    for allowed in [
        Permission::WorkspaceRead,
        Permission::MemberRead,
        Permission::MailboxRead,
        Permission::MailboxSettingsWrite,
        Permission::InboxRead,
        Permission::InboxWrite,
        Permission::InboxSend,
        Permission::AnalyticsRead,
    ] {
        assert!(tenant.require(&principal, allowed).is_ok(), "{allowed}");
    }
    for refused in [
        Permission::CampaignWrite,
        Permission::CampaignLaunch,
        Permission::LeadWrite,
        Permission::LeadExport,
        Permission::MailboxConnect,
        Permission::DomainWrite,
        Permission::MemberWrite,
        Permission::InviteWrite,
        Permission::ApiKeyWrite,
        Permission::AuditRead,
        Permission::BillingRead,
        Permission::WorkspaceWrite,
        Permission::WorkspaceDelete,
        Permission::OwnershipTransfer,
    ] {
        assert!(tenant.require(&principal, refused).is_err(), "{refused}");
    }
}

#[test]
fn only_the_owner_may_delete_the_workspace_or_move_ownership() {
    // The two actions an admin must not be able to take against the owner.
    let principal = session();
    for role in [Role::Viewer, Role::Editor, Role::Admin] {
        for permission in SESSION_ONLY {
            assert!(
                tenant(role).require(&principal, permission).is_err(),
                "{role} reached {permission}"
            );
        }
    }
    for permission in SESSION_ONLY {
        assert!(tenant(Role::Owner).require(&principal, permission).is_ok());
    }
}

#[test]
fn a_refusal_always_names_a_role_that_is_higher_and_that_actually_holds_it() {
    use tp_app::services::identity::AuthError;
    let principal = session();
    // Counted, because every assertion in this test lives inside an `if let`
    // arm: if `require` stopped returning `InsufficientRole` — renamed variant,
    // refusals rerouted through `Forbidden`, a matrix that accidentally allows
    // everything — the loop would match nothing and the test would pass having
    // checked nothing at all. A conditional assertion is only as good as the
    // proof that its condition is reachable.
    let mut refusals = 0_u32;
    for role in Role::ALL {
        let tenant = tenant(role);
        for permission in Permission::ALL {
            if let Err(AuthError::InsufficientRole { required }) =
                tenant.require(&principal, *permission)
            {
                refusals = refusals.saturating_add(1);
                assert!(
                    required > role,
                    "{permission}: refusing {role} by naming {required} is not a step up"
                );
                assert!(
                    allows(required, *permission),
                    "{permission}: the refusal names {required}, which does not hold it either"
                );
            }
        }
    }
    assert!(
        refusals > 0,
        "no role/permission pair produced an InsufficientRole refusal, so this test \
         asserted nothing. Either the matrix now allows everything, or refusals no \
         longer use that variant."
    );
}

#[test]
fn a_keys_power_is_the_intersection_of_its_scopes_and_its_snapshotted_role() {
    let tenant = tenant(Role::Owner);

    // Scope present, role sufficient: allowed.
    let good = key(&["campaigns:write"], Role::Admin);
    assert!(tenant.require(&good, Permission::CampaignWrite).is_ok());
    // `write` implies `read` on the same resource, so the client need not list
    // both.
    assert!(tenant.require(&good, Permission::CampaignRead).is_ok());
    // `campaigns:launch` is deliberately separate: building a campaign must not
    // let an integration start sending.
    assert!(tenant.require(&good, Permission::CampaignLaunch).is_err());

    // Scope present, snapshotted role too low: refused. This is the demotion
    // path — a key must never outlive its creator's authority.
    let demoted = key(&["members:write"], Role::Editor);
    assert!(tenant.require(&demoted, Permission::MemberWrite).is_err());

    // Role sufficient, scope absent: refused.
    let unscoped = key(&["leads:read"], Role::Owner);
    assert!(tenant.require(&unscoped, Permission::MemberWrite).is_err());
}

#[test]
fn a_key_with_no_scopes_authenticates_and_is_refused_everywhere() {
    // "Legal and useless. Useful as a liveness probe credential."
    let tenant = tenant(Role::Owner);
    let inert = key(&[], Role::Owner);
    for permission in Permission::ALL {
        assert!(tenant.require(&inert, *permission).is_err(), "{permission}");
    }
}

#[test]
fn the_workspaces_own_role_still_caps_a_key_that_claims_more() {
    // The key's snapshotted role is one half; the caller's effective role in
    // *this* workspace is the other. The weaker of the two wins.
    let viewer_workspace = tenant(Role::Viewer);
    let strong = key(&["campaigns:write"], Role::Owner);
    assert!(
        viewer_workspace
            .require(&strong, Permission::CampaignWrite)
            .is_err()
    );
}

#[test]
fn no_scope_set_whatsoever_opens_the_session_only_surface() {
    // The exhaustive version: a key holding *every* scope an owner could grant
    // still cannot delete the workspace or move ownership.
    let tenant = tenant(Role::Owner);
    let every_scope: Vec<&str> = scope_rules::grantable_by(Role::Owner);
    assert!(
        !every_scope.is_empty(),
        "an owner must be able to grant something"
    );
    let omnipotent = key(&every_scope, Role::Owner);

    for permission in SESSION_ONLY {
        assert_eq!(key_access(permission), KeyAccess::SessionOnly);
        assert!(
            tenant.require(&omnipotent, permission).is_err(),
            "{permission} was reachable by a key"
        );
    }
    // And every other permission an owner holds *is* reachable, so the closure
    // above is targeted rather than a blanket refusal.
    let reachable = Permission::ALL
        .iter()
        .filter(|permission| !SESSION_ONLY.contains(permission))
        .filter(|permission| tenant.require(&omnipotent, **permission).is_ok())
        .count();
    assert!(
        reachable >= 30,
        "a fully scoped owner key should reach most of the API; reached {reachable}"
    );
}

#[test]
fn every_permission_is_either_scoped_or_deliberately_closed_to_keys() {
    for permission in Permission::ALL {
        match key_access(*permission) {
            KeyAccess::Scope(name) => assert!(
                scope_rules::lookup(name).is_some(),
                "{permission} maps to `{name}`, which is not in the catalogue"
            ),
            KeyAccess::SessionOnly => assert!(
                SESSION_ONLY.contains(permission),
                "{permission} is unreachable by any key and is not on the session-only list"
            ),
        }
    }
}

#[test]
fn a_key_may_never_be_minted_with_a_scope_its_creator_does_not_hold() {
    // Key minting must not be a privilege-escalation primitive
    // (design-api.md §2.3, `403 scope_escalation`).
    for role in Role::ALL {
        let allowed = scope_rules::grantable_by(role);
        assert!(
            scope_rules::escalations(
                &allowed
                    .iter()
                    .map(|name| (*name).to_owned())
                    .collect::<Vec<_>>(),
                role
            )
            .is_empty(),
            "{role} may not grant what it holds"
        );

        // Anything a stronger role holds and this one does not is an escalation
        // and is reported by name.
        let stronger = scope_rules::grantable_by(Role::Owner);
        let beyond: Vec<String> = stronger
            .iter()
            .filter(|name| !allowed.contains(name))
            .map(|name| (*name).to_owned())
            .collect();
        let reported = scope_rules::escalations(&beyond, role);
        assert_eq!(
            reported.len(),
            beyond.len(),
            "{role}: every over-reach must be named, not just the first"
        );
    }
}

#[test]
fn a_group_grant_raises_a_membership_and_never_lowers_it() {
    // `greatest(direct, group)`, so revoking agency access cannot silently lock
    // somebody out of a workspace they were individually invited to.
    for direct in Role::ALL {
        for group in Role::ALL {
            let effective = Role::max_of(direct, group);
            assert!(effective >= direct);
            assert!(effective >= group);
            for permission in Permission::ALL {
                if allows(direct, *permission) {
                    assert!(
                        allows(effective, *permission),
                        "a group grant removed {permission} from a {direct}"
                    );
                }
            }
        }
    }
}

#[test]
fn owner_is_never_invitable_and_an_admin_needs_the_workspaces_permission() {
    for role in Role::ALL {
        assert!(!role.may_grant(Role::Owner, true));
        assert!(!role.may_grant(Role::Owner, false));
    }
    assert!(Role::Admin.may_grant(Role::Admin, true));
    assert!(!Role::Admin.may_grant(Role::Admin, false));
    assert!(Role::Owner.may_grant(Role::Admin, false));
    for weak in [Role::Editor, Role::Viewer] {
        for target in Role::ALL {
            assert!(!weak.may_grant(target, true), "{weak} -> {target}");
        }
    }
}
