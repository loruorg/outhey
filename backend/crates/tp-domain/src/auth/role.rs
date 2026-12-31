//! The four roles: owner > admin > editor > viewer (SPEC.md §3.2).
//!
//! The ordering is not decoration. `0004_tenancy_workspace.sql` declares
//!
//! ```sql
//! create type workspace_role as enum ('viewer', 'editor', 'admin', 'owner');
//! ```
//!
//! in ascending order specifically so that the effective role of a user who
//! holds both a direct membership and a group grant is `greatest(direct,
//! group)` — one SQL expression rather than a `CASE` ladder (design-api.md
//! §4.3.6). [`Ord`] here is derived in the same order, so the Rust side and the
//! SQL side agree by construction, and [`Role::max_of`] is the in-process half
//! of that `greatest`.
//!
//! A group grant can therefore **raise** but never **lower** a direct
//! membership. Revoking agency access cannot silently lock somebody out of a
//! workspace they were individually invited to.

use core::fmt;
use core::str::FromStr;

/// A member's role inside one workspace.
///
/// Ordered weakest-first. Comparison is meaningful: `role >= Role::Admin` reads
/// as "at least an admin", and matches the `workspace_role` enum's own order.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type))]
#[cfg_attr(
    feature = "sqlx",
    sqlx(type_name = "workspace_role", rename_all = "snake_case")
)]
pub enum Role {
    /// The parity target's "View / VA Access": work the inbox, adjust mailbox
    /// settings, read the numbers, touch nothing that sends.
    Viewer,
    /// Everything operational — campaigns, leads, mailboxes — and nothing
    /// administrative.
    Editor,
    /// Team, settings, integrations, keys, billing. Cannot delete the
    /// workspace and cannot transfer ownership.
    Admin,
    /// Everything, including deleting the workspace.
    Owner,
}

impl Role {
    /// Every role, weakest first. The order the API lists them in.
    pub const ALL: [Self; 4] = [Self::Viewer, Self::Editor, Self::Admin, Self::Owner];

    /// The wire and column value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
            Self::Admin => "admin",
            Self::Owner => "owner",
        }
    }

    /// Parse the wire value. `None` for anything else — an unknown role is a
    /// `400`, never a silent downgrade to `viewer`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "viewer" => Some(Self::Viewer),
            "editor" => Some(Self::Editor),
            "admin" => Some(Self::Admin),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }

    /// The effective role when a user holds two grants — a direct membership
    /// and a workspace-group grant.
    ///
    /// The in-process half of `greatest(direct_role, group_role)`
    /// (design-api.md §4.3.6).
    #[must_use]
    pub fn max_of(a: Self, b: Self) -> Self {
        if a >= b { a } else { b }
    }

    /// Is this role at least `required`?
    #[must_use]
    pub fn at_least(self, required: Self) -> bool {
        self >= required
    }

    /// May a member holding this role hand out `target` in an invitation?
    ///
    /// `owner` is never invitable — ownership transfers explicitly, through
    /// `POST /workspaces/{id}/transfer_ownership`, so the audit log always
    /// carries a deliberate transfer rather than an inferred one
    /// (design-api.md §4.4.2, and the `invite.role <> 'owner'` check in
    /// `0009_tenancy_invite.sql`).
    ///
    /// `admins_can_invite_admins` is the workspace preference of the same name;
    /// an owner is never subject to it.
    #[must_use]
    pub fn may_grant(self, target: Self, admins_can_invite_admins: bool) -> bool {
        if matches!(target, Self::Owner) {
            return false;
        }
        match self {
            Self::Owner => true,
            Self::Admin => target < Self::Admin || admins_can_invite_admins,
            Self::Editor | Self::Viewer => false,
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A role name the product does not have.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{value}` is not a role: expected one of viewer, editor, admin, owner")]
pub struct RoleParseError {
    /// What was supplied. Not a secret.
    pub value: String,
}

impl FromStr for Role {
    type Err = RoleParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value).ok_or_else(|| RoleParseError {
            value: value.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ordering_matches_the_postgres_enum_declaration_order() {
        // 0004_tenancy_workspace.sql declares ('viewer','editor','admin','owner')
        // ascending so that greatest(direct, group) is the effective role. If
        // this assertion ever fails, `Role::max_of` and the SQL `greatest`
        // disagree and a group grant can silently demote somebody.
        assert!(Role::Viewer < Role::Editor);
        assert!(Role::Editor < Role::Admin);
        assert!(Role::Admin < Role::Owner);
        assert_eq!(
            Role::ALL.map(Role::as_str),
            ["viewer", "editor", "admin", "owner"]
        );
    }

    #[test]
    fn every_role_round_trips_through_its_wire_value() {
        for role in Role::ALL {
            assert_eq!(Role::parse(role.as_str()), Some(role));
            assert_eq!(role.as_str().parse::<Role>(), Ok(role));
        }
    }

    #[test]
    fn an_unknown_role_is_refused_rather_than_downgraded() {
        assert_eq!(Role::parse("superuser"), None);
        assert_eq!(Role::parse("Owner"), None, "case is significant");
        assert_eq!(Role::parse(""), None);
        assert!("va".parse::<Role>().is_err());
    }

    #[test]
    fn a_group_grant_raises_but_never_lowers_a_direct_membership() {
        assert_eq!(Role::max_of(Role::Viewer, Role::Admin), Role::Admin);
        assert_eq!(Role::max_of(Role::Admin, Role::Viewer), Role::Admin);
        assert_eq!(Role::max_of(Role::Owner, Role::Admin), Role::Owner);
        for a in Role::ALL {
            for b in Role::ALL {
                let effective = Role::max_of(a, b);
                assert!(effective >= a && effective >= b);
            }
        }
    }

    #[test]
    fn owner_is_never_invitable_by_anyone() {
        for role in Role::ALL {
            assert!(!role.may_grant(Role::Owner, true));
            assert!(!role.may_grant(Role::Owner, false));
        }
    }

    #[test]
    fn an_admin_may_only_mint_another_admin_when_the_workspace_allows_it() {
        assert!(Role::Admin.may_grant(Role::Admin, true));
        assert!(!Role::Admin.may_grant(Role::Admin, false));
        // The lower grants are unaffected by the preference.
        assert!(Role::Admin.may_grant(Role::Editor, false));
        assert!(Role::Admin.may_grant(Role::Viewer, false));
        // An owner is never subject to it.
        assert!(Role::Owner.may_grant(Role::Admin, false));
    }

    #[test]
    fn an_editor_or_viewer_may_grant_nothing() {
        for granter in [Role::Editor, Role::Viewer] {
            for target in Role::ALL {
                assert!(!granter.may_grant(target, true), "{granter} -> {target}");
            }
        }
    }

    #[test]
    fn at_least_reads_the_way_a_route_guard_needs() {
        assert!(Role::Owner.at_least(Role::Admin));
        assert!(Role::Admin.at_least(Role::Admin));
        assert!(!Role::Editor.at_least(Role::Admin));
        assert!(Role::Viewer.at_least(Role::Viewer));
    }
}
