//! RLS coverage assertions and database-role checks.
//!
//! Stub created by WP-01 so the module tree is complete (SPEC.md §5.0 rule 1).
//! Owned by WP-02.
//!
//! **`WorkspaceScope` and the `app.*` session settings are not here.** They
//! live in [`crate::tx`] and [`crate::pool`], because the tenancy context is a
//! property of the transaction and must be applied where transactions begin,
//! and cleared where connections are released. Adding a second `WorkspaceScope`
//! here would give the codebase two ways to set the boundary and one of them
//! would eventually be wrong; extend `tx::WorkspaceScope` instead.
//!
//! What belongs here: the boot-time and CI assertions — every workspace-scoped
//! table has a policy or a row in `rls_exempt_table`, every partition inherits
//! the hardening `tp_harden_partition` applies, and the application role is
//! `nobypassrls` and not the table owner.

#[cfg(test)]
mod tests {
    use crate::migrate::MIGRATOR;

    /// One `create policy` statement, as the migration tree spells it.
    #[derive(Debug)]
    struct Policy {
        /// The migration it was created in, for a failure message that points
        /// somewhere.
        version: i64,
        /// The policy name.
        name: String,
        /// Everything from `create policy` to the terminating semicolon,
        /// lowercased with `--` comments removed.
        body: String,
    }

    /// Drop `--` comments, so prose about a policy is never mistaken for one.
    ///
    /// Migration files here carry long explanatory headers that quote policy
    /// expressions verbatim; without this a comment could satisfy — or break —
    /// an assertion below.
    fn strip_line_comments(sql: &str) -> String {
        let mut out = String::with_capacity(sql.len());
        for line in sql.lines() {
            let code = line.split_once("--").map_or(line, |(before, _)| before);
            out.push_str(code);
            out.push('\n');
        }
        out
    }

    /// Every `create policy … on <table>` statement in the embedded migrations.
    ///
    /// The table name is matched whole, so `workspace` does not also collect
    /// the policies on `workspace_preference` or `workspace_group`.
    fn policies_on(table: &str) -> Vec<Policy> {
        let mut found = Vec::new();
        for migration in MIGRATOR.iter() {
            let sql = strip_line_comments(migration.sql.as_str()).to_lowercase();
            for statement in sql.split(';') {
                let mut words = statement.split_whitespace();
                if words.next() != Some("create") || words.next() != Some("policy") {
                    continue;
                }
                let Some(name) = words.next() else { continue };
                if words.next() != Some("on") || words.next() != Some(table) {
                    continue;
                }
                found.push(Policy {
                    version: migration.version,
                    name: name.to_owned(),
                    body: statement.trim().to_owned(),
                });
            }
        }
        found
    }

    #[test]
    fn workspace_is_readable_under_the_system_scope() {
        // Every instance-wide sweep in the product starts by listing
        // workspaces on a `WorkspaceScope::system()` connection: the boot-time
        // encryption-keyring coverage check, the retention tick, the analytics
        // rollup sweep, and the resolution of a group-scoped API key. RLS is
        // FORCED and `outhey_app` is `nobypassrls`, so if no policy on
        // `workspace` names `tp_is_system()` every one of those reads returns
        // zero rows — and each caller reads that as "nothing to do" and reports
        // success. The keyring check is the one that hurts: it would log that
        // it covered every stored key version having inspected nothing, which
        // is the exact vacuous pass `crypto::rotate`'s own doc comment warns
        // about, and PRODUCT.md's honesty rules forbid.
        let policies = policies_on("workspace");
        assert!(
            !policies.is_empty(),
            "`workspace` must have at least one policy; RLS is forced on it"
        );
        assert!(
            policies
                .iter()
                .any(|policy| policy.body.contains("tp_is_system()")),
            "no policy on `workspace` admits `tp_is_system()`, so every \
             instance-wide sweep silently sees zero workspaces. Found: {:?}",
            policies
                .iter()
                .map(|policy| (policy.version, policy.name.as_str()))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_system_scope_reads_workspace_but_never_writes_it() {
        // Least privilege, and the reason the arm is a second policy rather
        // than a wider one: permissive policies OR together per command, so a
        // `for all` system arm would also widen USING for UPDATE and DELETE —
        // handing any system-scope connection the ability to delete every
        // workspace row in the instance. Nothing needs that. Workspace
        // mutation stays inside the tenant's own scope.
        for policy in policies_on("workspace") {
            if !policy.body.contains("tp_is_system()") {
                continue;
            }
            assert!(
                policy.body.contains("for select"),
                "policy `{}` (migration {}) gives the system scope more than \
                 read access to `workspace`",
                policy.name,
                policy.version
            );
            assert!(
                !policy.body.contains("with check"),
                "policy `{}` (migration {}) lets the system scope write to \
                 `workspace`",
                policy.name,
                policy.version
            );
        }
    }
}
