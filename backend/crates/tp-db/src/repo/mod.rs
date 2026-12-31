//! One module per aggregate. Row structs (`…Row`) live beside their queries.
//!
//! Module registration is owned by WP-01 and pre-written so no later package
//! edits this file (SPEC.md §5.0 rule 2). Each submodule is owned by the
//! package that owns its aggregate.
//!
//! # The tenancy rule every module here follows
//!
//! design-backend.md §6.5, restated because it is the one that matters:
//!
//! 1. A function that touches tenant data takes the workspace as its first
//!    argument after the executor. There is no `fn get(id: LeadId)`; there is
//!    `fn get(ex, ws: WorkspaceId, id: LeadId)`.
//! 2. Its SQL names `workspace_id = $1` as its first predicate, even though
//!    row-level security would filter it anyway. Two independent mechanisms,
//!    because the RLS policy is invisible in the query text and the predicate
//!    is invisible to the database's own enforcement.
//! 3. A statement that legitimately crosses tenants is annotated
//!    `// outhey:cross-tenant-ok <reason>` so the security pass can review
//!    the complete set rather than rediscover it. The marker opens a plain
//!    `//` comment directly above the statement or its function — not a `///`
//!    doc comment, and not the SQL `--` spelling this paragraph used to show.
//!    That is not style: `repo/tracking_domain.rs` once carried
//!    `/// -- outhey:cross-tenant-ok …`, which reads as an annotation and is
//!    invisible to every tool that looks for one.
//!
//!    A reason is not a passing grade. `crates/tp-db/tests/cross_tenant_sql.rs`
//!    checks the sentence against the SQL: no statement may short-circuit its
//!    own predicate (`true or`, `or true`, `1=1`), an annotation may not be
//!    detached from the statement it describes, a reason that claims a
//!    predicate must name it, and "registered in `rls_exempt_table`" is checked
//!    against the migration that registers it. Task #62 shipped
//!    `where (true or admin_workspace_id = $1 …)` *with* an annotation saying
//!    the predicate named both facts; presence-checking found nothing wrong.

pub mod ai_prompt;
pub mod analytics;
pub mod api_key;
pub mod audit;
pub mod automation;
pub mod billing;
// The bounce aggregate. `repo/bounce.rs` has existed since migration 0114 and
// was never declared here, so `record` was unreachable and nothing could write
// a bounce row — the same way `complaint` sat empty below. A recorder no caller
// can name is a safety rail that reads healthy because it is disconnected.
pub mod bounce;
pub mod brief;
pub mod campaign;
// The abuse-report aggregate. Declared here rather than attached from elsewhere
// because a table nothing can reach is a table nothing writes, and that is
// precisely how `complaint` sat empty while the rule that reads it shipped.
pub mod complaint;
pub mod contact_tools;
pub mod crm_sync;
pub mod custom_field;
pub mod deal;
pub mod domain;
pub mod event;
pub mod file;
pub mod health_signal;
pub mod idempotency;
pub mod import_batch;
pub mod incident;
pub mod job;
pub mod lead;
pub mod lead_label;
pub mod lead_list;
pub mod mailbox;
pub mod mailbox_oauth;
pub mod message;
// The send-path event log. `repo/message_event.rs` was written and never
// declared here — the third instance of the defect the two comments above
// record, and the most consequential one: `message_event` is the *denominator*
// of every rate in `analytics::measure_rule_window`. While the file was
// orphaned it was not compiled at all, so `record` could not be called, no
// `sent` row could exist, every protection window measured a sample of zero,
// and `BOUNCE-CAMPAIGN` returned `InsufficientSample` no matter how many
// bounces were recorded.
//
// Declaring it compiles and lints the module and runs its constraint test. It
// does **not** give it a caller: the send path still writes no `sent` or
// `bounced` event, so the auto-pause is still structurally unreachable. See
// README.md — that gap is stated there rather than implied.
pub mod message_event;
pub mod notification;
pub mod oidc;
pub mod presence;
pub mod provider;
pub mod provider_batch;
pub mod rate_limit;
// Public share links and their access log. `report_share_link` and
// `report_share_access` have existed since migration 0143 and no Rust file in
// this workspace named either of them, while `TP_ENABLE_PUBLIC_SHARE_LINKS`
// defaulted to **true** and the settings UI reported the feature as on. Two
// empty tables and a flag that says yes is the same defect as the orphaned
// modules above, arriving from the other direction.
pub mod report_schedule;
pub mod report_share;
pub mod scheduled_send;
pub mod segment;
pub mod sequence;
pub mod session;
pub mod subsequence;
pub mod suppression;
// The rotation every instance-wide sweep enumerates through, and the one
// per-tick page size they all share. Before it, eight sweeps each named their
// own ceiling and every one of them read `order by id limit N` with no cursor,
// so each tick re-visited the oldest N workspaces and the estate past N was
// never swept at all.
pub mod sweep;
pub mod tag;
pub mod thread;
// The rewritten-link registry. `tracked_link` is the table the click
// redirector reads its destination out of, and until the send path rewrote a
// URL nothing ever wrote a row — so `/c/<token>` could only ever resolve to
// "no such link". The writer is `tp_app::services::send`.
pub mod tracked_link;
pub mod tracking_domain;
pub mod user;
pub mod verification;
pub mod warmup;
pub mod warmup_log;
pub mod webhook;
pub mod workspace;
pub mod workspace_group;

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    /// Every `src/repo/*.rs` file must actually be part of the crate.
    ///
    /// This is the test three separate defects in this directory wanted.
    /// `bounce.rs`, `complaint.rs` and `message_event.rs` were each written in
    /// full and joined to the crate by nothing. An unattached module is not
    /// part of the crate: it is not compiled, so its queries cannot be called,
    /// clippy never sees it, its `#[cfg(test)]` tests never run, and the table
    /// it owns stays empty while the feature that reads that table ships and
    /// reports healthy. `message_event.rs` did not even compile when it was
    /// finally declared — two type errors — which is the measure of how long
    /// it had been outside the build.
    ///
    /// Nothing else catches this. A `grep` for callers finds none and looks
    /// like an ordinary unfinished feature; the build is green either way.
    ///
    /// # Two legitimate ways in
    ///
    /// A file counts as attached if it is either declared `pub mod <name>;`
    /// here, or pulled in from a sibling with `#[path = "<name>.rs"]` — which
    /// is how `invite.rs` and `member.rs` hang off `workspace.rs` and
    /// `agent.rs` hangs off `thread.rs`. Both are real; only "neither" is the
    /// bug. Declaring a `#[path]`-attached file here as well is *also* a bug
    /// (clippy's `duplicate_mod`), so this test must not push anyone toward it.
    #[test]
    fn every_repo_module_on_disk_is_part_of_the_crate() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/repo");

        let mut sources: Vec<String> = Vec::new();
        let mut files: Vec<String> = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("the repo directory is readable") {
            let path = entry.expect("a directory entry is readable").path();
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            sources.push(std::fs::read_to_string(&path).expect("a repo source file is readable"));
            if let Some(stem) = path.file_stem().and_then(|name| name.to_str())
                && stem != "mod"
            {
                files.push(stem.to_owned());
            }
        }

        let mut attached: BTreeSet<&str> = BTreeSet::new();
        for source in &sources {
            for line in source.lines() {
                let line = line.trim();
                // `pub mod name;` in this file.
                if let Some(name) = line
                    .strip_prefix("pub mod ")
                    .and_then(|rest| rest.strip_suffix(';'))
                {
                    attached.insert(name);
                }
                // `#[path = "name.rs"]` on a sibling's submodule declaration.
                if let Some(rest) = line.strip_prefix("#[path = \"")
                    && let Some(name) = rest
                        .strip_suffix("\"]")
                        .and_then(|file| file.strip_suffix(".rs"))
                {
                    attached.insert(name);
                }
            }
        }

        let mut orphaned: Vec<&String> = files
            .iter()
            .filter(|stem| !attached.contains(stem.as_str()))
            .collect();
        orphaned.sort();

        assert!(
            orphaned.is_empty(),
            "these files exist in src/repo/ and nothing attaches them, so they are not part of \
             the crate and are not compiled: {orphaned:?}. Their queries cannot be called and \
             the tables they own will silently stay empty. Add `pub mod <name>;` above — or, \
             if the module belongs under a sibling aggregate, `#[path = \"<name>.rs\"]` there. \
             Do not do both: that is clippy's `duplicate_mod`."
        );
    }
}
