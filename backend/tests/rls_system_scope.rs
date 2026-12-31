//! Can the application role actually *reach* the rows its instance-wide sweeps
//! read?
//!
//! # The gap this closes, and why the two gates beside it do not
//!
//! Three separate things have to be true before tenant isolation is both
//! enforced and survivable, and until this file existed only two of them were
//! checked:
//!
//! 1. **The schema is hardened.** Every workspace-scoped table enables *and*
//!    forces row-level security — `tests/rls_posture.rs`.
//! 2. **Cross-tenant SQL is honest.** A statement annotated
//!    `outhey:cross-tenant-ok` says something true about its own predicate —
//!    `crates/tp-db/tests/cross_tenant_sql.rs`.
//! 3. **The sweeps can still see their rows.** A statement that legitimately
//!    crosses tenants has to *work* under the role the application connects as.
//!    **Nothing checked this**, and it was false for the tables this pass
//!    traced — the union of [`BLOCKED`] and [`FIXED_BY_DESCENT`], which share
//!    `mailbox_folder` — and for a list it could not classify ([`UNTRIAGED`]).
//!    Both counts are the array lengths; re-count them rather than trusting
//!    this sentence. Task #83 triaged all 23 names that were in [`UNTRIAGED`]:
//!    five were registry rot and were removed, one (`warmup_pool_member`) was
//!    measured to be a live blocker, and the rest carry a verdict in place —
//!    leaving 17 here. `warmup_pool_member` has since been repaired by
//!    migration `0208` and lives in [`FIXED_BY_DEFINER`].
//!
//! Both existing gates say so themselves. `rls_posture.rs` closes with "a
//! forced policy on a table the connecting role bypasses is still inert …
//! Until #69 lands, the honest summary is 'the schema is ready for RLS to
//! matter'." This file is the third leg.
//!
//! # Why the third leg is not implied by the other two
//!
//! `WorkspaceScope::system()` sets `app.actor_kind = 'system'` and leaves
//! `app.workspace_id` **empty**. It is documented as "not a bypass": it sees
//! only rows whose policy admits `tp_is_system()`, plus tables with no RLS. So
//! a sweep that reads a table whose only policy is the default
//! `workspace_id = tp_current_workspace()` sees **nothing** — `<anything> =
//! null` is `null`, never true. On eight of the nine traced tables
//! `workspace_id` is additionally `not null`, so not even a null row can match;
//! measured 2026-08-11, the exception is `file`, whose `workspace_id` is
//! nullable because avatar rows are instance-global (`rls_exempt_table`'s own
//! reason for `file` says so). The conclusion is the same either way — `null =
//! null` is also `null`.
//!
//! Today that failure is invisible, because the bundled `docker-compose.yaml`
//! builds `DATABASE_URL` from `POSTGRES_USER` (default `outhey`), and that
//! account is `rolsuper = t`, `rolbypassrls = t` (measured on a clean database,
//! 2026-08-11). It is *also* the database owner, but that is not what does it:
//! every workspace-scoped table here forces RLS, which binds the owner —
//! measured, a non-superuser owner of a forced table sees zero rows with no
//! `app.workspace_id` set, and one with it set. The `SUPERUSER`/`BYPASSRLS`
//! pair is the exemption. So every one of these sweeps returns its rows on
//! every deployment that has ever run — and would return **zero** the moment
//! the deployment did the correct thing and connected as `outhey_app`.
//!
//! That asymmetry is the whole defect. The migrations build `outhey_app`
//! (`0001_foundation.sql`); 33 of them name it and **29** contain a
//! `… to outhey_app` grant (measured 2026-08-11 —
//! `grep -lie 'to outhey_app' migrations/*.sql | wc -l`; the other four
//! mention it only in comments). `0195` and `0200` exist *only* because the app
//! is not meant to be superuser. No deployment file mentions the role:
//! `grep -rn outhey_app deploy docker-compose*.yaml .env.example` is empty,
//! and the same grep for `outhey` hits all four files.
//!
//! # This file records a defect rather than asserting the fix
//!
//! [`BLOCKED`] is a registry of sweeps that are measurably broken under
//! `outhey_app` right now. The tests assert that each one is **still**
//! broken, which reads backwards until you notice what it buys:
//!
//! * a new sweep that lands on an unreachable table fails
//!   [`no_cross_tenant_statement_reads_an_unregistered_unreachable_table`]
//!   rather than
//!   shipping silently, and
//! * **fixing** one fails [`every_blocked_sweep_is_still_blocked`], which is
//!   the prompt to move its entry to [`REACHABLE`] and delete the row.
//!
//! Both directions are a reviewable diff. That is the same shape as
//! `rls_exempt_table` and `UNIMPLEMENTED_TICKS`, and it is the honest way to
//! carry a known defect: an empty list would claim the problem is solved and a
//! deleted test would claim nobody looked.
//!
//! # What "fixed" turned out to look like — and why REACHABLE stayed empty
//!
//! Several original [`BLOCKED`] entries have since been repaired — the four
//! sweeps now in [`FIXED_BY_DESCENT`] — and **none of them moved to
//! [`REACHABLE`]**, which [`the_registries_are_disjoint`] asserts. (An
//! earlier draft said "four of the original seven"; that arithmetic describes a
//! state of the file that nothing in this tree records, since there is no
//! commit history to check it against. What is checkable is the present: six
//! [`BLOCKED`] entries, ten [`FIXED_BY_DESCENT`] rows,
//! [`REACHABLE`] holding no tenant table.) The prompt above assumed the fix
//! would be "give the table a `tp_is_system()` arm", which is what would make
//! it reachable. That is the wrong fix: it buys the sweep its rows by letting
//! *every* system-scoped connection read *every* tenant's campaigns, mailboxes
//! and warmup settings, which is the isolation this whole effort exists to
//! restore.
//!
//! The right fix — already in-tree twice, in `scheduler/mailbox_allowance.rs`
//! and `crypto/rotate.rs` — is to sweep `workspace`, the one table with a
//! SELECT-only system arm, under the bare scope, then descend into each
//! workspace under `WorkspaceScope::system_for` and read the tenant table
//! there. The table stays unreachable; the sweep starts working. Those live in
//! [`FIXED_BY_DESCENT`], whose test asserts **both** halves, and the second
//! half — a seeded row, read back as a real non-superuser member of
//! `outhey_app` — is the assertion that was false before and is true now.
//!
//! `file` is the one that resisted this shape, and it is still broken: see its
//! [`BLOCKED`] entry.
//!
//! # The descent does not always work, and `warmup_pool_member` was the proof
//!
//! Read the section above with this caveat, because the next agent will reach
//! for the descent and on one table it did not help. Ten of the eleven repairs
//! this effort has made were the same move: the statement ran under a bare
//! `WorkspaceScope::system()`, so it was given a per-workspace descent.
//! `repo::warmup::pool_members` was **already** descended — its job caller
//! builds `system_for(job.workspace_id)` — and it was still blind, because the
//! rows it needs belong to another tenant *on purpose*: an instance-scoped
//! warmup pool spans workspaces by construction. There is no workspace to
//! descend into that makes the roster whole.
//!
//! Its repair is migration `0208` and it is in [`FIXED_BY_DEFINER`], a third
//! kind of fix: the cross-tenant read moved **into** the database, behind
//! `SECURITY DEFINER` functions that take the caller's workspace and return
//! only what that workspace may see. No policy was widened, so the table is as
//! unreadable to a bare system scope as it ever was — which is why it is not in
//! [`REACHABLE`] and why [`the_registries_are_disjoint`] forbids it from being.
//!
//! # Measured, not read
//!
//! [`the_application_role_cannot_see_a_due_mailbox_folder`] is the one that
//! settles it. It seeds a real folder as the owner, then reads it back over a
//! second connection authenticated as a **non-superuser member of
//! `outhey_app`**, under exactly the scope `mailbox_sync` uses. The owner
//! must see it — that is the positive control, and without it "0 rows" would
//! prove only that the fixture failed.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
// One `eprintln!`, in [`signup`], for the same reason `tests/common/mod.rs`
// carries this allow: the signup it drives can be refused `503` by the instance
// audit chain-head budget under load, that refusal is the product working as
// designed, and a retry nobody can see is how a suite starts leaning on one.
#![allow(
    clippy::print_stderr,
    reason = "signup announces every 503 retry it had to make"
)]

mod common;

// The login role the measurement authenticates as, its password and the one
// statement that creates it — all from `common`, shared with
// `tests/rls_sweep_descent.rs` and `tests/rls_signed_download.rs`. Four test
// binaries racing to create one cluster-wide role is expected and is handled
// there; `common::restricted_probe_dsn` carries the measurement.
use common::{CREATE_PROBE_ROLE_SQL, RESTRICTED_PASSWORD, RESTRICTED_ROLE};

use sqlx::{PgPool, Row as _};

/// One table read under a **bare** [`tp_db::WorkspaceScope::system()`] — a
/// scope with `actor_kind = 'system'` and no `app.workspace_id`.
///
/// Reads made under `WorkspaceScope::system_for(workspace)` are deliberately
/// out of scope here: that scope sets `app.workspace_id`, so the ordinary
/// tenant policy admits them and there is nothing to check.
#[derive(Debug, Clone, Copy)]
struct SystemScopeRead {
    /// The table, as `pg_class.relname`.
    table: &'static str,
    /// Where the bare-system-scope read is, so a failure points somewhere.
    site: &'static str,
    /// What stops working when this table is invisible. Written as the
    /// user-visible symptom, not the stack frame — "inbound mail stops" is
    /// actionable and "`claim_due_folders` returns empty" is not.
    consequence: &'static str,
}

/// Sweeps that work as `outhey_app`: the table carries a `tp_is_system()`
/// policy arm, or carries no row-level security at all.
///
/// This list is the **positive control** for the whole file. If the query in
/// [`reachable_tables`] broke — a typo, a renamed function, a `pg_policy`
/// shape change — every table would look unreachable and
/// [`every_blocked_sweep_is_still_blocked`] would pass vacuously while
/// reporting a catastrophe. Asserting that these are reachable is what makes
/// the other direction mean something.
const REACHABLE: &[SystemScopeRead] = &[
    SystemScopeRead {
        table: "workspace",
        site: "jobs/analytics_rollup.rs, jobs/alert_evaluate.rs, jobs/retention.rs, \
               scheduler/mailbox_allowance.rs, crypto/rotate.rs",
        consequence: "every per-workspace descent starts here; without it the whole \
                      background estate reports success having visited nothing",
    },
    SystemScopeRead {
        table: "incident",
        site: "jobs/notification_digest.rs — incident::unnotified_since",
        consequence: "a paused campaign notifies nobody",
    },
    SystemScopeRead {
        table: "notification_delivery",
        site: "jobs/notification_digest.rs — pending_digests",
        consequence: "quiet-hours digests are never flushed",
    },
    SystemScopeRead {
        table: "stripe_meter_outbox",
        site: "jobs/usage_rollup.rs — oldest_unshipped_hour",
        consequence: "metered usage is never shipped to Stripe",
    },
    SystemScopeRead {
        table: "stripe_event",
        site: "services/billing.rs — claim_event, release_orphaned_events",
        consequence: "a webhook that arrived is never processed",
    },
    SystemScopeRead {
        table: "stripe_object_map",
        site: "services/billing.rs — workspace_for_customer, the fast path",
        consequence: "an inbound webhook falls back to walking the estate for every event; \
                      when the map is also missing the binding, see `workspace_subscription` \
                      in FIXED_BY_DESCENT",
    },
    // `webhook_delivery` was registered here, sited at "jobs/webhook_deliver.rs
    // — the stalled-delivery sweep". **That was wrong in both halves and is
    // deleted rather than corrected**, because a positive-control entry naming a
    // site that does not exist reads as checked and is worse than no entry.
    //
    // Measured on the tree, 2026-08-11: the sweep's statement never named
    // `webhook_delivery`. It joined `webhook` — which has no `tp_is_system()`
    // arm, so the entry recorded a *reachable* verdict for the very table that
    // was blocking the sweep. And no statement anywhere reads
    // `webhook_delivery` under a bare system scope: all five in
    // `repo/webhook.rs` (`record_attempt`, `list_deliveries`, `get_delivery`,
    // `attempts_made`, and the retention purge) key on `workspace_id = $1`.
    // The table does carry a `tp_is_system()` arm, so nothing about the schema
    // changed; what changed is that this file no longer claims a read that is
    // not there.
    //
    // The sweep's real bare-scope read is `job`, registered below. The two
    // tenant tables it now descends for are in FIXED_BY_DESCENT.
    SystemScopeRead {
        table: "retention_policy",
        site: "services/retention.rs",
        consequence: "retention never prunes and the disk grows forever",
    },
    SystemScopeRead {
        table: "job",
        site: "queue/claim.rs, queue/lease.rs, queue/archive.rs, queue/reaper.rs, and \
               jobs/webhook_deliver.rs — phase one of the stalled-delivery sweep, which \
               is the read the deleted `webhook_delivery` entry above was reaching for",
        consequence: "no worker can claim any job — the entire queue stops, and the \
                      stalled-delivery sweep sees no candidates to descend for",
    },
    SystemScopeRead {
        table: "api_key",
        site: "services/identity.rs — find_by_public_id",
        consequence: "every API key is rejected",
    },
];

/// Sweeps that are **broken** as `outhey_app`, measured on a database built
/// from the 100 shipped migrations.
///
/// Each entry has been confirmed by seeding a row as the owner and reading it
/// back as a non-superuser member of `outhey_app`: the owner sees it, the
/// application role sees zero. They are ordered by how loudly the product
/// breaks.
const BLOCKED: &[SystemScopeRead] = &[
    SystemScopeRead {
        table: "mailbox_folder",
        site: "repo/mailbox.rs — due_for_idle and claim_idle_lease, the IDLE supervisor",
        consequence: "latent: `services::imap::IdleSupervisor` is never constructed, so \
                      neither statement runs today. The inbound producer that DID run — \
                      `scheduler/mailbox_sync.rs` CLAIM_SQL — has been moved to a \
                      per-workspace descent and is in FIXED_BY_DESCENT. Wiring the \
                      supervisor without doing the same to it re-opens the defect.",
    },
    SystemScopeRead {
        table: "mailbox",
        site: "repo/mailbox.rs — due_for_probe, oauth_expiring_within (zero callers), \
               and the due_for_idle join",
        consequence: "latent: all three are dormant — the two probe/refresh sweeps have no \
                      caller at all and the IDLE supervisor is never constructed. The two \
                      live sweeps that joined it, mailbox_sync and warmup, now descend \
                      per workspace.",
    },
    SystemScopeRead {
        table: "file",
        site: "v1/files.rs — the v1 arm of `download_file`, which calls \
               file::find_signed; and jobs/export.rs — stored_archive(None, …)",
        consequence: "RESIDUAL, and bounded. The live defect — every signed download, data \
                      exports included, answering 410 Gone — was repaired under task #75 by \
                      putting the workspace inside the MAC'd token, so both endpoints now \
                      read under `system_for(workspace)`; see the `file` entry in \
                      FIXED_BY_DESCENT. What is left is the arm that verifies a token \
                      minted BEFORE that deploy: it names no workspace, so it still reads \
                      under a bare system scope and still answers 410 as `outhey_app`. \
                      That is unchanged pre-existing behaviour, not a new failure, and it \
                      expires with the last v1 token — LINK_TTL (6h) for a file link, \
                      DOWNLOAD_TTL (7d) for an export link. Delete the arm and this entry \
                      together.",
    },
    SystemScopeRead {
        table: "tracking_domain",
        site: "services/tracking_domain.rs — run_due_checks",
        consequence: "latent: the continuous DNS re-check sweep finds nothing. Not yet \
                      driven by a scheduler tick, so it is dormant rather than failing.",
    },
    SystemScopeRead {
        table: "domain",
        site: "repo/domain.rs — due_for_check (zero callers today)",
        consequence: "latent: annotated cross-tenant-ok for a DNS re-check scheduler that \
                      does not exist yet. It would return nothing on the day it is wired.",
    },
];

/// One sweep that **was** in [`BLOCKED`] and has been repaired by descending
/// per workspace, with the statement that proves it.
///
/// # Why these did not move to [`REACHABLE`]
///
/// Because they are still, correctly, unreachable under a bare system scope.
/// The tempting fix was to give `campaign`, `warmup_setting` and the rest a
/// `tp_is_system()` policy arm, which would have made them "reachable" and
/// moved the entry — and would also have let *any* system-scope connection in
/// the process read every tenant's campaigns. The isolation is the point.
///
/// The fix taken instead is the one already in-tree twice
/// (`scheduler/mailbox_allowance.rs`, `crypto/rotate.rs`): sweep `workspace`,
/// which has a SELECT-only system arm, under the bare scope; then re-enter each
/// workspace under `WorkspaceScope::system_for` and read the tenant table
/// there, where the ordinary policy admits it.
///
/// The `file` entry is the one exception to *how* the workspace is obtained,
/// and it is worth reading as a variation rather than a second pattern. The
/// signed-download endpoints have no workspace to descend from — the caller
/// presents a MAC and an id and nothing else — so task #75 put the workspace
/// **inside the MAC'd token**, and the handler re-enters
/// `WorkspaceScope::system_for` with a value this instance signed. Same second
/// half, same obligations below; only the source of the workspace differs.
///
/// So each entry carries **two** obligations, and
/// [`every_descended_sweep_reaches_its_row_and_only_its_own`] checks both:
///
/// 1. the table is *still* invisible to a bare system scope — the isolation was
///    not traded away for the fix; and
/// 2. the sweep's own statement, run as a non-superuser member of
///    `outhey_app` under `system_for(workspace)`, **returns the seeded row**.
///
/// Obligation 2 is the one that would have caught the original defect, and it
/// is the reason this registry holds SQL rather than only a table name.
#[derive(Debug, Clone, Copy)]
struct DescendedSweep {
    /// The tenant table the sweep reads, as `pg_class.relname`.
    table: &'static str,
    /// Where the descent lives now.
    site: &'static str,
    /// The sweep's predicate as a `count(*)`, taking the workspace as `$1`.
    ///
    /// A count and not the statement itself: the question is visibility, and a
    /// read answers it without moving a cursor or releasing a reservation. It
    /// must otherwise mirror the shipping predicate — a paraphrase that drifted
    /// would pass while the real sweep failed.
    count_sql: &'static str,
}

/// The sweeps repaired by descending per workspace: six under task #71 (plus
/// `file` under #75), and four more under task #78.
///
/// The count in this comment used to read "the four sweeps repaired under task
/// #71" and was left behind by two later tasks that added entries without
/// touching it. Measured on 2026-08-11 by counting the entries below: **ten**.
/// A registry whose own doc comment miscounts it is the failure mode this
/// tree keeps paying for, so the number is stated as a measurement and the
/// tasks are named.
const FIXED_BY_DESCENT: &[DescendedSweep] = &[
    DescendedSweep {
        table: "mailbox_folder",
        site: "scheduler/mailbox_sync.rs — CLAIM_SQL, the inbound producer",
        count_sql: "select count(*) from mailbox_folder f \
                      join mailbox m on m.id = f.mailbox_id \
                     where f.workspace_id = $1 and m.deleted_at is null \
                       and m.status = 'active' and f.role in ('inbox', 'junk') \
                       and f.sync_state <> 'paused' and f.next_sync_at <= now()",
    },
    DescendedSweep {
        table: "campaign",
        site: "jobs/campaign_plan.rs — campaign::active_ids",
        count_sql: "select count(*) from campaign \
                     where workspace_id = $1 and status = 'active' and deleted_at is null",
    },
    DescendedSweep {
        table: "warmup_setting",
        site: "jobs/warmup_send.rs — warmup::enabled_mailboxes",
        count_sql: "select count(*) from warmup_setting s \
                      join mailbox m on m.id = s.mailbox_id \
                       and m.workspace_id = s.workspace_id \
                     where s.workspace_id = $1 and s.enabled and s.pool_id is not null \
                       and m.deleted_at is null and m.status = 'active'",
    },
    DescendedSweep {
        table: "credit_reservation",
        site: "jobs/usage_rollup.rs — repo::sweep_expired_reservations",
        count_sql: "select count(*) from credit_reservation \
                     where workspace_id = $1 and state = 'held' and expires_at < now()",
    },
    DescendedSweep {
        table: "credit_balance",
        site: "jobs/usage_rollup.rs — the second leg of sweep_expired_reservations",
        count_sql: "select count(*) from credit_balance where workspace_id = $1",
    },
    // Task #75. The workspace comes from the signed token rather than from a
    // sweep of `workspace`, and the second half is identical: re-enter under
    // `system_for(workspace)` and read the tenant table there.
    //
    // The `id = $2` of the shipping statements is dropped here because this
    // runner binds only the workspace. That makes the predicate *broader* than
    // either call site, never narrower, so it cannot pass where the real read
    // fails on visibility — which is what this registry measures. The full
    // statements, with the id and through the router, are executed by
    // `tests/rls_signed_download.rs`.
    DescendedSweep {
        table: "file",
        site: "v1/files.rs — `download_file` -> file::find, and jobs/export.rs — \
               stored_archive(Some(workspace), …); the workspace arrives inside the token",
        count_sql: "select count(*) from file where workspace_id = $1 and deleted_at is null",
    },
    // Task #78, blocker 2. **Both** of these have to be here, and the pair is
    // the point rather than an accident of scheduling.
    //
    // The sweep's statement carried two tenant-table guards pointing in
    // opposite directions: an INNER JOIN on `webhook`, which an invisible row
    // turns into a silent zero, and a `not exists` over `webhook_dead_letter`,
    // which an invisible row turns into **true**. Measured: with a dead-letter
    // row seeded, the owner sees 1 and excludes the job; `outhey_app` under a
    // bare system scope sees 0 and admits it. Descending for the join alone
    // would have re-queued every already-dead-lettered event on every
    // 60-second tick, so a future edit that drops one of these two entries is
    // dropping half a fix.
    DescendedSweep {
        table: "webhook",
        site: "jobs/webhook_deliver.rs — ADMIT_SQL, phase two of the stalled-delivery sweep",
        count_sql: "select count(*) from webhook w where w.workspace_id = $1 and w.enabled",
    },
    DescendedSweep {
        table: "webhook_dead_letter",
        site: "jobs/webhook_deliver.rs — ADMIT_SQL's `not exists` guard, which failed OPEN",
        count_sql: "select count(*) from webhook_dead_letter d \
                      join webhook w on w.id = d.webhook_id \
                     where w.workspace_id = $1",
    },
    // Task #78, blocker 3. Not a sweep: a *resolution*, which is why the walk in
    // `services/billing.rs` pages through the whole estate instead of taking one
    // page from `repo::sweep::next_page`. The obligations this registry checks
    // are the same either way — the row is invisible to a bare system scope and
    // visible under `system_for(workspace)`.
    //
    // The exact `stripe_customer_id = $2` of the shipping statement is dropped
    // here because this runner binds only the workspace, which makes the
    // predicate broader and never narrower — the same allowance the `file` entry
    // above documents. `tests/rls_webhook_billing_descent.rs` runs the real
    // resolution, with the customer id and through `process_event`.
    DescendedSweep {
        table: "workspace_subscription",
        site: "repo/billing.rs — workspace_owns_stripe_customer, walked by \
               services/billing.rs's workspace_for_customer",
        count_sql: "select count(*) from workspace_subscription \
                     where workspace_id = $1 and stripe_customer_id is not null",
    },
    // Task #78, blocker 1 — the destructive one, and the last of the three to
    // have its bookkeeping finished. The repair and its measurement landed
    // (`the_instance_retention_floor_is_the_same_number_for_the_owner_and_the_application_role`
    // asserts the app role's floor is exactly 365, the owner's number), but
    // `entitlement` was left sitting in UNTRIAGED as though nobody had followed
    // it to a caller. It has been followed: `services/retention.rs::estate`
    // enumerates the estate under a bare system scope and then re-enters each
    // workspace under `system_for` to read this table, and no annotated
    // `outhey:cross-tenant-ok` statement names `entitlement` any more.
    //
    // It is registered here rather than merely deleted from UNTRIAGED so that
    // it gains the standing three-obligation check the other nine carry. The
    // floor test proves the number; this proves the table is still invisible to
    // a bare system scope, i.e. that the number was not bought by widening a
    // policy. `entitlement` has no `tp_is_system()` arm and must never grow one.
    DescendedSweep {
        table: "entitlement",
        site: "services/retention.rs — estate(), the instance retention floor",
        count_sql: "select count(*) from entitlement where workspace_id = $1",
    },
];

/// One cross-tenant read that no descent could repair, moved **into** the
/// database instead.
///
/// # Why this is a third registry and not a row in either of the other two
///
/// [`FIXED_BY_DESCENT`] repairs a statement that ran under a bare system scope
/// by giving it a workspace to run in. That works when the rows it wants belong
/// to *some* one tenant. `repo::warmup::pool_members` wants the rows of
/// **several** tenants at once — an instance-scoped warmup pool pairs mailboxes
/// across workspaces so they exchange real mail, and the counterparties are the
/// feature — so there is no workspace to descend into that makes it whole. It
/// was measured short from both sides (the `BLOCKED` entry's numbers are kept
/// in `tests/rls_warmup_pool_roster.rs`) and it is the only entry of its kind.
///
/// [`REACHABLE`] is the wrong home for the opposite reason: nothing was widened.
/// The table has no `tp_is_system()` arm, its policy is untouched, and a bare
/// system scope reads exactly as many rows in it as before — zero. What changed
/// is that the read is now a `SECURITY DEFINER` function which takes the
/// caller's workspace, refuses to act for any other, and returns another
/// tenant's member row **without its address or sending domain**. The redaction
/// `v1/warmup.rs` used to apply after the fetch is the database's now.
///
/// # The two obligations, and where each is checked
///
/// 1. **The isolation was not traded for the fix** — the table is still
///    invisible to a bare system scope, and the function is executable by
///    `outhey_app` and not by `PUBLIC`. Checked here, by
///    [`every_definer_fix_kept_the_table_shut_and_the_grant_narrow`].
/// 2. **The rows actually arrive, redacted, as a real non-superuser member of
///    `outhey_app`** — 2 of 2 members from both sides of a two-tenant pool,
///    with the foreign row's address and domain absent. That needs a seeded
///    two-workspace fixture and a second connection, and it lives in
///    `tests/rls_warmup_pool_roster.rs`. It is **not** checked here, and a green
///    run of this file is therefore not evidence that warmup works.
#[derive(Debug, Clone, Copy)]
struct DefinerFix {
    /// The tenant table the definer function reads, as `pg_class.relname`.
    table: &'static str,
    /// Where the read is now.
    site: &'static str,
    /// The function the application role calls instead of the table.
    function: &'static str,
}

/// The one cross-tenant read repaired by moving it into the database (task #69,
/// blocker 10, migration `0208`).
const FIXED_BY_DEFINER: &[DefinerFix] = &[
    DefinerFix {
        table: "warmup_pool_member",
        site: "repo/warmup.rs — pool_members and pool_pairing_candidates, reached from \
               services/warmup.rs::plan_day under system_for(workspace) via the hourly \
               `warmup_pair` tick, and from v1/warmup.rs::list_warmup_pool_members under \
               the request's tenant scope",
        function: "tp_warmup_pool_roster",
    },
    DefinerFix {
        table: "warmup_pool_member",
        site: "repo/warmup.rs — pool_composition, behind the composition widget \
               'N mailboxes · M providers · K domains' in v1/warmup.rs",
        function: "tp_warmup_pool_composition",
    },
];

/// Tables named by a `outhey:cross-tenant-ok` statement that are invisible to
/// a bare system scope, and which **have not been individually traced to a
/// caller**.
///
/// This list is the honest boundary of what this pass measured. Every entry is
/// one of two things and the scan cannot tell them apart:
///
/// * a **live defect** of the same shape as [`BLOCKED`] — the annotated
///   statement really does run under a bare `WorkspaceScope::system()` and
///   really does return nothing as `outhey_app`; or
/// * a **false alarm** — the statement only ever runs under
///   `WorkspaceScope::system_for(workspace)`, which sets `app.workspace_id`, so
///   the ordinary tenant policy admits it and invisibility to a *bare* system
///   scope is correct.
///
/// Deciding between those two requires following each statement to its callers,
/// which the entries in [`BLOCKED`] have had done and these have not. They are
/// recorded rather than dropped because the alternative is a gate that quietly
/// tolerates twenty-six unknowns; with them here, a twenty-seventh fails the
/// build.
///
/// `workspace_group` is the one worth reading twice: task #62 found its tenancy
/// predicate disabled with `where (true or …)`, and the RLS policy that was
/// supposed to be the second layer under that bug is in this list.
const UNTRIAGED: &[&str] = &[
    // `campaign_audience_rule` was here. Triaged and removed under task #71:
    // its only annotated statement was `repo::campaign::due_refills`, which had
    // zero callers and carried the same instance-wide defect as its siblings.
    // It now takes a workspace and keys on `r.workspace_id = $1`, and carries no
    // annotation, so no annotated statement names the table any more and there
    // is nothing left untriaged.
    //
    // Note what that does NOT say. `due_refills` still has **no caller** —
    // `grep -rn due_refills src crates --include=*.rs` finds only the
    // definition, and the function's own doc comment in `repo/campaign.rs` says
    // "This has no caller today". So it is not "read under `system_for`"; it is
    // read nowhere. It is merely shaped so that whoever wires it descends
    // instead of sweeping.
    // `entitlement` was here. Traced and repaired under task #78, blocker 1:
    // `services/retention.rs::estate` read it under a bare system scope, the
    // LEFT JOIN turned the invisible row into a row of NULLs, and
    // `coalesce(e.features, '{}')` resolved every paying tenant to the Free
    // tier's 30 days. It is now in FIXED_BY_DESCENT, read under
    // `system_for(workspace)`, and no annotated statement names it any more.
    //
    // Removed by the integrator on 2026-08-11, not by the agent that did the
    // repair: the code fix and its test landed while this entry stayed put, so
    // the registry went on reporting the destructive blocker as an unknown
    // after it had been measured.
    //
    // Unlike `workspace_subscription` below, `entitlement` has no second
    // reader. Measured the same day: no `outhey:cross-tenant-ok` statement
    // names it, and the only two statements that touch it
    // (`services/retention.rs:1364`, `repo/billing.rs:461`) are both keyed on
    // `workspace_id = $1`. `no_cross_tenant_statement_reads_an_unregistered_
    // unreachable_table` is the check that says so, and it stays green with
    // this entry gone — it named `workspace_subscription` and only that when
    // both were removed together.
    // Traced under task #83. Both stay in this list because a real annotated
    // statement — inside the annotated function, not a window overshoot — still
    // names each of them, and deleting an entry does not record a verdict; it
    // fails `no_cross_tenant_statement_reads_an_unregistered_unreachable_table`.
    // Every number below was measured on 2026-08-11 against a database built by
    // `outhey migrate` (103 migrations, schema 207), with a row seeded per
    // table as the owner and read back as a non-superuser `nobypassrls` member
    // of `outhey_app`.
    //
    // `idempotency_key` — **DORMANT.** The annotated statement is
    // `repo::idempotency::purge_expired`, a genuine instance-wide
    // `delete … where expires_at <= now()` with no workspace predicate. It has
    // **zero callers**: `grep -rn purge_expired` over the whole tree finds only
    // the definition, so no retention tick, job or CLI reaches it. Measured on
    // two seeded expired rows in two workspaces: owner 2, application role
    // under a bare system scope **0**, under `system_for(A)` 1.
    //
    // What an unreadable row BECOMES here is not a wrong value — it is a
    // DELETE that matches nothing and reports success. `purge_expired` returns
    // `rows_affected()`, so on the day it is wired under a bare system scope it
    // returns `Ok(0)` forever and the caller reads that as "nothing to purge".
    // The table then grows without bound while storing response bodies for
    // 24-hour retention, which is the one thing its module header says it must
    // not do. Wiring it owes the descent, not just the call.
    "idempotency_key",
    // `mailbox_health_signal` — **TENANT-SCOPED BY DESIGN**, and the entry is
    // kept only because the annotation is real. The statement is
    // `repo::health_signal::list_observations`, and its annotation is about the
    // *other* table it joins: `health_signal`, the seeded instance catalogue in
    // `rls_exempt_table`. The annotation's own last sentence already says so —
    // "the tenant half is `mailbox_health_signal`, whose first predicate is
    // `workspace_id = $1`" — and that is exactly what the SQL does.
    //
    // Its live caller is a tenant route, `GET /signals/observations`
    // (`v1/signals.rs:463`), which runs under `WorkspaceScope::authorized`. The
    // three other readers (`repo::analytics::mailbox_health_signals`,
    // `repo::mailbox::signals`, `repo::health_signal::tally`) and the one writer
    // (`repo::mailbox::upsert_signal`) all key on `workspace_id = $1` too.
    // Measured: owner 1, application role under `system_for(A)` 1, under a bare
    // system scope 0 — which is correct rather than a defect, because nothing
    // reads it from a bare system scope.
    "mailbox_health_signal",
    // `member`, `message_event`, `thread`, `workspace_group` and
    // `workspace_subscription` — the five #69 names explicitly — have all been
    // traced to every production statement that reads them and measured under
    // the scope those statements run in. Each carries a `TRIAGED` entry with
    // its verdict, its numbers and the reader list the verdict rests on, and
    // `every_triaged_table_matches_the_verdict_recorded_for_it` re-measures it.
    //
    // They stay in this list because the annotations that name them are still
    // there, and `no_cross_tenant_statement_reads_an_unregistered_unreachable_
    // table` reads this list rather than the verdicts. Deleting one does not
    // record a verdict; it fails that test. See the `workspace_subscription`
    // note below, which is the time somebody tried.
    "member",
    "message_event",
    // `notification_policy`, `provider`, `scheduled_message` and
    // `sequence_variant_attachment` were here and have been REMOVED as registry
    // rot, task #83. No annotated statement reads any of them. Each was named
    // only because `tables_named_by_cross_tenant_sql`'s window overshot the end
    // of the annotated function and landed in the next one:
    //
    // * `notification_policy` — the annotation at `repo/notification.rs:547` is
    //   on `preference_quiet_hours`, which reads `user_notification_preference`
    //   and names nothing else. The window ran 14 lines past that function's
    //   closing brace into `upsert_policy`'s `insert into notification_policy`.
    // * `provider` — the annotation at `jobs/lead_verify.rs:1380` is on
    //   `mx_knowledge`, which reads `domain_mx_cache`. 13 lines past its end
    //   lies `note_auth_failure`'s `update provider … where workspace_id = $1`.
    // * `scheduled_message` and `sequence_variant_attachment` — the annotation
    //   at `repo/file.rs:329` is on `find_signed`, whose statement is
    //   `from file where id = $1`. 25 and 18 lines past its end lies
    //   `repo::file::references`, which keys on `workspace_id = $1`.
    //
    // The scanner is now bounded by the enclosing function, so it no longer
    // names these four and removing them does not make
    // `no_cross_tenant_statement_reads_an_unregistered_unreachable_table` fail.
    // **That is a coupling**: reverting the scanner fix without restoring these
    // four entries turns them back into surprises.
    //
    // Measured anyway, 2026-08-11, migrator-built database, seeded row per
    // table, read back as a non-superuser `nobypassrls` member of
    // `outhey_app`: every reader of all four keys on `workspace_id = $1`, and
    // each counts owner 1 / app-role-under-`system_for` 1 / app-role-under-bare
    // -system 0. Tenant-scoped by design, not blocked and not dormant.
    "thread",
    // `verification_result` — **DORMANT**, task #83, same shape as
    // `idempotency_key` and measured the same day. The annotated statement is
    // `repo::verification::sweep_expired_payloads`, an instance-wide
    // `update verification_result set raw_response = null where …
    // raw_retained_until <= $1` with no workspace predicate. **Zero callers**:
    // only the definition matches. Every other statement that touches the table
    // — `find`, `latest_for_email`, `latest_for_lead`, `list`, `counts_by_status`,
    // `raw_payload`, `falsify_by_bounce`, `provider_accuracy`, `spend_since`,
    // `provider_batch::reconcile`, and the writer `jobs::lead_verify::record_result`
    // — keys on `workspace_id = $1`.
    //
    // Measured on two seeded rows, each with `raw_response` set and
    // `raw_retained_until` a day past: owner 2, application role under a bare
    // system scope **0**, under `system_for(A)` 1.
    //
    // What an unreadable row BECOMES is a privacy failure rather than a wrong
    // number, and that is why this one is worth more than its dormancy
    // suggests. The write side IS live — `record_result` stamps
    // `raw_retained_until` on every verification — so the verbatim vendor
    // response is being stored with an expiry that nothing enforces. Under a
    // bare system scope the sweeper would null nothing and return `Ok(0)`,
    // which its caller would read as "no payloads were due". The rows stay
    // readable for as long as the row lives.
    "verification_result",
    // `warmup_filter_tag` was here and has been REMOVED as registry rot, task
    // #83 — the plainest case of the five, because it needs no scanner change
    // to justify it. **No annotation names it under the OLD 45-line window
    // either**, so this entry was never derived from the scan at all. Its only
    // two statements are `repo::warmup::current_filter_tag` and
    // `::rotate_filter_tag`, both keyed on `workspace_id = $1 and mailbox_id =
    // $2`, and neither carries an annotation. The nearest one, on
    // `filter_recipes`, is about the exempt `warmup_filter_recipe` catalogue
    // and sits *below* both, so no forward window could ever have reached them.
    // Measured: owner 1, app role under `system_for` 1, app role under a bare
    // system scope 0.
    //
    // `warmup_message` — **DORMANT**, task #83, and the widest of the three.
    // The annotated statement is `repo::warmup::due_for_placement_probe`, the
    // rescue poller's sweep: `select … from warmup_message where placement =
    // 'pending' and send_status = 'sent' and next_probe_at <= $1`, no workspace
    // predicate. Measured on one seeded due row: owner 1, application role
    // under a bare system scope **0**, under `system_for(A)` 1.
    //
    // Dormant was verified by the write side and the whole chain, not by the
    // sweep's name — the distinction this file keeps paying for. **Every**
    // function in `repo/warmup.rs` that touches this table has zero callers
    // anywhere in the tree, tests included: the writer `insert_message`, the
    // sweep `due_for_placement_probe`, `record_placement`,
    // `defer_placement_probe`, `record_rescue`, `insert_rescue_action` and
    // `recompute_daily_stat`. Nothing inserts a warmup message, so the sweep
    // would find nothing even as the owner on a real instance. The placement/
    // rescue subsystem is unwired at the data layer, and the RLS defect is
    // strictly behind that.
    //
    // The table is NOT unread in production, which is why the verdict is
    // dormant-for-this-statement rather than dead: `repo::warmup_log::messages`
    // serves `GET /warmup_messages` and is keyed on
    // `(sender_mailbox_id, workspace_id)` or `(recipient_mailbox_id,
    // recipient_workspace_id)`, matching this table's two-armed policy. It
    // carries no annotation and runs under a tenant scope, so it is fine.
    "warmup_message",
    // `warmup_pairing` — TENANT-SCOPED BY DESIGN, task #83. Its policy really
    // does admit both sides (`workspace_id = tp_current_workspace() or
    // recipient_workspace_id = tp_current_workspace()`), which is the arm
    // `warmup_pool_member` was never given. Live callers: plan_day under
    // `system_for(workspace)`, and the readiness/warmup_messages routes under
    // tenant scopes. Measured: owner 1, app role under `system_for(A)` 1, app
    // role under a bare system scope 0 — and no bare-scope caller exists.
    //
    // Recorded because it is the sibling shape of the retention floor rather
    // than because it is broken: `recent_partners` turns an unreadable pairing
    // history into "no recent partner", so the pairing COOLDOWN silently lifts
    // and a mailbox re-pairs with yesterday's partner. Fail-OPEN, measured
    // readable at every live scope, so latent and not live.
    "warmup_pairing",
    // `warmup_pool_member` was here. MEASURED AND MOVED TO `BLOCKED` by the
    // integrator on 2026-08-11 — the tenth blocker, and the first one a descent
    // does not repair. REPAIRED by migration `0208` and now in
    // `FIXED_BY_DEFINER`; the numbers, both causes and the live tick chain are
    // in that entry and in tests/rls_warmup_pool_roster.rs.
    //
    // It is called out here because of how it was nearly lost. The agent that
    // measured it did not edit this file (another agent was editing the same
    // const array concurrently and a collision would have broken the build), so
    // the finding lived only in a handoff message while the registry went on
    // reporting a measured, live, reachable blocker as an unknown. That is the
    // identical failure the `entitlement` note above records for the same date.
    // Twice now the measurement has been the easy part and the bookkeeping the
    // thing that did not happen.
    // `webhook` and `webhook_dead_letter` were here. Traced and repaired under
    // task #78: `jobs/webhook_deliver.rs`'s stalled-delivery sweep really did
    // read both under a bare system scope, really did return zero as
    // `outhey_app`, and the second one really did fail OPEN. Both are now in
    // FIXED_BY_DESCENT, and the statement that reads them is keyed on
    // `w.workspace_id = $3` under `system_for(workspace)`, so no annotated
    // statement names either table any more.
    "webhook_event_type",
    "workspace_dns_finding_policy",
    "workspace_group",
    "workspace_group_member",
    "workspace_group_member_workspace",
    "workspace_health_signal_policy",
    "workspace_readiness_gate_policy",
    // `workspace_subscription` is **also** in FIXED_BY_DESCENT, and that is
    // correct rather than a contradiction — for the same reason `mailbox_folder`
    // is in both BLOCKED and FIXED_BY_DESCENT. Two different statements read
    // this table:
    //
    // * `repo::billing::workspace_owns_stripe_customer` — task #78 blocker 3,
    //   traced, repaired, keyed on `workspace_id = $1`, registered in
    //   FIXED_BY_DESCENT with a statement that proves it; and
    // * `repo::billing::workspaces_needing_sync` — a *different*, still-untraced
    //   reader, annotated `outhey:cross-tenant-ok`, which selects
    //   `workspace_id from workspace_subscription … order by synced_at limit $2`
    //   under a bare system scope. Measured 2026-08-11: it has **zero callers**
    //   (`grep -rn workspaces_needing_sync crates src tests --include=*.rs`
    //   finds only the definition), so it is not a live defect — which is
    //   exactly why it is untriaged rather than BLOCKED. Re-measured
    //   2026-08-11: still zero callers, and now held by the
    //   `workspace_subscription` entry in `TRIAGED`, which asserts the
    //   application role counts 0 for its predicate under the bare scope while
    //   the owner counts 1.
    //
    // Whoever wires it owes two things, not one: the descent, and the shared
    // cursor from `repo::sweep`, because that `order by … limit` is the bare
    // prefix task #77 removed everywhere else.
    //
    // The integrator deleted this entry on 2026-08-11 on the theory that
    // blocker 3 had made it stale, and `no_cross_tenant_statement_reads_an_
    // unregistered_unreachable_table` immediately failed naming this table.
    // The entry is not stale; per-table verdicts are what this file refuses to
    // collapse into.
    "workspace_subscription",
    // Touched by `repo::workspace::security_preferences` and
    // `ensure_preferences`, both keyed on `workspace_id` alone. Untriaged like
    // the rest of this list.
    //
    // This entry previously carried a note claiming that
    // `repo::workspace::list_for_user` — the workspace switcher behind
    // `GET /users/me/workspaces` — joined `workspace_preference` while reading
    // `m.user_id` / `m.removed_at` / `m.last_active_at`, and so raised
    // `column m.user_id does not exist` (filed as #70). **That defect does not
    // reproduce and the note has been removed as false.** Re-measured on a
    // clean 100-migration database, 2026-08-10: `list_for_user` reads
    // `join member m on m.workspace_id = w.id where m.user_id = $1 and
    // m.removed_at is null`, which is correct, and the statement executes
    // against this schema and returns rows (seeded control: 1 membership in,
    // 1 workspace out). `workspace_preference` appears in `workspace.rs` only
    // in the preference read/insert, both keyed on `workspace_id` alone.
    //
    // **Why the original observation happened is not known**, and this note
    // says so rather than guessing. What was here before guessed, and the
    // guess is recorded as a warning: it blamed "the annotation gate's own
    // mutation test" for transiently rewriting the join. Measured false on
    // 2026-08-11. `crates/tp-db/tests/cross_tenant_sql.rs` is 1,028 lines with
    // ZERO matches for `mutation`/`mutant` (positive control: `annotation`
    // matches 56 times in the same file, so the grep works) and no
    // file-writing call of any kind — no `fs::write`, `OpenOptions`,
    // `write_all` or `File::create` (positive control: it makes four
    // `fs::read_to_string`/`read_dir` calls). No mutation-testing harness
    // exists anywhere in this repository. A gate that cannot write cannot have
    // transiently broken `list_for_user`.
    //
    // A better candidate, **and it is a hypothesis, not a finding** —
    // concurrent editing. `cross_tenant_sql.rs`'s
    // `every_annotation_is_attached_to_the_statement_it_describes` records
    // that `list_for_user`'s `// outhey:cross-tenant-ok` reason was once
    // stranded above `all_ids`; repairing that meant moving an annotation
    // block between those two functions in `repo/workspace.rs`, and both
    // functions now carry their own. So the edit demonstrably happened. What
    // is NOT established is that it overlapped the window in which #70 was
    // observed, or that a reader saw the file mid-edit: this tree has no
    // commit history to check timing against, and no artefact of the
    // intermediate state survives. Treat it as the leading guess, not the
    // cause.
    //
    // #70 is closed as not-reproducible. The real defect it surfaced was that
    // `GET /users/me/workspaces` had no execution coverage at all; that is now
    // held by `tests/users_me_workspaces_route.rs`.
    "workspace_preference",
];

/// Tables reachable under a bare system scope: they carry a policy naming
/// `tp_is_system()`, or they carry no row-level security at all.
///
/// Both halves matter. `plan`, `session` and `app_user` are reached by system
/// scope reads and are fine because RLS is off or a system arm exists; lumping
/// them together is what the *caller* cares about — "can this statement see
/// its rows".
async fn reachable_tables(pool: &PgPool) -> std::collections::BTreeSet<String> {
    sqlx::query(
        "select c.relname::text as name
           from pg_class c
           join pg_namespace n on n.oid = c.relnamespace
          where n.nspname = 'public'
            and c.relkind in ('r', 'p')
            and (
                  not c.relrowsecurity
               or exists (
                    select 1 from pg_policy p
                     where p.polrelid = c.oid
                       and (pg_get_expr(p.polqual, p.polrelid) like '%tp_is_system()%'
                         or coalesce(pg_get_expr(p.polwithcheck, p.polrelid), '')
                              like '%tp_is_system()%')))",
    )
    .fetch_all(pool)
    .await
    .expect("pg_class and pg_policy are readable")
    .into_iter()
    .map(|row| row.get::<String, _>("name"))
    .collect()
}

/// Every base relation in `public`, so a typo'd registry entry is caught
/// rather than silently satisfying a `not contains` assertion.
async fn all_tables(pool: &PgPool) -> std::collections::BTreeSet<String> {
    sqlx::query(
        "select c.relname::text as name
           from pg_class c join pg_namespace n on n.oid = c.relnamespace
          where n.nspname = 'public' and c.relkind in ('r', 'p')",
    )
    .fetch_all(pool)
    .await
    .expect("pg_class is readable")
    .into_iter()
    .map(|row| row.get::<String, _>("name"))
    .collect()
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_registered_table_exists_in_the_schema() {
    // Without this, a renamed or misspelled table in either registry would make
    // its assertion pass for the wrong reason: `REACHABLE` would fail loudly,
    // but a typo in `BLOCKED` reads as "not reachable" and passes forever while
    // guarding nothing.
    let pool = PgPool::connect(&common::require_database_url())
        .await
        .expect("the test database is reachable");
    let present = all_tables(&pool).await;
    assert!(
        present.len() > 100,
        "read only {} tables from pg_class; the query is broken, not the schema",
        present.len()
    );

    for entry in REACHABLE.iter().chain(BLOCKED) {
        assert!(
            present.contains(entry.table),
            "registry names `{}` ({}), which is not a table in this schema",
            entry.table,
            entry.site
        );
    }
    for entry in FIXED_BY_DESCENT {
        assert!(
            present.contains(entry.table),
            "FIXED_BY_DESCENT names `{}` ({}), which is not a table in this schema",
            entry.table,
            entry.site
        );
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_registries_are_disjoint() {
    let mut seen = std::collections::BTreeSet::new();
    for entry in REACHABLE.iter().chain(BLOCKED) {
        assert!(
            seen.insert(entry.table),
            "`{}` is registered twice; a table is either reachable under the system \
             scope or it is not",
            entry.table
        );
    }
    for table in UNTRIAGED {
        assert!(
            seen.insert(table),
            "`{table}` is in UNTRIAGED and also in REACHABLE or BLOCKED — it has been \
             traced, so it does not belong in the untraced list"
        );
    }
    assert!(!REACHABLE.is_empty() && !BLOCKED.is_empty() && !UNTRIAGED.is_empty());

    // FIXED_BY_DESCENT is deliberately **not** disjoint from BLOCKED:
    // `mailbox_folder` has one reader of each kind — the repaired
    // `mailbox_sync` descent and the still-unwired IDLE supervisor — and
    // collapsing those into one verdict per table is what made the original
    // registry read as though fixing one site fixed the table.
    //
    // It must be disjoint from REACHABLE, though. An entry in both would mean
    // the tenant table acquired a `tp_is_system()` arm, which is the fix this
    // registry exists to say was *not* taken.
    let reachable_names: std::collections::BTreeSet<&str> =
        REACHABLE.iter().map(|entry| entry.table).collect();
    let mut sweeps = std::collections::BTreeSet::new();
    for sweep in FIXED_BY_DESCENT {
        assert!(
            !reachable_names.contains(sweep.table),
            "`{}` is in FIXED_BY_DESCENT and in REACHABLE. The descent was supposed to \
             leave the table unreadable under a bare system scope; if it now carries a \
             `tp_is_system()` arm, the isolation was traded for the fix.",
            sweep.table
        );
        assert!(
            sweeps.insert((sweep.table, sweep.site)),
            "`{}` at {} is registered twice",
            sweep.table,
            sweep.site
        );
        assert!(
            sweep.count_sql.contains("$1"),
            "`{}`'s proof statement must take the workspace as `$1`, or it is not \
             measuring the descent",
            sweep.table
        );
    }
    assert!(!FIXED_BY_DESCENT.is_empty());

    // FIXED_BY_DEFINER answers to the same rule as FIXED_BY_DESCENT and for the
    // same reason: `0208` moved the read into the database precisely so the
    // policy would not have to move. An entry that turned up in REACHABLE would
    // mean somebody added the `tp_is_system()` arm anyway, which hands every
    // system-scoped connection every tenant's pool membership — the trade the
    // definer function exists to avoid.
    for fix in FIXED_BY_DEFINER {
        assert!(
            !reachable_names.contains(fix.table),
            "`{}` is in FIXED_BY_DEFINER and in REACHABLE. The definer fix was supposed to \
             leave the table unreadable under a bare system scope; if it now carries a \
             `tp_is_system()` arm, the isolation was traded for a fix it did not need.",
            fix.table
        );
        assert!(
            fix.function.starts_with("tp_"),
            "`{}`'s seam is recorded as `{}`, which is not one of this schema's `tp_` \
             functions — the entry has drifted from what the repo layer calls",
            fix.table,
            fix.function
        );
    }
    assert!(!FIXED_BY_DEFINER.is_empty());

    // FIXED_BY_DESCENT is deliberately **not** disjoint from UNTRIAGED either,
    // and this comment exists because the integrator added an assertion on
    // 2026-08-11 that it was, ran it, and watched
    // `no_cross_tenant_statement_reads_an_unregistered_unreachable_table` fail
    // naming `workspace_subscription`.
    //
    // The reason is the one already given above for BLOCKED: the unit of
    // triage is a *statement*, not a table. `workspace_subscription` has a
    // repaired reader (`workspace_owns_stripe_customer`, registered below) and
    // a separate untraced one (`workspaces_needing_sync`, zero callers today).
    // An invariant that forced one verdict per table would have deleted the
    // record of the second reader, which is precisely the collapse that made
    // the original registry read as though fixing one site fixed the table.
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_reachable_sweep_really_is_reachable() {
    // The positive control. See REACHABLE's doc comment: without this, a broken
    // detector would report every table blocked and the file would still pass.
    let pool = PgPool::connect(&common::require_database_url())
        .await
        .expect("the test database is reachable");
    let reachable = reachable_tables(&pool).await;
    assert!(
        !reachable.is_empty(),
        "no table in the schema is reachable under the system scope, which cannot be \
         true — `workspace` carries `workspace_system_read`. The detector is broken."
    );

    let broken: Vec<String> = REACHABLE
        .iter()
        .filter(|entry| !reachable.contains(entry.table))
        .map(|entry| {
            format!(
                "  {} — read at {}\n      {}",
                entry.table, entry.site, entry.consequence
            )
        })
        .collect();

    assert!(
        broken.is_empty(),
        "these tables are read under a bare `WorkspaceScope::system()` and have lost \
         their `tp_is_system()` policy arm, so the application role now sees zero rows \
         in them:\n{}",
        broken.join("\n")
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_blocked_sweep_is_still_blocked() {
    // Reads backwards on purpose — see the module header. This fails when
    // somebody FIXES one, which is exactly when the registry has to be edited.
    let pool = PgPool::connect(&common::require_database_url())
        .await
        .expect("the test database is reachable");
    let reachable = reachable_tables(&pool).await;

    let fixed: Vec<&str> = BLOCKED
        .iter()
        .filter(|entry| reachable.contains(entry.table))
        .map(|entry| entry.table)
        .collect();

    assert!(
        fixed.is_empty(),
        "good news, and an edit is owed: {fixed:?} can now be seen under the system \
         scope. Move each one from BLOCKED to REACHABLE in this file so the registry \
         stays a true statement about the tree."
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_application_role_exists_and_holds_no_bypass() {
    // `outhey_app` is what the deployment is supposed to connect as. If it
    // ever gained BYPASSRLS or SUPERUSER, every policy in the schema would stop
    // running and every test in `rls_posture.rs` would still pass.
    let pool = PgPool::connect(&common::require_database_url())
        .await
        .expect("the test database is reachable");

    let row =
        sqlx::query("select rolsuper, rolbypassrls from pg_roles where rolname = 'outhey_app'")
            .fetch_optional(&pool)
            .await
            .expect("pg_roles is readable")
            .expect(
                "`outhey_app` does not exist. 0001_foundation.sql creates it unless the \
         migrating role cannot CREATE ROLE, in which case the operator must create it \
         first — see docs/self-host/roles.md",
            );

    assert!(
        !row.get::<bool, _>("rolsuper"),
        "`outhey_app` is a SUPERUSER, so every row-level security policy in this \
         schema is inert for it"
    );
    assert!(
        !row.get::<bool, _>("rolbypassrls"),
        "`outhey_app` holds BYPASSRLS, so every row-level security policy in this \
         schema is inert for it"
    );
}

/// Tables named in the SQL that follows a `outhey:cross-tenant-ok`
/// annotation.
///
/// Deliberately crude in *what* it matches — a word after
/// `from`/`join`/`update`/`into` — and then intersected with the real schema by
/// the caller. That much crudeness is safe because of the intersection: CTE
/// names, correlation aliases and English prose from the reason line all fail
/// to be tables and drop out.
///
/// It is **not** crude in *how far it reads*, and that distinction was paid
/// for. The window used to be a flat `index + WINDOW` lines, which routinely
/// ran off the end of the annotated function and into the next one, so tables
/// belonging to a completely different, unannotated, workspace-keyed statement
/// were reported as "named by a cross-tenant annotation". Measured on this tree
/// (task #83): the flat window resolved 50 real tables, the function-bounded
/// one resolves 44, and every one of the six it drops was a bleed —
///
/// * `notification_policy`, from `repo::notification::preference_quiet_hours`
///   (which reads `user_notification_preference` and nothing else) 14 lines
///   past the end of that function into `upsert_policy`;
/// * `provider`, from `jobs::lead_verify::mx_knowledge` (`domain_mx_cache`)
///   13 lines past its end into `note_auth_failure`;
/// * `scheduled_message` and `sequence_variant_attachment`, from
///   `repo::file::find_signed` (`file`) 25 and 18 lines past its end into
///   `repo::file::references`;
/// * `message_event` and `workspace_branding`, the same shape.
///
/// Four of those six had become permanent [`UNTRIAGED`] entries describing a
/// cross-tenant read that does not exist. An annotation cannot describe a
/// statement in a different function, so the enclosing function's closing brace
/// is the honest boundary and `WINDOW` is only the backstop.
fn tables_named_by_cross_tenant_sql() -> std::collections::BTreeSet<String> {
    /// The marker every cross-tenant statement carries, matching
    /// `crates/tp-db/tests/cross_tenant_sql.rs`.
    const MARKER: &str = "outhey:cross-tenant-ok";
    /// How far past the annotation the statement can reasonably run, when no
    /// closing brace arrives first.
    const WINDOW: usize = 45;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut found = std::collections::BTreeSet::new();
    let mut stack = vec![root.join("src"), root.join("crates")];

    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let child = entry.path();
            if child.is_dir() {
                if child.file_name().is_none_or(|name| name != "target") {
                    stack.push(child);
                }
            } else if child.extension().is_some_and(|ext| ext == "rs") {
                let Ok(source) = std::fs::read_to_string(&child) else {
                    continue;
                };
                let lines: Vec<&str> = source.lines().collect();
                for (index, line) in lines.iter().enumerate() {
                    if !line.contains(MARKER) {
                        continue;
                    }
                    // Stop at the enclosing function's closing brace, or at
                    // WINDOW lines, whichever comes first. `rustfmt` puts a
                    // top-level item's closing brace alone in column zero, and
                    // every annotated statement in this tree sits inside such
                    // an item, so an exact `}` is a reliable end marker. A
                    // nested `}` is always indented and does not match.
                    let backstop = lines.len().min(index + WINDOW);
                    let end = lines[index..backstop]
                        .iter()
                        .position(|line| *line == "}")
                        .map_or(backstop, |offset| index + offset + 1);
                    let blob = lines[index..end].join("\n").to_lowercase();
                    let mut words = blob.split(|c: char| !c.is_alphanumeric() && c != '_');
                    while let Some(word) = words.next() {
                        if !matches!(word, "from" | "join" | "update" | "into") {
                            continue;
                        }
                        if let Some(candidate) = words.next()
                            && !candidate.is_empty()
                        {
                            found.insert(candidate.to_owned());
                        }
                    }
                }
            }
        }
    }
    found
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn no_cross_tenant_statement_reads_an_unregistered_unreachable_table() {
    // The forward-looking half, and the one that makes this file a gate rather
    // than a snapshot. Every `outhey:cross-tenant-ok` annotation is a claim
    // that the statement below it reads across tenants on purpose. A statement
    // whose table has no `tp_is_system()` arm cannot do that as `outhey_app`
    // — it reads nothing at all — so a NEW annotation landing on such a table
    // is a new silent-zero defect and fails here.
    //
    // `cross_tenant_sql.rs` checks these annotations say something true about
    // their own predicate. This checks they can run.
    let pool = PgPool::connect(&common::require_database_url())
        .await
        .expect("the test database is reachable");
    let reachable = reachable_tables(&pool).await;
    let present = all_tables(&pool).await;

    let named = tables_named_by_cross_tenant_sql();
    let touched: std::collections::BTreeSet<&String> = named
        .iter()
        .filter(|name| present.contains(*name))
        .collect();
    assert!(
        touched.len() > 20,
        "the annotation scan resolved only {} real tables, which is far below the ~45 \
         this tree carries. The scan is broken, and a broken scan reports no defects.",
        touched.len()
    );

    let registered: std::collections::BTreeSet<&str> = REACHABLE
        .iter()
        .chain(BLOCKED)
        .map(|entry| entry.table)
        .collect();

    let surprises: Vec<&str> = touched
        .into_iter()
        .filter(|name| {
            !reachable.contains(*name)
                && !registered.contains(name.as_str())
                && !UNTRIAGED.contains(&name.as_str())
        })
        .map(String::as_str)
        .collect();

    assert!(
        surprises.is_empty(),
        "these tables are read by a statement annotated `outhey:cross-tenant-ok`, \
         carry no `tp_is_system()` policy arm, and are in none of this file's three \
         registries:\n  {}\n\nIf the statement runs under a bare \
         `WorkspaceScope::system()`, add it to BLOCKED with its consequence — as \
         `outhey_app` it returns ZERO rows and its caller reads that as 'nothing to \
         do'. If it only ever runs under `system_for(workspace)`, add it to UNTRIAGED \
         with a note, or better, verify it and say which.",
        surprises.join("\n  ")
    );

    // The list may not rot in the other direction either: an entry that becomes
    // reachable, or that stops being named by any annotation, is a stale claim.
    let stale: Vec<&str> = UNTRIAGED
        .iter()
        .filter(|name| reachable.contains(**name) || !present.contains(**name))
        .copied()
        .collect();
    assert!(
        stale.is_empty(),
        "UNTRIAGED names {stale:?}, which are now reachable or no longer exist. Remove \
         them — a registry that keeps entries after they stop being true is how the \
         next reader learns to skim it."
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_application_role_cannot_see_a_due_mailbox_folder() {
    // The measurement the rest of this file is bookkeeping for. Everything
    // above reads `pg_policy`; this one connects as a real non-superuser member
    // of `outhey_app` and reads a real row through a real policy.
    //
    // Reproduces `scheduler/mailbox_sync.rs::CLAIM_SQL`'s predicate exactly,
    // minus the `for update` — the question is visibility, and a read is enough
    // to answer it without moving anyone's cursor.
    let owner_dsn = common::require_database_url();
    let pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");

    let Some(app_dsn) = common::restricted_probe_dsn(&pool, &owner_dsn).await else {
        // Not a skip: the assertion below still runs against the owner, and the
        // owner's positive control is what proves the fixture built a due
        // folder at all. What is lost is the comparison, and the panic says so.
        panic!(
            "could not create a non-superuser login role for this measurement. The \
             documented test DSN connects as the database owner, which can CREATE \
             ROLE; point OUTHEY_TEST_DATABASE_URL at it, or pre-create \
             `{RESTRICTED_ROLE}` as a member of `outhey_app` with password \
             `{RESTRICTED_PASSWORD}`."
        );
    };

    let owner =
        common::register_owner(&common::ctx_with_database(owner_dsn.clone()), "rlssys").await;
    let workspace = owner.workspace_id;
    let mailbox = uuid::Uuid::now_v7();
    let folder = uuid::Uuid::now_v7();

    sqlx::query(
        "insert into mailbox (id, workspace_id, email, provider, status, imap_host, smtp_host) \
         values ($1, $2, $3, 'imap_smtp', 'active', 'imap.example.test', 'smtp.example.test')",
    )
    .bind(mailbox)
    .bind(workspace.as_uuid())
    .bind(format!("rlssys-{mailbox}@example.test"))
    .execute(&pool)
    .await
    .expect("the mailbox fixture inserts as the owner");

    sqlx::query(
        "insert into mailbox_folder \
           (id, workspace_id, mailbox_id, folder_raw_name, folder_name, role, \
            uid_validity, sync_state, next_sync_at) \
         values ($1, $2, $3, 'INBOX', 'INBOX', 'inbox', 1, 'never_synced', now() - interval '1 hour')",
    )
    .bind(folder)
    .bind(workspace.as_uuid())
    .bind(mailbox)
    .execute(&pool)
    .await
    .expect("the folder fixture inserts as the owner");

    let seen_by_owner = due_folders(&pool, folder).await;
    assert_eq!(
        seen_by_owner, 1,
        "POSITIVE CONTROL FAILED: the owner cannot see the folder this test just \
         inserted, so the zero below would prove nothing about row-level security"
    );

    let app_pool = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");
    let seen_by_app = due_folders(&app_pool, folder).await;

    assert_eq!(
        seen_by_app, 0,
        "`mailbox_folder` has become visible to the application role. That is the fix \
         this file is waiting for — move it (and `mailbox`) from BLOCKED to REACHABLE, \
         and delete this assertion's inversion."
    );
}

/// Obligation 1 of [`FIXED_BY_DEFINER`]: the table stayed shut and the grant
/// stayed narrow.
///
/// Three catalogue facts per entry, and none of them is the measurement that
/// matters — see the registry's doc comment. A definer function that returned
/// every column to everybody would satisfy all three; that is
/// `tests/rls_warmup_pool_roster.rs`'s job, over a seeded two-tenant pool.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_definer_fix_kept_the_table_shut_and_the_grant_narrow() {
    let pool = PgPool::connect(&common::require_database_url())
        .await
        .expect("the test database is reachable");
    let reachable = reachable_tables(&pool).await;

    for fix in FIXED_BY_DEFINER {
        assert!(
            !reachable.contains(fix.table),
            "`{}` is now visible to a BARE system scope. The definer function at {} exists \
             so that policy never had to be widened; if the arm was added anyway, every \
             system-scoped connection in the process can read every tenant's rows in this \
             table.",
            fix.table,
            fix.site
        );

        let row = sqlx::query(
            "select p.prosecdef, \
                    has_function_privilege('public', p.oid, 'execute') as public_may, \
                    has_function_privilege('outhey_app', p.oid, 'execute') as app_may \
               from pg_proc p join pg_namespace n on n.oid = p.pronamespace \
              where n.nspname = 'public' and p.proname = $1",
        )
        .bind(fix.function)
        .fetch_optional(&pool)
        .await
        .expect("pg_proc is readable")
        .unwrap_or_else(|| {
            panic!(
                "`{}` is not in this database, so the read at {} has no seam at all",
                fix.function, fix.site
            )
        });

        assert!(
            row.get::<bool, _>("prosecdef"),
            "`{}` is not SECURITY DEFINER, so it reads as the caller — which for \
             `outhey_app` is one workspace's slice of `{}`, the short roster this fix \
             was written for.",
            fix.function,
            fix.table
        );
        assert!(
            !row.get::<bool, _>("public_may"),
            "`{}` is executable by PUBLIC. A definer function callable by anyone is worse \
             than the bare read it replaced.",
            fix.function
        );
        assert!(
            row.get::<bool, _>("app_may"),
            "`{}` is not executable by `outhey_app`, so on a hardened deployment the \
             read at {} fails with `permission denied for function` — louder than the \
             silent zero it replaced, but still broken.",
            fix.function,
            fix.site
        );
    }
}

/// The measurement that says task #71's four sweeps are actually fixed.
///
/// For each entry in [`FIXED_BY_DESCENT`], with a real row seeded as the owner:
///
/// * **the owner sees it** — the positive control. Without this a zero below
///   would prove the fixture failed, not that RLS refused.
/// * **`outhey_app` under `system_for(workspace)` sees it** — the sweep works
///   on a hardened deployment. This is the assertion that was false before the
///   descent and is the whole point of the task.
/// * **`outhey_app` under a *bare* system scope does NOT see it** — the fix
///   did not buy reachability by weakening the policy. If somebody "fixes" a
///   future sweep by adding a `tp_is_system()` arm to the tenant table, this
///   arm fails and says so.
///
/// All three run over the same seeded row and the same predicate, so the only
/// variable is the scope and the role.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_descended_sweep_reaches_its_row_and_only_its_own() {
    let owner_dsn = common::require_database_url();
    let pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");

    let Some(app_dsn) = common::restricted_probe_dsn(&pool, &owner_dsn).await else {
        panic!(
            "could not create a non-superuser login role for this measurement. The \
             documented test DSN connects as the database owner, which can CREATE \
             ROLE; point OUTHEY_TEST_DATABASE_URL at it, or pre-create \
             `{RESTRICTED_ROLE}` as a member of `outhey_app` with password \
             `{RESTRICTED_PASSWORD}`."
        );
    };

    let owner =
        common::register_owner(&common::ctx_with_database(owner_dsn.clone()), "rlsdesc").await;
    let workspace = owner.workspace_id.as_uuid();
    seed_descended_fixtures(&pool, workspace).await;

    let app_pool = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");

    for sweep in FIXED_BY_DESCENT {
        let by_owner = count_under_scope(&pool, Some(workspace), sweep.count_sql, workspace).await;
        assert_eq!(
            by_owner, 1,
            "POSITIVE CONTROL FAILED for `{}` ({}): the owner cannot see the row this \
             test just seeded, so neither number below would mean anything.\n  {}",
            sweep.table, sweep.site, sweep.count_sql
        );

        let by_app_scoped =
            count_under_scope(&app_pool, Some(workspace), sweep.count_sql, workspace).await;
        assert_eq!(
            by_app_scoped, 1,
            "`{}` is INVISIBLE to the application role under \
             `WorkspaceScope::system_for(workspace)`. The sweep at {} reads zero rows on \
             any deployment that connects as `outhey_app` and reports that as 'nothing \
             to do'.\n  {}",
            sweep.table, sweep.site, sweep.count_sql
        );

        let by_app_bare = count_under_scope(&app_pool, None, sweep.count_sql, workspace).await;
        assert_eq!(
            by_app_bare, 0,
            "`{}` is now visible to a BARE system scope, which means the tenant policy \
             gained a `tp_is_system()` arm. That is the fix this file exists to prevent: \
             it makes every workspace's rows readable from any system-scoped connection. \
             The descent at {} does not need it.",
            sweep.table, sweep.site
        );
    }
}

/// One row per [`FIXED_BY_DESCENT`] entry, inserted as the owner.
///
/// Written as literals rather than through the repo layer on purpose: the repo
/// layer is what is under test, and a fixture that used it could fail for the
/// same reason the sweep does and look like a pass.
async fn seed_descended_fixtures(pool: &PgPool, workspace: uuid::Uuid) {
    let mailbox = uuid::Uuid::now_v7();
    let pool_id = uuid::Uuid::now_v7();

    sqlx::query(
        "insert into mailbox (id, workspace_id, email, provider, status, imap_host, smtp_host) \
         values ($1, $2, $3, 'imap_smtp', 'active', 'imap.example.test', 'smtp.example.test')",
    )
    .bind(mailbox)
    .bind(workspace)
    .bind(format!("rlsdesc-{mailbox}@example.test"))
    .execute(pool)
    .await
    .expect("the mailbox fixture inserts as the owner");

    sqlx::query(
        "insert into mailbox_folder \
           (id, workspace_id, mailbox_id, folder_raw_name, folder_name, role, \
            uid_validity, sync_state, next_sync_at) \
         values ($1, $2, $3, 'INBOX', 'INBOX', 'inbox', 1, 'never_synced', \
                 now() - interval '1 hour')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .bind(mailbox)
    .execute(pool)
    .await
    .expect("the folder fixture inserts as the owner");

    // `name_normalised` is generated; supplying it is an error, not a default.
    sqlx::query(
        "insert into campaign (id, workspace_id, name, status) values ($1, $2, $3, 'active')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .bind(format!("rlsdesc {mailbox}"))
    .execute(pool)
    .await
    .expect("the campaign fixture inserts as the owner");

    sqlx::query("insert into warmup_pool (id, workspace_id, name) values ($1, $2, 'rlsdesc pool')")
        .bind(pool_id)
        .bind(workspace)
        .execute(pool)
        .await
        .expect("the warmup pool fixture inserts as the owner");

    sqlx::query(
        "insert into warmup_setting (mailbox_id, workspace_id, pool_id, enabled) \
         values ($1, $2, $3, true)",
    )
    .bind(mailbox)
    .bind(workspace)
    .bind(pool_id)
    .execute(pool)
    .await
    .expect("the warmup setting fixture inserts as the owner");

    // `credit_balance_reserved_le_balance` refuses a hold larger than the
    // balance, so the balance is seeded above the reservation.
    sqlx::query(
        "insert into credit_balance (workspace_id, kind, balance, reserved) \
         values ($1, 'verification', 1000, 100) on conflict do nothing",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .expect("the credit balance fixture inserts as the owner");

    sqlx::query(
        "insert into credit_reservation \
           (id, workspace_id, kind, amount, ref, state, created_at, expires_at) \
         values ($1, $2, 'verification', 10, 'rlsdesc', 'held', \
                 now() - interval '2 hours', now() - interval '1 hour')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .execute(pool)
    .await
    .expect("the credit reservation fixture inserts as the owner");

    // The signed-download row (#75). `sha256` is `bytea` with an
    // `octet_length = 32` CHECK, so it is 32 zero bytes rather than a string.
    sqlx::query(
        "insert into file (id, workspace_id, kind, filename, content_type, byte_size, \
             sha256, storage_backend, storage_key) \
         values ($1, $2, 'export', 'rlsdesc-export.zip', 'application/zip', 1, \
                 decode(repeat('00', 32), 'hex'), 'local', $3)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .bind(format!("/nonexistent/rlsdesc-{mailbox}.zip"))
    .execute(pool)
    .await
    .expect("the file fixture inserts as the owner");

    seed_webhook_and_billing_fixtures(pool, workspace, mailbox).await;
}

/// The three rows task #78 added to [`FIXED_BY_DESCENT`].
///
/// Split out of [`seed_descended_fixtures`] only to keep it under the line
/// limit; `mailbox` is passed in because the unique keys below borrow its
/// freshness rather than minting a second per-run token.
async fn seed_webhook_and_billing_fixtures(
    pool: &PgPool,
    workspace: uuid::Uuid,
    mailbox: uuid::Uuid,
) {
    // ── Blocker 2: the stalled-delivery sweep's two tenant tables ───────────
    //
    // Both, and in this order: `webhook_dead_letter` references the endpoint.
    // Without these two the registry loop stops at the first `webhook` entry
    // with POSITIVE CONTROL FAILED — which is the registry's own alarm working,
    // but it reads as an RLS verdict and is not one.
    let endpoint = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into webhook (id, workspace_id, url, subscribe_all, enabled) \
         values ($1, $2, 'https://subscriber.example.test/rlsdesc', true, true)",
    )
    .bind(endpoint)
    .bind(workspace)
    .execute(pool)
    .await
    .expect("the webhook endpoint fixture inserts as the owner");

    // `attempts >= 1` is a CHECK, and `(webhook_id, event_id)` is UNIQUE — the
    // endpoint id is fresh per run, so repeated runs on one database do not
    // collide.
    sqlx::query(
        "insert into webhook_dead_letter \
           (id, workspace_id, webhook_id, event_id, event_occurred_at, event_type, \
            attempts, first_failed_at, last_failed_at, last_error, payload) \
         values ($1, $2, $3, $4, now() - interval '1 day', 'reply_received', 8, \
                 now() - interval '1 day', now() - interval '23 hours', \
                 '{\"code\":\"http_500\"}'::jsonb, '{}'::jsonb)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .bind(endpoint)
    .bind(uuid::Uuid::now_v7())
    .execute(pool)
    .await
    .expect("the dead-letter fixture inserts as the owner");

    // ── Blocker 3: the Stripe customer resolution's fallback ────────────────
    //
    // `stripe_customer_id` and `stripe_subscription_id` are UNIQUE across the
    // whole table, not per workspace, so both carry the fresh `mailbox` id; the
    // primary key is `workspace_id` alone, so a re-run on the same database
    // updates rather than conflicting.
    sqlx::query(
        "insert into workspace_subscription \
           (workspace_id, plan_key, status, stripe_customer_id, stripe_subscription_id) \
         values ($1, 'self_hosted', 'active', $2, $3) \
         on conflict (workspace_id) do update set \
             stripe_customer_id = excluded.stripe_customer_id, \
             stripe_subscription_id = excluded.stripe_subscription_id",
    )
    .bind(workspace)
    .bind(format!("cus_rlsdesc{}", mailbox.simple()))
    .bind(format!("sub_rlsdesc{}", mailbox.simple()))
    .execute(pool)
    .await
    .expect("the subscription fixture inserts as the owner");

    // ── Blocker 1: the instance retention floor's tenant table ──────────────
    //
    // The primary key is `workspace_id` alone and registration may already have
    // resolved a row for this workspace, so this is an upsert rather than an
    // insert. `features` is what `plan_retention_days` reads; `retention_12m`
    // is the same feature flag the floor test seeds, so a row that is invisible
    // to the descent is the difference between pruning at 365 days and pruning
    // at 30.
    //
    // `plan_key` is `self_hosted` and must stay something `plan` actually
    // contains. It read `scale` until 2026-08-11, and `entitlement_plan_key_fkey`
    // refused every insert: `0162_plans_subscription.sql` seeds exactly one plan,
    // `self_hosted`, and the rest of the catalogue is written at boot by
    // `cli/run.rs::seed_plan_catalogue`, which returns immediately unless billing
    // is configured and never runs under `cargo test` at all. So this fixture
    // raised `23503` on every clean database and took the whole test — the one
    // that certifies all ten descents, the destructive retention floor among
    // them — down with it, before a single measurement was taken. The failure
    // was in the fixture, which is why it read as an infrastructure problem
    // rather than as a verdict. Nothing about the plan key is load-bearing here:
    // the predicate this seeds for is `where workspace_id = $1`, and `features`
    // is what `plan_retention_days` reads.
    sqlx::query(
        "insert into entitlement (workspace_id, plan_key, status, features, source) \
         values ($1, 'self_hosted', 'active', array['retention_12m'], 'file') \
         on conflict (workspace_id) do update set \
             features = excluded.features, \
             plan_key = excluded.plan_key, \
             status = excluded.status",
    )
    .bind(workspace)
    .execute(pool)
    .await
    .expect("the entitlement fixture inserts as the owner");
}

/// Run `count_sql` on a fresh connection under a system scope.
///
/// `scope_workspace` is `Some` for `WorkspaceScope::system_for(..)` and `None`
/// for the bare `WorkspaceScope::system()` — exactly the difference between the
/// two, written the way `WorkspaceScope::apply` writes it. `bind_workspace` is
/// the statement's `$1` and is the same either way, so the *only* thing that
/// changes between the two readings is the GUC.
async fn count_under_scope(
    pool: &PgPool,
    scope_workspace: Option<uuid::Uuid>,
    count_sql: &'static str,
    bind_workspace: uuid::Uuid,
) -> i64 {
    let mut conn = pool.acquire().await.expect("a connection");
    sqlx::query(
        "select set_config('app.workspace_id', $1, false), \
                set_config('app.workspace_group_id', '', false), \
                set_config('app.user_id', '', false), \
                set_config('app.actor_kind', 'system', false)",
    )
    .bind(scope_workspace.map(|id| id.to_string()).unwrap_or_default())
    .execute(&mut *conn)
    .await
    .expect("the scope applies");

    sqlx::query_scalar::<_, i64>(count_sql)
        .bind(bind_workspace)
        .fetch_one(&mut *conn)
        .await
        .unwrap_or_else(|error| panic!("the sweep predicate runs: {error}\n  {count_sql}"))
}

#[test]
fn the_probe_role_literals_match_the_constants() {
    // `CREATE_PROBE_ROLE_SQL` has to spell the role and password out, because
    // `sqlx::query` takes a `&'static str`. This is what stops the literal and
    // the constants drifting into two different roles — one created, the other
    // connected as, and a confusing authentication failure between them.
    assert!(CREATE_PROBE_ROLE_SQL.contains(RESTRICTED_ROLE));
    assert!(CREATE_PROBE_ROLE_SQL.contains(RESTRICTED_PASSWORD));
    assert!(
        CREATE_PROBE_ROLE_SQL.contains("in role outhey_app"),
        "the probe must inherit the application role's grants, or it would fail on \
         `permission denied` and look like an RLS result"
    );
}

/// `CLAIM_SQL`'s predicate as a count, so the two roles are asked the same
/// question.
async fn due_folders(pool: &PgPool, folder: uuid::Uuid) -> i64 {
    let mut conn = pool.acquire().await.expect("a connection");
    // Exactly what `WorkspaceScope::system()` writes: system actor, no
    // workspace. Session-level, because this connection is used once.
    sqlx::query(
        "select set_config('app.workspace_id', '', false), \
                set_config('app.workspace_group_id', '', false), \
                set_config('app.user_id', '', false), \
                set_config('app.actor_kind', 'system', false)",
    )
    .execute(&mut *conn)
    .await
    .expect("the scope applies");

    sqlx::query_scalar::<_, i64>(
        "select count(*) from mailbox_folder f \
           join mailbox m on m.id = f.mailbox_id \
          where f.id = $1 and m.deleted_at is null and m.status = 'active' \
            and f.role in ('inbox', 'junk') and f.sync_state <> 'paused' \
            and f.next_sync_at <= now()",
    )
    .bind(folder)
    .fetch_one(&mut *conn)
    .await
    .expect("the claim predicate runs")
}

// ─────────────────────────────────────────────────────────────────────────────
// The five tables named on #69 — traced to every reader, and measured
// ─────────────────────────────────────────────────────────────────────────────

/// The scope a reader actually runs under, spelled as
/// [`tp_db::WorkspaceScope`] spells it.
///
/// The distinction this enum exists to make is the one [`UNTRIAGED`]'s doc
/// comment says the scan cannot make: a table invisible to a *bare* system
/// scope is a defect only if something reads it from one. Four of the five
/// tables below are invisible to a bare system scope **and** correct, because
/// every reader supplies a workspace or a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallerScope {
    /// `WorkspaceScope::system()` — no workspace, no user.
    BareSystem,
    /// `WorkspaceScope::system_for(workspace)`.
    SystemFor,
    /// `WorkspaceScope::user(user)` — a user, and deliberately no workspace.
    UserOnly,
    /// `WorkspaceScope::authorized(workspace, Actor::User(user))`.
    AuthorizedUser,
}

impl CallerScope {
    /// The workspace this scope puts in `app.workspace_id`, if any.
    const fn workspace(self, workspace: uuid::Uuid) -> Option<uuid::Uuid> {
        match self {
            Self::BareSystem | Self::UserOnly => None,
            Self::SystemFor | Self::AuthorizedUser => Some(workspace),
        }
    }

    /// The user this scope puts in `app.user_id`, if any.
    const fn user(self, user: uuid::Uuid) -> Option<uuid::Uuid> {
        match self {
            Self::BareSystem | Self::SystemFor => None,
            Self::UserOnly | Self::AuthorizedUser => Some(user),
        }
    }
}

/// Which identifier a [`TriagedRead::count_sql`] binds as `$1`.
///
/// A user-scoped read keys on the user and never names a workspace; a tenant
/// read is the other way round. One field says which, so the predicate can stay
/// the shipping predicate instead of growing a parameter it does not use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Key {
    /// `$1` is the workspace.
    Workspace,
    /// `$1` is the user.
    User,
}

/// One table that sat in [`UNTRIAGED`], followed to **every** production
/// statement that reads it, and then measured under the scope those statements
/// actually run in.
///
/// [`UNTRIAGED`] is a list of unknowns by construction, and an unknown that
/// nobody re-opens becomes a claim that the problem is small. These entries are
/// the opposite: each one records a verdict *and* the measurement that produced
/// it, so a change that invalidates the verdict fails
/// [`every_triaged_table_matches_the_verdict_recorded_for_it`] rather than
/// aging quietly.
///
/// The entries stay in [`UNTRIAGED`] as well, and that is deliberate. Removing
/// one does not make it triaged; it makes
/// [`no_cross_tenant_statement_reads_an_unregistered_unreachable_table`] fail,
/// because the annotation that names the table is still there. That is exactly
/// what happened to `workspace_subscription` on 2026-08-11, and the note in
/// [`UNTRIAGED`] records it.
#[derive(Debug, Clone, Copy)]
struct TriagedRead {
    /// The table, as `pg_class.relname`.
    table: &'static str,
    /// Every production reader found, and the scope each runs under. The whole
    /// verdict rests on this being exhaustive, so it names statements rather
    /// than summarising them.
    site: &'static str,
    /// The scope the reader that decides the verdict runs under.
    scope: CallerScope,
    /// What `$1` is.
    key: Key,
    /// That reader's predicate as a `count(*)`. A count and not the statement,
    /// for the reason [`DescendedSweep::count_sql`] gives: the question is
    /// visibility.
    count_sql: &'static str,
    /// What the application role must count under [`Self::scope`]. `1` is a
    /// reader that works on a hardened deployment; `0` is one that does not.
    expected: i64,
    /// The verdict, in the vocabulary #69 asks for.
    verdict: &'static str,
}

/// The five tables #69 names, measured on 2026-08-11 against a database built
/// by `outhey migrate` (103 migrations, schema 207) and read back as
/// [`RESTRICTED_ROLE`], a non-superuser `nobypassrls` member of
/// `outhey_app`.
///
/// Four of the five are correct as they stand. The fifth, `thread`, is
/// genuinely blocked and genuinely dormant, and the entry says both.
const TRIAGED: &[TriagedRead] = &[
    // ── member ───────────────────────────────────────────────────────────────
    // NOT a scanner artefact, which is what it had been called. The 45-line
    // window in `tables_named_by_cross_tenant_sql` finds `member` four times and
    // **two of them are the annotated statement itself**: `repo/member.rs:177`
    // (`from member m join workspace w`, under the annotation at :168) and
    // `repo/workspace.rs:181` (`join member m`, under the annotation at :167).
    // The other two are window spill — `insert into member` at member.rs:203 is
    // `member::insert`, 35 lines below its annotation, and workspace.rs:181 is
    // also caught by `all_ids`' annotation at :151, which is the stranded-reason
    // shape `cross_tenant_sql.rs::window_of` was taught to stop at and this
    // scanner was not.
    //
    // So the table is named by real cross-tenant SQL, and the verdict turns on
    // the scope instead. Both readers run under `WorkspaceScope::user`
    // (`services/workspace.rs:392` and `:437`, with `:329` — the tenancy
    // middleware's `member::role_of` — a third), where
    // `member_tenant_or_self`'s `user_id = tp_current_user()` arm admits the
    // row. Measured: owner 1, application role under `user` 1, application role
    // under a bare system scope 0.
    //
    // The LEFT JOIN question — what an unreadable row *becomes* — is answered
    // separately, because for `member` the answer is not a zero.
    // `an_unreadable_notification_policy_becomes_a_default_and_no_caller_can_reach_it`
    // measures the one join whose two sides are readable from different scopes.
    TriagedRead {
        table: "member",
        site: "repo/member.rs — workspaces_of, and repo/workspace.rs — list_for_user; called \
               only by services/workspace.rs::list_for_user and ::guard_new_workspace, both \
               under `WorkspaceScope::user`. repo/notification.rs — recipients reads it too, \
               under `system_for(workspace)` from services/notification.rs::notify and \
               jobs/notification_digest.rs::resolve_policy. Every other statement in \
               repo/member.rs keys on workspace_id.",
        scope: CallerScope::UserOnly,
        key: Key::User,
        count_sql: "select count(*) from member m join workspace w on w.id = m.workspace_id \
                     where m.user_id = $1 and m.removed_at is null and w.deleted_at is null",
        expected: 1,
        verdict: "user-scoped by design: the workspace switcher, which by definition runs \
                  before a workspace is selected",
    },
    // ── thread ───────────────────────────────────────────────────────────────
    // The one real bare-system-scope reader among the five, and it has no
    // caller. `repo::thread::wake_due_snoozes` is annotated cross-tenant-ok, its
    // statement names no workspace, and `thread_tenant_isolation` has no
    // `tp_is_system()` arm. Re-derived against the statement on 2026-08-11 with
    // two tenants seeded, one due snooze each: the owner's UPDATE returns 2 rows,
    // the application role's returns 0. The annotation says this already and
    // says it correctly; what is added here is that the number is now asserted.
    //
    // `expected: 0` is not a target. It is the defect, held still so that wiring
    // the sweep without descending fails this test.
    TriagedRead {
        table: "thread",
        site: "repo/thread.rs — wake_due_snoozes, the snooze sweep. Zero production callers \
               (`grep -rn wake_due_snoozes crates src tests --include=*.rs` finds only the \
               definition), so no tick wakes a snooze at all. Every other reader keys on \
               workspace_id — the rest of repo/thread.rs, subsequence.rs::lead_facts, \
               agent.rs, lead_label.rs and jobs/gdpr_erase.rs — with one exception worth \
               knowing about: repo/message.rs::thread_by_provider_thread keys on mailbox_id \
               and names no tenant, and is scoped only by the policy, under \
               `system_for(workspace)` from services/inbox.rs::ingest.",
        scope: CallerScope::BareSystem,
        key: Key::Workspace,
        count_sql: "select count(*) from thread \
                     where workspace_id = $1 and snoozed_until is not null \
                       and snoozed_until <= now() and deleted_at is null",
        expected: 0,
        verdict: "BLOCKED but DORMANT: the statement really is unreadable from the scope it \
                  runs in, and nothing runs it",
    },
    // ── message_event ────────────────────────────────────────────────────────
    // A pure scanner artefact, and the only one of the five that is. No
    // annotation is attached to a statement that reads it. The single hit is
    // `repo/analytics.rs:698`, inside `has_pending_events`, which begins at :693
    // — 29 lines below the `outhey:cross-tenant-ok` at :664 that belongs to
    // `workspace_ids_after` (`select id from workspace`). The 45-line window
    // reaches it; `cross_tenant_sql.rs::window_of`, which stops at the next
    // function, does not.
    TriagedRead {
        table: "message_event",
        site: "repo/analytics.rs — has_pending_events, rollup_batch, active_scopes, \
               active_domains, the send timeline and the deliverability window, all keyed on \
               workspace_id = $1 and all called under `system_for(workspace)` from \
               jobs/analytics_rollup.rs and jobs/alert_evaluate.rs; \
               services/retention.rs — the purge, also `system_for`; public/track.rs and \
               repo/complaint.rs — inserts.",
        scope: CallerScope::SystemFor,
        key: Key::Workspace,
        count_sql: "select count(*) from message_event e where e.workspace_id = $1",
        expected: 1,
        verdict: "tenant-scoped by design; named only by a 45-line window overshooting into \
                  the next function",
    },
    // ── workspace_group ──────────────────────────────────────────────────────
    // `workspace_group_visible` admits a row two ways, and neither is
    // `admin_workspace_id = tp_current_workspace()`: `id =
    // tp_current_workspace_group()`, or an EXISTS over `member` keyed on
    // `tp_current_user()`. `v1/workspace_groups.rs::credential` sorts callers
    // into exactly those two shapes and refuses the third with `401` rather than
    // letting it read an empty list — measured, a workspace-bound API key
    // (actor_kind `api_key`, no group) counts 0 where the same statement counts
    // 1 for a session user. The refusal is what makes that 0 unreachable.
    TriagedRead {
        table: "workspace_group",
        site: "repo/workspace_group.rs — list and FIND_SQL (via find), reached only through \
               v1/workspace_groups.rs::open_group and ::list_groups; both scoped by the \
               authorised admin workspace or by a group-bound credential. No other file \
               names the table in SQL.",
        scope: CallerScope::AuthorizedUser,
        key: Key::Workspace,
        count_sql: "select count(*) from workspace_group \
                     where admin_workspace_id = $1 and deleted_at is null",
        expected: 1,
        verdict: "tenant-scoped by design, via the person arm of workspace_group_visible",
    },
    // ── workspace_subscription ───────────────────────────────────────────────
    // The second reader, the one task #78 did not repair because it has nothing
    // to repair: `repo::billing::workspaces_needing_sync` still has zero callers
    // (re-measured 2026-08-11). Its predicate names no workspace, so it is
    // registered at `BareSystem` with `expected: 0` for the same reason `thread`
    // is — the number is the defect, held still. The repaired reader,
    // `workspace_owns_stripe_customer`, is in FIXED_BY_DESCENT and stays there.
    TriagedRead {
        table: "workspace_subscription",
        site: "repo/billing.rs — workspaces_needing_sync, the reconciliation sweep. Zero \
               production callers. The other three statements (get_subscription at :461, the \
               upsert at :512, workspace_owns_stripe_customer at :782) all key on \
               workspace_id = $1.",
        scope: CallerScope::BareSystem,
        key: Key::Workspace,
        count_sql: "select count(*) from workspace_subscription \
                     where workspace_id = $1 and status <> 'self_hosted' \
                       and (synced_at is null or synced_at < now())",
        expected: 0,
        verdict: "DORMANT: zero callers. Whoever wires it owes the descent and the shared \
                  cursor from repo::sweep",
    },
];

/// Each of the five #69 tables is what [`TRIAGED`] says it is.
///
/// Three readings per entry, over one seeded row, changing only the scope and
/// the role:
///
/// 1. **the owner, under the entry's own scope** — the positive control. The
///    owner holds `BYPASSRLS`, so this reading is about the *fixture and the
///    predicate*: a 0 here means the row was never seeded or the predicate
///    drifted, and would otherwise be read as an RLS verdict. This is the check
///    that stops the whole test passing vacuously.
/// 2. **the application role, under the entry's own scope** — the verdict.
///    [`TriagedRead::expected`] is `1` for a reader that works on a hardened
///    deployment and `0` for one that does not.
/// 3. **the application role, under a bare system scope** — that the verdict
///    was not bought by widening a policy. Every one of these five tables must
///    stay invisible there.
///
/// Reading 3 is skipped where it *is* reading 2 (`thread`,
/// `workspace_subscription`), because asserting the same number twice would
/// only look like more evidence.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn every_triaged_table_matches_the_verdict_recorded_for_it() {
    let owner_dsn = common::require_database_url();
    let pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");

    let Some(app_dsn) = common::restricted_probe_dsn(&pool, &owner_dsn).await else {
        panic!(
            "could not create a non-superuser login role for this measurement. The \
             documented test DSN connects as the database owner, which can CREATE \
             ROLE; point OUTHEY_TEST_DATABASE_URL at it, or pre-create \
             `{RESTRICTED_ROLE}` as a member of `outhey_app` with password \
             `{RESTRICTED_PASSWORD}`."
        );
    };

    let owner =
        common::register_owner(&common::ctx_with_database(owner_dsn.clone()), "rlstri").await;
    let workspace = owner.workspace_id.as_uuid();
    let user = owner.user.id.as_uuid();
    seed_triaged_fixtures(&pool, workspace, user).await;

    let app_pool = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");

    for entry in TRIAGED {
        let by_owner = count_for(&pool, entry, entry.scope, workspace, user).await;
        assert_eq!(
            by_owner, 1,
            "POSITIVE CONTROL FAILED for `{}` ({}): the owner, who bypasses every policy, \
             counts {by_owner} for a row this test just seeded. The fixture or the \
             predicate is wrong, so neither number below would mean anything.\n  {}",
            entry.table, entry.site, entry.count_sql
        );

        let by_app = count_for(&app_pool, entry, entry.scope, workspace, user).await;
        assert_eq!(
            by_app, entry.expected,
            "`{}` counts {by_app} as the application role under {:?}, and {} was recorded. \
             \n  verdict: {}\n  site: {}\n  {}\n\nIf the count went UP, the verdict is stale \
             — a policy was widened, or the reader moved to a scope that can see the row; \
             re-derive the entry. If it went DOWN, a reader that worked has stopped \
             working, which is the defect this file exists to catch.",
            entry.table, entry.scope, entry.expected, entry.verdict, entry.site, entry.count_sql
        );

        if entry.scope != CallerScope::BareSystem {
            let bare = count_for(&app_pool, entry, CallerScope::BareSystem, workspace, user).await;
            assert_eq!(
                bare, 0,
                "`{}` is visible to a BARE system scope, which means its policy gained a \
                 `tp_is_system()` arm. That makes every tenant's rows readable from any \
                 system-scoped connection in the process, and none of the readers at {} \
                 needs it — they all supply a workspace or a user.",
                entry.table, entry.site
            );
        }
    }
}

/// The two sides of `notification::recipients`' LEFT JOIN are readable from
/// **different** scopes, and today every caller supplies the one that reads
/// both.
///
/// A zero is not the only failure mode. `recipients` drives from `member` and
/// LEFT JOINs `notification_policy`, so an unreadable policy row is not an
/// absent recipient — it is a recipient whose `min_severity` is `NULL`, and
/// `EffectivePolicy::resolve` keys `has_policy` on exactly that. A member who
/// set `critical` becomes a member who has configured nothing: notified at the
/// default severity, with the workspace quiet-hours window silently replaced by
/// the account-preference fallback. That is the same shape as the retention
/// floor collapsing to 30 days, one product surface over.
///
/// It is not reachable today, and the point of measuring it is to know *why*
/// rather than to assume. `member_tenant_or_self` admits a row two ways —
/// `workspace_id = tp_current_workspace()` **or** `user_id = tp_current_user()`
/// — and `notification_preference_tenant` admits only the first. So a
/// `WorkspaceScope::user` connection can see the member and not their policy.
/// All three callers of `recipients` supply a workspace
/// (`services/notification.rs::notify` and `::policy` under the authorised
/// tenant scope, `jobs/notification_digest.rs::resolve_policy` under
/// `system_for`), so both sides are visible together.
///
/// `NotificationService::policy` takes its scope as an argument, which is what
/// makes this worth a test rather than a comment: a fourth caller handing it
/// `WorkspaceScope::user(..)` would compile, would return rows, and would be
/// wrong in a direction no `is_empty()` check catches.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_unreadable_notification_policy_becomes_a_default_and_no_caller_can_reach_it() {
    /// `recipients`' shape, cut to the one column the resolution branches on.
    const SEVERITY_SQL: &str = "select p.min_severity \
           from member m \
           join app_user u on u.id = m.user_id \
           left join notification_policy p \
                  on p.user_id = m.user_id and p.workspace_id = m.workspace_id \
          where m.workspace_id = $1 and m.user_id = $2 and m.removed_at is null \
            and m.status = 'active' and u.deleted_at is null and u.status = 'active'";

    let owner_dsn = common::require_database_url();
    let pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");

    let Some(app_dsn) = common::restricted_probe_dsn(&pool, &owner_dsn).await else {
        panic!(
            "could not create a non-superuser login role for this measurement. See \
             `{RESTRICTED_ROLE}` / `{RESTRICTED_PASSWORD}` in tests/common/mod.rs."
        );
    };

    let owner =
        common::register_owner(&common::ctx_with_database(owner_dsn.clone()), "rlsleft").await;
    let workspace = owner.workspace_id.as_uuid();
    let user = owner.user.id.as_uuid();

    // `warning` is the schema default, so seeding it would make the two readings
    // agree for the wrong reason. `critical` is a value only this row can supply.
    sqlx::query(
        "insert into notification_policy (user_id, workspace_id, min_severity) \
         values ($1, $2, 'critical') \
         on conflict (user_id, workspace_id) do update set min_severity = 'critical'",
    )
    .bind(user)
    .bind(workspace)
    .execute(&pool)
    .await
    .expect("the policy fixture inserts as the owner");

    let app_pool = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");

    // The positive control, and the scope every caller actually uses.
    assert_eq!(
        severity_under(&app_pool, SEVERITY_SQL, Some(workspace), workspace, user)
            .await
            .as_deref(),
        Some("critical"),
        "POSITIVE CONTROL FAILED: under the authorised tenant scope the application role \
         cannot read a notification_policy row this test just seeded, so the reading below \
         would say nothing about the LEFT JOIN."
    );

    // The trap. The driving side survives, the right side does not, and the
    // difference is a DEFAULT rather than a missing row.
    let mut conn = app_pool.acquire().await.expect("a connection");
    apply_scope(&mut conn, None, Some(user)).await;
    let driving: i64 = sqlx::query_scalar(
        "select count(*) from member m where m.workspace_id = $1 and m.user_id = $2",
    )
    .bind(workspace)
    .bind(user)
    .fetch_one(&mut *conn)
    .await
    .expect("the member count runs");
    assert_eq!(
        driving, 1,
        "the driving side of the LEFT JOIN is no longer readable from a bare \
         `WorkspaceScope::user`, which means `member_tenant_or_self` lost its \
         `user_id = tp_current_user()` arm — and with it the workspace switcher, \
         `GET /users/me/workspaces` and the tenancy middleware's own membership read."
    );
    assert_eq!(
        severity_under(&app_pool, SEVERITY_SQL, None, workspace, user).await,
        None,
        "`notification_policy` is now readable from a bare `WorkspaceScope::user`, so this \
         trap is closed and this test is describing something that no longer exists. That is \
         good news; delete the test and the paragraph in `TRIAGED`'s `member` entry that \
         points at it."
    );
}

/// `recipients`' `min_severity` for one member, read as the application role
/// under `WorkspaceScope::user` with or without a workspace.
///
/// `fetch_optional` answers "no row" and the column answers "a row whose policy
/// is `NULL`", and this flattens the two into one `None` — which is precisely
/// the confusion the measurement is about. That is safe here only because the
/// caller asserts the driving `member` row is visible **first**, with its own
/// count; without that assertion a `None` from this function would prove
/// nothing.
async fn severity_under(
    pool: &PgPool,
    sql: &'static str,
    scope_workspace: Option<uuid::Uuid>,
    workspace: uuid::Uuid,
    user: uuid::Uuid,
) -> Option<String> {
    let mut conn = pool.acquire().await.expect("a connection");
    apply_scope(&mut conn, scope_workspace, Some(user)).await;
    sqlx::query_scalar::<_, Option<String>>(sql)
        .bind(workspace)
        .bind(user)
        .fetch_optional(&mut *conn)
        .await
        .expect("the recipients predicate runs")
        .flatten()
}

/// One [`TriagedRead::count_sql`], run on a fresh connection under `scope`.
///
/// `$1` is whichever identifier [`TriagedRead::key`] names; `$2` is bound only
/// when the statement asks for it, so a predicate that needs one identifier is
/// not made to carry two.
async fn count_for(
    pool: &PgPool,
    entry: &TriagedRead,
    scope: CallerScope,
    workspace: uuid::Uuid,
    user: uuid::Uuid,
) -> i64 {
    let mut conn = pool.acquire().await.expect("a connection");
    apply_scope(&mut conn, scope.workspace(workspace), scope.user(user)).await;

    let (first, second) = match entry.key {
        Key::Workspace => (workspace, user),
        Key::User => (user, workspace),
    };
    let mut query = sqlx::query_scalar::<_, i64>(entry.count_sql).bind(first);
    if entry.count_sql.contains("$2") {
        query = query.bind(second);
    }
    query
        .fetch_one(&mut *conn)
        .await
        .unwrap_or_else(|error| panic!("the predicate runs: {error}\n  {}", entry.count_sql))
}

/// One row per [`TRIAGED`] entry, inserted as the owner.
///
/// `member` is not seeded: `register_owner` already made the caller the owner of
/// the workspace, and the `member` row that comes with that is the row the
/// switcher reads. Seeding a second one would measure a fixture instead of the
/// product.
///
/// `message_event` is partitioned by month (`0123_messaging_partitions.sql`
/// registers it with `create_behind = 1, create_ahead = 3`), so `now()` lands in
/// a partition on any database migrated within the last month — which is every
/// CI run, since the job migrates a fresh container.
async fn seed_triaged_fixtures(pool: &PgPool, workspace: uuid::Uuid, user: uuid::Uuid) {
    sqlx::query(
        "insert into thread (id, workspace_id, snoozed_until, muted) \
         values ($1, $2, now() - interval '1 hour', false)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .execute(pool)
    .await
    .expect("the snoozed-thread fixture inserts as the owner");

    sqlx::query(
        "insert into message_event (id, workspace_id, occurred_at, kind) \
         values ($1, $2, now(), 'sent')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(workspace)
    .execute(pool)
    .await
    .expect("the message_event fixture inserts as the owner");

    sqlx::query(
        "insert into workspace_group (id, name, admin_workspace_id, created_by_user_id) \
         values ($1, $2, $3, $4)",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(format!("rlstri-{}", workspace.simple()))
    .bind(workspace)
    .bind(user)
    .execute(pool)
    .await
    .expect("the workspace_group fixture inserts as the owner");

    // `self_hosted` is the only row `plan` ships with, and `plan_key` is a
    // foreign key into it. `status` is a separate column, so the row still
    // satisfies `workspaces_needing_sync`'s `status <> 'self_hosted'`.
    sqlx::query(
        "insert into workspace_subscription \
             (workspace_id, plan_key, status, stripe_customer_id, synced_at) \
         values ($1, 'self_hosted', 'active', $2, null)",
    )
    .bind(workspace)
    .bind(format!("cus_rlstri_{}", workspace.simple()))
    .execute(pool)
    .await
    .expect("the workspace_subscription fixture inserts as the owner");
}

// ─────────────────────────────────────────────────────────────────────────────
// Writes
// ─────────────────────────────────────────────────────────────────────────────
//
// Everything above this line is about reads: a sweep admitted no rows reports
// "nothing to do" and the instance carries on believing it. A **write**
// no policy admits fails the other way — loudly, with `42501` — but it is the
// same defect class (a statement the application role cannot execute, invisible
// on a superuser deployment) and it belongs in the same registry. Task #73
// asked whether signup is one of them.
//
// ── What #73 reported, and what is actually true ────────────────────────────
//
// The report was: `workspace` carries `workspace_member_visible` (ALL) and
// `workspace_system_read` (SELECT); registration runs under a system scope; the
// system arm is read-only; therefore the workspace INSERT is refused and no
// account can be created as `outhey_app`. It concluded this was a bootstrap
// problem no ordering could fix, and asked for one of three widenings.
//
// **The premise does not hold and nothing was widened.** Registration does not
// insert `workspace` under a system scope. `IdentityService::register_unchecked`
// is deliberately split in two, and its own comment says so:
//
//   * phase one — `app_user` and its verification token — runs under
//     `WorkspaceScope::system()`, because `app_user_self_or_comember` has a
//     `tp_is_system()` arm and inserting a user who does not exist yet has no
//     other scope available to it; then
//   * phase two — `create_first_workspace` — runs under
//     `WorkspaceScope::authorized(workspace_id, Actor::User(user.id))`, naming
//     the workspace id the service has *already minted client-side*
//     (`WorkspaceId::new()`), so `app.workspace_id` is set to the row's own
//     primary key before the row exists.
//
// That is the resolution of the bootstrap problem, and it is already in the
// tree. `workspace_member_visible`'s WITH CHECK is
// `id = tp_current_workspace() or owner_user_id = tp_current_user()`, and phase
// two satisfies **both** arms. No member row is needed, because the member arm
// is in USING, not WITH CHECK — the thing #73 assumed had to be true is not
// what the policy asks for.
//
// Measured, not read: [`a_real_signup_completes_as_the_application_role`] posts
// to `/api/v1/auth/register` through the real router, over a pool authenticated
// as `outhey_rls_probe` — a non-superuser member of `outhey_app` — and gets
// `201` with the account, the workspace, the owner membership, the preference
// row and the audit entry all on disk. The negative control was run too: with a
// restrictive `for insert … with check (false)` policy added to `workspace`,
// the same request answers `500` and the test fails, so it is measuring the
// thing it claims to measure.
//
// ── Why the three proposed fixes were all rejected ──────────────────────────
//
// (a) *Widen the system arm to admit INSERT (and rename it).* It would grant
//     every system-scoped connection in the process — the scheduler, every job
//     worker, the boot keyring check — the right to create workspaces, to buy
//     a capability the signup path already has. `crates/tp-db/src/tenancy.rs`
//     asserts the arm stays `for select` with no `with check`; taking (a) means
//     deleting that gate.
// (b) *A narrow INSERT arm keyed on a distinct `app.actor_kind`.* Tighter than
//     (a) and still unnecessary: it adds a fourth actor kind, a policy, and a
//     branch in `WorkspaceScope` so that phase two can do under a new privilege
//     exactly what it already does under the tenant scope.
// (c) *Run registration on the migrator/owner DSN.* Rejected in writing, as
//     asked. It would put a superuser (or at least a DDL-capable) connection on
//     an unauthenticated public path, and every RLS policy in this schema is
//     skipped for such a role — the whole of #69 in one line, on the one
//     endpoint an attacker can reach without credentials.
//
// The invariant those three would have broken is the one
// [`the_system_scope_cannot_create_a_workspace`] now pins from the database
// side.

/// A write that must stay **refused** under a bare
/// [`tp_db::WorkspaceScope::system()`] — measured, not asserted from
/// `pg_policy`.
///
/// The mirror image of [`SystemScopeRead`]. Where that registry records a read
/// that silently returns nothing, this one records a write that no policy
/// admits *and should not* — the sweep-shaped fix for a missing read is a
/// per-workspace descent, and the equivalent for a write is to run it under the
/// scope that owns the row rather than to grow the system arm.
///
/// Each entry is checked in both directions, which is what makes it a
/// measurement rather than a restatement of the migration:
///
/// 1. under a **bare system scope** the insert is refused — `42501`, or zero
///    rows if the statement carries its own guard; and
/// 2. under the scope the product actually uses it **succeeds**, as the same
///    non-superuser role, on the same connection pool. Without (2) a refusal
///    would prove only that the fixture was malformed.
#[derive(Debug, Clone, Copy)]
struct RefusedSystemWrite {
    /// The table, as `pg_class.relname`.
    table: &'static str,
    /// The insert, **without** any application-side guard clause, so what is
    /// measured is the policy and not `repo`'s `not tp_is_system()`.
    ///
    /// Bind order is fixed for every entry: `$1` the new row's id, `$2` the
    /// acting user, `$3` a unique slug-safe string.
    insert_sql: &'static str,
    /// The production write this stands for.
    site: &'static str,
    /// Why the refusal is correct — what widening the policy would cost.
    why_refused: &'static str,
}

/// One entry today. It is a registry rather than a single test because the next
/// tenant-owned table that acquires a system-scope write arm should have to
/// argue with a list.
const REFUSED_SYSTEM_WRITES: &[RefusedSystemWrite] = &[RefusedSystemWrite {
    table: "workspace",
    insert_sql: "insert into workspace (id, name, slug, timezone, owner_user_id) \
                 values ($1, 'rls write probe', $3, 'UTC', $2)",
    site: "services/identity.rs — create_first_workspace, the second phase of \
           registration, which runs under WorkspaceScope::authorized(new_id, User(user))",
    why_refused: "an INSERT arm under tp_is_system() would let the scheduler, every job \
                  worker and the boot keyring check mint workspaces — a privilege the \
                  signup path does not need, because it names the new id in its own scope",
}];

/// The whole of task #73, measured end to end: a real signup through
/// `POST /api/v1/auth/register`, over a pool authenticated as a **non-superuser
/// member of `outhey_app`**.
///
/// Not "the policy exists" and not a hand-written `insert`. This drives
/// `tp_api::router` as a tower service — extractors, middleware, handler, the
/// attempt counter and the session cookies — so everything the public signup
/// endpoint touches is exercised under the restricted role, not just the two
/// statements the report named.
///
/// The identical request against the **owner** DSN immediately before it is the
/// positive control, and the only variable between the two is the role in the
/// connection string. It is not redundant: if this database or this context
/// were misbuilt both would fail, and only the owner's `201` makes the second
/// one mean "the application role can do this too".
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_real_signup_completes_as_the_application_role() {
    let owner_dsn = common::require_database_url();
    let pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");

    let Some(app_dsn) = common::restricted_probe_dsn(&pool, &owner_dsn).await else {
        panic!(
            "could not create a non-superuser login role for this measurement. The \
             documented test DSN connects as the database owner, which can CREATE \
             ROLE; point OUTHEY_TEST_DATABASE_URL at it, or pre-create \
             `{RESTRICTED_ROLE}` as a member of `outhey_app` with password \
             `{RESTRICTED_PASSWORD}`."
        );
    };

    // Positive control, as the owner (superuser, so every policy is skipped).
    let (status, body) = signup(&common::ctx_with_database(owner_dsn), "rlsownr").await;
    assert_eq!(
        status,
        http::StatusCode::CREATED,
        "POSITIVE CONTROL FAILED: signup does not work even as the database owner, so \
         the measurement below would be about something else. A `503` here after three \
         attempts is the instance audit chain-head budget under load (#48, #57) rather \
         than anything to do with row-level security.\n  {body}"
    );

    // The measurement.
    let (status, body) = signup(&common::ctx_with_database(app_dsn.clone()), "rlsapp").await;
    assert_eq!(
        status,
        http::StatusCode::CREATED,
        "signup as `{RESTRICTED_ROLE}`, a non-superuser member of `outhey_app`, was \
         refused. This is task #73: the account, the workspace or the owner membership \
         could not be written under the scopes registration uses.\n  {body}"
    );

    let workspace: uuid::Uuid = body
        .get("active_workspace_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|id| id.parse().ok())
        .unwrap_or_else(|| panic!("the 201 carries the new workspace id: {body}"));

    // The response's own workspace list is built by `repo::workspace::list_for
    // _user` under `WorkspaceScope::user(..)` — a read with no `app.workspace_id`
    // at all, admitted only by `workspace_member_visible`'s member arm. An empty
    // list here is a `200`-shaped failure: the account exists and the switcher
    // shows nothing.
    let listed = body
        .get("workspaces")
        .and_then(serde_json::Value::as_array)
        .map_or(0, Vec::len);
    assert_eq!(
        listed, 1,
        "signup as `{RESTRICTED_ROLE}` answered 201 with {listed} workspaces in the \
         session result. The membership read that builds it runs with no \
         `app.workspace_id`, so this is the member arm of `workspace_member_visible` \
         failing under the application role.\n  {body}"
    );

    // A signup that answered `201` without leaving rows is the failure mode a
    // status-code assertion cannot see: each of these writes sits under a
    // policy that could have matched zero rows without raising. Read them back
    // over the restricted pool, under `system_for(workspace)` — which sets the
    // same `app.workspace_id` the tenant scope does, so every one of these
    // policies is evaluated exactly as it was on the way in.
    let app_pool = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");

    let landed = [
        ("workspace", "select count(*) from workspace where id = $1"),
        (
            "member",
            "select count(*) from member \
              where workspace_id = $1 and role = 'owner' and removed_at is null",
        ),
        (
            "workspace_preference",
            "select count(*) from workspace_preference where workspace_id = $1",
        ),
        (
            "audit_log_entry",
            "select count(*) from audit_log_entry \
              where workspace_id = $1 and action = 'workspace.created'",
        ),
    ];
    for (table, count_sql) in landed {
        let seen = count_under_scope(&app_pool, Some(workspace), count_sql, workspace).await;
        assert_eq!(
            seen, 1,
            "signup as `{RESTRICTED_ROLE}` answered 201 but left no `{table}` row for \
             workspace {workspace}. The transaction committed, so this is a write a \
             policy matched zero rows for rather than an error.\n  {count_sql}"
        );
    }

    // And the account itself, which phase one wrote under the **system** scope
    // — the half of registration the report was right about needing one.
    let owner_rows: i64 = sqlx::query_scalar(
        "select count(*) from app_user u join member m on m.user_id = u.id \
          where m.workspace_id = $1 and m.role = 'owner'",
    )
    .bind(workspace)
    .fetch_one(&pool)
    .await
    .expect("app_user is readable as the owner");
    assert_eq!(
        owner_rows, 1,
        "phase one of registration left no `app_user` row, so the workspace above \
         belongs to nobody"
    );
}

/// One signup through the real router, retrying **only** the documented
/// overload refusal.
///
/// A helper rather than `common::register_owner` because the subject here is
/// the *endpoint*: the fixture calls `IdentityService` directly and would skip
/// the middleware.
///
/// # Why `503` is retried and nothing else is
///
/// Every registration appends to the instance audit chain, and every one of
/// those queues on the single `audit_chain_head` row whose `chain_key` is the
/// nil uuid; past the wait budget the product refuses the signup `503` with a
/// `Retry-After`, deliberately and fail-closed. That is tasks #48 and #57, it
/// is what a real client would retry, and it was observed here — the owner's
/// positive control drew a `503` on the first two-thread run of this file,
/// because the test beside it registers too.
///
/// **Only `503` is retried.** The refusal task #73 is about arrives as `500`
/// (measured: with a restrictive `for insert … with check (false)` policy on
/// `workspace`, `POST /auth/register` answers
/// `/problems/internal_error`), so retrying it would be papering over the one
/// failure this file exists to see. Each attempt uses a fresh address and
/// workspace name, so a partially committed attempt cannot collide with the
/// next.
async fn signup(ctx: &tp_app::AppCtx, label: &str) -> (http::StatusCode, serde_json::Value) {
    /// Matches `common::register_owner`'s ceiling, for the same reason: three
    /// turns against an 8.5 s-deep queue is already a 25 s fixture.
    const ATTEMPTS: u32 = 3;

    let mut attempt = 1_u32;
    loop {
        let (status, body) = post_registration(ctx, label).await;
        if status != http::StatusCode::SERVICE_UNAVAILABLE || attempt >= ATTEMPTS {
            return (status, body);
        }
        eprintln!(
            "note: the `{label}` signup was refused 503 by the instance audit chain-head \
             budget (attempt {attempt} of {ATTEMPTS}); queueing again. This is the \
             documented ceiling under load, not a defect — see docs/self-host/scaling.md."
        );
        attempt = attempt.saturating_add(1);
    }
}

/// One `POST /api/v1/auth/register` through the real router, returning the
/// status and the decoded body.
async fn post_registration(
    ctx: &tp_app::AppCtx,
    label: &str,
) -> (http::StatusCode, serde_json::Value) {
    use tower::ServiceExt as _;

    let body = serde_json::json!({
        "email": common::unique_email(label),
        "password": common::FIXTURE_PASSWORD,
        "name": "Ana Rocha",
        "workspace_name": common::unique_workspace_name(label),
    })
    .to_string();
    let request = http::Request::builder()
        .method("POST")
        .uri("/api/v1/auth/register")
        .header("content-type", "application/json")
        .body(axum::body::Body::from(body))
        .expect("valid request");

    let response = tp_api::router(ctx.clone(), None)
        .oneshot(request)
        .await
        .expect("infallible");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
    )
}

/// The other half of #73: the fix that was **not** taken stays untaken.
///
/// For every [`REFUSED_SYSTEM_WRITES`] entry, as the same non-superuser role on
/// the same pool:
///
/// * under a bare system scope the raw insert is refused by row-level security
///   — `42501`. This is what fails if anybody widens `workspace_system_read`
///   into a write arm, or adds a second policy that does;
/// * `repo::workspace::insert`, the shipping statement, also declines under
///   that scope — it carries `and not tp_is_system()` so the refusal is
///   identical on a deployment whose role bypasses RLS, where the policy above
///   would not run at all; and
/// * the same raw insert under the scope registration uses **succeeds**, which
///   is the positive control: without it, "refused" could just mean the
///   fixture's row was malformed.
///
/// # Why this is not `tenancy.rs`'s test again
///
/// `crates/tp-db/src/tenancy.rs::the_system_scope_reads_workspace_but_never_
/// writes_it` reads the migration **source** and rejects a policy whose body
/// contains both `tp_is_system()` and something other than `for select`. That
/// catches option (a) and misses option (b): a policy keyed on a *different*
/// predicate — a new `app.actor_kind`, say — never mentions `tp_is_system()`,
/// so the source gate skips it while a bare system scope, which sets
/// `actor_kind` itself, may well satisfy it. This test asks the database what
/// the composed policy set actually permits, which is the only question that
/// has a defensible answer.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_system_scope_cannot_create_a_workspace() {
    let owner_dsn = common::require_database_url();
    let pool = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");

    let Some(app_dsn) = common::restricted_probe_dsn(&pool, &owner_dsn).await else {
        panic!(
            "could not create a non-superuser login role for this measurement. The \
             documented test DSN connects as the database owner, which can CREATE \
             ROLE; point OUTHEY_TEST_DATABASE_URL at it, or pre-create \
             `{RESTRICTED_ROLE}` as a member of `outhey_app` with password \
             `{RESTRICTED_PASSWORD}`."
        );
    };

    // A real user to own the attempted rows, so a foreign key cannot be the
    // reason an insert fails and be mistaken for a policy refusal.
    let owner = common::register_owner(&common::ctx_with_database(owner_dsn), "rlswrite").await;
    let app_pool = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");

    for entry in REFUSED_SYSTEM_WRITES {
        // 1. Bare system scope: refused by the policy itself.
        let attempted = uuid::Uuid::now_v7();
        let refused = insert_under_scope(
            &app_pool,
            None,
            None,
            entry.insert_sql,
            attempted,
            owner.user.id.as_uuid(),
        )
        .await;
        let code = refused
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .and_then(sqlx::error::DatabaseError::code)
            .map(std::borrow::Cow::into_owned);
        assert_eq!(
            code.as_deref(),
            Some("42501"),
            "a bare system scope was allowed to insert into `{}` as `{RESTRICTED_ROLE}` \
             (outcome: {:?}). `{}` — {}",
            entry.table,
            refused.map(|_| "inserted"),
            entry.site,
            entry.why_refused
        );

        // 2. The shipping statement declines under the same scope, by its own
        //    guard rather than by the policy — which is what keeps the answer
        //    the same on a deployment whose role bypasses RLS.
        let mut conn = app_pool.acquire().await.expect("a connection");
        apply_scope(&mut conn, None, None).await;
        let guarded = tp_db::repo::workspace::insert(
            &mut conn,
            tp_domain::ids::WorkspaceId::new(),
            "rls write probe",
            &format!("rlswrite-guard-{}", uuid::Uuid::now_v7().simple()),
            "UTC",
            owner.user.id,
        )
        .await;
        assert!(
            matches!(guarded, Err(tp_db::DbError::NotFound { .. })),
            "`repo::workspace::insert` under a bare system scope returned {:?}; its \
             `not tp_is_system()` guard is what makes the refusal identical on a \
             superuser deployment, where the policy above never runs",
            guarded.map(|row| row.id)
        );
        drop(conn);

        // 3. Positive control: the same statement under the scope registration
        //    uses. `app.workspace_id` is the row's own primary key — the
        //    bootstrap resolution the report said was impossible.
        let created = uuid::Uuid::now_v7();
        let admitted = insert_under_scope(
            &app_pool,
            Some(created),
            Some(owner.user.id.as_uuid()),
            entry.insert_sql,
            created,
            owner.user.id.as_uuid(),
        )
        .await;
        assert!(
            admitted.is_ok(),
            "POSITIVE CONTROL FAILED: `{}` refuses the insert even under \
             `authorized(new_id, User(owner))`, the scope `{}` runs in. The refusal \
             above therefore says nothing about the system scope.\n  {:?}",
            entry.table,
            entry.site,
            admitted.err().map(|error| error.to_string())
        );
    }
}

/// Write the four tenancy GUCs onto `conn` at session level, the way
/// [`tp_db::WorkspaceScope::apply`] writes them.
///
/// `workspace`/`user` are `None` for the bare system scope and `Some` for the
/// authorized scope; `app.actor_kind` follows, because those two always travel
/// together — a `user` actor with no user id is not a scope the product can
/// produce.
async fn apply_scope(
    conn: &mut sqlx::PgConnection,
    workspace: Option<uuid::Uuid>,
    user: Option<uuid::Uuid>,
) {
    sqlx::query(
        "select set_config('app.workspace_id', $1, false), \
                set_config('app.workspace_group_id', '', false), \
                set_config('app.user_id', $2, false), \
                set_config('app.actor_kind', $3, false)",
    )
    .bind(workspace.map(|id| id.to_string()).unwrap_or_default())
    .bind(user.map(|id| id.to_string()).unwrap_or_default())
    .bind(if user.is_some() { "user" } else { "system" })
    .execute(&mut *conn)
    .await
    .expect("the scope applies");
}

/// Run one [`RefusedSystemWrite::insert_sql`] under the given scope and return
/// the raw outcome, so the caller can read the SQLSTATE rather than a mapped
/// error.
async fn insert_under_scope(
    pool: &PgPool,
    scope_workspace: Option<uuid::Uuid>,
    scope_user: Option<uuid::Uuid>,
    insert_sql: &'static str,
    id: uuid::Uuid,
    owner_user: uuid::Uuid,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    let mut conn = pool.acquire().await.expect("a connection");
    apply_scope(&mut conn, scope_workspace, scope_user).await;
    sqlx::query(insert_sql)
        .bind(id)
        .bind(owner_user)
        .bind(format!("rlswrite-{}", id.simple()))
        .execute(&mut *conn)
        .await
}

// ─────────────────────────────────────────────────────────────────────────────
// The instance retention floor — task #78 blocker 1, the destructive one
// ─────────────────────────────────────────────────────────────────────────────
//
// Every read above this line fails by returning nothing, and a caller reads
// nothing as "no work to do". `RetentionService::instance_floor` failed a
// different way, and it is worth stating separately because it is the shape a
// registry of *tables* cannot catch.
//
// It read `entitlement` through a LEFT JOIN from `workspace`:
//
//     from workspace w left join entitlement e on e.workspace_id = w.id
//     …  coalesce(e.features, '{}'::text[]) as features
//
// `workspace` carries a `tp_is_system()` SELECT arm, so the *left* side is
// visible to `outhey_app` under a bare system scope. `entitlement` carries
// only `workspace_id = tp_current_workspace()`, so the *right* side is not.
// A LEFT JOIN does not turn that invisibility into a missing row — it turns it
// into a row full of NULLs, and the `coalesce` turned the NULL into `'{}'`.
//
// `plan_retention_days('{}')` is `Some(FREE_RETENTION_DAYS)` = 30. So every
// workspace on the instance resolved to the Free tier, `from_effective`'s
// maximum over the estate collapsed from (say) 365 to 30, and the partition
// pass wrote a 30-day retention into `partition_registry` and dropped every
// partition older than that. A tenant on `retention_unlimited` would have gone
// from keep-forever to thirty days. Silent, irreversible, `Ok`.
//
// Measured 2026-08-11 on a database built by `tp_db::migrate::run` (103
// migrations, schema 207), running the LEFT JOIN above by hand under a bare
// system scope, with one workspace whose `entitlement.features` is
// `{retention_12m}`:
//
//   role                                   features read   resolved
//   ─────────────────────────────────────  ─────────────   ────────
//   database owner (superuser, BYPASSRLS)  {retention_12m} 365 days
//   `outhey_rls_probe` (`outhey_app`)  {}               30 days
//
// The same role, with `app.workspace_id` set to that workspace, reads
// `{retention_12m}`: the row is not gone, it is out of scope. Restoring the
// LEFT JOIN under this test reproduces the failure through the service —
// measured the same day, `Some(30)` against the owner's `Some(365)`.
//
// The repair is the same per-workspace descent as everything in
// [`FIXED_BY_DESCENT`], plus one decision that is specific to a maximum: see
// `services::retention::Estate`. A page of the estate yields a *lower bound* on
// the maximum, and a lower bound here is a partition drop that destroys the
// unread half's data — so the descent either reads every live workspace or
// reads none, and the "none" case falls back to the retention catalogue's own
// ceiling, which is provably longer than any workspace can resolve to.

/// A database of this test's own.
///
/// The floor is a maximum **over the estate**, so its value is a property of
/// every workspace on the box — including the ones the other test binaries are
/// creating in parallel. On the shared test database "the floor is 365" is
/// therefore not a statement anything can assert; here it is, because the
/// estate is exactly the two workspaces below.
///
/// Built with [`tp_db::migrate::run`], the same runner `outhey migrate`
/// calls, and not with hand-run SQL: `0001_foundation.sql` is what creates
/// `outhey_app` and its grants, and 0162 is what puts the tenant-only policy
/// on `entitlement`. A schema assembled any other way would not be the one this
/// measures.
struct RetentionScratch {
    admin_dsn: String,
    name: String,
    dsn: String,
}

impl RetentionScratch {
    async fn create(base: &str) -> Self {
        let (before_query, query) = match base.split_once('?') {
            Some((before, tail)) => (before, format!("?{tail}")),
            None => (base, String::new()),
        };
        let (prefix, _database) = before_query
            .rsplit_once('/')
            .expect("a Postgres DSN carries a database path");
        // 32 hex characters after a literal prefix, so the name is an
        // identifier by construction — see the AUDIT note below.
        let name = format!("tp_floor_{}", common::unique_token());
        let dsn = format!("{prefix}/{name}{query}");

        let admin = PgPool::connect(base)
            .await
            .expect("the test database is reachable");
        // AUDIT (`AssertSqlSafe`): one interpolated fragment, `name`, and
        // `CREATE DATABASE` admits no bind parameter for its target, so there
        // is no non-interpolating form of this statement. `name` is a
        // compile-time literal concatenated with `common::unique_token()`,
        // which is a UUIDv7 in simple form: `[0-9a-f]{32}`, no caller input of
        // any kind. Widen this note if the name ever becomes a parameter.
        sqlx::query(sqlx::AssertSqlSafe(format!(r#"create database "{name}""#)))
            .execute(&admin)
            .await
            .expect(
                "the test role may create a database. This measurement needs an estate it \
                 controls, so it needs CREATEDB; `tests/catalogue_seeding.rs` and \
                 `tests/metric_registry_publish.rs` need it for the same reason.",
            );
        admin.close().await;

        Self {
            admin_dsn: base.to_owned(),
            name,
            dsn,
        }
    }

    /// Best effort. A leaked scratch database is untidy; a panic here would
    /// mask the assertion that actually failed.
    async fn drop_now(self) {
        let Ok(admin) = PgPool::connect(&self.admin_dsn).await else {
            return;
        };
        let name = &self.name;
        // AUDIT (`AssertSqlSafe`): same single fragment, same provenance, as
        // the `create database` above.
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            r#"drop database if exists "{name}" with (force)"#
        )))
        .execute(&admin)
        .await;
        admin.close().await;
    }
}

/// The estate this test reasons about: one entitled workspace and one free one.
///
/// Written as literal SQL rather than through the repo or service layer for the
/// same reason [`seed_descended_fixtures`] is: the read path is what is under
/// test, and a fixture that used it could fail for the very reason the sweep
/// does and be mistaken for a pass.
///
/// Returns `(entitled, free)`.
async fn seed_retention_estate(pool: &PgPool) -> (uuid::Uuid, uuid::Uuid) {
    let user = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into app_user (id, email, name, password_hash, status) \
         values ($1, $2, 'Ana Rocha', '$argon2id$v=19$m=1,t=1,p=1$c2FsdA$aGFzaA', 'active')",
    )
    .bind(user)
    .bind(format!("floor-{user}@example.test"))
    .execute(pool)
    .await
    .expect("the owner fixture inserts as the database owner");

    let entitled = uuid::Uuid::now_v7();
    let free = uuid::Uuid::now_v7();
    for (id, label) in [(entitled, "entitled"), (free, "free")] {
        sqlx::query(
            "insert into workspace (id, name, slug, timezone, owner_user_id) \
             values ($1, $2, $3, 'UTC', $4)",
        )
        .bind(id)
        .bind(format!("floor {label} {id}"))
        .bind(format!("floor-{label}-{}", id.simple()))
        .bind(user)
        .execute(pool)
        .await
        .expect("the workspace fixture inserts as the database owner");
    }

    // Only the first one is entitled to more than the Free tier. The second has
    // no `entitlement` row at all, which is what a workspace billing has never
    // run for looks like — and which resolves to Free legitimately. Having both
    // is what makes the assertion a maximum rather than a single lookup.
    //
    // `self_hosted` is the plan key `0162_plans_subscription.sql` seeds, so this
    // needs no boot seeder to have run.
    sqlx::query(
        "insert into entitlement (workspace_id, plan_key, status, features) \
         values ($1, 'self_hosted', 'active', array['retention_12m'])",
    )
    .bind(entitled)
    .execute(pool)
    .await
    .expect("the entitlement fixture inserts as the database owner");

    (entitled, free)
}

/// The measurement task #78 blocker 1 asked for: the floor the application role
/// computes is the *same number* the owner computes, and that number is exact.
///
/// Three things are asserted over one seeded estate, and the third is the one
/// that would have shipped the data loss:
///
/// 1. **The owner's reading** — the positive control. Without it a matching
///    pair of numbers below could just mean both roles failed identically.
/// 2. **The estate is the two workspaces this test seeded**, so 365 is a value
///    with a derivation and not a value that happened.
/// 3. **The application role — a real non-superuser member of `outhey_app`,
///    over its own connection pool — resolves the entitled workspace to 365 and
///    the instance floor to 365.** Before the descent it resolved both to 30,
///    because the LEFT JOIN's `coalesce` read an invisible `entitlement` row as
///    an empty feature set. `assert_ne!(…, Some(30))` would have passed for a
///    floor of 31; the exact value is the assertion.
///
/// The fourth assertion is about the failure mode the descent introduces: a
/// maximum over *part* of the estate is a lower bound on the real one, and this
/// checks that the enumerator refuses to produce one rather than returning the
/// page it had already read.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
#[allow(
    clippy::too_many_lines,
    reason = "one measurement over one estate: the scratch database, the probe role, the seed, the owner's positive control and the application role's reading all have to be the same two workspaces. Splitting it would mean either a second scratch database — and then the two halves are measuring different estates — or a shared fixture whose failure would surface in whichever half ran first"
)]
async fn the_instance_retention_floor_is_the_same_number_for_the_owner_and_the_application_role() {
    use tp_app::services::retention::{EstateBasis, FloorBasis, MAX_FLOOR_WORKSPACES};
    use tp_db::repo::sweep::WholeEstate;

    /// What `retention_12m` buys, and what the broken LEFT JOIN produced for
    /// every workspace instead. Asserted against the catalogue below rather
    /// than trusted.
    const ENTITLED_DAYS: i32 = 365;
    const FREE_DAYS: i32 = 30;

    let base = common::require_database_url();
    let scratch = RetentionScratch::create(&base).await;

    let report = tp_db::migrate::run(&secrecy::SecretString::from(scratch.dsn.clone()), None)
        .await
        .expect("every embedded migration applies to an empty database");
    assert!(
        report.applied_now.len() >= tp_db::migrate::embedded_count(),
        "the scratch database was not fully migrated: applied {} of {}",
        report.applied_now.len(),
        tp_db::migrate::embedded_count()
    );

    let pool = PgPool::connect(&scratch.dsn)
        .await
        .expect("the scratch database accepts a connection");
    let Some(app_dsn) = common::restricted_probe_dsn(&pool, &scratch.dsn).await else {
        panic!(
            "could not create a non-superuser login role for this measurement. The \
             documented test DSN connects as the database owner, which can CREATE \
             ROLE; point OUTHEY_TEST_DATABASE_URL at it, or pre-create \
             `{RESTRICTED_ROLE}` as a member of `outhey_app` with password \
             `{RESTRICTED_PASSWORD}`."
        );
    };

    let (entitled, free) = seed_retention_estate(&pool).await;
    // The fixture speaks `Uuid` because it writes literal SQL; the estate is
    // keyed by the domain id.
    let entitled_id = tp_domain::ids::WorkspaceId::from_uuid(entitled);
    let free_id = tp_domain::ids::WorkspaceId::from_uuid(free);

    // Billing **on**. With `TP_BILLING_ENABLED` off the floor is the catalogue's
    // by design and `entitlement` is never consulted at all, so the defect
    // cannot appear and neither can its repair.
    let owner_ctx = common::TestCtx::on(scratch.dsn.clone())
        .with_config(|config| config.billing.enabled = true)
        .build();
    let app_ctx = common::TestCtx::on(app_dsn.clone())
        .with_config(|config| config.billing.enabled = true)
        .build();
    let owner_service = tp_app::services::retention::RetentionService::new(owner_ctx.clone());
    let app_service = tp_app::services::retention::RetentionService::new(app_ctx.clone());

    // `retention_class` is registered in `rls_exempt_table`, so both roles read
    // the catalogue. A failure here is a grant problem, not an RLS one.
    let classes = app_service
        .classes()
        .await
        .expect("the application role reads the retention catalogue");
    let class = classes
        .into_iter()
        .find(|candidate| candidate.key == "message_event")
        .expect("`message_event` is seeded by 0144_retention.sql");

    // The expected 365 is derived from the catalogue, not memorised. If a
    // migration retunes `message_event`, this fails here — where the reason is
    // legible — instead of further down as a mystery number.
    assert_eq!(
        (class.default_days, class.min_days, class.tenant_editable),
        (Some(400), 30, true),
        "the arithmetic below assumes `message_event` allows 400 days, floors at 30 and \
         honours a workspace override; the catalogue has changed"
    );
    assert_eq!(
        tp_app::services::retention::plan_retention_days(&[
            tp_app::services::retention::FEATURE_RETENTION_12M.to_owned()
        ]),
        Some(ENTITLED_DAYS)
    );
    assert_eq!(
        tp_app::services::retention::FREE_RETENTION_DAYS,
        FREE_DAYS,
        "30 is the number the broken LEFT JOIN produced for every workspace; if the Free \
         tier moves, the negative half of this test has to move with it"
    );

    let owner_estate = owner_service
        .estate()
        .await
        .expect("the owner reads the estate");
    let app_estate = app_service
        .estate()
        .await
        .expect("the application role reads the estate");

    // ── 1 & 2. The positive control, and the estate this test controls ──────
    assert_eq!(
        owner_estate.basis(),
        EstateBasis::Complete,
        "POSITIVE CONTROL FAILED: the owner did not read the whole estate, so nothing \
         below is a statement about row-level security"
    );
    assert_eq!(
        owner_estate.workspaces(),
        2,
        "POSITIVE CONTROL FAILED: this scratch database should hold exactly the two \
         workspaces the fixture seeded"
    );
    assert_eq!(
        app_estate.basis(),
        EstateBasis::Complete,
        "the application role could not enumerate the estate. `workspace` carries a \
         SELECT-only `tp_is_system()` arm and this is the descent's first step; if it \
         fails, the floor has no inputs at all."
    );
    assert_eq!(app_estate.workspaces(), 2);

    let owner_entitled = owner_estate
        .resolved_for(entitled_id, &class)
        .expect("the entitled workspace is in the owner's reading");
    assert_eq!(
        owner_entitled.days,
        Some(ENTITLED_DAYS),
        "POSITIVE CONTROL FAILED: the owner does not see `retention_12m` on the workspace \
         this test just seeded, so the application role's answer cannot be compared to \
         anything"
    );

    // ── 3. The measurement ─────────────────────────────────────────────────
    let app_entitled = app_estate
        .resolved_for(entitled_id, &class)
        .expect("the entitled workspace is in the application role's reading");
    assert_eq!(
        app_entitled.days,
        Some(ENTITLED_DAYS),
        "`{RESTRICTED_ROLE}`, a non-superuser member of `outhey_app`, resolved the \
         entitled workspace to {:?} rather than {ENTITLED_DAYS} days. {FREE_DAYS} here is \
         the original defect exactly: `entitlement` is invisible to a bare system scope, \
         a LEFT JOIN turns that into a row of NULLs rather than into no row, and \
         `coalesce(e.features, '{{}}')` reads it as the Free tier. The instance floor \
         then prunes every tenant at {FREE_DAYS} days.",
        app_entitled.days
    );
    assert_eq!(
        app_estate.resolved_for(free_id, &class).map(|e| e.days),
        Some(Some(FREE_DAYS)),
        "a workspace with no `entitlement` row is genuinely on the Free tier; if this is \
         not {FREE_DAYS} the descent is reading the wrong workspace's row"
    );

    let owner_floor = owner_estate.floor_for(&class);
    let app_floor = app_estate.floor_for(&class);
    assert_eq!(
        owner_floor.days,
        Some(ENTITLED_DAYS),
        "POSITIVE CONTROL FAILED: the owner's instance floor over one 365-day tenant and \
         one 30-day tenant should be 365 — the maximum, because a partition is shared"
    );
    assert_eq!(
        app_floor.days, owner_floor.days,
        "the application role's instance floor ({:?}) is not the owner's ({:?}). Whichever \
         is shorter is what `cutoff_for` prunes at, and the partition it drops takes every \
         tenant's rows in that range with it.",
        app_floor.days, owner_floor.days
    );
    assert_eq!(
        app_floor.days,
        Some(ENTITLED_DAYS),
        "exact value, not `!= {FREE_DAYS}`: a floor of 31 would satisfy 'not the Free \
         tier' and still delete eleven months of a paying tenant's history"
    );
    assert_eq!(
        (app_floor.basis, app_floor.workspaces),
        (FloorBasis::Estate, 2),
        "the number is right but its provenance is not: the floor must come from the \
         estate here, not from the catalogue fallback"
    );

    // ── 4. A partial estate must never become a floor ───────────────────────
    //
    // The maximum over one page is a *lower bound* on the maximum over the
    // estate, and acting on a lower bound is the deletion this whole task is
    // about. `whole_estate` is the only door the floor has to the estate, and
    // asked for a ceiling below the real size it must refuse — not hand back
    // the page it had already read.
    let app_pool = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");
    let mut conn = app_pool.acquire().await.expect("a connection");
    sqlx::query(
        "select set_config('app.workspace_id', '', false), \
                set_config('app.workspace_group_id', '', false), \
                set_config('app.user_id', '', false), \
                set_config('app.actor_kind', 'system', false)",
    )
    .execute(&mut *conn)
    .await
    .expect("the bare system scope applies");

    let refused = tp_db::repo::sweep::whole_estate(&mut conn, 1)
        .await
        .expect("the enumeration runs");
    assert_eq!(
        refused,
        WholeEstate::LargerThan(1),
        "a two-workspace estate read with a ceiling of one came back as a list. A caller \
         that takes that list computes a maximum over a fixed prefix of the estate and \
         prunes the rest of it away."
    );
    let complete = tp_db::repo::sweep::whole_estate(&mut conn, MAX_FLOOR_WORKSPACES)
        .await
        .expect("the enumeration runs");
    assert_eq!(
        complete,
        WholeEstate::All(vec![
            tp_domain::ids::WorkspaceId::from_uuid(entitled.min(free)),
            tp_domain::ids::WorkspaceId::from_uuid(entitled.max(free)),
        ]),
        "POSITIVE CONTROL FAILED for the refusal above: under the real ceiling the same \
         call must return both workspaces in id order, or `LargerThan` proves nothing"
    );
    drop(conn);
    app_pool.close().await;
    pool.close().await;
    owner_ctx.pool().close().await;
    app_ctx.pool().close().await;

    scratch.drop_now().await;
}
