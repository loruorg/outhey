//! An instance-scoped warmup pool's roster, read as the role the deployment is
//! supposed to connect as.
//!
//! # What this file measured before, and what it measures now
//!
//! It was written as the record of task #69's tenth and last blocker: the
//! roster of a two-tenant instance pool came back **1 of 2** to both sides as
//! `outhey_app`, from two independent causes, and the caller rendered that as
//! `Outcome::NoOp("no_eligible_partners")` — "the pool was too small today".
//! Every assertion in it named an expected failure. Those assertions are gone,
//! replaced by the numbers the repair produces, and the four readings that
//! diagnosed the blocker are kept verbatim in the table below so the repair can
//! be checked against what it was for:
//!
//! | reading | owner (BYPASSRLS) | app role as pool owner (A) | app role as participant (B) |
//! |---|---|---|---|
//! | `pool_members` before | 2 | **1** | **1** |
//! | `pool_composition` before | 2 | 2 | **1** |
//! | `pool_members` after | 2 | 2 | 2 |
//! | `pool_composition` after | 2 | 2 | 2 |
//!
//! # Why the descent could not fix it, and what did
//!
//! Every other blocker this effort found has the same shape: a statement runs
//! under a **bare** `WorkspaceScope::system()`, `tp_current_workspace()` is
//! empty, the tenant policy matches nothing, and the repair is to sweep
//! `workspace` under the bare scope and descend into each workspace under
//! `WorkspaceScope::system_for`. Ten sweeps were repaired that way.
//!
//! `repo::warmup::pool_members` was **already** descended, and it was still
//! blind, because the rows it needs belong to a different tenant *on purpose*:
//!
//! > an instance-scoped pool spans workspaces on one instance (an agency
//! > warming a client estate)
//! >     — `migrations/0089_mail_rls_grants_maintenance.sql`
//!
//! There is no workspace to descend into that makes the roster whole. Migration
//! `0208` moves the read into the database instead: `tp_warmup_pool_roster`
//! takes the caller's workspace, decides what that workspace may see, and
//! returns another tenant's member row **without its address and without its
//! sending domain**. `v1/warmup.rs` used to fetch the whole roster and hide
//! those two fields in the view layer; the promise the handler made about
//! itself is now one the database keeps.
//!
//! # The two alternatives, and why they were rejected — measured, not argued
//!
//! Measured on 2026-08-12 on this fixture before `0208` was written, by adding
//! the arm to the live database and re-reading as the probe:
//!
//! * **A `tp_is_system()` arm on `warmup_pool_member` alone.** The planner path
//!   (`system_for(A)`) still read **1 of 2** — `join mailbox` is what removes
//!   the row, and `mailbox` has no such arm — and the API path runs with
//!   `actor_kind = 'user'`, where `tp_is_system()` is false, so it changed
//!   nothing there at all. What it did change: a **bare** system scope went
//!   from 0 to every membership row on the instance. It buys the cross-tenant
//!   grant this effort exists to prevent and does not repair the defect.
//! * **A `scope = 'instance'` arm mirroring `warmup_pool`.** Repairs the
//!   participant's composition, but the roster still needs `mailbox` widened
//!   for a foreign row to survive the join, and widening `mailbox` for every
//!   tenant on the instance to serve warmup is not a trade worth making.
//!
//! # What this file establishes, and what it does not
//!
//! * `plan_day` **is** measured end to end, as the application role, by
//!   [`the_planner_pairs_across_tenants_as_the_application_role`] — one pairing
//!   whose only possible partner is the other tenant's mailbox. What is *not*
//!   measured is the send: `jobs/warmup_send.rs` stops at
//!   `Outcome::NoOp("send_path_awaiting_credential_decryption")`, so no warmup
//!   mail is put on any wire by this suite and none of this says the message
//!   would arrive.
//! * It does **not** say whether instance pools are *common*. `POST
//!   /warmup/pools` accepts `scope: "instance"`, so the configuration is
//!   reachable; how many operators use it is not measurable from this tree.
//! * The role measurement and the response-shape measurement are two different
//!   tests and neither covers the other's ground.
//!   [`an_instance_pool_roster_is_whole_and_redacted_for_the_application_role`]
//!   connects as a non-superuser member of `outhey_app` and never issues an
//!   HTTP request; [`the_members_endpoint_returns_the_same_object_it_always_did`]
//!   drives the real router and connects as the owner, because building an
//!   application context needs the owner DSN. So "the endpoint answers this
//!   under `outhey_app`" is inferred from the two, not measured by one.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]

mod common;

use axum::body::Body;
use common::{RESTRICTED_PASSWORD, RESTRICTED_ROLE};
use http::{Request, StatusCode};
use sqlx::{PgPool, Row as _};
use tower::ServiceExt as _;
use tp_db::repo::warmup;
use tp_db::tx::WorkspaceScope;
use tp_domain::ids::{MailboxId, WarmupPoolId, WorkspaceId};

/// One tenant's half of the fixture.
struct Tenant {
    workspace: WorkspaceId,
    mailbox: MailboxId,
    email: String,
    domain: String,
}

/// Two workspaces, two mailboxes, and one instance-scoped pool owned by the
/// first with a member from each.
///
/// Seeded as the owner with literal SQL rather than through the repository
/// layer: the repository layer is what is under test, and a fixture that used
/// it could fail for the same reason and look like a pass.
async fn seed(pool: &PgPool, tag: &str) -> (Tenant, Tenant, WarmupPoolId) {
    let user = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into app_user (id, email, name, status) values ($1, $2, 'Pool Probe', 'active')",
    )
    .bind(user)
    .bind(format!("pool-probe-{tag}@example.invalid"))
    .execute(pool)
    .await
    .expect("the owner can seed a user");

    let mut tenants = Vec::new();
    for side in ["a", "b"] {
        let workspace = uuid::Uuid::now_v7();
        sqlx::query(
            "insert into workspace (id, name, slug, owner_user_id) values ($1, $2, $3, $4)",
        )
        .bind(workspace)
        .bind(format!("Pool probe {side} {tag}"))
        .bind(format!("pool-probe-{side}-{tag}"))
        .bind(user)
        .execute(pool)
        .await
        .expect("the owner can seed a workspace");

        let mailbox = uuid::Uuid::now_v7();
        let domain = format!("{side}.example.invalid");
        let email = format!("{side}-{tag}@{domain}");
        sqlx::query(
            "insert into mailbox \
               (id, workspace_id, email, provider, status, esp, imap_host, smtp_host) \
             values ($1, $2, $3, 'imap_smtp', 'active', $4, 'imap.example.test', \
                     'smtp.example.test')",
        )
        .bind(mailbox)
        .bind(workspace)
        .bind(&email)
        .bind(if side == "a" { "google" } else { "microsoft" })
        .execute(pool)
        .await
        .expect("the owner can seed a mailbox");

        tenants.push(Tenant {
            workspace: WorkspaceId::from_uuid(workspace),
            mailbox: MailboxId::from_uuid(mailbox),
            email,
            domain,
        });
    }

    let Ok::<[Tenant; 2], _>([owner_side, guest_side]) = <[Tenant; 2]>::try_from(tenants) else {
        panic!("the loop above pushes exactly two tenants")
    };

    let pool_id = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into warmup_pool (id, workspace_id, name, scope) \
         values ($1, $2, $3, 'instance')",
    )
    .bind(pool_id)
    .bind(owner_side.workspace.as_uuid())
    .bind(format!("instance pool {tag}"))
    .execute(pool)
    .await
    .expect("the owner can seed an instance-scoped pool");

    for (tenant, esp) in [(&owner_side, "google"), (&guest_side, "microsoft")] {
        sqlx::query(
            "insert into warmup_pool_member \
               (id, workspace_id, pool_id, mailbox_id, receive_cap_per_day, esp, sending_domain) \
             values ($1, $2, $3, $4, 20, $5, $6)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(tenant.workspace.as_uuid())
        .bind(pool_id)
        .bind(tenant.mailbox.as_uuid())
        .bind(esp)
        .bind(&tenant.domain)
        .execute(pool)
        .await
        .expect("the owner can seed a pool membership");
    }

    (owner_side, guest_side, WarmupPoolId::from_uuid(pool_id))
}

/// What one workspace can see of one pool, through the three shipping reads.
struct Reading {
    /// `repo::warmup::pool_members` — the API's roster.
    members: Vec<warmup::PoolMemberRow>,
    /// `repo::warmup::pool_pairing_candidates` — the planner's candidates.
    candidates: Vec<warmup::PoolCandidateRow>,
    /// `repo::warmup::pool_composition` — the honesty widget.
    participants: i64,
}

/// The three reads, under `system_for(workspace)` — exactly the scope
/// `jobs/warmup_send.rs` builds for the planner, and the same shape the API's
/// tenant scope produces.
async fn read(db: &PgPool, workspace: WorkspaceId, id: WarmupPoolId) -> Reading {
    let scope = WorkspaceScope::system_for(workspace);
    let mut conn = scope
        .acquire(db)
        .await
        .expect("the scope applies to a pooled connection");
    let members = warmup::pool_members(&mut conn, workspace, id)
        .await
        .expect("pool_members executes");
    let candidates = warmup::pool_pairing_candidates(&mut conn, workspace, id)
        .await
        .expect("pool_pairing_candidates executes");
    let composition = warmup::pool_composition(&mut conn, workspace, id)
        .await
        .expect("pool_composition executes");
    Reading {
        members,
        candidates,
        participants: composition.participants,
    }
}

/// The roster of a two-tenant instance pool, as the owner and as
/// `outhey_app`, from both sides of the pool.
///
/// One test over one seeded pool, so the only variables are the role and which
/// side is asking. Written as one test for the reason the retention measurement
/// in `rls_system_scope.rs` is one test: the positive control and the readings
/// have to be the same pool, and splitting them would mean either two fixtures
/// or a shared one whose failure surfaces in whichever half ran first.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
#[expect(
    clippy::too_many_lines,
    reason = "one fixture, four roles-and-sides readings and the redaction assertions that \
              go with them; splitting it would either duplicate the fixture or share one \
              between tests whose failure would then surface in whichever ran first"
)]
async fn an_instance_pool_roster_is_whole_and_redacted_for_the_application_role() {
    let owner_dsn = common::require_database_url();
    let db = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");

    let Some(app_dsn) = common::restricted_probe_dsn(&db, &owner_dsn).await else {
        panic!(
            "could not create a non-superuser login role for this measurement. The \
             documented test DSN connects as the database owner, which can CREATE \
             ROLE; point OUTHEY_TEST_DATABASE_URL at it, or pre-create \
             `{RESTRICTED_ROLE}` as a member of `outhey_app` with password \
             `{RESTRICTED_PASSWORD}`."
        );
    };
    let app = PgPool::connect(&app_dsn)
        .await
        .expect("the restricted role can log in");

    let tag = common::unique_token();
    let (host, guest, id) = seed(&db, &tag).await;

    // POSITIVE CONTROL. Without this every count below would be consistent with
    // "the fixture inserted nothing".
    let owner_view = read(&db, host.workspace, id).await;
    assert_eq!(
        (owner_view.members.len(), owner_view.participants),
        (2, 2),
        "POSITIVE CONTROL FAILED: the owner, who bypasses RLS, cannot see the two pool \
         members this test just seeded. Neither number below would mean anything."
    );

    // The pool's OWNER, as the application role. Both members, which is the
    // whole point: the counterparties are the feature.
    let host_view = read(&app, host.workspace, id).await;
    assert_eq!(
        host_view.members.len(),
        2,
        "`repo::warmup::pool_members` returned {} of 2 rows to the pool's own workspace as \
         `{RESTRICTED_ROLE}`, a non-superuser member of `outhey_app`. Before task #69's \
         `0208` this read 1: the roster was filtered by `pool_members`' own \
         `join mailbox`, and the planner reported the resulting empty candidate list as \
         `no_eligible_partners`.",
        host_view.members.len()
    );
    assert_eq!(
        host_view.participants, 2,
        "`pool_composition` told the pool's owner its two-member pool has {} \
         participants. That number is rendered as a fact in the composition widget.",
        host_view.participants
    );

    // The NON-OWNER participant. Before `0208` this side was short twice over:
    // `warmup_pool_member_tenant`'s second arm names the pool's OWNER, so B saw
    // only its own membership row and was told the pool had one participant.
    let guest_view = read(&app, guest.workspace, id).await;
    assert_eq!(
        guest_view.members.len(),
        2,
        "the non-owner participant sees {} of 2 members. An instance pool exists to pair \
         across tenants; a participant that cannot see the pool it joined has nobody to \
         warm with.",
        guest_view.members.len()
    );
    assert_eq!(
        guest_view.participants, 2,
        "the non-owner participant is told its pool has {} participants where the owner \
         (positive control) counts 2 — the honesty widget reporting a pool as smaller and \
         more concentrated than it is, as a fact rather than as an unknown.",
        guest_view.participants
    );

    // REDACTION, from A's side: A's own address and domain are present, B's are
    // absent. This is the assertion that would fail if the seam had been moved
    // without the boundary.
    let mine = host_view
        .members
        .iter()
        .find(|row| row.mailbox_id == host.mailbox)
        .expect("A's own member row is in A's roster");
    let theirs = host_view
        .members
        .iter()
        .find(|row| row.mailbox_id == guest.mailbox)
        .expect("B's member row is in A's roster — that is what the pool is for");
    assert!(mine.same_workspace, "A's own row is marked foreign");
    assert_eq!(mine.email.as_deref(), Some(host.email.as_str()));
    assert_eq!(mine.sending_domain.as_deref(), Some(host.domain.as_str()));
    assert!(!theirs.same_workspace, "B's row is marked as A's own");
    assert_eq!(
        theirs.email, None,
        "the roster handed workspace A another tenant's mailbox address ({:?}). `0208` is \
         supposed to withhold it, so the API view cannot leak what it never receives.",
        theirs.email
    );
    assert_eq!(
        theirs.sending_domain, None,
        "the roster handed workspace A another tenant's sending domain ({:?}).",
        theirs.sending_domain
    );

    // The mirror image from B's side, so the redaction is not accidentally
    // keyed on "is the pool owner" rather than on "is this row mine".
    let guest_own = guest_view
        .members
        .iter()
        .find(|row| row.mailbox_id == guest.mailbox)
        .expect("B's own member row is in B's roster");
    let guest_other = guest_view
        .members
        .iter()
        .find(|row| row.mailbox_id == host.mailbox)
        .expect("A's member row is in B's roster");
    assert_eq!(guest_own.email.as_deref(), Some(guest.email.as_str()));
    assert_eq!(guest_other.email, None, "B was given A's address");
    assert_eq!(
        guest_other.sending_domain, None,
        "B was given A's sending domain"
    );

    // The PLANNER's column set is a different one, and deliberately so: it gets
    // the partner's domain (the never-pair-inside-one-domain rule compares
    // against it) and never an address.
    assert_eq!(
        host_view.candidates.len(),
        2,
        "the planner was handed {} of 2 candidates",
        host_view.candidates.len()
    );
    let partner = host_view
        .candidates
        .iter()
        .find(|row| row.mailbox_id == guest.mailbox)
        .expect("the planner's candidate list contains the counterparty");
    assert_eq!(
        partner.sending_domain, guest.domain,
        "the planner did not get the partner's sending domain, so the \
         never-pair-inside-one-domain rule would compare against nothing and admit a pair \
         it is supposed to exclude"
    );
    assert_eq!(partner.workspace_id, guest.workspace);
    assert_eq!(partner.receive_headroom, 20);

    // The guard on the workspace argument. Taking the caller's workspace as an
    // argument is only a boundary if the function refuses to act for anybody
    // else; otherwise it is an escalation primitive.
    let scope = WorkspaceScope::system_for(host.workspace);
    let mut conn = scope
        .acquire(&app)
        .await
        .expect("the scope applies to a pooled connection");
    let impersonation = warmup::pool_members(&mut conn, guest.workspace, id).await;
    assert!(
        impersonation.is_err(),
        "a connection scoped to workspace A asked `tp_warmup_pool_roster` for workspace \
         B's view of the pool and was served it. The workspace argument has to be checked \
         against `tp_current_workspace()` inside the function, or passing it is a request \
         rather than a boundary."
    );
    drop(conn);

    // NEGATIVE CONTROL. The same role, the same connection, the same three
    // reads, over a pool this workspace is not entitled to see: a
    // workspace-scoped pool belonging to B. If this returned rows, every
    // reading above would be measuring a function that answers everything to
    // everybody, and the redaction assertions would be the only thing standing
    // between this schema and a full cross-tenant read.
    let foreign = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into warmup_pool (id, workspace_id, name, scope) values ($1, $2, $3, 'workspace')",
    )
    .bind(foreign)
    .bind(guest.workspace.as_uuid())
    .bind(format!("guest private pool {tag}"))
    .execute(&db)
    .await
    .expect("the owner can seed a workspace-scoped pool");
    sqlx::query(
        "insert into warmup_pool_member \
           (id, workspace_id, pool_id, mailbox_id, receive_cap_per_day, esp, sending_domain) \
         values ($1, $2, $3, $4, 20, 'microsoft', 'b.example.invalid')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(guest.workspace.as_uuid())
    .bind(foreign)
    .bind(guest.mailbox.as_uuid())
    .execute(&db)
    .await
    .expect("the owner can seed the guest's private membership");

    let intruder = read(&app, host.workspace, WarmupPoolId::from_uuid(foreign)).await;
    assert_eq!(
        (intruder.members.len(), intruder.participants),
        (0, 0),
        "NEGATIVE CONTROL FAILED: workspace A read another workspace's PRIVATE pool \
         through `0208` — {} members, {} participants. The definer function's visibility \
         check is the only thing replacing the row-level security it bypasses.",
        intruder.members.len(),
        intruder.participants
    );

    // And the same role can still read its own workspace-scoped pool, so the
    // zero above is a refusal and not a dead connection.
    let solo = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into warmup_pool (id, workspace_id, name, scope) values ($1, $2, $3, 'workspace')",
    )
    .bind(solo)
    .bind(host.workspace.as_uuid())
    .bind(format!("solo pool {tag}"))
    .execute(&db)
    .await
    .expect("the owner can seed a workspace-scoped pool");
    sqlx::query(
        "insert into warmup_pool_member \
           (id, workspace_id, pool_id, mailbox_id, receive_cap_per_day, esp, sending_domain) \
         values ($1, $2, $3, $4, 20, 'google', 'a.example.invalid')",
    )
    .bind(uuid::Uuid::now_v7())
    .bind(host.workspace.as_uuid())
    .bind(solo)
    .bind(host.mailbox.as_uuid())
    .execute(&db)
    .await
    .expect("the owner can seed a solo membership");

    let own = read(&app, host.workspace, WarmupPoolId::from_uuid(solo)).await;
    assert_eq!(
        own.members.len(),
        1,
        "`{RESTRICTED_ROLE}` cannot read its OWN workspace's pool membership, so the \
         refusal above is not evidence about entitlement — it is evidence that this \
         connection reads nothing."
    );
}

/// The definer functions' own privileges, read from the catalogue.
///
/// A `SECURITY DEFINER` function is a piece of the trusted computing base, and
/// three of its properties are what make it one rather than a hole: it runs as
/// an owner who actually bypasses row-level security (or it fixes nothing), it
/// resolves object names through a pinned `search_path` (or it is a
/// privilege-escalation primitive), and it is executable by the application
/// role and by nobody else (or it is worse than the bare read it replaced).
///
/// None of that is visible in the measurement above — a function with a mutable
/// `search_path` and a `PUBLIC` grant would pass every assertion in it.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_definer_functions_are_pinned_and_granted_narrowly() {
    let db = PgPool::connect(&common::require_database_url())
        .await
        .expect("the test database is reachable");

    // `tp_warmup_pool_visible` is included deliberately: it is the predicate the
    // other three rest on, and it is the one that must NOT be executable by the
    // application role.
    for name in [
        "tp_warmup_pool_roster",
        "tp_warmup_pool_pairing_candidates",
        "tp_warmup_pool_composition",
        "tp_warmup_pool_visible",
    ] {
        let row = sqlx::query(
            "select p.prosecdef, \
                    coalesce(p.proconfig, '{}') as proconfig, \
                    o.rolsuper or o.rolbypassrls as owner_bypasses, \
                    has_function_privilege('public', p.oid, 'execute') as public_may, \
                    has_function_privilege('outhey_app', p.oid, 'execute') as app_may \
               from pg_proc p \
               join pg_namespace n on n.oid = p.pronamespace \
               join pg_roles o on o.oid = p.proowner \
              where n.nspname = 'public' and p.proname = $1",
        )
        .bind(name)
        .fetch_optional(&db)
        .await
        .expect("pg_proc is readable");

        let row = row.unwrap_or_else(|| {
            panic!(
                "`{name}` is not in this database. Migration 0208 creates it; a database \
                 built by feeding the migrations to psql rather than by the migrator would \
                 also be missing `_sqlx_migrations` (task #80)."
            )
        });

        assert!(
            row.get::<bool, _>("prosecdef"),
            "`{name}` is not SECURITY DEFINER, so it runs as the caller and reads exactly \
             what the caller could read without it — which for `outhey_app` is one \
             workspace's slice of the pool."
        );
        let config: Vec<String> = row.get("proconfig");
        assert!(
            config.iter().any(|entry| entry.starts_with("search_path=")),
            "`{name}` is SECURITY DEFINER with no pinned `search_path` ({config:?}). A \
             definer function that resolves names through the caller's search path is a \
             privilege-escalation primitive, not a fix."
        );
        assert!(
            row.get::<bool, _>("owner_bypasses"),
            "`{name}` is owned by a role that neither is a superuser nor holds BYPASSRLS. \
             These tables FORCE row-level security, which applies to their owner too, so \
             the definer read would be filtered exactly like the caller's and the roster \
             would still be short — silently. 0208 raises a warning about this at migration \
             time; this is the assertion."
        );
        assert!(
            !row.get::<bool, _>("public_may"),
            "`{name}` is executable by PUBLIC. A definer function callable by anyone is \
             worse than the bare read it replaces."
        );

        let app_may: bool = row.get("app_may");
        if name == "tp_warmup_pool_visible" {
            assert!(
                !app_may,
                "`{name}` is executable by `outhey_app`. It is the internal predicate of \
                 the other three, which call it while already running as their owner, so \
                 granting it only widens what application code can ask directly."
            );
        } else {
            assert!(
                app_may,
                "`{name}` is not executable by `outhey_app`, so on a hardened deployment \
                 every warmup roster read fails with `permission denied for function` \
                 instead of returning a roster."
            );
        }
    }
}

/// `GET /warmup/pools/{id}/members` over the real router, for a row the caller
/// owns and a row it does not.
///
/// The repair moved a redaction out of this handler and into the database, and
/// the one thing a client must not notice is that it happened. So this asserts
/// the **whole** JSON object for both rows — every key and every value — rather
/// than the two fields that changed hands: a shape assertion that only looked at
/// `email` would pass while the rest of the view drifted.
///
/// It runs as the owner DSN, not as `outhey_app`. The role question is settled
/// by the measurement above; this one is about the response body, and driving
/// the router needs the full application context.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
#[expect(
    clippy::too_many_lines,
    reason = "a two-tenant fixture and two whole-object assertions. The assertions are the \
              length: comparing every field of both rows is what makes this a contract \
              test rather than a check that `email` is null, and moving the fixture into a \
              helper would hide which row the expected object belongs to"
)]
async fn the_members_endpoint_returns_the_same_object_it_always_did() {
    let dsn = common::require_database_url();
    let db = PgPool::connect(&dsn)
        .await
        .expect("the test database is reachable");
    let ctx = common::ctx_with_database(dsn);
    let owner = common::register_owner(&ctx, "poolview").await;
    let workspace = owner.workspace_id;

    // The registered workspace owns the pool; a second workspace supplies the
    // counterparty, which is the only way to see the redacted half of the view.
    let tag = common::unique_token();
    let (_, guest, _) = seed(&db, &tag).await;

    let mailbox = uuid::Uuid::now_v7();
    let email = format!("view-{tag}@view.example.invalid");
    sqlx::query(
        "insert into mailbox \
           (id, workspace_id, email, provider, status, esp, imap_host, smtp_host) \
         values ($1, $2, $3, 'imap_smtp', 'active', 'google', 'imap.example.test', \
                 'smtp.example.test')",
    )
    .bind(mailbox)
    .bind(workspace.as_uuid())
    .bind(&email)
    .execute(&db)
    .await
    .expect("the owner can seed the caller's mailbox");

    let pool_id = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into warmup_pool (id, workspace_id, name, scope) values ($1, $2, $3, 'instance')",
    )
    .bind(pool_id)
    .bind(workspace.as_uuid())
    .bind(format!("view pool {tag}"))
    .execute(&db)
    .await
    .expect("the owner can seed an instance-scoped pool");

    let mine = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into warmup_pool_member \
           (id, workspace_id, pool_id, mailbox_id, receive_cap_per_day, received_today, esp, \
            sending_domain) \
         values ($1, $2, $3, $4, 20, 7, 'google', 'view.example.invalid')",
    )
    .bind(mine)
    .bind(workspace.as_uuid())
    .bind(pool_id)
    .bind(mailbox)
    .execute(&db)
    .await
    .expect("the owner can seed its own membership");

    let theirs = uuid::Uuid::now_v7();
    sqlx::query(
        "insert into warmup_pool_member \
           (id, workspace_id, pool_id, mailbox_id, receive_cap_per_day, received_today, esp, \
            sending_domain) \
         values ($1, $2, $3, $4, 20, 3, 'microsoft', $5)",
    )
    .bind(theirs)
    .bind(guest.workspace.as_uuid())
    .bind(pool_id)
    .bind(guest.mailbox.as_uuid())
    .bind(&guest.domain)
    .execute(&db)
    .await
    .expect("the owner can seed the counterparty's membership");

    let request = Request::builder()
        .method("GET")
        .uri(format!("/api/v1/warmup/pools/{pool_id}/members"))
        .header(
            "cookie",
            format!("tp_session={}", owner.session.token.expose()),
        )
        .header(
            tp_api::middleware::tenancy::WORKSPACE_HEADER,
            workspace.as_uuid().to_string(),
        )
        .body(Body::empty())
        .expect("a valid request");
    let response = tp_api::router(ctx.clone(), None)
        .oneshot(request)
        .await
        .expect("the router is infallible");
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("the body reads");
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    assert_eq!(status, StatusCode::OK, "{body}");

    let data = body
        .get("data")
        .and_then(serde_json::Value::as_array)
        .expect("the page envelope carries `data`");
    assert_eq!(
        data.len(),
        2,
        "the endpoint returned {} of the pool's 2 members: {body}",
        data.len()
    );

    let own = data
        .iter()
        .find(|row| row.get("mailbox_id") == Some(&serde_json::json!(mailbox)))
        .expect("the caller's own member is in the page");
    assert_eq!(
        *own,
        serde_json::json!({
            "object": "warmup_pool_member",
            "id": mine,
            "mailbox_id": mailbox,
            "state": "active",
            "receive_cap_per_day": 20,
            "received_today": 7,
            "receive_headroom": 13,
            "same_workspace": true,
            "email": email,
            "esp": "google",
            "sending_domain": "view.example.invalid",
        }),
        "the object a client already parses changed. The redaction moved into the \
         database in task #69; the response was not supposed to move with it."
    );

    let other = data
        .iter()
        .find(|row| row.get("mailbox_id") == Some(&serde_json::json!(guest.mailbox.as_uuid())))
        .expect("the counterparty is in the page — that is what an instance pool is for");
    assert_eq!(
        *other,
        serde_json::json!({
            "object": "warmup_pool_member",
            "id": theirs,
            "mailbox_id": guest.mailbox.as_uuid(),
            "state": "active",
            "receive_cap_per_day": 20,
            "received_today": 3,
            "receive_headroom": 17,
            "same_workspace": false,
            "email": null,
            "esp": "microsoft",
            "sending_domain": null,
        }),
        "the redacted half of the view changed shape. `email` and `sending_domain` are \
         `null` for another tenant's member and every other field is present, exactly as \
         before — the difference is that the handler is no longer the thing deciding it."
    );
}

/// The planner itself, run as `outhey_app` over the two-tenant pool.
///
/// The rest of this file measures the roster the planner is handed. This one
/// measures what it does with it, because "the read returns two rows" and
/// "warmup plans a day" are different claims and the blocker was only ever
/// visible as the second one failing: `jobs/warmup_send.rs` renders an empty
/// plan as `Outcome::NoOp("no_eligible_partners")` — "the pool was too small
/// today" — which is indistinguishable from the pool really being too small.
///
/// The sender is workspace A's mailbox and the only eligible partner is
/// workspace B's, so a non-empty plan is possible *only* if the cross-tenant
/// read worked. One pairing, whose recipient is B's mailbox in B's workspace,
/// is the whole assertion.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_planner_pairs_across_tenants_as_the_application_role() {
    let owner_dsn = common::require_database_url();
    let db = PgPool::connect(&owner_dsn)
        .await
        .expect("the test database is reachable");
    let Some(app_dsn) = common::restricted_probe_dsn(&db, &owner_dsn).await else {
        panic!("could not create `{RESTRICTED_ROLE}`; see the other test in this file");
    };

    let tag = common::unique_token();
    let (host, guest, id) = seed(&db, &tag).await;

    // Warmup enabled on A's mailbox, pointing at the shared pool. `ramp_start`
    // is raised off its default only so the day asks for more than one message
    // and the plan is capped by the pool rather than by the ramp.
    sqlx::query(
        "insert into warmup_setting (mailbox_id, workspace_id, pool_id, enabled, ramp_start) \
         values ($1, $2, $3, true, 5)",
    )
    .bind(host.mailbox.as_uuid())
    .bind(host.workspace.as_uuid())
    .bind(id.as_uuid())
    .execute(&db)
    .await
    .expect("the owner can enable warmup on A's mailbox");

    let app_ctx = common::TestCtx::on(app_dsn).with_system_clock().build();
    let bypasses: bool = sqlx::query_scalar(
        "select rolsuper or rolbypassrls from pg_roles where rolname = current_user",
    )
    .fetch_one(app_ctx.pool())
    .await
    .expect("the role's own attributes are readable");
    assert!(
        !bypasses,
        "this measurement is running as a role that bypasses row-level security, so it \
         would pass with every policy in the schema removed"
    );

    // Exactly the scope `jobs/warmup_send.rs` builds from `job.workspace_id`.
    let plan = tp_app::services::warmup::WarmupService::new(app_ctx.clone())
        .plan_day(
            &WorkspaceScope::system_for(host.workspace),
            host.workspace,
            host.mailbox,
            app_ctx.now().date_naive(),
        )
        .await
        .expect("plan_day executes as the application role");

    assert_eq!(
        plan.pairings.len(),
        1,
        "the planner chose {} partners for a mailbox whose pool contains exactly one \
         eligible counterparty. Zero is the failure this whole task is about, and the job \
         reports it as `no_eligible_partners` rather than as an error.",
        plan.pairings.len()
    );
    let chosen = plan
        .pairings
        .first()
        .expect("one pairing was just asserted");
    assert_eq!(chosen.recipient, guest.mailbox);
    assert_eq!(chosen.recipient_workspace, guest.workspace);
    assert_eq!(
        chosen.recipient_domain, guest.domain,
        "the pairing was recorded without the partner's domain, so the cross-domain \
         constraint this plan is supposed to satisfy cannot be checked after the fact"
    );
}
