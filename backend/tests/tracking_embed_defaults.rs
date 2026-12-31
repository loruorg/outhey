//! The defaults are the product's position, and this file is where that is
//! kept honest.
//!
//! README.md states it in prose: link tracking is off by default and **open
//! tracking is off by default, because that is the correct answer — not a
//! setting.** Apple Mail Privacy Protection pre-fetches every image and Gmail's
//! proxy fetches once on delivery, so an "open" is a machine more often than a
//! person. A later pass that flips a default to make a dashboard look alive
//! would be a product decision disguised as a bug fix, and nothing else in the
//! tree would notice.
//!
//! # Why the assertions read source and schema
//!
//! There is no Postgres here (SPEC.md §6), so `SendExecutor::embed_tracking`
//! cannot be run: it reads the campaign policy, the workspace preference and
//! the tracking domain from the database. What *can* be pinned without one is
//! the schema's own defaults and the shape of the gate in the source — which is
//! precisely where a regression would land. These are guard-rails, not
//! behavioural coverage, and they are labelled as such rather than counted as
//! proof that a send honoured a preference.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;

fn read(relative: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(relative);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("reading {relative}: {error}"))
}

fn send_source() -> String {
    read("crates/tp-app/src/services/send.rs")
}

/// Source with `//` line comments and `//!` doc comments stripped.
///
/// Every assertion below is about code. A prose mention of `open_tracking` in a
/// module header must not be able to satisfy — or break — a check about the
/// gate itself.
fn code_only(source: &str) -> String {
    source
        .lines()
        .map(|line| match line.find("//") {
            Some(at) => line.get(..at).unwrap_or(""),
            None => line,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// ── the schema's own defaults ───────────────────────────────────────────────

#[test]
fn open_and_link_tracking_are_off_in_the_schema() {
    let sql = read("migrations/0100_campaign_core.sql");
    assert!(
        sql.contains("open_tracking                      boolean not null default false"),
        "campaign_policy.open_tracking must default to false"
    );
    assert!(
        sql.contains("link_tracking                      boolean not null default false"),
        "campaign_policy.link_tracking must default to false"
    );
}

#[test]
fn the_workspace_kill_switch_defaults_to_disabled() {
    let sql = read("migrations/0004_tenancy_workspace.sql");
    assert!(
        sql.contains("disable_open_tracking_globally      boolean     not null default true"),
        "a workspace that has never chosen has open tracking disabled, not enabled"
    );
}

#[test]
fn tracking_cannot_be_turned_on_without_a_tracking_domain() {
    let sql = read("migrations/0100_campaign_core.sql");
    assert!(
        sql.contains(
            "check ((open_tracking is false and link_tracking is false) \
             or tracking_domain_id is not null)"
        ),
        "the schema itself refuses tracking with no host to serve it from"
    );
}

// ── the gate in the send path ───────────────────────────────────────────────

#[test]
fn the_pixel_needs_both_switches() {
    let code = code_only(&send_source());
    assert!(
        code.contains("policy.open_tracking && !self.open_tracking_disabled_globally(tenant)"),
        "the pixel is gated on the campaign policy AND the workspace-wide kill switch; either \
         one alone is not consent"
    );
}

#[test]
fn an_absent_or_unreadable_preference_reads_as_disabled() {
    let code = code_only(&send_source());
    assert!(
        code.contains("row.is_none_or(|(disabled,)| disabled)"),
        "a workspace with no preference row has never chosen, and the column's default is \
         disabled — absence is not consent"
    );
    assert!(
        code.contains("let Ok(mut conn) = tenant.scope.acquire(self.ctx.pool()).await else {\n            return true;"),
        "a preference that cannot be read must fail closed: no connection means no pixel"
    );
}

#[test]
fn nothing_in_the_send_path_forces_tracking_on() {
    let code = code_only(&send_source());
    for forced in [
        "open_tracking = true",
        "open_tracking: true",
        "wants_pixel = true",
        "disable_open_tracking_globally = false",
    ] {
        assert!(
            !code.contains(forced),
            "the send path must never override the workspace's answer: found `{forced}`"
        );
    }
}

// ── the tracking domain is respected, and a fallback is announced ───────────

#[test]
fn a_missing_tracking_domain_produces_a_warning_rather_than_a_silent_shared_host() {
    let code = code_only(&send_source());
    assert!(
        code.contains("policy.tracking_domain_id"),
        "the configured tracking host is read, not assumed"
    );
    let source = send_source();
    assert!(
        source.contains("/app/tracking-domains"),
        "falling back to the instance's own host must name the fix, or the whole \
         tracking-domain surface is pointless"
    );
    assert!(
        source.contains("self.ctx.config().public_url_base()"),
        "the only fallback origin is this instance's own configured URL — never a host \
         belonging to somebody else"
    );
}

#[test]
fn a_tracking_domain_is_only_used_once_it_is_active() {
    let code = code_only(&send_source());
    assert!(
        code.contains("row.state == \"active\""),
        "a host whose certificate has not issued would make every link in the message fail to \
         load; the instance host is the working answer and the operator is told"
    );
}

// ── the withheld-header excuse is gone, and gone for the right reason ───────

#[test]
fn the_unsubscribe_gap_constant_no_longer_exists_anywhere() {
    let source = send_source();
    assert!(
        !source.contains("UNSUBSCRIBE_TOKEN_GAP"),
        "the constant existed because this crate could not mint the token. It can now — the \
         primitive is tp_db::crypto::token — so the excuse and the warning it pushed on every \
         send must both be gone"
    );
    let code = code_only(&source);
    assert!(
        code.contains("token::Kind::Unsubscribe"),
        "the header is emitted from a genuinely signed token, not from a formatted string"
    );
    assert!(
        code.contains("embedded.unsubscribe = Some(OneClickUnsubscribe {"),
        "the pair actually reaches the message builder"
    );
}

#[test]
fn no_other_module_still_refers_to_the_gap() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut offenders = Vec::new();
    for relative in [
        "crates/tp-app/src/services/send.rs",
        "crates/tp-app/src/jobs/send_email.rs",
        "tests/send_execution_smtp.rs",
    ] {
        let path = root.join(relative);
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        if source.contains("UNSUBSCRIBE_TOKEN_GAP") {
            offenders.push(relative);
        }
    }
    assert!(
        offenders.is_empty(),
        "a stale reference to the withheld-header gap is a claim the product no longer makes: \
         {offenders:?}"
    );
}

// ── telemetry never costs a delivery ────────────────────────────────────────

#[test]
fn every_tracking_failure_degrades_instead_of_failing_the_send() {
    let code = code_only(&send_source());
    assert!(
        code.contains("async fn embed_tracking(") && code.contains("-> Embedded {"),
        "embed_tracking returns a message, not a Result: a pixel that cannot be minted is not \
         a reason to withhold a message from a prospect"
    );
    assert!(
        !code.contains("embed_tracking(") || !code.contains("embed_tracking(tenant)?"),
        "no call site may propagate a tracking failure with `?`"
    );
}

#[test]
fn tracking_runs_during_assembly_and_never_beside_the_socket() {
    let code = code_only(&send_source());
    let assemble = code
        .find("async fn assemble(")
        .expect("the assembly function exists");
    let transmit = code
        .find("async fn transmit(")
        .expect("the transmission function exists");
    let call = code
        .find(".embed_tracking(")
        .expect("assembly calls embed_tracking");
    assert!(
        call > assemble && call < transmit,
        "every tracking query belongs before the first dial; a round trip between the SMTP 2xx \
         and the outcome write would widen the window where a delivery is unrecorded"
    );

    let after_socket = code
        .find("fn mark_sent")
        .or_else(|| code.find("fn write_sent"))
        .unwrap_or(code.len());
    assert!(
        call < after_socket,
        "nothing about tracking may run after the reply to the terminating dot"
    );
}
