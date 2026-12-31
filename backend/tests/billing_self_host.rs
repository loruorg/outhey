//! **The binding constraint: a self-hosted install is fully functional with
//! billing disabled.**
//!
//! `PRODUCT.md` states it and `research-pricing.md` §3.3 spells it out: no
//! licence key, no entitlement check that fails closed, no call to Stripe, no
//! degraded mode. `TP_BILLING_ENABLED=false` is the default and it must mean
//! *no Stripe code runs at all*.
//!
//! That is a promise about absence, and absence is exactly what prose cannot
//! prove. So this file proves it three ways:
//!
//! 1. **Every entitlement check passes.** The self-hosted resolution is asked
//!    for absurd numbers on every ceiling and answers `Allowed` to all of them,
//!    and each `enforce` guard is shown to take its disabled branch before its
//!    first `await`. The dynamic half of that — the guards run against a real
//!    database on a transaction where any query would error — is in
//!    `entitlement_enforcement.rs`.
//! 2. **No outbound HTTP client is constructed.**
//!    `tp_app::services::billing::stripe_clients_constructed()` counts every
//!    `stripe::Client` this process has ever built. It must still be zero after
//!    the whole billing surface has been exercised.
//! 3. **Nothing touches the database.** The context here holds a lazy pool
//!    pointing at a port nothing listens on, with a 50 ms acquire timeout. A
//!    guard that reached for Postgres would come back `Err`, so `Ok` is itself
//!    the assertion that resolution short-circuited before any I/O.
//!
//! If a future change makes a self-hosted install phone home, ask for a key, or
//! refuse an action, one of these fails.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic; `print_stderr` is allowed so a skip announces
// itself.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_app::entitlement::{Entitlements, Metric, Resolved, Status, Tier};
use tp_app::services::billing::{BillingService, stripe_clients_constructed};
use tp_db::WorkspaceScope;
use tp_db::tx::Actor;
use tp_domain::ids::WorkspaceId;

/// A service on the default configuration, which has billing **off**.
fn service() -> BillingService {
    BillingService::new(tp_api::test_support::ctx())
}

fn workspace() -> WorkspaceId {
    WorkspaceId::new()
}

fn scope(workspace: WorkspaceId) -> WorkspaceScope {
    WorkspaceScope::authorized(workspace, Actor::System)
}

#[tokio::test]
async fn the_default_configuration_has_billing_off() {
    // The whole file rests on this. If the default ever flips, every assertion
    // below would be testing a cloud instance and silently proving nothing.
    let config = tp_api::test_support::config();
    assert!(
        !config.billing.enabled,
        "TP_BILLING_ENABLED must default to false; a self-hoster should never \
         have to switch billing off"
    );
    assert!(!service().enabled());
}

#[tokio::test]
async fn every_entitlement_check_passes_when_billing_is_disabled() {
    let service = service();
    let workspace = workspace();
    let scope = scope(workspace);

    let resolved = service
        .entitlements(&scope, workspace)
        .await
        .expect("resolution must not need a database when billing is off");

    assert_eq!(resolved.plan_key, "self_hosted");
    assert_eq!(resolved.status, Status::SelfHosted);
    assert!(!resolved.billing_enabled);
    assert!(
        resolved.limits.is_unlimited(),
        "every limit must be None; None is unlimited and a large number is not \
         the same thing"
    );
    assert!(!resolved.read_only);
    assert!(!resolved.hard_stop);
    assert_eq!(resolved.banner, None);
    assert!(resolved.may_write());

    // Absurd numbers on purpose: a check that only passes for small inputs is a
    // check that will bite the day an instance gets busy.
    let huge = u64::MAX - 1;
    assert!(resolved.check_sends(huge, 1).is_allowed());
    assert!(resolved.check_contacts(huge, 1).is_allowed());
    assert!(resolved.check_mailboxes(huge, 1).is_allowed());
    assert!(resolved.check_members(huge, 1).is_allowed());
    assert!(resolved.check_workspaces(huge, 1).is_allowed());
    assert!(
        !resolved.is_over_allowance(huge),
        "there is no allowance to be over"
    );
}

/// `entitlement.rs`, read as text. The `enforce` guards are the only ceiling
/// checks the server has; `BillingService` used to carry a second, unreachable
/// copy and no longer does.
const ENTITLEMENT_RS: &str = include_str!("../crates/tp-app/src/entitlement.rs");

#[test]
fn every_guard_the_server_has_short_circuits_before_its_first_query() {
    // The self-host contract is one boolean per guarded write. These functions
    // take the caller's `&mut PgConnection`, so "it did not query" cannot be
    // shown by handing them a dead pool the way the service half was — there is
    // no connection to hand them without connecting.
    //
    // What can be shown, and is what the contract actually says, is that the
    // disabled branch is **first**: before any `await`, any `repo::` call and
    // any use of `conn`. `entitlement_enforcement.rs` proves the same property
    // dynamically against a real database, by calling each guard on a
    // deliberately aborted transaction where any query at all would error.
    //
    // This fails if someone moves the branch below a read "just to log the
    // workspace id", which is exactly how a self-host starts paying for a
    // subsystem it does not use.
    for guard in [
        "pub async fn resolve(",
        "pub async fn sends(",
        "pub async fn contacts(",
        "pub async fn mailboxes(",
        "pub async fn members(",
        "pub async fn workspaces(",
    ] {
        let at = ENTITLEMENT_RS
            .find(guard)
            .unwrap_or_else(|| panic!("`enforce::{guard}` is gone; the guard set changed"));
        let body = &ENTITLEMENT_RS[at..];
        let opens = body
            .find(") -> Result<Resolved, BillingError> {")
            .expect("every guard returns Result<Resolved, BillingError>");
        let after_signature = &body[opens..];
        let short_circuit = after_signature
            .find("if !enabled {")
            .expect("every guard opens with the disabled branch");
        let first_await = after_signature.find(".await").unwrap_or(usize::MAX);
        assert!(
            short_circuit < first_await,
            "`enforce::{guard}` awaits something before its `if !enabled` branch; a \
             self-hosted install must pay one boolean for this subsystem, not a query"
        );
    }
}

#[test]
fn the_service_no_longer_carries_a_second_unreachable_copy_of_the_guards() {
    // The five service-level guards had zero production callers while
    // `entitlement::enforce` carried the live ones, and an audit that found the
    // dead copy concluded the product enforced nothing. One copy, one place.
    const BILLING_RS: &str = include_str!("../crates/tp-app/src/services/billing.rs");
    for gone in [
        "pub async fn guard_write(",
        "pub async fn guard_sends(",
        "pub async fn guard_contacts(",
        "pub async fn guard_mailboxes(",
        "pub async fn guard_members(",
        "pub async fn guard_workspaces(",
    ] {
        assert!(
            !BILLING_RS.contains(gone),
            "`BillingService::{gone}` is back. Enforcement belongs in \
             `entitlement::enforce`, which runs on the caller's transaction; a second \
             copy that acquires its own connection is a check-then-act race at best and \
             a pool deadlock inside `claim` at worst."
        );
    }
}

#[tokio::test]
async fn credits_never_block_anything_when_billing_is_disabled() {
    // A self-hosted operator pays their verification vendor directly. There is
    // no balance to draw down, so a reservation is a no-op rather than a refusal
    // — the alternative would be a credit system that stops a self-hoster using
    // their own API key.
    let service = service();
    let workspace = workspace();
    let scope = scope(workspace);

    service
        .reserve_credits(&scope, workspace, "verification", 1_000_000, "ref:1")
        .await
        .expect("a reservation is a no-op with billing off");
    service
        .commit_credits(
            &scope,
            workspace,
            "verification",
            1_000_000,
            "ref:1",
            "test",
            serde_json::json!({}),
        )
        .await
        .expect("a commit is a no-op with billing off");
    service
        .release_credits(&scope, workspace, "verification", "ref:1")
        .await
        .expect("a release is a no-op with billing off");
}

#[tokio::test]
async fn no_outbound_http_client_is_ever_constructed() {
    let service = service();
    let workspace = workspace();
    let scope = scope(workspace);

    // Exercise the whole surface a running self-hosted instance would touch.
    let _ = service.entitlements(&scope, workspace).await;
    let _ = service.subscription(&scope, workspace).await;
    let _ = service.invoices(&scope, workspace, 10).await;
    let _ = service.seed_catalogue().await;
    let _ = service
        .reserve_credits(&scope, workspace, "ai", 10, "ref:2")
        .await;

    assert_eq!(
        stripe_clients_constructed(),
        0,
        "a self-hosted install constructed a Stripe HTTP client. Nothing here \
         may phone home: not a licence check, not a telemetry ping, not a \
         catalogue refresh."
    );
}

#[tokio::test]
async fn the_subscription_surface_answers_without_a_stripe_account() {
    let service = service();
    let workspace = workspace();
    let scope = scope(workspace);

    assert!(
        service
            .subscription(&scope, workspace)
            .await
            .expect("must not query")
            .is_none(),
        "there is no subscription, and asking for one is not an error"
    );
    assert!(
        service
            .invoices(&scope, workspace, 50)
            .await
            .expect("must not query")
            .is_empty(),
        "an empty history, not a failure"
    );
    assert_eq!(
        service.seed_catalogue().await.expect("must not query"),
        0,
        "a self-hosted install keeps the single `self_hosted` plan row the \
         migration created and seeds no price list"
    );
}

#[test]
fn the_self_hosted_resolution_withholds_no_service_feature() {
    // §3.2 of the pricing spec: nothing in the open-source build is withheld
    // from a self-hoster. `["all"]` is not a placeholder — it is the answer.
    let resolved = Resolved::self_hosted();
    for feature in [
        "support_standard",
        "support_priority",
        "sla_contractual",
        "inbox_placement",
        "warmup_network",
        "dedicated_csm",
        "retention_unlimited",
    ] {
        assert!(
            resolved.has_feature(feature),
            "`{feature}` was withheld from a self-hosted install"
        );
    }
}

#[test]
fn the_self_hosted_plan_row_has_no_limits_at_all() {
    let tier = Tier::SELF_HOSTED;
    assert_eq!(tier.emails, None);
    assert_eq!(tier.contacts, None);
    assert_eq!(tier.mailboxes, None);
    assert_eq!(tier.seats, None);
    assert_eq!(tier.workspaces, None);
    assert!(
        tier.entitlements().is_unlimited(),
        "the self-hosted tier is the one row that must never acquire a number"
    );
    assert!(
        !tier.hard_stops(),
        "a self-hosted instance has nothing to stop at"
    );
}

#[test]
fn a_forgotten_lookup_fails_open_rather_than_locking_an_operator_out() {
    // The `Default` impls are the safety net for a code path that forgot to
    // resolve. They must be unlimited, not zero: an entitlement check that fails
    // closed would lock an operator out of their own instance over a bug in
    // code they are not running.
    assert!(Entitlements::default().is_unlimited());
    assert!(Resolved::default().limits.is_unlimited());
    assert!(Resolved::default().may_write());
    assert!(!Resolved::default().billing_enabled);
}

#[test]
fn warmup_traffic_is_never_billed_on_any_instance() {
    // Charging for warmup would penalise exactly the cautious sending behaviour
    // the product requires, so the metric exists and is explicitly unmetered.
    assert!(!Metric::EmailsWarmup.is_metered());
    assert!(
        Metric::parse("emails_warmup").is_some(),
        "it is still tracked — that is how the exclusion is provable"
    );
}
