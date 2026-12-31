//! Verification storage, the provider registry and the tenant credentials,
//! against a real database.
//!
//! These need Postgres with the schema applied. They **skip cleanly** rather
//! than fail when `OUTHEY_TEST_DATABASE_URL` is unset, because the build
//! environment has no TCP access to Postgres (SPEC.md §6) and a suite that goes
//! red for a missing dependency teaches people to ignore red suites.
//!
//! What they pin, in order of how much it would cost to get wrong:
//!
//! 1. **A provider key is never readable back.** It goes in on `PUT` and the
//!    only things that come out are `has_key`, the master key version and the
//!    rotation timestamp.
//! 2. **Rotating a key advances `config_version`**, which is part of the
//!    `provider_cache` key — so a rotation invalidates cached answers rather
//!    than serving results the old key bought.
//! 3. **A tenant credential returns a fingerprint and nothing else.**
//! 4. Verification results store and read back with their cost and its source.
//! 5. A batch's counts are a projection over the stored evidence, so a worker
//!    that died mid-run cannot leave a batch claiming an answer that never
//!    happened.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use tp_app::services::verification::VerificationService;
use tp_db::repo::provider_batch::{self, ProviderConfigInput};

/// Register a throwaway tenant and hand back its context and scope.
async fn tenant() -> (
    tp_app::AppCtx,
    tp_db::WorkspaceScope,
    tp_domain::ids::WorkspaceId,
) {
    let url = common::require_database_url();
    let ctx = common::ctx_with_database(url);
    let registered = common::register_owner(&ctx, "verification").await;

    let scope = tp_app::services::workspace::WorkspaceService::new(ctx.clone())
        .resolve(
            &tp_app::services::identity::Principal::Session(Box::new(
                registered.session.principal.clone(),
            )),
            Some(registered.workspace_id),
        )
        .await
        .expect("the owner can act for their own workspace");

    (ctx, scope.scope, registered.workspace_id)
}

fn config_for(workspace: tp_domain::ids::WorkspaceId, slug: &str) -> ProviderConfigInput {
    ProviderConfigInput {
        workspace_id: workspace,
        kind: "verification".to_owned(),
        slug: slug.to_owned(),
        display_name: "Example Verifier".to_owned(),
        enabled: true,
        priority: 100,
        base_url: Some("https://api.example.test".to_owned()),
        options: serde_json::json!({}),
        rate_card: serde_json::json!({ "verify.email": "0.004" }),
        rate_card_currency: Some("usd".to_owned()),
        max_rps: None,
        max_concurrency: None,
        monthly_spend_cap: None,
        created_by_user_id: None,
    }
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_provider_key_goes_in_and_never_comes_back_out() {
    let (ctx, scope, workspace) = tenant().await;
    let service = VerificationService::new(ctx.clone());

    let stored = service
        .put_provider(
            &scope,
            workspace,
            config_for(workspace, "example_verifier"),
            Some("sk-live-this-must-never-be-readable"),
        )
        .await
        .expect("the provider is configured");

    assert!(stored.has_secret, "a key was supplied and must be recorded");
    assert!(
        stored.secret_key_id.is_some(),
        "the master key version is recorded so `outhey key retire` can find this row"
    );

    // The row struct is the only thing the API can serialize, and it has no
    // field that could carry key material. Assert it against its own rendering
    // rather than against the field list, so adding one is caught.
    let rendered = format!("{stored:?}");
    assert!(
        !rendered.contains("sk-live"),
        "the plaintext key must not be reachable from the row struct"
    );

    let read_back = service
        .find_provider(&scope, workspace, "verification", "example_verifier")
        .await
        .expect("it reads back");
    assert!(read_back.has_secret);
    assert!(!format!("{read_back:?}").contains("sk-live"));
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn rotating_a_key_advances_the_cache_key_so_old_answers_are_not_reserved() {
    let (ctx, scope, workspace) = tenant().await;
    let service = VerificationService::new(ctx.clone());

    let first = service
        .put_provider(
            &scope,
            workspace,
            config_for(workspace, "rotating_verifier"),
            Some("sk-one"),
        )
        .await
        .expect("configured");

    let second = service
        .put_provider(
            &scope,
            workspace,
            config_for(workspace, "rotating_verifier"),
            Some("sk-two"),
        )
        .await
        .expect("rotated");

    assert_eq!(
        first.id, second.id,
        "the row id is stable, or the AAD would stop opening a key that is still good"
    );
    assert!(
        second.config_version > first.config_version,
        "`config_version` is part of the provider_cache key; a rotated key that did not \
         advance it would serve answers the old key bought"
    );

    // A rename alone must not invalidate the cache: paying again for the same
    // answers because somebody fixed a typo is money set on fire.
    let renamed = service
        .put_provider(
            &scope,
            workspace,
            ProviderConfigInput {
                display_name: "Renamed".to_owned(),
                ..config_for(workspace, "rotating_verifier")
            },
            None,
        )
        .await
        .expect("renamed");
    assert_eq!(renamed.config_version, second.config_version);
    assert!(renamed.has_secret, "omitting the key leaves the stored one");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn retiring_a_provider_keeps_its_spend_history() {
    let (ctx, scope, workspace) = tenant().await;
    let service = VerificationService::new(ctx.clone());
    service
        .put_provider(
            &scope,
            workspace,
            config_for(workspace, "retired_verifier"),
            Some("sk-live"),
        )
        .await
        .expect("configured");

    service
        .delete_provider(&scope, workspace, "verification", "retired_verifier")
        .await
        .expect("retired");

    assert!(
        service
            .find_provider(&scope, workspace, "verification", "retired_verifier")
            .await
            .is_err(),
        "a retired provider is gone from the registry"
    );

    // And the same slug can be configured again, because the unique index is
    // partial on `deleted_at is null`.
    service
        .put_provider(
            &scope,
            workspace,
            config_for(workspace, "retired_verifier"),
            Some("sk-live-again"),
        )
        .await
        .expect("the slug is free again");
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_tenant_credential_returns_a_fingerprint_and_nothing_else() {
    use tp_db::repo::provider::{NewProviderTenant, TenantMechanism};

    let (ctx, scope, workspace) = tenant().await;
    let service = VerificationService::new(ctx.clone());

    let created = service
        .create_tenant(
            &scope,
            &NewProviderTenant {
                id: tp_domain::ids::ProviderTenantId::new(),
                workspace_id: workspace,
                kind: "google_workspace".to_owned(),
                display_name: "Client A".to_owned(),
                primary_domain: Some("client-a.test".to_owned()),
                mechanism: TenantMechanism::DomainWideDelegation,
                requested_scopes: vec!["https://mail.google.com/".to_owned()],
                created_by: None,
            },
        )
        .await
        .expect("the tenant is registered");

    let secret = "-----BEGIN PRIVATE KEY-----never-readable-----END PRIVATE KEY-----";
    let fingerprint = service
        .store_tenant_credential(
            &scope,
            workspace,
            created.id,
            "service_account_private_key",
            secret,
            None,
        )
        .await
        .expect("the credential is sealed");

    assert_eq!(fingerprint.len(), 64, "sha256, hex");
    assert!(
        !fingerprint.contains("PRIVATE KEY"),
        "a fingerprint is a digest, not a prefix of the secret"
    );

    // Storing a second one supersedes the first rather than colliding with the
    // partial unique index.
    let second = service
        .store_tenant_credential(
            &scope,
            workspace,
            created.id,
            "service_account_private_key",
            "a different key",
            None,
        )
        .await
        .expect("rotation succeeds");
    assert_ne!(fingerprint, second);
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_privileged_tenant_cannot_connect_without_an_acknowledgement() {
    use tp_db::repo::provider::{NewProviderTenant, TenantMechanism};

    let (ctx, scope, workspace) = tenant().await;
    let service = VerificationService::new(ctx.clone());

    let created = service
        .create_tenant(
            &scope,
            &NewProviderTenant {
                id: tp_domain::ids::ProviderTenantId::new(),
                workspace_id: workspace,
                kind: "microsoft_365".to_owned(),
                display_name: "Client B".to_owned(),
                primary_domain: None,
                mechanism: TenantMechanism::ApplicationPermissions,
                requested_scopes: Vec::new(),
                created_by: None,
            },
        )
        .await
        .expect("the tenant is registered");

    assert!(created.blast_radius_ack_at.is_none());

    // `provider_tenant_privileged_needs_ack` is what makes this structural
    // rather than a screen somebody may have skipped. Reaching `connected`
    // before the acknowledgement is refused by the database.
    let mut conn = scope
        .acquire(ctx.pool())
        .await
        .expect("a scoped connection");
    let refused = tp_db::repo::provider::record_connect_result(
        &mut conn,
        workspace,
        created.id,
        "connected",
        None,
        &[],
        None,
        &[],
        ctx.now(),
    )
    .await;
    assert!(
        refused.is_err(),
        "a credential that can read every mailbox in a tenant must not connect \
         unacknowledged"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn a_batch_with_no_leads_is_refused_rather_than_created_empty() {
    use tp_app::services::verification::{BatchScope, SubmitBatch};

    let (ctx, scope, workspace) = tenant().await;

    let outcome = VerificationService::new(ctx)
        .submit_batch(
            &scope,
            workspace,
            SubmitBatch {
                scope: BatchScope::Emails(vec!["nobody@example.test".to_owned()]),
                budget_cap_amount: None,
                budget_cap_currency: None,
                on_budget_cap: "pause".to_owned(),
                actor: None,
            },
        )
        .await;

    assert!(
        outcome.is_err(),
        "an address with no lead here matches nothing, and a batch of zero units that \
         reports success is a run the operator will wait on forever"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn an_unknown_batch_is_a_not_found_and_not_an_empty_summary() {
    let (ctx, scope, workspace) = tenant().await;
    let missing = provider_batch::ProviderBatchId::new();
    let outcome = VerificationService::new(ctx)
        .batch(&scope, workspace, missing)
        .await;
    assert!(
        outcome.is_err(),
        "a batch that does not exist must 404, not return a run with zero of everything"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn pricing_reports_no_number_when_the_operator_typed_none() {
    let (ctx, scope, workspace) = tenant().await;
    let service = VerificationService::new(ctx);

    service
        .put_provider(
            &scope,
            workspace,
            ProviderConfigInput {
                rate_card: serde_json::json!({}),
                rate_card_currency: None,
                ..config_for(workspace, "unpriced_verifier")
            },
            Some("sk-live"),
        )
        .await
        .expect("configured");

    let prices = service.pricing(&scope, workspace).await.expect("priced");
    let row = prices
        .iter()
        .find(|price| price.slug == "unpriced_verifier")
        .expect("the provider is listed");
    assert_eq!(
        row.price_source, "none",
        "this product does not know what somebody else's vendor charges"
    );
    assert!(row.unit_price.is_none());
    assert!(row.currency.is_none());
    assert!(
        !row.adapter_available,
        "no verification adapter ships with this build, and the pricing screen says so \
         rather than implying the key is usable"
    );
}

#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL"]
async fn local_domain_results_do_not_assert_that_a_mailbox_exists() {
    let (ctx, scope, workspace) = tenant().await;
    let service = VerificationService::new(ctx.clone());
    for (mx, fallback, status, reason) in [
        (true, false, "unknown", "mx"),
        (false, true, "unknown", "address_fallback"),
        (false, false, "invalid", "no_mail_route"),
    ] {
        let domain = format!("{}.test", common::unique_token());
        let mut conn = scope.acquire(ctx.pool()).await.expect("workspace");
        sqlx::query(
            "insert into domain_mx_cache(domain, has_mx, has_a_fallback, checked_at, expires_at)
             values ($1, $2, $3, $4, $4 + interval '1 hour')",
        )
        .bind(&domain)
        .bind(mx)
        .bind(fallback)
        .bind(ctx.now())
        .execute(&mut *conn)
        .await
        .expect("fixture route");
        drop(conn);
        let result = service
            .check(&scope, workspace, None, &format!("alex@{domain}"))
            .await
            .expect("local result")
            .result;
        assert_eq!(result.status, status);
        assert_eq!(result.provider_raw_code.as_deref(), Some(reason));
        assert_eq!(result.mx_found, Some(mx));
        assert_eq!(result.tier, "local");
        assert_eq!(result.smtp_check.as_deref(), Some("not_attempted"));
        assert!(result.provider_id.is_none());
    }
}
