//! **With no processor configured, crypto invoicing is inert and says so.**
//!
//! This repository ships no payment processor. The operator brings their own
//! and names it in `TP_CRYPTO_BILLING_PROVIDER`; the default — and the only
//! state a plain self-host is ever in — is that nothing is named. That has to
//! mean *nothing runs*, in exactly the sense `TP_BILLING_ENABLED=false`
//! already means it for Stripe: no outbound call, no database write, no
//! half-configured half-working middle.
//!
//! Absence is what prose cannot prove, so this file proves it:
//!
//! 1. **The default is off**, and `readiness()` says `Off` rather than
//!    pretending to be ready.
//! 2. **Every entry point refuses with `Off`** — the refusal names the
//!    environment variable, so an operator who wanted the feature is told how
//!    to get it rather than shown a broken button.
//! 3. **Nothing touches the database or the network.** The context holds a
//!    lazy pool pointing at a port nothing listens on. A call that reached for
//!    Postgres would come back `Db(..)`, and one that reached for a processor
//!    would come back `Transport(..)`; `Off` is therefore itself the assertion
//!    that the refusal short-circuited before any I/O.
//! 4. **Half-configured is not ready.** A named provider missing any one
//!    setting is `Incomplete`, naming that setting — never `Configured`.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use secrecy::SecretString;
use tp_app::services::billing_crypto::{
    CryptoBillingConfig, CryptoBillingError, CryptoBillingService, CryptoProvider, InvoiceRequest,
    Readiness,
};
use tp_db::WorkspaceScope;
use tp_db::tx::Actor;
use tp_domain::ids::WorkspaceId;
use url::Url;

/// A service on an explicit default configuration.
///
/// Explicit rather than `from_env`, because the process environment is global
/// and a test that read it would depend on the order the suite happens to run
/// in — and on whatever the developer has exported.
fn inert() -> CryptoBillingService {
    CryptoBillingService::with_config(tp_api::test_support::ctx(), CryptoBillingConfig::default())
}

fn workspace() -> WorkspaceId {
    WorkspaceId::new()
}

fn scope(workspace: WorkspaceId) -> WorkspaceScope {
    WorkspaceScope::authorized(workspace, Actor::System)
}

fn request() -> InvoiceRequest {
    InvoiceRequest {
        total_cents: 4_900,
        currency: "usd".to_owned(),
        reference: "ws-invoice-1".to_owned(),
        number: None,
        period_start: None,
        period_end: None,
    }
}

#[tokio::test]
async fn the_default_configuration_names_no_processor() {
    // The whole file rests on this. If the default ever flips, every assertion
    // below would be testing a configured instance and proving nothing.
    let config = CryptoBillingConfig::default();
    assert_eq!(config.provider, CryptoProvider::None);
    assert_eq!(config.readiness(), Readiness::Off);
    assert!(!inert().enabled());
    assert_eq!(inert().readiness(), Readiness::Off);
}

#[tokio::test]
async fn creating_an_invoice_refuses_with_off_and_never_reaches_postgres() {
    let workspace = workspace();
    let error = inert()
        .create_invoice(&scope(workspace), workspace, &request())
        .await
        .expect_err("an unconfigured instance cannot issue a crypto invoice");
    assert!(
        matches!(error, CryptoBillingError::Off),
        "expected Off, got {error:?} — a Db or Transport error means the \
         refusal happened after I/O rather than before it"
    );
    // The message has to be actionable: it names the variable to set.
    assert!(
        error.to_string().contains("TP_CRYPTO_BILLING_PROVIDER"),
        "the refusal must tell the operator how to enable the feature"
    );
}

#[tokio::test]
async fn a_webhook_is_refused_before_the_body_is_even_parsed() {
    // An unconfigured instance has no secret, so it cannot verify anything and
    // must not pretend to. It also must not fall through to "unverified but
    // accepted", which is the failure this asserts against.
    let error = inert()
        .ingest_webhook(
            br#"{"deliveryId":"d1","storeId":"s","type":"InvoiceSettled"}"#,
            "sha256=00",
        )
        .await
        .expect_err("an unconfigured instance cannot accept a delivery");
    assert!(
        matches!(error, CryptoBillingError::Off),
        "expected Off, got {error:?}"
    );
}

#[tokio::test]
async fn a_signature_cannot_verify_against_a_processor_that_was_never_configured() {
    let error = inert()
        .verify_signature(b"{}", "sha256=deadbeef")
        .expect_err("there is no secret to verify against");
    assert!(
        matches!(error, CryptoBillingError::Off),
        "expected Off, got {error:?}"
    );
}

#[tokio::test]
async fn listing_invoices_is_not_gated_on_the_processor() {
    // The read side is deliberately *not* refused: `invoice_snapshot` holds
    // Stripe rows too, and an operator who turns crypto off must still be able
    // to read the history of invoices that were already issued. This call is
    // expected to fail on the unreachable pool, which is what proves it got as
    // far as the database rather than stopping at a readiness check.
    let workspace = workspace();
    let error = tp_app::services::billing_crypto::list_invoices(
        &tp_api::test_support::ctx(),
        &scope(workspace),
        workspace,
        50,
    )
    .await
    .expect_err("the test pool points at a port nothing listens on");
    assert!(
        matches!(error, CryptoBillingError::Db(_)),
        "the invoice list must not be gated on crypto readiness; got {error:?}"
    );
}

#[test]
fn a_named_provider_missing_any_setting_is_incomplete_and_names_it() {
    // Half-configured is worse than off: invoices could be created that no
    // delivery could ever confirm. Each setting is removed in turn and the
    // readiness must name the one that is missing.
    let full = || CryptoBillingConfig {
        provider: CryptoProvider::BtcPay,
        base_url: Url::parse("https://pay.example.invalid").ok(),
        store_id: Some("store".to_owned()),
        api_key: Some(SecretString::from("key")),
        webhook_secret: Some(SecretString::from("secret")),
        ..CryptoBillingConfig::default()
    };
    assert_eq!(full().readiness(), Readiness::Configured);

    let cases: [(CryptoBillingConfig, &str); 4] = [
        (
            CryptoBillingConfig {
                base_url: None,
                ..full()
            },
            "TP_CRYPTO_BILLING_URL",
        ),
        (
            CryptoBillingConfig {
                store_id: None,
                ..full()
            },
            "TP_CRYPTO_BILLING_STORE_ID",
        ),
        (
            CryptoBillingConfig {
                api_key: None,
                ..full()
            },
            "TP_CRYPTO_BILLING_API_KEY",
        ),
        (
            CryptoBillingConfig {
                webhook_secret: None,
                ..full()
            },
            "TP_CRYPTO_BILLING_WEBHOOK_SECRET",
        ),
    ];
    for (config, setting) in cases {
        assert_eq!(
            config.readiness(),
            Readiness::Incomplete { setting },
            "a provider missing {setting} must be Incomplete, never Configured"
        );
    }
}

#[tokio::test]
async fn an_incomplete_configuration_refuses_by_name_rather_than_half_working() {
    let config = CryptoBillingConfig {
        provider: CryptoProvider::BtcPay,
        base_url: Url::parse("https://pay.example.invalid").ok(),
        store_id: Some("store".to_owned()),
        api_key: Some(SecretString::from("key")),
        webhook_secret: None,
        ..CryptoBillingConfig::default()
    };
    let service = CryptoBillingService::with_config(tp_api::test_support::ctx(), config);
    assert!(!service.enabled());

    let workspace = workspace();
    let error = service
        .create_invoice(&scope(workspace), workspace, &request())
        .await
        .expect_err("a half-configured instance must not issue an invoice");
    assert!(
        matches!(
            error,
            CryptoBillingError::Incomplete {
                setting: "TP_CRYPTO_BILLING_WEBHOOK_SECRET"
            }
        ),
        "expected the missing setting to be named, got {error:?}"
    );
}

#[test]
fn an_unrecognised_provider_name_leaves_the_instance_inert_rather_than_guessing() {
    // A typo must not be resolved to "probably BTCPay". It leaves the feature
    // off, which is a state the operator can see and fix.
    for name in ["coinbase", "btcpai", "", "  ", "stripe"] {
        assert_eq!(
            CryptoProvider::parse(name),
            CryptoProvider::None,
            "`{name}` must not be resolved to a processor"
        );
    }
    assert_eq!(CryptoProvider::parse(" BTCPay "), CryptoProvider::BtcPay);
    assert_eq!(CryptoProvider::None.as_str(), "none");
}
