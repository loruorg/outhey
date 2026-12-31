//! With no model configured, the AI surface refuses. It never invents.
//!
//! This file exists for one failure mode: a personalisation column that
//! silently produces plausible-looking garbage. An operator does not find out
//! from a log — they find out from a spam folder, weeks later, after the domain
//! is burned. So the rules asserted here are absolute rather than
//! best-effort:
//!
//! 1. No provider configured → a stated refusal, and the rest of the product is
//!    untouched.
//! 2. A configured-but-unusable provider is reported as *that*, not as an
//!    absent one, because the two send an operator to different screens.
//! 3. An empty answer from a model is a failure, not a cell.
//! 4. Prospect data goes only where the operator pointed it, through the egress
//!    guard, on the operator's own key.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use tp_app::config::LlmConfig;
use tp_app::services::ai::{RATE_CARD_SHAPE, Wire, is_private_endpoint};

// ── the default state of a fresh install ────────────────────────────────────

#[test]
fn a_fresh_install_is_configured_with_no_model_and_that_is_a_working_instance() {
    // `LlmConfig::default()` is what an instance with no TP_LLM_* variables
    // has. It must read as "nothing configured" rather than as an error, and
    // every other subsystem must be indifferent to it.
    let config = LlmConfig::default();
    assert!(
        !config.is_configured(),
        "an unset provider is not configured, and the AI surfaces are inert"
    );
}

#[test]
fn the_none_provider_is_treated_as_no_provider_rather_than_as_an_adapter_name() {
    let config = LlmConfig {
        provider: "none".to_owned(),
        ..LlmConfig::default()
    };
    assert!(!config.is_configured());
    assert!(
        Wire::for_slug("none").is_none(),
        "`none` must never resolve to a wire protocol — a client built for it \
         would post to a nonexistent endpoint and report the failure as the \
         operator's key being wrong"
    );
}

#[test]
fn the_documented_config_comment_still_promises_the_honest_default() {
    // The config's own words are the promise. If this comment goes, the
    // promise has quietly changed.
    let source = include_str!("../crates/tp-app/src/config.rs");
    assert!(
        source.contains("renders AI features as \"not configured\", never as an"),
        "TP_LLM_PROVIDER=none must keep meaning \"say so plainly\""
    );
}

// ── adapters ────────────────────────────────────────────────────────────────

#[test]
fn every_adapter_the_product_claims_to_support_has_a_client() {
    // design-api.md §4.16.1 lists these. An adapter named in the docs with no
    // client behind it is a promise the product does not keep.
    for slug in [
        "anthropic",
        "openai",
        "openai_compatible",
        "azure_openai",
        "ollama",
        "vllm",
    ] {
        assert!(
            Wire::for_slug(slug).is_some(),
            "`{slug}` is documented as supported and must have a client"
        );
    }
}

#[test]
fn an_unknown_adapter_resolves_to_nothing_rather_than_to_a_guess() {
    // Falling back to one of the two wire formats would post a
    // differently-shaped body and the vendor's 400 would read, to the operator,
    // as their credentials being rejected.
    for slug in ["telepathy", "", "OPENAI", "openai-compatible"] {
        assert!(Wire::for_slug(slug).is_none(), "`{slug}` must not resolve");
    }
}

#[test]
fn only_hosted_adapters_have_a_default_base_url() {
    assert_eq!(
        Wire::default_base_url("anthropic"),
        Some("https://api.anthropic.com")
    );
    assert_eq!(
        Wire::default_base_url("openai"),
        Some("https://api.openai.com/v1")
    );
    for local in ["ollama", "vllm", "openai_compatible", "azure_openai"] {
        assert!(
            Wire::default_base_url(local).is_none(),
            "`{local}` must not default to a URL: silently pointing at localhost \
             turns a missing setting into a connection-refused from inside a \
             container, which is much harder to read than \"you did not set a \
             base URL\""
        );
    }
}

// ── the local-model claim ───────────────────────────────────────────────────

#[test]
fn the_data_stays_here_claim_is_only_made_when_the_endpoint_is_actually_private() {
    for local in [
        "http://localhost:11434",
        "http://127.0.0.1:8000/v1",
        "http://10.4.2.9/v1",
        "http://192.168.1.5:1234",
        "http://172.16.0.3:8080",
        "http://[::1]:11434",
        "http://models.internal/v1",
    ] {
        assert!(is_private_endpoint(local), "{local} is a private endpoint");
    }
    for public in [
        "https://api.anthropic.com",
        "https://api.openai.com/v1",
        "https://models.example.com",
        "not a url",
        "",
    ] {
        assert!(
            !is_private_endpoint(public),
            "{public} must not be reported as private — the claim that prospect \
             data never leaves the network would be false"
        );
    }
}

// ── the refusal, spelled out in the code ────────────────────────────────────

#[test]
fn the_generation_path_returns_a_refusal_and_never_substitutes_text() {
    // The rule is enforced structurally — every `ModelError` propagates and
    // nothing constructs an output string on the error path — so what a test
    // can pin is that no fallback exists in the source.
    let source = include_str!("../crates/tp-app/src/services/ai.rs");
    assert!(
        source.contains("ModelError::Unconfigured"),
        "the unconfigured case must be an explicit branch, not a default"
    );
    assert!(
        source.contains("the endpoint returned no text for this row"),
        "an empty answer is a failure, not a cell: storing it writes an empty \
         personalisation slot into a live campaign"
    );
    assert!(
        !source.contains("unwrap_or(\"\".to_owned())")
            && !source.contains("unwrap_or_default().to_owned()"),
        "no path may turn an absent generation into an empty string"
    );
}

#[test]
fn a_skipped_row_is_free_and_the_code_says_why() {
    let source = include_str!("../crates/tp-app/src/services/ai.rs");
    assert!(
        source.contains("skipped_no_input"),
        "a lead missing a declared input is skipped, not sent with a blank"
    );
    assert!(
        source.contains("Preconditions are evaluated before the call"),
        "the ordering — check, then spend — is the guarantee; it must stay \
         stated where the next reader will see it"
    );
}

#[test]
fn the_api_reports_a_broken_endpoint_differently_from_an_absent_one() {
    let source = include_str!("../crates/tp-api/src/v1/ai.rs");
    assert!(
        source.contains("llm_unconfigured") || source.contains("LlmUnconfigured"),
        "the documented code for \"no provider\" must be the one used"
    );
    assert!(
        source.contains("ErrorCode::ProviderUnconfigured"),
        "a misconfigured provider must not be reported as an absent one — it \
         sends the operator to the wrong screen"
    );
}

// ── egress ──────────────────────────────────────────────────────────────────

#[test]
fn every_model_call_goes_through_the_egress_guard() {
    let source = include_str!("../crates/tp-app/src/services/ai.rs");
    assert!(
        source.contains(".http_client("),
        "the client must be built by the guard, which pins the resolved address \
         — a plain reqwest::Client re-resolves and can be re-pointed between \
         the check and the connect"
    );
    // Built at runtime so this file is not itself a match for the needle.
    let bare_client = format!("reqwest::{}::new()", "Client");
    assert!(
        !source.contains(&bare_client),
        "a model call must never be made on a client the guard did not build"
    );
}

/// The purpose a model call asks for is **derived**, never a constant.
///
/// This is the integration-level half of the SSRF fix. `Purpose::OperatorConfigured`
/// is the most permissive entry in the egress policy table — any port, plain
/// http, private ranges allowed by default — and it is correct only for a base
/// URL that came from the process environment. When
/// `TP_LLM_ALLOW_WORKSPACE_PROVIDER_KEYS` is on, the endpoint can instead come
/// from a `provider` row any member holding `integration:write` can write, and
/// that string must not inherit `.env`'s latitude.
///
/// Asserted on the type rather than on the call site's spelling: `ai.rs`'s own
/// unit test pins the literal, and repeating that here would mean one edit
/// breaks two tests in the same way while nothing checks the actual mapping.
#[test]
fn a_workspace_supplied_base_url_does_not_inherit_the_environments_egress_trust() {
    use tp_app::services::ai::Provenance;
    use tp_mail::egress::Purpose;

    assert_eq!(
        Provenance::Instance.purpose(),
        Purpose::OperatorConfigured,
        "an operator who points TP_LLM_BASE_URL at a local Ollama must keep working"
    );
    assert_eq!(
        Provenance::Workspace.purpose(),
        Purpose::Integration,
        "a tenant-written base_url gets the integration policy: https, port 443, \
         and no private or link-local address without an explicit allow-list entry"
    );
    assert_ne!(
        Provenance::Instance.purpose(),
        Provenance::Workspace.purpose(),
        "if these ever collapse to one purpose the distinction is decoration and a \
         workspace-written endpoint can reach 169.254.169.254"
    );
}

#[test]
fn the_api_key_header_is_marked_sensitive_so_it_cannot_be_logged() {
    let source = include_str!("../crates/tp-app/src/services/ai.rs");
    let marks = source.matches("set_sensitive(true)").count();
    assert!(
        marks >= 2,
        "both the Anthropic `x-api-key` and the bearer `Authorization` header \
         carry the operator's key and must be marked sensitive; found {marks}"
    );
}

#[test]
fn the_provider_secret_binding_is_a_named_constant_rather_than_a_loose_string() {
    // A stored ciphertext cannot be re-bound. If the code that writes
    // `provider.secret_ciphertext` picks a different AAD column label from the
    // code that reads it, every key fails to open with an error that names
    // nothing useful.
    let source = include_str!("../crates/tp-db/src/repo/ai_prompt.rs");
    assert!(source.contains("pub const PROVIDER_SECRET_COLUMN"));
    assert!(
        source.contains("cannot be changed after a key"),
        "the constant must keep saying why it cannot move"
    );
}

// ── cost reporting ──────────────────────────────────────────────────────────

#[test]
fn the_rate_card_shape_is_documented_where_an_operator_can_find_it() {
    // The column ships with no shape of its own, so this constant is the
    // contract. An operator who cannot discover it gets `cost_source: "none"`
    // on every row and no explanation.
    assert!(RATE_CARD_SHAPE.contains("input_per_million"));
    assert!(RATE_CARD_SHAPE.contains("output_per_million"));
    assert!(
        RATE_CARD_SHAPE.contains("<model_id>"),
        "prices are per model, because one number for a whole provider is wrong \
         the moment the operator runs two models"
    );
}

#[test]
fn prices_are_strings_so_money_never_touches_a_float() {
    assert!(
        RATE_CARD_SHAPE.contains("\"<decimal>\""),
        "a JSON number here would be parsed as f64 and every spend total would \
         drift"
    );
}
