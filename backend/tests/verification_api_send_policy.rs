//! **What each verification status does at send time**, guarded so a refactor
//! cannot quietly change it.
//!
//! The whole value of a verification result is the decision it drives. If
//! `risky` silently meant "send anyway", a list would look verified and a
//! sending domain would burn — and nothing in a unit test of the verifier would
//! notice, because the verifier would still be returning the right verdict.
//!
//! So this file pins the shipped default for every status, and pins the two
//! places the default is published: the send path
//! (`tp_app::jobs::lead_verify::send_policy`) and the operator-facing document
//! (`tp_app::services::verification::status_policies`, served by
//! `GET /verification/policy`). They must agree, because a policy the operator
//! reads and a policy the sender applies that differ is worse than either alone.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_app::jobs::lead_verify::{EmailStatus, SendPolicy, SubStatus, send_policy};
use tp_app::services::verification::{StatusPolicy, status_policies};

/// The shipped default for every status, with a provider configured.
///
/// Changing a line here is changing what this product does with somebody's
/// list. It should be a reviewed decision, which is what this table makes it.
const SHIPPED_DEFAULTS: &[(&str, Option<&str>, &str, bool)] = &[
    ("valid", None, "sendable", true),
    ("invalid", None, "excluded", false),
    ("catch_all", None, "catch_all_contract", true),
    ("risky", None, "excluded", false),
    ("risky", Some("role"), "excluded", false),
    ("risky", Some("disposable"), "excluded", false),
    ("unknown", None, "excluded", false),
    ("unverified", None, "held_pending_verification", false),
];

fn published(status: &str, sub_status: Option<&str>, configured: bool) -> StatusPolicy {
    status_policies(configured)
        .into_iter()
        .find(|policy| policy.status == status && policy.sub_status == sub_status)
        .unwrap_or_else(|| panic!("{status}/{sub_status:?} is not published at all"))
}

#[test]
fn every_status_has_a_documented_default_and_it_is_the_shipped_one() {
    for (status, sub_status, expected_policy, sends) in SHIPPED_DEFAULTS {
        let policy = published(status, *sub_status, true);
        assert_eq!(
            policy.policy, *expected_policy,
            "{status}/{sub_status:?} changed its send-time default"
        );
        assert_eq!(
            policy.sends, *sends,
            "{status}/{sub_status:?} changed whether it sends"
        );
        assert!(
            !policy.reason.is_empty(),
            "{status}/{sub_status:?} must explain itself; a policy nobody can read is a \
             policy nobody can disagree with"
        );
    }
}

#[test]
fn risky_is_excluded_and_never_silently_send_anyway() {
    // The single failure this default exists to prevent.
    for sub in [
        None,
        Some(SubStatus::Role),
        Some(SubStatus::Disposable),
        Some(SubStatus::LowConfidence),
        Some(SubStatus::Greylisted),
        Some(SubStatus::FullMailbox),
    ] {
        let (policy, reason) = send_policy(EmailStatus::Risky, sub, true);
        assert_eq!(
            policy,
            SendPolicy::Excluded,
            "risky/{sub:?} must not send by default"
        );
        assert!(!policy.allows_send());
        assert!(!reason.is_empty(), "risky/{sub:?} must say why");
    }
}

#[test]
fn invalid_is_excluded_because_a_bounce_costs_the_domain() {
    let (policy, reason) = send_policy(EmailStatus::Invalid, None, true);
    assert_eq!(policy, SendPolicy::Excluded);
    assert!(
        reason.to_lowercase().contains("bounce"),
        "the reason must name the actual harm: {reason}"
    );
    assert_eq!(
        policy.drop_reason_code(EmailStatus::Invalid),
        Some("VERIFY_INVALID"),
        "an excluded lead must be reported under a nameable code, not vanish"
    );
}

#[test]
fn catch_all_sends_but_only_under_its_own_contract() {
    let (policy, reason) = send_policy(EmailStatus::CatchAll, None, true);
    assert_eq!(policy, SendPolicy::CatchAllContract);
    assert!(
        policy.allows_send(),
        "refusing every catch-all domain would exclude most of the addressable market"
    );
    assert!(
        reason.contains("acceptance proves nothing"),
        "the reason must say why acceptance is not evidence: {reason}"
    );
}

#[test]
fn unknown_is_excluded_when_a_provider_exists_and_warned_when_none_does() {
    let (configured, _) = send_policy(EmailStatus::Unknown, None, true);
    assert_eq!(
        configured,
        SendPolicy::Excluded,
        "a failed check is not a pass"
    );

    let (unconfigured, reason) = send_policy(EmailStatus::Unknown, None, false);
    assert_eq!(
        unconfigured,
        SendPolicy::SendableWithWarning,
        "an instance with no provider must not refuse to send forever"
    );
    assert!(
        reason.contains("No verification provider is configured"),
        "the behaviour differs by instance and the reason must admit it: {reason}"
    );
}

#[test]
fn unverified_is_held_rather_than_sent_on_a_guess() {
    let (policy, _) = send_policy(EmailStatus::Unverified, None, true);
    assert_eq!(policy, SendPolicy::HeldPendingVerification);
    assert!(!policy.allows_send());
    assert_eq!(
        policy.drop_reason_code(EmailStatus::Unverified),
        Some("VERIFY_UNKNOWN_HELD")
    );
}

#[test]
fn the_published_document_and_the_send_path_cannot_drift_apart() {
    // Both sides of the same fact. If `status_policies` ever grew its own copy
    // of the decision, this is what would catch it.
    for (status, sub) in [
        (EmailStatus::Valid, None),
        (EmailStatus::Invalid, None),
        (EmailStatus::CatchAll, None),
        (EmailStatus::Risky, Some(SubStatus::Role)),
        (EmailStatus::Unknown, None),
        (EmailStatus::Unverified, None),
    ] {
        for configured in [true, false] {
            let (policy, _) = send_policy(status, sub, configured);
            let document = published(status.as_str(), sub.map(SubStatus::as_str), configured);
            assert_eq!(
                document.sends,
                policy.allows_send(),
                "{}/{sub:?} (configured={configured}): the document and the sender disagree \
                 about whether this sends",
                status.as_str()
            );
        }
    }
}

#[test]
fn every_non_sending_status_names_a_drop_reason() {
    // "Excluded" must be explicable at the lead level. A lead that silently
    // stops being emailed with no code attached is the failure mode operators
    // describe as "the tool ate my list".
    for policy in status_policies(true) {
        if policy.sends {
            continue;
        }
        assert!(
            policy.drop_reason_code.is_some(),
            "{}/{:?} is held with no reportable reason code",
            policy.status,
            policy.sub_status
        );
    }
}

#[test]
fn excluded_never_means_deleted_and_the_surface_says_so() {
    // The sentence `GET /verification/policy` returns. It is asserted here
    // because it is the promise operators most often assume the other way.
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("crates/tp-api/src/v1/verification.rs"),
    )
    .expect("the verification module reads");
    assert!(
        source.contains("The lead stays in this workspace with its history."),
        "the policy endpoint must state that an excluded lead stays in the workspace"
    );
}
