//! No service may work out **what acted** from whether a person was named.
//!
//! # The bug class this exists to stop
//!
//! This is the second half of `tests/attribution_actor_inventory.rs`. That file
//! guards `v1/`, where the question is *who* — a person column filled from
//! `Principal::user_id()`, which for an API key names whoever minted it.
//!
//! This file guards what happened one layer down, after those columns were
//! correctly nulled. Every service that writes an `actor_kind` derived it as
//!
//! ```text
//! if actor.is_some() { "user" } else { "system" }
//! ```
//!
//! which was *usually* right only because a key used to arrive carrying its
//! minter's id. Once `v1/` stopped naming an absent person, the same expression
//! started recording **`'system'` — the instance did this** — for acts a caller
//! performed. The fabrication moved rather than disappeared: nulling the person
//! column pushed the false claim from "Jo created this lead" to "nobody
//! created this lead, the software did".
//!
//! The defect is that a null `actor_user_id` now means two different things —
//! "an API key acted" and "the instance acted" — and no expression over the null
//! can separate them. It has to be read off [`tp_db::WorkspaceScope::actor`],
//! where `Actor::ApiKey` is a distinct variant **by construction**:
//!
//! - `services/mailbox.rs` — `transition_actor_kind` / `emission_actor_kind`,
//!   the pattern the rest were written to copy;
//! - `services/lead.rs` — `actor_kind`, for the `lead_*` event stream;
//! - `services/crm.rs` — `EventActor`, which fills `actor_kind`,
//!   `actor_user_id` and the previously-hardcoded-`None` `actor_api_key_id`
//!   together so they cannot disagree again;
//! - `services/sequence.rs` — `campaign_actor_kind`, for the campaign timeline.
//!
//! Schema was never the obstacle: `event.actor_kind` has admitted `api_key`
//! since `migrations/0151_event.sql:21`, `campaign_event.actor_kind` since
//! `0100_campaign_core.sql:392`, and `mailbox_status_transition.actor_kind`
//! since `0084_credentials_probes.sql:198`. Nothing ever wrote it.
//!
//! # Why a text scan
//!
//! Same reason as the inventory next door: what is being guarded is that a
//! human decided, and a type-aware scan would still not know what a column
//! *means*. This one is narrower than a classification census — the shape it
//! looks for is not a judgement call, it is an expression that cannot be
//! correct — so it lists no exceptions and admits none.
//!
//! Nothing here touches a database: it reads `.rs` files and asserts on text.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

/// The expressions that decide what acted by looking at whether a person was
/// named. Every one of them collapses "a key acted" into "the instance acted"
/// the moment attribution stops naming a key's minter.
///
/// Deliberately the four exact spellings the fixed sites used, matched on an
/// identifier boundary. A broader net catches honest guards — `agent.rs` refuses
/// an autonomous-scoped run when `by_user.is_none()`, which is a *permission*
/// question and a correct use of the null — and a census that cries wolf gets
/// exceptions bolted onto it until it means nothing. This is a floor, not a
/// proof: it cannot catch the same mistake spelled with a new variable name, and
/// [`the_helpers_that_replaced_the_inference_still_read_the_scope`] guards the
/// other direction.
const INFERENCE: &[&str] = &[
    "actor.is_some()",
    "actor.is_none()",
    "actor_user_id.is_some()",
    "actor_user_id.is_none()",
];

/// Whether `line` contains `shape` as a whole path rather than as the tail of a
/// longer identifier — `factor.is_some()` is not `actor.is_some()`.
fn contains_at_boundary(line: &str, shape: &str) -> bool {
    let mut from = 0;
    while let Some(offset) = line.get(from..).and_then(|rest| rest.find(shape)) {
        let start = from + offset;
        let preceding = line[..start].chars().next_back();
        if !preceding.is_some_and(|char| char.is_alphanumeric() || char == '_') {
            return true;
        }
        from = start + 1;
    }
    false
}

/// One offending line.
#[derive(Debug)]
struct Hit {
    file: String,
    line_number: usize,
    line: String,
    shape: &'static str,
}

/// Read every `.rs` under `crates/tp-app/src` and look for the shape.
///
/// Doc comments and prose discuss the expression constantly — each fix is
/// documented in place, quoting what it replaced — and none of that is code.
fn scan() -> Vec<Hit> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/tp-app/src");
    let mut hits = Vec::new();
    let mut stack: Vec<PathBuf> = vec![root];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("tp-app/src is readable") {
            let path = entry.expect("a readable entry").path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let name = path
                .strip_prefix(Path::new(env!("CARGO_MANIFEST_DIR")))
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let source = std::fs::read_to_string(&path).expect("a readable module");
            for (index, line) in source.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.starts_with("//") {
                    continue;
                }
                for shape in INFERENCE {
                    if contains_at_boundary(trimmed, shape) {
                        hits.push(Hit {
                            file: name.clone(),
                            line_number: index + 1,
                            line: trimmed.to_owned(),
                            shape,
                        });
                    }
                }
            }
        }
    }
    hits
}

#[test]
fn no_service_infers_what_acted_from_whether_a_person_was_named() {
    let hits = scan();
    let report: Vec<String> = hits
        .iter()
        .map(|hit| {
            format!(
                "{}:{}  `{}`   (matched `{}`)",
                hit.file, hit.line_number, hit.line, hit.shape
            )
        })
        .collect();
    assert!(
        report.is_empty(),
        "a service decides what acted by asking whether a person was named. That question cannot \
         answer it: since attribution stopped naming an API key's minter, a null `actor_user_id` \
         means either \"a key acted\" or \"the instance acted\", and this expression records the \
         second for both — a claim that the software did something a caller did.\n\nRead it off \
         `WorkspaceScope::actor()` instead, where `Actor::ApiKey` is its own variant. The pattern \
         is `services/mailbox.rs::transition_actor_kind`; `services/lead.rs::actor_kind`, \
         `services/crm.rs::EventActor` and `services/sequence.rs::campaign_actor_kind` are the \
         same function for their own columns. Check the destination's CHECK admits `api_key` \
         first — all three of the above do.\n  {}",
        report.join("\n  ")
    );
}

#[test]
fn the_scan_actually_reads_the_services_it_claims_to_guard() {
    // A scan that reads nothing passes this file while proving nothing, which
    // is the failure mode of every census. Assert the corpus is really there.
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/tp-app/src/services");
    for module in [
        "mailbox.rs",
        "lead.rs",
        "crm.rs",
        "sequence.rs",
        "message.rs",
    ] {
        let path = root.join(module);
        assert!(
            path.is_file(),
            "{} is not where this scan expects it; the scan is walking the wrong tree",
            path.display()
        );
    }
    // And that the shape is one the scanner would in fact catch, so a typo in
    // `INFERENCE` cannot make this file silently vacuous.
    let sample = "actor_kind: if actor.is_some() { User } else { System },";
    assert!(
        INFERENCE
            .iter()
            .any(|shape| contains_at_boundary(sample, shape)),
        "the shape this file exists to catch is no longer in INFERENCE"
    );
    // The boundary rule is the whole reason this scan is quiet enough to keep:
    // `factor` and `refactor_user_id` are not actors.
    assert!(!contains_at_boundary(
        "if factor.is_some() {",
        "actor.is_some()"
    ));
    assert!(contains_at_boundary(
        "if actor.is_some() {",
        "actor.is_some()"
    ));
}

#[test]
fn the_helpers_that_replaced_the_inference_still_read_the_scope() {
    // The other direction, and the one that rots. A future edit could quietly
    // change any of these back to reading a person id without tripping the scan
    // above — it would just stop matching. Each of these functions exists
    // precisely to map `Actor::ApiKey` to a distinct stored value, so the
    // mention of that variant in each file is the property, not decoration.
    let services = Path::new(env!("CARGO_MANIFEST_DIR")).join("crates/tp-app/src/services");
    for (module, helper) in [
        ("mailbox.rs", "fn transition_actor_kind"),
        ("mailbox.rs", "fn emission_actor_kind"),
        ("lead.rs", "fn actor_kind"),
        ("crm.rs", "struct EventActor"),
        ("crm.rs", "fn deal_source"),
        ("sequence.rs", "fn campaign_actor_kind"),
        ("message.rs", "fn compose_source"),
    ] {
        let source = std::fs::read_to_string(services.join(module)).expect("a readable module");
        assert!(
            source.contains(helper),
            "`{helper}` is gone from {module}. If what it did moved somewhere else, point this \
             list at the new home; if it was deleted, the column it filled is being written from \
             something other than the scope again"
        );
        assert!(
            source.contains("Actor::ApiKey"),
            "{module} no longer mentions `Actor::ApiKey`. Every attribution it writes is derived \
             from the scope's actor so that a key maps to its own stored value by construction; \
             without that variant it is inferring again"
        );
    }
}
