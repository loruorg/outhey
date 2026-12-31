//! A route module can compile without registering a route. Check registration and reachability.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The crate root: `<repo>/backend`.
fn backend_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn api_src() -> PathBuf {
    backend_root().join("crates/tp-api/src")
}

/// Empty modules must have a reason and leave this list when they register a route.
const EMPTY_ROUTERS: &[(&str, &str, &str)] = &[
    // ── v1: subsystems with no data layer behind them ───────────────────────
    (
        "v1",
        "config",
        "Instance configuration is read from the environment by `src/config` and surfaced \
         to operators through the CLI (`outhey doctor`) and the boot banner, not over \
         HTTP. No table, no service. Publishing it over the API is an unmade product \
         decision, not an omission.",
    ),
    // ── public: reserved prefixes, and the flag that makes the difference ───
    (
        "public",
        "download",
        "Reserved prefix, endpoint served elsewhere — NOT the `share.rs` defect. \
         design-api.md §6.5 (\"Other public endpoints\"; §6.4 is the RFC 8058 unsubscribe, \
         which an earlier draft of this reason cited by mistake) reserves \
         `GET /d/{token}` for the export download, but \
         `v1/exports.rs` owns and registers `GET /api/v1/exports/{id}/download` with the same \
         MAC (see its module header), and that is the URL `jobs/export.rs` actually mints into \
         `ExportResult::download_url`. So the advertised URL resolves; only the reserved \
         prefix is empty.",
    ),
    (
        "public",
        "acme",
        "App-managed certificates are off by default: `TP_ACME_ENABLED` carries \
         `default_value = \"false\"` in `src/config/args.rs`. This is the exact contrast with \
         `share.rs`, whose `TP_ENABLE_PUBLIC_SHARE_LINKS` defaults to `\"true\"` — that is why \
         an empty `share` router was a live defect and an empty `acme` router is not. If ACME \
         is ever implemented, or the default flips to `true`, this entry must go.",
    ),
];

/// Every `.rs` file directly inside `crates/tp-api/src/<directory>`, except
/// `mod.rs`, as bare module names.
///
/// Read from disk rather than from a list, so a module added tomorrow is in
/// scope today. That is the difference between a gate and a second copy of the
/// prose it replaces.
fn modules_in(directory: &str) -> BTreeSet<String> {
    let path = api_src().join(directory);
    let entries = std::fs::read_dir(&path)
        .unwrap_or_else(|error| panic!("cannot list {}: {error}", path.display()));
    let mut names = BTreeSet::new();
    for entry in entries {
        let file = entry.expect("a readable directory entry").path();
        if file.extension().is_some_and(|ext| ext == "rs")
            && let Some(stem) = file.file_stem().and_then(|s| s.to_str())
            && stem != "mod"
        {
            names.insert(stem.to_owned());
        }
    }
    names
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

/// Does this module attach at least one HTTP method to at least one path?
///
/// Two forms are in use and both count: `utoipa_axum::routes!(handler)` on the
/// `/api/v1` surface, which also puts the operation in `openapi.json`, and
/// axum's bare `.route(path, method)` on the public surface, which is
/// deliberately outside that document.
fn registers_routes(directory: &str, module: &str) -> bool {
    let source = read(&api_src().join(directory).join(format!("{module}.rs")));
    source.contains("routes!(") || source.contains(".route(")
}

/// Every `.rs` file anywhere under `crates/tp-api/src`.
fn api_sources() -> Vec<PathBuf> {
    let mut pending = vec![api_src()];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory)
            .unwrap_or_else(|error| panic!("cannot list {}: {error}", directory.display()));
        for entry in entries {
            let path = entry.expect("a readable directory entry").path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                files.push(path);
            }
        }
    }
    files
}

/// The concatenated text of the crate, for the reachability scan.
///
/// The two reachability questions — "is this module declared anywhere" and "is
/// its router merged anywhere" — are deliberately asked of the whole crate
/// rather than of the sibling `mod.rs`, because `v1/threads.rs` legitimately
/// declares and merges `deals` and `inbox` from outside `v1/mod.rs`.
fn crate_text() -> String {
    let mut text = String::new();
    for path in api_sources() {
        text.push_str(&read(&path));
        text.push('\n');
    }
    text
}

fn allowlist_for(directory: &str) -> BTreeMap<&'static str, &'static str> {
    EMPTY_ROUTERS
        .iter()
        .filter(|(dir, _, _)| *dir == directory)
        .map(|(_, module, reason)| (*module, *reason))
        .collect()
}

// ───────────────────────────────────────────────────────────────────────────
// Anti-false-negative guards.
//
// Every assertion below is a claim about a set this file computes. A scan that
// silently read nothing would satisfy all of them vacuously, which is the
// failure mode a gate must not have.
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn the_scan_finds_the_module_tree_it_claims_to_read() {
    let v1 = modules_in("v1");
    let public = modules_in("public");

    // Floors, not exact counts: the exact count is what the gate is for, and
    // pinning it here would make every new module fail this test instead of
    // the one that explains itself.
    assert!(
        v1.len() > 40,
        "the scan found only {} modules under v1/; it is broken, not the API surface",
        v1.len()
    );
    assert!(
        public.len() >= 5,
        "the scan found only {} modules under public/; it is broken",
        public.len()
    );

    // Named modules that must exist, so a scan pointed at the wrong directory
    // cannot report a clean sweep of an empty set.
    assert!(v1.contains("campaigns"), "v1/campaigns.rs was not found");
    assert!(public.contains("track"), "public/track.rs was not found");
    assert!(
        !v1.contains("mod"),
        "mod.rs must not be treated as a module"
    );
}

#[test]
fn the_registration_detector_can_tell_the_two_apart() {
    // The positive control for `registers_routes`. `v1/campaigns.rs` and
    // `public/track.rs` register routes; the two stubs do not. A detector that
    // answered `true` for everything would make the empty-set test vacuous, and
    // one that answered `false` for everything would make the mirror vacuous —
    // so both answers are proved against a known case here.
    assert!(
        registers_routes("v1", "campaigns"),
        "the detector cannot see the routes in v1/campaigns.rs"
    );
    assert!(
        registers_routes("public", "track"),
        "the detector cannot see the routes in public/track.rs"
    );
    assert!(
        !registers_routes("v1", "config"),
        "the detector claims the v1/config.rs stub registers a route"
    );
    assert!(
        !registers_routes("public", "acme"),
        "the detector claims the public/acme.rs stub registers a route"
    );
}

// ───────────────────────────────────────────────────────────────────────────
// The gate.
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn every_module_that_registers_nothing_is_admitted_with_a_reason() {
    // The direction that catches an eighth stub, and the direction that catches
    // a module which silently stopped registering: either way a resource group
    // is serving 404 and the only previous record was a sentence in docs/routes.md.
    let mut undeclared = Vec::new();
    for directory in ["v1", "public"] {
        let allowed = allowlist_for(directory);
        for module in modules_in(directory) {
            if !registers_routes(directory, &module) && !allowed.contains_key(module.as_str()) {
                undeclared.push(format!("{directory}/{module}.rs"));
            }
        }
    }
    assert!(
        undeclared.is_empty(),
        "these modules register no route and are not in EMPTY_ROUTERS: {undeclared:?}\n\
         Every path they own answers 404. Either register the routes, or add the module to \
         EMPTY_ROUTERS with a reason that says what is missing behind it — checked to the \
         data layer, not just to the router."
    );
}

#[test]
fn no_admitted_module_has_quietly_started_registering_routes() {
    // The mirror, and the one that keeps the list honest over time. A stub that
    // gets filled in must LEAVE this list, exactly as `notification_digest`
    // left UNIMPLEMENTED_TICKS when the notification subsystem landed. An
    // allowlist that nobody is forced to shrink is how a record of known gaps
    // decays into a list of stale claims.
    let mut stale = Vec::new();
    for (directory, module, _) in EMPTY_ROUTERS {
        if registers_routes(directory, module) {
            stale.push(format!("{directory}/{module}.rs"));
        }
    }
    assert!(
        stale.is_empty(),
        "these modules are listed in EMPTY_ROUTERS but now register routes: {stale:?}\n\
         That is good news. Delete their entries, and say in the commit message what landed \
         behind them."
    );
}

#[test]
fn every_admitted_module_exists_and_carries_a_real_reason() {
    // A third way the list can rot: an entry for a module that was renamed or
    // deleted would sit here forever excusing nothing.
    for (directory, module, reason) in EMPTY_ROUTERS {
        let path = api_src().join(directory).join(format!("{module}.rs"));
        assert!(
            path.exists(),
            "EMPTY_ROUTERS names {}, which does not exist",
            path.display()
        );
        assert!(
            reason.len() > 60,
            "the reason for {directory}/{module} is too short to be a reason: {reason:?}"
        );
    }

    let mut seen = BTreeSet::new();
    for (directory, module, _) in EMPTY_ROUTERS {
        assert!(
            seen.insert((*directory, *module)),
            "{directory}/{module} is listed in EMPTY_ROUTERS twice"
        );
    }
}

// ───────────────────────────────────────────────────────────────────────────
// Reachability: registering routes is not the same as serving them.
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn every_module_file_on_disk_is_declared_somewhere_in_the_crate() {
    // A `.rs` file that no `mod` declaration names is not compiled at all. It
    // takes no warning, fails no lint, and is invisible to every caller-count
    // sweep that works on compiled code — the purest form of the defect this
    // repository keeps finding.
    let text = crate_text();
    let mut orphans = Vec::new();
    for directory in ["v1", "public"] {
        for module in modules_in(directory) {
            let plain = format!("mod {module};");
            let by_path = format!("#[path = \"{module}.rs\"]");
            if !text.contains(&plain) && !text.contains(&by_path) {
                orphans.push(format!("{directory}/{module}.rs"));
            }
        }
    }
    assert!(
        orphans.is_empty(),
        "these files exist under crates/tp-api/src but no `mod` declaration names them, so \
         they are never compiled and everything in them is dead: {orphans:?}"
    );
}

#[test]
fn every_module_that_registers_routes_is_merged_into_a_router() {
    // The other half. `v1/mod.rs` merges the 55 modules it declares; `threads.rs`
    // merges the two it attaches with `#[path]`; `public/mod.rs` merges its
    // seven. A module that registers routes and is merged nowhere compiles
    // cleanly and serves nothing — indistinguishable, from outside, from the
    // empty stubs above.
    let text = crate_text();
    let mut unmerged = Vec::new();
    for directory in ["v1", "public"] {
        for module in modules_in(directory) {
            if !registers_routes(directory, &module) {
                continue;
            }
            if !text.contains(&format!("{module}::routes()")) {
                unmerged.push(format!("{directory}/{module}.rs"));
            }
        }
    }
    assert!(
        unmerged.is_empty(),
        "these modules register routes that are merged into no router, so none of their paths \
         is served: {unmerged:?}"
    );
}

#[test]
fn the_reachability_scan_is_reading_the_crate() {
    // Positive control for the two tests above: both are `!text.contains(…)`
    // assertions, and an empty `text` would pass them for every module.
    let text = crate_text();
    assert!(
        text.len() > 100_000,
        "the crate scan read only {} bytes; it is not reading crates/tp-api/src",
        text.len()
    );
    assert!(
        text.contains("pub mod campaigns;"),
        "the crate scan did not find `pub mod campaigns;` in v1/mod.rs"
    );
    assert!(
        text.contains("campaigns::routes()"),
        "the crate scan did not find the campaigns merge in v1/mod.rs"
    );
    // The `#[path]` case specifically, because it is the one a naive gate gets
    // wrong and the reason both scans read the whole crate.
    assert!(
        text.contains("#[path = \"deals.rs\"]"),
        "the crate scan did not find the #[path] attachment of v1/deals.rs in v1/threads.rs"
    );
}

// ───────────────────────────────────────────────────────────────────────────
// The prose this gate replaces.
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn the_route_reference_agrees_with_the_measured_empty_set() {
    let readme = read(&backend_root().join("../docs/routes.md"));
    let v1_empty: Vec<String> = modules_in("v1")
        .into_iter()
        .filter(|module| !registers_routes("v1", module))
        .collect();
    let total = modules_in("v1").len();
    let registering = total - v1_empty.len();

    let claim = format!("{registering} of {total} `v1` modules register routes");
    assert!(
        readme.contains(&claim),
        "docs/routes.md no longer says {claim:?}. The measured figures are {registering} of {total}; \
         update the prose."
    );
    for module in &v1_empty {
        assert!(
            readme.contains(&format!("`{module}`")),
            "docs/routes.md does not name `{module}` as an empty stub"
        );
    }
}
