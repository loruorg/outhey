//! The configuration reference, gated against the code that defines it.
//!
//! `docs/self-host/configuration.md` is the page an operator reads before they
//! run this thing. A setting that exists in `ConfigArgs` and is absent from that
//! page is a setting nobody outside this repository knows about — including the
//! ones that turn a safety default off. Documentation drifts silently; nothing
//! fails, the page simply becomes less true every release. So this test makes
//! the drift loud.
//!
//! It reads two files and runs one process. No database, no network.
//!
//! # What is asserted
//!
//! 1. **Every `env = "…"` declared anywhere under `src/` is named in the
//!    reference.** Not "most", not "the important ones" — every one, minus an
//!    explicit allow-list that carries a written reason per entry. A silent skip
//!    would turn this gate into another thing that merely looks like coverage.
//! 2. **The allow-list has no stale entries**, so deleting a setting cannot
//!    leave behind an exemption that quietly covers a *different* setting added
//!    later under the same name.
//! 3. **`--help` prints variable names without their values.** The reference
//!    tells operators that `outhey run --help` is the exhaustive list, which
//!    is only safe advice because `cli::command_definition` applies
//!    `hide_env_values(true)`. `--help` once printed the current value of every
//!    `env`-backed argument, so a pasted help output leaked `DATABASE_URL`'s
//!    password and `TP_ENCRYPTION_KEY` verbatim. If that regresses, this file's
//!    advice stops being merely stale and becomes actively harmful, so the
//!    property is asserted next to the advice that depends on it.
//!
//! # Proved failing
//!
//! Not a hypothetical gate: a throwaway `TP_DELETE_ME_PLANTED_FLAG` was added to
//! `src/config/args.rs`, this test failed naming exactly that variable, and the
//! flag was removed.

// An integration test is its own crate, so `cfg(test)` is not set and the
// workspace deny-list applies as it would to shipping code. A test may panic:
// an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Settings deliberately absent from the operator reference, each with the
/// reason it is not an operator-facing setting.
///
/// **Empty, on purpose.** Every `TP_*` this binary reads is something an
/// operator can set from a compose file, so every one is described. The
/// mechanism exists so that a genuinely internal or deprecated variable can be
/// excluded *in writing* rather than by quietly narrowing the extractor — the
/// failure mode that produced the drift this test exists to stop.
const NOT_DOCUMENTED: &[(&str, &str)] = &[];

/// The crate root: `<repo>/backend`.
fn backend_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn configuration_reference() -> String {
    let path = backend_root().join("../docs/self-host/configuration.md");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
}

/// Every `.rs` file under `backend/src`, deepest-first order irrelevant.
fn source_files() -> Vec<PathBuf> {
    let mut pending = vec![backend_root().join("src")];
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

/// Every environment variable declared with clap's `env = "…"`, with the file
/// it came from.
///
/// Deliberately a text scan rather than a `clap::Command` walk: this crate is a
/// binary, so an integration test cannot construct `ConfigArgs`, and the text of
/// the attribute is the thing a reviewer diffs anyway.
fn declared_variables() -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();
    for path in source_files() {
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        for chunk in source.split("env = \"").skip(1) {
            let Some((name, _)) = chunk.split_once('"') else {
                continue;
            };
            found.push((name.to_owned(), path.clone()));
        }
    }
    found.sort();
    found.dedup_by(|a, b| a.0 == b.0);
    found
}

/// Identifier-shaped tokens in the reference.
///
/// Split on everything that cannot appear in a variable name, so a match is a
/// whole name: `TP_S3_REGION` is not satisfied by a stray `TP_S3_REGION_FOO`,
/// and a name embedded in prose or a code fence still counts.
fn names_mentioned(document: &str) -> BTreeSet<&str> {
    document
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|token| !token.is_empty())
        .collect()
}

#[test]
fn every_environment_variable_is_documented() {
    let declared = declared_variables();

    // A zero here would be a broken extractor reporting perfect coverage. Two
    // independent guards: a floor on the count, and a variable that must exist
    // for the product to boot at all.
    assert!(
        declared.len() > 100,
        "the extractor found only {} `env = \"…\"` declarations; it is broken, \
         not the configuration surface",
        declared.len()
    );
    assert!(
        declared.iter().any(|(name, _)| name == "TP_PUBLIC_URL"),
        "the extractor did not find TP_PUBLIC_URL, so it is not reading args.rs"
    );

    let document = configuration_reference();
    let mentioned = names_mentioned(&document);
    let exempt: BTreeSet<&str> = NOT_DOCUMENTED.iter().map(|(name, _)| *name).collect();

    let mut missing = Vec::new();
    for (name, path) in &declared {
        if exempt.contains(name.as_str()) || mentioned.contains(name.as_str()) {
            continue;
        }
        let shown = path
            .strip_prefix(backend_root())
            .unwrap_or(path)
            .display()
            .to_string();
        missing.push(format!("{name} ({shown})"));
    }

    assert!(
        missing.is_empty(),
        "{} of {} settings are not named in docs/self-host/configuration.md.\n\
         Describe each one in the section for its subsystem, in one honest line \
         taken from its `///` comment — or add it to NOT_DOCUMENTED with a \
         written reason.\n  {}",
        missing.len(),
        declared.len(),
        missing.join("\n  ")
    );
}

#[test]
fn the_allow_list_has_no_stale_entries() {
    // An exemption for a setting that no longer exists is an exemption waiting
    // to silently cover a future setting that reuses the name.
    let declared: BTreeSet<String> = declared_variables()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let stale: Vec<&str> = NOT_DOCUMENTED
        .iter()
        .map(|(name, _)| *name)
        .filter(|name| !declared.contains(*name))
        .collect();
    assert!(
        stale.is_empty(),
        "NOT_DOCUMENTED exempts settings that no longer exist: {stale:?}"
    );

    let unreasoned: Vec<&str> = NOT_DOCUMENTED
        .iter()
        .filter(|(_, reason)| reason.trim().is_empty())
        .map(|(name, _)| *name)
        .collect();
    assert!(
        unreasoned.is_empty(),
        "an exemption without a written reason is a silent skip: {unreasoned:?}"
    );
}

#[test]
fn help_prints_variable_names_but_never_their_values() {
    const SMTP_SENTINEL: &str = "sentinel-smtp-password-9f13";
    const KEY_SENTINEL: &str = "TgUcvBz1Q5rPmXkA9dLwHsY4eN7fJ2iOb6RtVxZq0C8=";

    // The reference points operators at `--help` as the exhaustive list. That
    // advice is only safe while values stay hidden.
    let document = configuration_reference();
    assert!(
        document.contains("outhey run --help"),
        "the reference no longer points at `outhey run --help`; if the advice \
         moved, move this assertion with it"
    );

    let mut command = Command::new(env!("CARGO_BIN_EXE_outhey"));
    command.env_clear();
    command.env("PATH", "/usr/bin:/bin");
    command.env("TP_SMTP_PASSWORD", SMTP_SENTINEL);
    command.env("TP_ENCRYPTION_KEY", format!("v1:{KEY_SENTINEL}"));
    command.args(["run", "--help"]);
    let output = command.output().expect("the binary runs");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    assert!(
        text.contains("TP_SMTP_PASSWORD") && text.contains("TP_ENCRYPTION_KEY"),
        "`run --help` no longer lists the variable names, so the reference's \
         claim that it is the exhaustive list is false:\n{text}"
    );
    assert!(
        !text.contains(SMTP_SENTINEL),
        "`run --help` printed the value of TP_SMTP_PASSWORD. \
         `cli::command_definition` must keep applying `hide_env_values(true)` — \
         a pasted help output is a credential leak."
    );
    assert!(
        !text.contains(KEY_SENTINEL),
        "`run --help` printed the encryption key material. \
         `cli::command_definition` must keep applying `hide_env_values(true)`."
    );
}

/// A convenience for the human reading a failure: where the reference lives.
#[test]
fn the_reference_exists_where_the_failure_message_says_it_does() {
    let path = backend_root().join("../docs/self-host/configuration.md");
    assert!(
        Path::new(&path).exists(),
        "{} does not exist",
        path.display()
    );
}

// ---------------------------------------------------------------------------
// Settings the binary reads without declaring them to clap.
// ---------------------------------------------------------------------------
//
// `declared_variables` above asks clap, which is the right question for
// `ConfigArgs` and the wrong one for anything read with a bare
// `std::env::var`. `CryptoBillingConfig::from_env` does exactly that for the
// eight `TP_CRYPTO_BILLING_*` settings, so before this section they were
// invisible twice over: absent from the operator reference, and — worse —
// reported at boot by `config::unknown_env_warnings` as "set but nothing reads
// it", which is the opposite of the truth at the moment an operator switches
// payments on.
//
// The scan is deliberately whole-token and crate-wide rather than aimed at one
// file: a setting read from a new service is caught the same way.

/// Every `.rs` file under `backend/crates/*/src`.
fn crate_source_files() -> Vec<PathBuf> {
    let mut pending = vec![backend_root().join("crates")];
    let mut files = Vec::new();
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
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

/// `TP_*` names appearing as a string literal anywhere under `crates/`.
///
/// A literal, not a parse: the name a `std::env::var` call reads is a string,
/// and the helper it is passed through (`parse_or("TP_…", default)`) varies.
/// Matching the literal catches every shape — and it was matching only
/// `env::var("…")` that hid three of these eight from an earlier sweep.
fn names_referenced_in_crates() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for path in crate_source_files() {
        let source = std::fs::read_to_string(&path)
            .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
        for chunk in source.split("\"TP_").skip(1) {
            let Some((tail, _)) = chunk.split_once('"') else {
                continue;
            };
            if !tail.is_empty()
                && tail
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            {
                found.insert(format!("TP_{tail}"));
            }
        }
    }
    found
}

/// The names that reach the binary without going through `ConfigArgs`.
fn read_outside_config_args() -> BTreeSet<String> {
    let declared: BTreeSet<String> = declared_variables().into_iter().map(|(n, _)| n).collect();
    names_referenced_in_crates()
        .into_iter()
        .filter(|name| !declared.contains(name))
        .collect()
}

#[test]
fn settings_read_outside_config_args_are_documented() {
    let outside = read_outside_config_args();

    // The same anti-false-negative guard the clap scan carries: if the
    // extractor silently stops finding anything, that is a broken test, not a
    // clean surface. These eight are read by `billing_crypto`; the day they
    // move into `ConfigArgs` this assertion is the thing that says so.
    assert!(
        outside.contains("TP_CRYPTO_BILLING_PROVIDER"),
        "the crate scan no longer sees TP_CRYPTO_BILLING_PROVIDER. Either it moved \
         into `ConfigArgs` — in which case delete this guard and \
         `config::READ_OUTSIDE_CONFIG_ARGS` with it — or the extractor is broken"
    );

    let document = configuration_reference();
    let mentioned = names_mentioned(&document);
    let missing: Vec<&String> = outside
        .iter()
        .filter(|name| !mentioned.contains(name.as_str()))
        .collect();

    assert!(
        missing.is_empty(),
        "{} setting(s) are read from the environment but named nowhere in \
         docs/self-host/configuration.md. They do not go through `ConfigArgs`, so \
         the clap scan cannot see them and `outhey config` cannot even warn about \
         a typo in one:\n  {}",
        missing.len(),
        missing
            .iter()
            .map(|n| n.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn the_boot_warning_exemption_matches_what_the_code_reads() {
    // `config::unknown_env_warnings` decides "nothing reads it" from clap, so
    // it needs a written exemption for each of these. A name in the exemption
    // that nothing reads any more would silently suppress a real typo warning;
    // a name that is read and is *not* exempt produces a boot warning that
    // tells an operator the opposite of the truth. Both directions are checked.
    let source_path = backend_root().join("src/config/mod.rs");
    let source = std::fs::read_to_string(&source_path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", source_path.display()));
    let list = source
        .split_once("const READ_OUTSIDE_CONFIG_ARGS: &[&str] = &[")
        .expect("`READ_OUTSIDE_CONFIG_ARGS` is gone from src/config/mod.rs")
        .1
        .split_once("];")
        .expect("`READ_OUTSIDE_CONFIG_ARGS` is not terminated")
        .0;
    let exempt: BTreeSet<String> = list
        .split('"')
        .filter(|token| token.starts_with("TP_"))
        .map(str::to_owned)
        .collect();

    assert_eq!(
        exempt,
        read_outside_config_args(),
        "`config::READ_OUTSIDE_CONFIG_ARGS` no longer matches the settings actually \
         read outside `ConfigArgs`. A stale entry suppresses a real typo warning; \
         a missing one makes `outhey config` report a live setting as ignored."
    );
}
