//! `outhey doctor` as an operator actually meets it: the real binary, a real
//! process, a real exit code.
//!
//! # Why these tests can say anything useful with no database
//!
//! They cannot reach Postgres — this environment resets TCP to it — and that is
//! the point. The single most important property of this command is what it
//! does when something is *broken*, and "the database does not answer" is the
//! most common broken thing there is. So these drive the failure path
//! deliberately, and assert the three things that make the command worth
//! shipping:
//!
//! 1. it exits `2`, so a healthcheck or a CI job can branch on it;
//! 2. the failure **names its own fix**, in the runbook's style, rather than
//!    printing a score or an error code;
//! 3. it reports every check it could not run as *not run*, never as passing —
//!    a doctor that prints a green tick it never earned is worse than none.
//!
//! The `--json` document is asserted the same way, because a monitoring probe
//! parses it and a probe that silently reads a missing field is a probe that
//! reports healthy forever.
//!
//! The classification logic itself — which tick is being postponed for want of
//! a handler, which domain publishes two SPF records — is pure and unit-tested
//! beside the code in `src/cli/doctor.rs`, where it can be exercised against
//! rows this environment cannot create.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::float_cmp
)]

use std::process::{Command, Output};

/// The password in [`base_env`]. Asserted absent from every byte of output:
/// `doctor` prints a database failure, and a database failure is exactly where
/// a DSN tends to leak into an error message.
const DB_PASSWORD: &str = "s3cr3t-database-password";

/// Run the binary with a clean environment plus `env`.
///
/// `env_clear()` because the environment is the primary configuration surface;
/// a test that inherited the developer's shell would be testing that shell.
fn run(env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_outhey"));
    command.env_clear();
    command.env("PATH", "/usr/bin:/bin");
    for (name, value) in env {
        command.env(name, value);
    }
    command.args(args);
    command.output().expect("the binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// A configuration that resolves, pointed at a port nothing listens on.
///
/// Port 1 on loopback refuses immediately, so the probe fails fast and for the
/// reason we intend rather than by timing out on DNS.
fn base_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("TP_PUBLIC_URL", "http://localhost:4020"),
        (
            "DATABASE_URL",
            "postgres://outhey:s3cr3t-database-password@127.0.0.1:1/outhey",
        ),
        // 32 bytes of fixed, high-entropy material. Not from any published
        // example — the key validator refuses those, which is the point.
        (
            "TP_ENCRYPTION_KEY",
            "v1:TgUcvBz1Q5rPmXkA9dLwHsY4eN7fJ2iOb6RtVxZq0C8=",
        ),
        // Nothing is listening; the /readyz probe must report that as "not
        // observed" rather than hanging or failing.
        ("TP_BIND_ADDR", "127.0.0.1:1"),
        ("TP_LOG_FORMAT", "json"),
    ]
}

// ── it exists ───────────────────────────────────────────────────────────────

#[test]
fn doctor_is_implemented_and_no_longer_names_a_work_package() {
    // The regression guard for the stub this replaced: `doctor` used to exit
    // saying which work package owned it, and both the README and the runbook
    // documented its absence.
    let output = run(&base_env(), &["doctor"]);
    let text = format!("{}{}", stdout(&output), stderr(&output));
    assert!(
        !text.contains("not implemented"),
        "`doctor` still reports itself as unimplemented:\n{text}"
    );
    assert!(
        !text.contains("WP-06"),
        "`doctor` still names the work package that used to own it:\n{text}"
    );
    assert!(
        text.contains("doctor"),
        "the report should identify itself:\n{text}"
    );
}

#[test]
fn doctor_help_documents_json_and_the_exit_codes_it_uses() {
    let output = run(&base_env(), &["doctor", "--help"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    assert!(
        text.contains("--json"),
        "--json is missing from help:\n{text}"
    );
}

// ── the exit-code contract ──────────────────────────────────────────────────

#[test]
fn an_unreachable_database_is_fatal_and_exits_two() {
    // 2 = fatal, so `docker compose exec app outhey doctor` works unchanged
    // as a healthcheck and `[ $? -gt 1 ]` means "do not start".
    let output = run(&base_env(), &["doctor"]);
    assert_eq!(
        output.status.code(),
        Some(2),
        "expected the fatal exit code:\n{}",
        stdout(&output)
    );
}

#[test]
fn the_exit_code_and_the_report_agree() {
    // A report that says "0 failures" and exits 2 is a report nobody trusts.
    let text = stdout(&run(&base_env(), &["doctor"]));
    assert!(
        text.contains("Exit code 2."),
        "the report must print the code it exits with:\n{text}"
    );
    let summary = text
        .lines()
        .find(|line| line.contains("passed,") && line.contains("not run."))
        .unwrap_or_else(|| panic!("no summary line in:\n{text}"));
    assert!(
        !summary.contains("0 failures"),
        "the summary contradicts the exit code: {summary}"
    );
}

// ── every failure names its fix ─────────────────────────────────────────────

#[test]
fn the_database_failure_names_what_to_do_about_it() {
    // The runbook's style: a named cause carrying its own remediation, never a
    // score and never "see logs".
    let text = stdout(&run(&base_env(), &["doctor"]));
    assert!(
        text.contains("the database did not answer"),
        "the failure must state what is wrong in the operator's terms:\n{text}"
    );
    assert!(
        text.contains("DATABASE_URL"),
        "the failure must name the setting to look at:\n{text}"
    );
    assert!(
        text.contains("docker compose ps db"),
        "the failure must name a concrete next action:\n{text}"
    );
    assert!(
        text.contains('→'),
        "every failure carries a remediation line:\n{text}"
    );
}

#[test]
fn every_warning_and_failure_in_the_json_carries_a_fix() {
    // The invariant the whole command is built on, asserted on the wire rather
    // than only on the constructors.
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&base_env(), &["doctor", "--json"])))
            .expect("--json emits a parseable document");

    let findings = document["findings"]
        .as_array()
        .expect("findings[] is present");
    assert!(
        !findings.is_empty(),
        "a report with no findings is not a report"
    );

    for finding in findings {
        let level = finding["level"]
            .as_str()
            .expect("every finding has a level");
        if level == "warn" || level == "fail" {
            let fix = finding["fix"]
                .as_str()
                .unwrap_or_else(|| panic!("{level} finding with no fix: {finding}"));
            assert!(
                !fix.trim().is_empty(),
                "{level} finding with an empty fix: {finding}"
            );
        } else {
            assert!(
                finding.get("fix").is_none(),
                "an `{level}` finding must not carry a fix; an empty one invites an invented \
                 remediation: {finding}"
            );
        }
    }
}

// ── never claim a check that did not run ────────────────────────────────────

#[test]
fn checks_that_could_not_run_are_reported_as_not_run_and_never_as_passing() {
    // The honesty rule. Everything downstream of the database reads it, so with
    // the database down those checks must be `skip`, not `ok`.
    let text = stdout(&run(&base_env(), &["doctor"]));
    assert!(
        text.contains("were not checked"),
        "the report must say which checks did not run:\n{text}"
    );
    assert!(
        text.contains("not run."),
        "the summary must count the checks that did not run:\n{text}"
    );

    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&base_env(), &["doctor", "--json"])))
            .expect("valid json");
    let findings = document["findings"].as_array().expect("findings[]");

    // No check that reads the database may report `ok` while the database is
    // unreachable. This is the assertion that would fail if someone made a
    // check "pass by default".
    for finding in findings {
        let check = finding["check"].as_str().unwrap_or_default();
        let level = finding["level"].as_str().unwrap_or_default();
        let reads_database = check.starts_with("database.")
            || check.starts_with("workers.")
            || check.starts_with("queue.")
            || check.starts_with("deliverability.")
            // The price audit reads `plan_price` to learn which Stripe prices
            // to fetch, so it is downstream of the database like the rest. It
            // is in this list because "the plan prices are correct" is the most
            // expensive green tick in the report to print without earning.
            || check.starts_with("billing.")
            || check == "encryption.database_coverage";
        assert!(
            !(reads_database && level == "ok"),
            "`{check}` reported ok with no database to read: {finding}"
        );
    }
    assert!(
        findings.iter().any(|finding| finding["level"] == "skip"),
        "at least one check must be reported as not run"
    );
}

#[test]
fn the_json_publishes_the_inventory_of_checks_this_build_implements() {
    // A probe that only ever sees `findings` cannot distinguish "this check
    // passed" from "this build has no such check". Publishing the inventory is
    // what makes the report auditable rather than merely optimistic.
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&base_env(), &["doctor", "--json"])))
            .expect("valid json");
    let implemented: Vec<&str> = document["implemented_checks"]
        .as_array()
        .expect("implemented_checks[] is present")
        .iter()
        .map(|value| value.as_str().unwrap_or_default())
        .collect();

    for expected in [
        "encryption.database_coverage",
        "database.migrations",
        "database.connections",
        "workers.scheduler_ticks",
        "queue.depth",
        "deliverability.duplicate_auth_record",
        "billing.catalogue_prices",
        "billing.stripe_prices",
        "readiness.readyz",
    ] {
        assert!(
            implemented.contains(&expected),
            "`{expected}` is missing from the published inventory: {implemented:?}"
        );
    }

    // Every finding must come from the inventory. A finding with an undeclared
    // id is a check that was never admitted to exist.
    for finding in document["findings"].as_array().expect("findings[]") {
        let check = finding["check"]
            .as_str()
            .expect("every finding has a check");
        assert!(
            implemented.contains(&check),
            "`{check}` was reported but is not in implemented_checks"
        );
    }
}

// ── the json shape a probe depends on ───────────────────────────────────────

#[test]
fn the_json_document_carries_the_exit_code_and_a_summary() {
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&base_env(), &["doctor", "--json"])))
            .expect("valid json");
    assert_eq!(document["exit_code"], 2);
    assert_eq!(
        document["version"],
        serde_json::Value::from(env!("CARGO_PKG_VERSION"))
    );
    let summary = &document["summary"];
    for key in ["ok", "warn", "fail", "skip"] {
        assert!(summary[key].is_u64(), "summary.{key} is missing");
    }
    assert!(
        summary["fail"].as_u64().unwrap_or(0) > 0,
        "exit code 2 with no failure counted: {summary}"
    );
}

#[test]
fn json_mode_prints_only_the_document_so_a_pipe_works() {
    // `outhey doctor --json | jq` must not have to strip a banner.
    let output = run(&base_env(), &["doctor", "--json"]);
    let text = stdout(&output);
    assert!(
        text.trim_start().starts_with('{'),
        "--json must emit a document and nothing else:\n{text}"
    );
    serde_json::from_str::<serde_json::Value>(&text).expect("the whole of stdout is the document");
}

// ── the checks that do not need a database ──────────────────────────────────

#[test]
fn configuration_and_the_keyring_are_checked_before_the_database_is_touched() {
    // These two run first on purpose: they are the ones that can be answered on
    // a host where Postgres does not exist yet, which is when an operator
    // reaches for `doctor`.
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&base_env(), &["doctor", "--json"])))
            .expect("valid json");
    let findings = document["findings"].as_array().expect("findings[]");

    let config = findings
        .iter()
        .find(|finding| finding["check"] == "config.required")
        .expect("the configuration check ran");
    assert_eq!(config["level"], "ok");
    assert!(
        config["statement"]
            .as_str()
            .is_some_and(|text| text.contains("TP_PUBLIC_URL")),
        "the configuration finding should name what it resolved: {config}"
    );

    let keyring = findings
        .iter()
        .find(|finding| finding["check"] == "encryption.keyring")
        .expect("the keyring check ran");
    assert_eq!(keyring["level"], "ok");
    assert!(
        keyring["statement"]
            .as_str()
            .is_some_and(|text| text.contains("v1")),
        "the keyring finding should name the versions it holds: {keyring}"
    );
}

#[test]
fn database_key_coverage_is_reported_as_not_run_rather_than_as_clean() {
    // The check whose whole job is to refuse. Reporting it green because the
    // sweep could not run would be the single most dangerous line this command
    // could print: it is the difference between "your keys are complete" and
    // "I could not look".
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&base_env(), &["doctor", "--json"])))
            .expect("valid json");
    let coverage = document["findings"]
        .as_array()
        .expect("findings[]")
        .iter()
        .find(|finding| finding["check"] == "encryption.database_coverage");
    if let Some(coverage) = coverage {
        assert_ne!(
            coverage["level"], "ok",
            "key coverage cannot be `ok` with no database to sweep: {coverage}"
        );
    }
}

#[test]
fn a_closed_port_makes_readyz_not_observed_rather_than_a_failure() {
    // `doctor` is also a preflight, run before anything is serving. A refused
    // connection there is not a fault, and treating it as one would make the
    // command useless in the situation it was built for.
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&base_env(), &["doctor", "--json"])))
            .expect("valid json");
    let readyz = document["findings"]
        .as_array()
        .expect("findings[]")
        .iter()
        .find(|finding| finding["check"] == "readiness.readyz")
        .expect("the readiness check ran");
    assert_eq!(
        readyz["level"], "skip",
        "nothing was listening, so the answer is `not observed`: {readyz}"
    );
}

#[test]
fn transaction_pooling_with_a_statement_cache_is_caught_before_it_fails_under_load() {
    // docs/self-host/scaling.md promises this check by name. The failure it
    // prevents — `prepared statement "sqlx_s_1" already exists` — is
    // intermittent, appears only under concurrency, and shows up long after the
    // change that caused it, which is exactly what a preflight is for.
    let mut env = base_env();
    env[1] = (
        "DATABASE_URL",
        "postgres://outhey:s3cr3t-database-password@127.0.0.1:6432/outhey",
    );
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&env, &["doctor", "--json"]))).expect("valid json");
    let pooler = document["findings"]
        .as_array()
        .expect("findings[]")
        .iter()
        .find(|finding| finding["check"] == "database.pooler")
        .expect("the pooler check ran");
    assert_eq!(pooler["level"], "fail", "{pooler}");
    assert!(
        pooler["fix"]
            .as_str()
            .is_some_and(|fix| fix.contains("DATABASE_STATEMENT_CACHE=0")),
        "the fix must be the exact setting to change: {pooler}"
    );

    // …and it clears when the documented pair is set together.
    let mut with_cache_disabled = env;
    with_cache_disabled.push(("DATABASE_STATEMENT_CACHE", "0"));
    let env = with_cache_disabled;
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&env, &["doctor", "--json"]))).expect("valid json");
    let pooler = document["findings"]
        .as_array()
        .expect("findings[]")
        .iter()
        .find(|finding| finding["check"] == "database.pooler")
        .expect("the pooler check ran");
    assert_eq!(pooler["level"], "ok", "{pooler}");
}

#[test]
fn a_direct_postgres_port_reports_the_pooler_check_as_not_applicable_rather_than_clean() {
    // Nothing was verified about pooling on a direct connection, so saying `ok`
    // would be a green tick for a check that had nothing to look at.
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(&base_env(), &["doctor", "--json"])))
            .expect("valid json");
    let pooler = document["findings"]
        .as_array()
        .expect("findings[]")
        .iter()
        .find(|finding| finding["check"] == "database.pooler")
        .expect("the pooler check ran");
    assert_eq!(pooler["level"], "skip", "{pooler}");
}

// ── the plan-price audit ────────────────────────────────────────────────────

/// Find one finding in the `--json` document.
fn finding(env: &[(&str, &str)], check: &str) -> serde_json::Value {
    let document: serde_json::Value =
        serde_json::from_str(&stdout(&run(env, &["doctor", "--json"]))).expect("valid json");
    document["findings"]
        .as_array()
        .expect("findings[]")
        .iter()
        .find(|finding| finding["check"] == check)
        .unwrap_or_else(|| panic!("`{check}` was not reported"))
        .clone()
}

#[test]
fn a_self_hosted_instance_is_told_the_prices_were_not_compared_and_why() {
    // Billing is off by default. The honest answer is "not compared, because
    // this instance sells nothing" — not `ok`, which would mean the prices had
    // been checked against Stripe, and not silence, which an operator reads as
    // "there is no such check".
    let found = finding(&base_env(), "billing.stripe_prices");
    assert_eq!(found["level"], "skip", "{found}");
    assert!(
        found["statement"]
            .as_str()
            .is_some_and(|text| text.contains("TP_BILLING_ENABLED")),
        "the skip must name the setting that caused it: {found}"
    );
}

#[test]
fn a_billing_enabled_instance_with_no_database_reports_the_prices_as_not_compared() {
    // The realistic CI and preflight shape: billing on, nothing reachable. The
    // failure mode this guards against is a check that defaults to `ok` when
    // its input is missing — which for a price check means "the amount your
    // customers are charged is correct" asserted without looking.
    let mut env = base_env();
    env.push(("TP_BILLING_ENABLED", "true"));
    env.push(("STRIPE_SECRET_KEY", "sk_test_not_a_real_key"));

    let found = finding(&env, "billing.stripe_prices");
    assert_eq!(found["level"], "skip", "{found}");
    assert_ne!(found["level"], "ok");
    assert!(
        found["statement"]
            .as_str()
            .is_some_and(|text| text.contains("plan_price") || text.contains("database")),
        "the skip must say what it could not read: {found}"
    );
}

#[test]
fn the_price_audit_never_prints_the_stripe_secret_key() {
    // The audit is the only check that holds the Stripe key, and its findings
    // quote Stripe's own error text back to the operator. `doctor` output lands
    // in support threads.
    const KEY: &str = "sk_test_51ThisIsTheSecretKeyValue";
    let mut env = base_env();
    env.push(("TP_BILLING_ENABLED", "true"));
    env.push(("STRIPE_SECRET_KEY", KEY));

    for args in [vec!["doctor"], vec!["doctor", "--json"]] {
        let output = run(&env, &args);
        let text = format!("{}{}", stdout(&output), stderr(&output));
        assert!(
            !text.contains(KEY),
            "the Stripe secret key appeared in `doctor {args:?}`:\n{text}"
        );
    }
}

// ── secrets ─────────────────────────────────────────────────────────────────

#[test]
fn no_part_of_the_report_contains_the_database_password() {
    // A database failure is precisely where a DSN leaks into an error string,
    // and `doctor` output ends up in support threads and CI logs. Both the
    // report and the JSON document are checked, on both streams.
    //
    // `--help` is now checked too. It used to be excluded because clap rendered
    // `[env: DATABASE_URL=<current value>]` for every global argument, so
    // `outhey <anything> --help` printed the DSN password and the encryption
    // key verbatim on any host where they were set. `cli::command_definition`
    // now applies `hide_env_values(true)` to every argument, so the variable
    // name is still shown and its value never is.
    for args in [
        vec!["doctor"],
        vec!["doctor", "--json"],
        vec!["doctor", "--help"],
        vec!["--help"],
    ] {
        let output = run(&base_env(), &args);
        let text = format!("{}{}", stdout(&output), stderr(&output));
        assert!(
            !text.contains(DB_PASSWORD),
            "the database password appeared in `doctor {args:?}` output:\n{text}"
        );
    }
}

/// The 32 bytes of `base_env`'s `TP_ENCRYPTION_KEY`, without the `v1:` label.
const KEY_MATERIAL: &str = "TgUcvBz1Q5rPmXkA9dLwHsY4eN7fJ2iOb6RtVxZq0C8=";

#[test]
fn no_output_contains_the_encryption_key_material() {
    let output = run(&base_env(), &["doctor", "--json"]);
    let text = format!("{}{}", stdout(&output), stderr(&output));
    assert!(
        !text.contains(KEY_MATERIAL),
        "the encryption key appeared in `doctor` output:\n{text}"
    );
}

/// **Every** subcommand's `--help`, not just `doctor`'s.
///
/// The encryption key is the one secret whose loss is unrecoverable: a database
/// dump without it cannot be restored, so it is also the one an operator is most
/// likely to be asked for in a support thread. `--help` output is pasted into
/// those threads constantly.
///
/// This is deliberately a loop over the whole subcommand list rather than a
/// spot-check of one: the disclosure came from a global argument, so it appeared
/// under every subcommand equally, and a test that checked one would have gone
/// green the moment that one was special-cased.
#[test]
fn no_subcommands_help_renders_a_secret_environment_value() {
    let subcommands = [
        "run",
        "serve",
        "worker",
        "migrate",
        "config",
        "doctor",
        "key",
        "gen-secrets",
        "healthcheck",
    ];
    // The bare `--help` plus one per subcommand.
    let mut checked = 0_usize;
    for args in
        std::iter::once(vec!["--help"]).chain(subcommands.iter().map(|name| vec![*name, "--help"]))
    {
        let output = run(&base_env(), &args);
        let text = format!("{}{}", stdout(&output), stderr(&output));
        assert!(
            !text.contains(KEY_MATERIAL),
            "the encryption key appeared in `outhey {args:?}`:\n{text}"
        );
        assert!(
            !text.contains(DB_PASSWORD),
            "the database password appeared in `outhey {args:?}`:\n{text}"
        );
        checked += 1;
    }
    assert_eq!(
        checked,
        subcommands.len() + 1,
        "every subcommand's help must actually have been run; a loop that ran zero times \
         would pass this test while checking nothing"
    );
}

/// The variable *name* must survive, or `--help` stops being documentation.
///
/// Pairs with the test above: hiding the values by deleting the `env` bindings
/// entirely would silence that assertion while making the CLI undiscoverable.
#[test]
fn help_still_names_the_environment_variables_it_reads() {
    let output = run(&base_env(), &["--help"]);
    let text = format!("{}{}", stdout(&output), stderr(&output));
    for name in ["DATABASE_URL", "TP_ENCRYPTION_KEY", "TP_PUBLIC_URL"] {
        assert!(
            text.contains(name),
            "`--help` must still name {name} so an operator can discover it:\n{text}"
        );
    }
}

// ── configuration failures reach the report, not a stack trace ──────────────

#[test]
fn a_missing_required_setting_is_a_plain_message_and_not_a_panic() {
    // `doctor` requires a resolved configuration, so this fails before any
    // check runs. It must still read like the rest of the CLI.
    let output = run(
        &[("DATABASE_URL", "postgres://outhey@127.0.0.1:1/outhey")],
        &["doctor"],
    );
    assert!(!output.status.success());
    let text = stderr(&output);
    assert!(text.contains("TP_PUBLIC_URL is not set"), "{text}");
    assert!(!text.contains("panicked"), "{text}");
}

#[test]
fn a_published_example_key_is_refused_before_doctor_checks_anything() {
    // The key validator runs during configuration load, so `doctor` inherits
    // it. Worth pinning here because `doctor` is the command an operator runs
    // after a restore, which is exactly when a placeholder key gets pasted in.
    let mut env = base_env();
    env[2] = (
        "TP_ENCRYPTION_KEY",
        "v1:5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=",
    );
    let output = run(&env, &["doctor"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("published example value"));
}
