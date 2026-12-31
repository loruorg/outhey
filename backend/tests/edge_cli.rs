//! The CLI contract, exercised against the real binary.
//!
//! These are the definition-of-done checks that only mean something when the
//! shipped executable is what answers: `--help` lists every subcommand, and
//! `outhey config` prints the effective configuration with every secret
//! redacted (SPEC.md §6).
//!
//! Every invocation uses `env_clear()`. The environment is the primary
//! configuration surface, so a test that inherited the developer's shell would
//! be testing that shell.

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

/// Run the binary with a clean environment plus `env`.
fn run(env: &[(&str, &str)], args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_outhey"));
    command.env_clear();
    // `PATH` so the loader behaves; nothing here shells out.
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

/// A minimal working environment: the three required settings.
fn base_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("TP_PUBLIC_URL", "http://localhost:4020"),
        (
            "DATABASE_URL",
            "postgres://outhey:s3cr3t-database-password@db:5432/outhey",
        ),
        // 32 bytes of fixed, high-entropy material. Not from any published
        // example — the key validator refuses those, which is the point.
        (
            "TP_ENCRYPTION_KEY",
            "v1:TgUcvBz1Q5rPmXkA9dLwHsY4eN7fJ2iOb6RtVxZq0C8=",
        ),
    ]
}

#[test]
fn help_lists_every_subcommand() {
    let output = run(&[], &["--help"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    for subcommand in [
        "run",
        "serve",
        "worker",
        "migrate",
        "doctor",
        "config",
        "key",
        "gen-secrets",
        "healthcheck",
    ] {
        assert!(
            text.contains(subcommand),
            "`{subcommand}` is missing from --help:\n{text}"
        );
    }
}

#[test]
fn version_prints_the_crate_version() {
    let output = run(&[], &["--version"]);
    assert!(output.status.success());
    assert!(stdout(&output).contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn config_prints_the_effective_configuration_with_every_secret_redacted() {
    let output = run(&base_env(), &["config"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);

    // The values that are not secret are shown.
    assert!(text.contains("http://localhost:4020"));
    assert!(text.contains("[env TP_PUBLIC_URL]"));
    assert!(text.contains("[default]"), "provenance is annotated");

    // The values that are secret are not.
    assert!(
        !text.contains("s3cr3t-database-password"),
        "the database password appeared in `config` output"
    );
    assert!(
        !text.contains("TgUcvBz1Q5rPmXkA9dLwHsY4eN7fJ2iOb6RtVxZq0C8="),
        "the encryption key appeared in `config` output"
    );
    assert!(
        text.contains("<redacted: sha256:"),
        "secrets must be shown as a comparable digest, not omitted"
    );
}

#[test]
fn the_redaction_is_stable_so_two_environments_can_be_compared() {
    let first = stdout(&run(&base_env(), &["config"]));
    let second = stdout(&run(&base_env(), &["config"]));
    assert_eq!(first, second);

    let mut changed = base_env();
    changed[1] = ("DATABASE_URL", "postgres://outhey:different@db:5432/outhey");
    let third = stdout(&run(&changed, &["config"]));
    assert_ne!(
        first, third,
        "a different secret must produce a different digest, or the comparison is worthless"
    );
}

#[test]
fn config_reports_where_each_value_came_from() {
    let mut env = base_env();
    env.push(("TP_WORKER_CONCURRENCY", "24"));
    let text = stdout(&run(&env, &["config"]));

    let line = text
        .lines()
        .find(|line| line.starts_with("worker.concurrency"))
        .expect("worker.concurrency is reported");
    assert!(line.contains("24"));
    assert!(
        line.contains("[env TP_WORKER_CONCURRENCY]"),
        "the provenance column is the reason this command exists: {line}"
    );
}

#[test]
fn config_json_is_machine_readable() {
    let text = stdout(&run(&base_env(), &["config", "--format", "json"]));
    let parsed: serde_json::Value = serde_json::from_str(&text).expect("valid json");
    let settings = parsed["settings"].as_array().expect("settings[]");
    assert!(settings.len() > 60, "every setting is reported");

    let key = settings
        .iter()
        .find(|entry| entry["key"] == "encryption_key")
        .expect("the encryption key is listed");
    assert_eq!(key["secret"], true);
    assert!(
        key["value"]
            .as_str()
            .is_some_and(|value| value.starts_with("<redacted:")),
        "a secret must be redacted in every output format"
    );
}

#[test]
fn config_env_output_round_trips_as_an_env_file() {
    let text = stdout(&run(&base_env(), &["config", "--format", "env"]));
    assert!(text.contains("TP_PUBLIC_URL=http://localhost:4020"));
    assert!(!text.contains("s3cr3t-database-password"));
    for line in text.lines().filter(|line| !line.is_empty()) {
        assert!(line.contains('='), "`{line}` is not NAME=value");
    }
}

#[test]
fn config_toml_output_parses_as_toml() {
    let text = stdout(&run(&base_env(), &["config", "--format", "toml"]));
    let parsed: toml::Table = text.parse().expect("the TOML output must parse");
    assert!(parsed.contains_key("database"));
    assert!(parsed.contains_key("security"));
    assert!(!text.contains("s3cr3t-database-password"));
}

#[test]
fn config_changed_only_hides_the_defaults() {
    let text = stdout(&run(&base_env(), &["config", "--changed-only"]));
    assert!(text.contains("public_url"));
    assert!(
        !text.contains("[default]"),
        "--changed-only should leave nothing that came from a default"
    );
}

#[test]
fn config_works_before_a_database_or_a_key_exists() {
    // This is exactly when an operator reaches for it.
    let output = run(
        &[
            ("TP_PUBLIC_URL", "http://localhost:4020"),
            ("DATABASE_URL", "postgres://outhey@db/outhey"),
        ],
        &["config"],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("encryption_key"));
}

#[test]
fn config_check_reports_a_typo_in_a_tp_variable() {
    // A typo in TP_DISABLE_REGISTRATON silently leaves registration open. That
    // is the failure this catches.
    let mut env = base_env();
    env.push(("TP_DISABLE_REGISTRATON", "true"));
    let text = stdout(&run(&env, &["config", "--check"]));
    assert!(text.contains("TP_DISABLE_REGISTRATON is set but nothing reads it"));
    assert!(
        text.contains("Did you mean TP_DISABLE_REGISTRATION?"),
        "naming the closest known variable is what makes the warning actionable"
    );
}

#[test]
fn config_check_passes_on_a_sound_configuration() {
    let output = run(&base_env(), &["config", "--check"]);
    assert!(output.status.success(), "{}", stdout(&output));
    assert!(stdout(&output).contains("check: ok"));
}

#[test]
fn config_check_names_an_undersized_connection_pool_with_the_arithmetic() {
    let mut env = base_env();
    env.push(("DATABASE_MAX_CONNECTIONS", "10"));
    let output = run(&env, &["config", "--check"]);
    let text = stdout(&output);
    assert_eq!(
        output.status.code(),
        Some(78),
        "EX_CONFIG, so a CI job can branch on it"
    );
    assert!(text.contains("DATABASE_MAX_CONNECTIONS is 10"));
    assert!(
        text.contains("http +") && text.contains("required"),
        "printing the arithmetic is what turns this into an actionable message: {text}"
    );
}

#[test]
fn a_missing_public_url_names_the_variable_and_what_to_set_it_to() {
    let output = run(
        &[("DATABASE_URL", "postgres://outhey@db/outhey")],
        &["config"],
    );
    assert!(!output.status.success());
    let text = stderr(&output);
    assert!(text.contains("TP_PUBLIC_URL is not set"));
    assert!(text.contains("TP_PUBLIC_URL=https://mail.example.com"));
    assert!(
        !text.contains("panicked"),
        "a missing setting must not surface as a panic or a usage dump"
    );
}

#[test]
fn a_published_example_key_is_refused_at_boot() {
    // The direct answer to the baseline defect: booting happily on the example
    // key from its own README.
    let mut env = base_env();
    env[2] = (
        "TP_ENCRYPTION_KEY",
        "v1:5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=",
    );
    let output = run(&env, &["migrate", "--dry-run"]);
    assert!(!output.status.success());
    let text = stderr(&output);
    assert!(text.contains("published example value"));
    assert!(text.contains("Anyone can decrypt this instance"));
}

#[test]
fn a_short_key_says_how_many_bytes_it_has() {
    let mut env = base_env();
    env[2] = ("TP_ENCRYPTION_KEY", "v1:c2hvcnQta2V5");
    let output = run(&env, &["migrate", "--dry-run"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("decodes to 9 bytes; 32 are required"));
}

#[test]
fn a_key_with_no_version_prefix_says_so() {
    let mut env = base_env();
    env[2] = (
        "TP_ENCRYPTION_KEY",
        "TgUcvBz1Q5rPmXkA9dLwHsY4eN7fJ2iOb6RtVxZq0C8=",
    );
    let output = run(&env, &["migrate", "--dry-run"]);
    assert!(!output.status.success());
    let text = stderr(&output);
    assert!(text.contains("must look like v1:<base64>"));
    assert!(text.contains("missing the version prefix"));
}

#[test]
fn a_passphrase_used_as_a_key_is_refused_as_non_random() {
    let mut env = base_env();
    // base64("Tr0ub4dor-Xk9Zq-Wm2Ph-Vc7Ln-Bd4G"), 32 printable ASCII bytes.
    env[2] = (
        "TP_ENCRYPTION_KEY",
        "v1:VHIwdWI0ZG9yLVhrOVpxLVdtMlBoLVZjN0xuLUJkNEc=",
    );
    let output = run(&env, &["migrate", "--dry-run"]);
    assert!(!output.status.success());
    let text = stderr(&output);
    assert!(text.contains("does not look random"));
    assert!(text.contains("printable ASCII"));
}

#[test]
fn key_generates_a_versioned_key_without_any_configuration() {
    // `key` and `gen-secrets` run before `docker compose up`, so they must not
    // need TP_PUBLIC_URL or a database.
    let output = run(&[], &["key"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    let key = text.trim();
    assert!(key.starts_with("v1:"), "{key}");
    assert_ne!(
        key,
        stdout(&run(&[], &["key"])).trim(),
        "keys must not repeat"
    );
}

#[test]
fn a_generated_key_passes_the_validator_it_will_face_at_boot() {
    // The two would be easy to let drift apart, and the symptom would be a
    // freshly generated key that refuses to boot.
    let generated = stdout(&run(&[], &["key"])).trim().to_owned();
    let mut env = base_env();
    env[2] = ("TP_ENCRYPTION_KEY", generated.as_str());
    let output = run(&env, &["config", "--check"]);
    assert!(
        output.status.success(),
        "a key from `outhey key` was refused:\n{}\n{}",
        stdout(&output),
        stderr(&output)
    );
}

#[test]
fn gen_secrets_prints_every_secret_a_new_install_needs() {
    let output = run(&[], &["gen-secrets"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = stdout(&output);
    for name in [
        "TP_ENCRYPTION_KEY",
        "POSTGRES_PASSWORD",
        "TP_INTERNAL_TOKEN",
    ] {
        assert!(text.contains(name), "{name} is missing from gen-secrets");
    }
}

#[test]
fn no_subcommand_reports_itself_as_unimplemented_any_more() {
    // `doctor` was the last stub: it used to exit naming the work package that
    // owned it, and both README.md and docs/self-host/runbook.md documented its
    // absence. Nine of nine now run. Its own contract lives in
    // `tests/doctor_cli.rs`; this asserts only that the stub is gone, so the
    // claim in the README stays true.
    let output = run(&base_env(), &["doctor", "--help"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let text = format!("{}{}", stdout(&output), stderr(&output));
    assert!(
        !text.contains("not implemented yet"),
        "a subcommand still reports itself as unimplemented:\n{text}"
    );
}

#[test]
fn an_unknown_subcommand_is_a_usage_error_not_a_panic() {
    let output = run(&base_env(), &["nonsense"]);
    assert!(!output.status.success());
    assert!(!stderr(&output).contains("panicked"));
}

#[test]
fn a_bad_duration_names_the_setting_and_shows_the_forms_it_accepts() {
    let mut env = base_env();
    env.push(("TP_SHUTDOWN_TIMEOUT", "soon"));
    let output = run(&env, &["config"]);
    assert!(!output.status.success());
    let text = stderr(&output);
    assert!(text.contains("Try 30s"));
}

#[test]
fn plain_http_on_a_public_host_is_refused_with_the_reason() {
    let mut env = base_env();
    env[0] = ("TP_PUBLIC_URL", "http://mail.example.com");
    let output = run(&env, &["config"]);
    assert!(!output.status.success());
    let text = stderr(&output);
    assert!(text.contains("the failure mode is silent"));
    assert!(text.contains("TP_ALLOW_INSECURE_PUBLIC_URL=true"));
}

#[test]
fn a_toml_overlay_is_read_and_the_environment_still_wins() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "[worker]\nconcurrency = 4\n\n[security]\npassword_min_length = 20\n",
    )
    .expect("writing the overlay");

    let mut env = base_env();
    let path_text = path.display().to_string();
    env.push(("TP_CONFIG_FILE", path_text.as_str()));
    env.push(("TP_WORKER_CONCURRENCY", "32"));

    let text = stdout(&run(&env, &["config"]));

    let overlaid = text
        .lines()
        .find(|line| line.starts_with("security.password_min_length"))
        .expect("reported");
    assert!(overlaid.contains(" 20 "), "{overlaid}");
    assert!(overlaid.contains("[file "), "{overlaid}");

    let overridden = text
        .lines()
        .find(|line| line.starts_with("worker.concurrency"))
        .expect("reported");
    assert!(
        overridden.contains("32") && overridden.contains("[env "),
        "the environment must beat the file: {overridden}"
    );
}

#[test]
fn a_broken_toml_overlay_names_the_file() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let path = dir.path().join("config.toml");
    std::fs::write(&path, "this is not = = toml").expect("writing the overlay");

    let mut env = base_env();
    let path_text = path.display().to_string();
    env.push(("TP_CONFIG_FILE", path_text.as_str()));

    let output = run(&env, &["config"]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("config.toml"));
}
