//! `outhey config` — print the effective configuration, with every secret
//! redacted.
//!
//! The value of this command is the **provenance column**. "The limit is 50 and
//! I set it to 200" is a support thread; "the value came from
//! `/etc/outhey/config.toml`, and the environment variable you edited never
//! applied" is a five-second answer.
//!
//! Secrets print as `<redacted: sha256:abcd1234>` — the first eight hex of the
//! SHA-256. Two environments can be compared without either being revealed,
//! which is the actual thing an operator needs from a secret in a config dump.
//!
//! It must work **before** the database exists and before an encryption key has
//! been generated, because that is exactly when it is needed.

#![allow(
    clippy::print_stdout,
    reason = "this subcommand's output is its result"
)]

use anyhow::Result;

use crate::config::{Effective, Format};

/// Arguments to `outhey config`.
#[derive(Debug, clap::Args)]
pub(crate) struct ConfigCommandArgs {
    /// Exit non-zero if any required value is missing or invalid.
    #[arg(long)]
    pub(crate) check: bool,

    /// Output shape.
    #[arg(long, value_enum, default_value = "table")]
    pub(crate) format: Format,

    /// Print only settings whose value did not come from the built-in default.
    #[arg(long)]
    pub(crate) changed_only: bool,
}

/// Print the effective configuration.
///
/// Returns the process exit code. `Result` for symmetry with the other
/// subcommands, which do fail.
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature for every subcommand"
)]
pub(crate) fn execute(mut effective: Effective, args: &ConfigCommandArgs) -> Result<i32> {
    if args.changed_only {
        effective
            .entries
            .retain(|entry| entry.source != crate::config::Source::Default);
    }

    print!("{}", effective.render(args.format));

    if !effective.warnings.is_empty() && matches!(args.format, Format::Table) {
        println!();
        for warning in &effective.warnings {
            println!("warning: {warning}");
        }
    }

    if args.check {
        return Ok(check(&effective));
    }
    Ok(0)
}

/// `--check`: validate what can be validated without opening the database.
///
/// Deliberately does not connect. `config --check` runs in CI and in a
/// pre-flight shell where the database may not exist yet; the checks that need
/// it belong to `outhey doctor`.
///
/// Returns the process exit code: 0, or 78 (`EX_CONFIG`).
fn check(effective: &Effective) -> i32 {
    let mut problems: Vec<String> = Vec::new();
    let config = &effective.config;

    // Everything reachable here already passed `config::load`'s validation —
    // it returns `Err` for a missing required value — so what is left is the
    // arithmetic and the combinations that are legal but wrong.

    let budget_run = tp_db::budget_for(&config.database, tp_db::Roles::BOTH);
    if budget_run.is_undersized() {
        problems.push(format!(
            "DATABASE_MAX_CONNECTIONS is {} but this process needs {} in `run` mode.\n    \
             {}\n    \
             Raise it, lower TP_WORKER_CONCURRENCY, or split into `serve` and `worker` \
             containers.",
            budget_run.effective(),
            budget_run.required(),
            budget_run.explain()
        ));
    }

    if config.security.encryption_keys.is_empty() {
        problems.push(
            "TP_ENCRYPTION_KEY is not set. It will be generated into TP_DATA_DIR on first \
             boot unless TP_ALLOW_GENERATED_KEY=false, but an instance whose key lives only \
             in a container volume is one volume loss away from reconnecting every mailbox."
                .to_owned(),
        );
    }

    if config.storage.provider == "s3" && config.storage.s3_bucket.is_none() {
        problems.push("TP_STORAGE_PROVIDER is `s3` but TP_S3_BUCKET is not set.".to_owned());
    }

    if config.llm.provider == "openrouter" && !config.llm.is_configured() {
        problems.push(
            "Set TP_LLM_API_KEY and TP_LLM_MODEL for OpenRouter. Leave TP_LLM_BASE_URL empty."
                .to_owned(),
        );
    }

    if config.llm.is_configured()
        && matches!(config.llm.provider.as_str(), "openai_compatible" | "ollama")
        && config.llm.base_url.is_none()
    {
        problems.push(format!(
            "TP_LLM_PROVIDER is `{}` but TP_LLM_BASE_URL is not set. Those providers have \
             no default endpoint.",
            config.llm.provider
        ));
    }

    if config.worker.concurrency == 0 {
        problems.push(
            "TP_WORKER_CONCURRENCY is 0. Nothing will ever be sent, imported or verified."
                .to_owned(),
        );
    }

    println!();
    if problems.is_empty() {
        println!("check: ok");
        if !effective.warnings.is_empty() {
            println!(
                "       {} warning{} above — none of them prevent a start.",
                effective.warnings.len(),
                if effective.warnings.len() == 1 {
                    ""
                } else {
                    "s"
                }
            );
        }
        return 0;
    }

    println!(
        "check: {} problem{} found",
        problems.len(),
        if problems.len() == 1 { "" } else { "s" }
    );
    for problem in &problems {
        println!("\n  - {problem}");
    }
    // EX_CONFIG. A CI job can branch on it.
    78
}
