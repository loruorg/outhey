//! `outhey` — one binary, several roles.
//!
//! The whole product ships as a single executable so a self-hoster runs one
//! container. Which role it plays is a subcommand, not a separate image.
//!
//! # Order of operations, and why
//!
//! 1. Install the rustls crypto provider. `reqwest` is built with
//!    `rustls-no-provider`, so it panics at first TLS use without one.
//! 2. Parse the command line. Three subcommands (`key`, `gen-secrets`,
//!    `healthcheck`) are answered here, before configuration is loaded — they
//!    run before an install *has* a configuration.
//! 3. Resolve configuration and initialise tracing, both **before** the tokio
//!    runtime exists, so a configuration error is a plain message rather than a
//!    panic inside a worker thread.
//! 4. Build the runtime and hand off to the subcommand.

// The CLI is the one place stdout is the correct output channel; everywhere
// else the workspace lints forbid it in favour of `tracing`. `stderr` is used
// exactly once, for the rustls-provider warning, which happens before any
// subscriber exists and therefore has nowhere else to go.
#![allow(clippy::print_stdout, clippy::print_stderr)]
// Tests may `expect`, index and panic: an assertion that cannot fail loudly is
// not an assertion. The workspace denies all three in shipping code, which is
// where they matter (SPEC.md §6 / the workspace lint table).
#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::float_cmp,
    )
)]

mod banner;
mod cli;
mod config;
mod jobs;
mod signals;
mod telemetry;

use anyhow::{Result, bail};
use clap::FromArgMatches as _;

use crate::cli::{Cli, Command};

fn main() -> Result<()> {
    // MUST be first. `reqwest` is built with `rustls-no-provider`, so no default
    // crypto provider is registered and rustls panics at first TLS use without
    // this. `install_default` returns Err only when one is already installed,
    // which here would mean this ran twice — worth reporting, not worth aborting.
    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("warning: a rustls CryptoProvider was already installed");
    }

    // Parse through `ArgMatches` rather than `Cli::parse()`, because the matches
    // carry the *provenance* of every value — default, environment, or flag —
    // and `outhey config` exists to print it.
    // `cli::command_definition` rather than `Cli::command()`: it withholds every
    // environment variable's *value* from help output, so `--help` cannot print
    // DATABASE_URL's password or TP_ENCRYPTION_KEY into a CI log.
    let command_definition = cli::command_definition();
    let matches = command_definition.clone().get_matches();
    let cli = Cli::from_arg_matches(&matches)?;

    // `run` is the combined mode and the default, per SPEC.md §7.12.
    let command = cli.command.unwrap_or(Command::Run);

    if let Some((package, what)) = command.pending_work_package() {
        bail!(
            "`outhey {}` is not implemented yet.\n\
             It lands with {package}, which builds {what}.",
            command.name()
        );
    }

    // Subcommands that must work before an install has a configuration.
    if !command.needs_config() {
        return match command {
            Command::Key => cli::secrets::run_key(),
            Command::GenSecrets(ref args) => cli::secrets::run_gen_secrets(args),
            Command::Healthcheck(ref args) => cli::healthcheck::run(args),
            ref other => bail!("`{}` has no handler", other.name()),
        };
    }

    let effective = config::load(
        &cli.config,
        &matches,
        &command_definition,
        cli.config_file.as_deref(),
        command.requires_secrets(),
    )?;

    // `config` prints and exits; initialising tracing first would interleave
    // log lines with the table an operator is trying to read.
    if let Command::Config(ref args) = command {
        let code = cli::config::execute(effective, args)?;
        std::process::exit(code);
    }

    telemetry::init_tracing(&effective.config)?;

    let code = match command {
        Command::Run => cli::run::execute(effective, tp_db::Roles::BOTH)?,
        Command::Serve => cli::serve::execute(effective)?,
        Command::Worker => cli::worker::execute(effective)?,
        Command::Migrate(ref args) => cli::migrate::execute(effective, args)?,
        // `doctor` returns 0 / 1 / 2 rather than an error: a fatal finding is a
        // *result*, printed in full with its remediation, not an anyhow chain.
        Command::Doctor(ref args) => cli::doctor::execute(effective, args)?,
        ref other => bail!("`{}` has no handler", other.name()),
    };

    std::process::exit(code);
}
