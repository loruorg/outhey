//! `outhey migrate` — apply pending migrations, then exit.
//!
//! Migrations are forward-only. There is no `down`, and there will not be one:
//! a down migration against a table holding mailbox credentials and send history
//! is a footgun that will eventually be run on production by an operator
//! debugging at night. Rollback is restore-from-backup, and the docs say so
//! (design-backend.md §6.3).

#![allow(
    clippy::print_stdout,
    reason = "this subcommand's output is its result"
)]

use anyhow::{Context as _, Result};

use crate::config::Effective;

/// Arguments to `outhey migrate`.
#[derive(Debug, clap::Args)]
pub(crate) struct MigrateArgs {
    /// Print the plan with checksums and apply nothing.
    #[arg(long)]
    pub(crate) dry_run: bool,

    /// Stop after this migration version.
    #[arg(long, value_name = "VERSION")]
    pub(crate) to: Option<i64>,
}

/// Apply pending migrations.
pub(crate) fn execute(effective: Effective, args: &MigrateArgs) -> Result<i32> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("building the tokio runtime")?;
    runtime.block_on(run(effective, args))
}

async fn run(effective: Effective, args: &MigrateArgs) -> Result<i32> {
    let dsn = effective.config.database.migration_dsn();

    if args.dry_run {
        let plan = tp_db::migrate::plan(dsn).await?;
        let pending = plan.iter().filter(|entry| !entry.applied).count();
        println!(
            "{} migration{} embedded, {pending} pending\n",
            plan.len(),
            if plan.len() == 1 { "" } else { "s" }
        );
        for entry in &plan {
            println!(
                "  {:>4}  {:<8}  {:<40}  {}{}",
                entry.version,
                if entry.applied { "applied" } else { "PENDING" },
                entry.description,
                entry.checksum,
                if entry.no_transaction {
                    "  (outside a transaction)"
                } else {
                    ""
                }
            );
        }
        if pending > 0 {
            println!("\nNothing was applied. Run `outhey migrate` to apply them.");
        }
        return Ok(0);
    }

    let report = tp_db::migrate::run(dsn, args.to).await?;

    if report.applied_now.is_empty() {
        println!(
            "Nothing to do — {} of {} migrations were already applied.",
            report.applied_before, report.embedded_count
        );
    } else {
        for version in &report.applied_now {
            println!("  applied {version:04}");
        }
        println!(
            "\nApplied {} migration{} in {}ms. Schema is now at {}.",
            report.applied_now.len(),
            if report.applied_now.len() == 1 {
                ""
            } else {
                "s"
            },
            report.elapsed.as_millis(),
            report.database_version.unwrap_or(0)
        );
    }
    if !report.pending.is_empty() {
        println!(
            "\n{} migration{} left pending by --to.",
            report.pending.len(),
            if report.pending.len() == 1 {
                " was"
            } else {
                "s were"
            }
        );
    }
    Ok(0)
}
