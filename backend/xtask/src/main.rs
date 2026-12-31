//! Development tooling. Never shipped in the release image.
//!
//! Subcommands, each named where a design document asks for it:
//!
//! - `openapi` — write `docs/api/openapi.json`; CI fails if the committed file
//!   differs from the generated one (design-backend.md §15.6). **Implemented.**
//!
//! Planned, and deliberately not stubbed — each exits non-zero saying so,
//! because a subcommand that prints nothing and succeeds looks like it ran:
//!
//! - `env-example` — regenerate `.env.example` from the clap definitions, so a
//!   documented `.env` cannot drift from the code (design-backend.md §7.2).
//! - `errors` — write `docs/api/errors.md` from `tp_api::ErrorCode`, so every
//!   `type` URI points at a page that exists (design-backend.md §13.3).
//! - `audit` — `cargo deny check` against `backend/deny.toml`.
//!
//! # Why the document comes from the router
//!
//! `openapi` does not read a checked-in list of paths. It calls
//! [`tp_api::router::openapi_spec`], which is the same `merge` that
//! [`tp_api::router`] mounts — see `v1_parts`. A route that exists in the
//! binary is therefore in the document by construction, and a route that was
//! written but never registered is *absent* from the document rather than
//! quietly described. That asymmetry is the point: this codebase's dominant
//! defect has been complete subsystems nothing could reach, and a generated
//! spec is one of the few artefacts that cannot be fooled by a handler nobody
//! merged.

#![allow(
    clippy::print_stdout,
    reason = "stdout is this tool's output channel: `cargo xtask openapi > docs/api/openapi.json`"
)]
#![allow(
    clippy::print_stderr,
    reason = "progress goes to stderr precisely so stdout stays pipeable to the JSON file"
)]

use std::io::Write as _;
use std::path::PathBuf;

use anyhow::Context as _;
use clap::{Parser, Subcommand};

/// Development tasks for the outhey backend.
#[derive(Debug, Parser)]
#[command(name = "xtask", about = "Development tasks. Never shipped.")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Render the OpenAPI document for the surface this build mounts.
    Openapi {
        /// Write to `docs/api/openapi.json` instead of standard output.
        #[arg(long)]
        write: bool,
    },
    /// Regenerate `.env.example` from the clap definitions. Not implemented.
    EnvExample,
    /// Write `docs/api/errors.md` from `ErrorCode`. Not implemented.
    Errors,
    /// Run `cargo deny check`. Not implemented.
    Audit,
}

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Openapi { write } => openapi(write),
        Command::EnvExample => not_implemented("env-example", "design-backend.md §7.2"),
        Command::Errors => not_implemented("errors", "design-backend.md §13.3"),
        Command::Audit => not_implemented("audit", "backend/deny.toml"),
    }
}

/// `docs/api/openapi.json`, resolved from this crate's manifest rather than the
/// working directory, so the path is the same whether the task is invoked from
/// the repository root or from `backend/`.
fn document_path() -> anyhow::Result<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .parent()
        .and_then(std::path::Path::parent)
        .context("backend/xtask has no grandparent directory")?;
    Ok(root.join("docs").join("api").join("openapi.json"))
}

fn openapi(write: bool) -> anyhow::Result<()> {
    let spec = tp_api::router::openapi_spec();

    // Pretty-printed with a trailing newline: the committed file is diffed by
    // CI and read by humans, and a one-line document makes every change look
    // like the whole file changed.
    let value = serde_json::to_value(&spec).context("serialising the OpenAPI document")?;
    let mut json =
        serde_json::to_string_pretty(&value).context("rendering the OpenAPI document")?;
    json.push('\n');

    if write {
        let path = document_path()?;
        let dir = path.parent().context("the document path has no parent")?;
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        std::fs::write(&path, json.as_bytes())
            .with_context(|| format!("writing {}", path.display()))?;
        // Counted, not just written: "it wrote a file" is not evidence the file
        // describes anything.
        // Counted off the rendered document rather than the typed value: what
        // ships is the JSON, and a count taken from anything else could
        // disagree with it.
        let items = value.get("paths").and_then(serde_json::Value::as_object);
        let paths = items.map_or(0, serde_json::Map::len);
        let operations: usize = items.map_or(0, |paths| {
            paths
                .values()
                .filter_map(serde_json::Value::as_object)
                .map(|item| {
                    item.keys()
                        .filter(|method| {
                            matches!(
                                method.as_str(),
                                "get"
                                    | "put"
                                    | "post"
                                    | "delete"
                                    | "options"
                                    | "head"
                                    | "patch"
                                    | "trace"
                            )
                        })
                        .count()
                })
                .sum()
        });
        eprintln!(
            "xtask openapi: wrote {} ({paths} paths, {operations} operations)",
            path.display()
        );
    } else {
        // Standard output, so `cargo xtask openapi > docs/api/openapi.json` and
        // `cargo xtask openapi | diff - docs/api/openapi.json` both work
        // verbatim as design-backend.md §15.6 writes them. Cargo's own build
        // chatter goes to stderr, so this stream stays pure JSON.
        std::io::stdout()
            .write_all(json.as_bytes())
            .context("writing the OpenAPI document to standard output")?;
    }
    Ok(())
}

fn not_implemented(name: &str, spec: &str) -> anyhow::Result<()> {
    anyhow::bail!("xtask {name} is not implemented yet (specified in {spec})")
}
