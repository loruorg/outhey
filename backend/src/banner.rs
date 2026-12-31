//! The setup URL is public. Credentials stay in the operator's configuration or data directory.

use std::fmt::Write as _;
use std::net::SocketAddr;
use tp_app::services::bootstrap::{BootstrapService, BootstrapState, TokenSource};

use tp_app::{AppCtx, BuildInfo};

/// What `/setup` needs, if anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Bootstrap {
    /// A user already exists. `/setup` is gone, permanently.
    Complete,
    /// No users yet, and the public URL is loopback, so no token is required.
    NeededNoToken,
    /// No users yet, and a token guards `/setup`.
    NeededWithToken(TokenSource),
    /// The database could not be asked. Not fatal — the banner says so rather
    /// than claiming a state it does not know.
    Unknown,
}

/// Everything the banner prints.
#[derive(Debug, Clone)]
pub(crate) struct BootReport {
    /// Version and commit.
    pub(crate) build: BuildInfo,
    /// Non-fatal findings from configuration and preflight.
    pub(crate) warnings: Vec<String>,
    /// `PostgreSQL 17.2`, when it could be read.
    pub(crate) server_version: Option<String>,
    /// `applied 76 of 76`.
    pub(crate) migrations: String,
    /// `env` or `generated`.
    pub(crate) key_source: &'static str,
    /// The highest loaded key version.
    pub(crate) key_version: Option<u32>,
    /// Worker slots, when this process runs workers.
    pub(crate) workers: Option<u32>,
    /// The address actually bound, when this process serves HTTP.
    pub(crate) listening: Option<SocketAddr>,
    /// The public URL, with no trailing slash.
    pub(crate) public_url: String,
    /// Whether public self-signup is closed.
    pub(crate) registration_disabled: bool,
    /// What `/setup` needs.
    pub(crate) bootstrap: Bootstrap,
}

/// Width of the dotted leader, so the values line up.
const LABEL_WIDTH: usize = 18;

fn line(out: &mut String, label: &str, value: &str) {
    let dots = LABEL_WIDTH.saturating_sub(label.len() + 1);
    let _ = writeln!(out, "  {label} {} {value}", ".".repeat(dots));
}

/// Render the banner.
#[must_use]
pub(crate) fn render(report: &BootReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", report.build.banner());

    let preflight = match report.warnings.len() {
        0 => "ok".to_owned(),
        1 => "ok (1 warning — run `outhey doctor` for detail)".to_owned(),
        n => format!("ok ({n} warnings — run `outhey doctor` for detail)"),
    };
    line(&mut out, "preflight", &preflight);

    line(
        &mut out,
        "database",
        &report.server_version.as_ref().map_or_else(
            || "connected".to_owned(),
            |version| format!("connected ({version})"),
        ),
    );
    line(&mut out, "migrations", &report.migrations);
    line(
        &mut out,
        "encryption",
        &match report.key_version {
            Some(version) => format!("key v{version} loaded ({})", report.key_source),
            None => "no key loaded".to_owned(),
        },
    );
    if let Some(workers) = report.workers {
        line(&mut out, "workers", &workers.to_string());
    }
    if let Some(addr) = report.listening {
        line(
            &mut out,
            "listening",
            &format!("http://{addr}  (public: {})", report.public_url),
        );
    }

    match &report.bootstrap {
        Bootstrap::NeededNoToken => {
            let _ = writeln!(out, "\n  This instance has no users yet. Finish setup at:");
            let _ = writeln!(out, "    {}/setup", report.public_url);
        }
        Bootstrap::NeededWithToken(source) => {
            let _ = writeln!(out, "\n  This instance has no users yet. Finish setup at:");
            let _ = writeln!(out, "    {}/setup", report.public_url);
            let source = if *source == TokenSource::Configured {
                "TP_BOOTSTRAP_TOKEN"
            } else {
                "bootstrap-token.txt in the data directory"
            };
            let _ = writeln!(out, "    Use the setup token from {source}.");
        }
        Bootstrap::Unknown => {
            let _ = writeln!(
                out,
                "\n  Could not tell whether this instance has any users yet.\n  \
                 Run `outhey doctor` if /setup does not behave as you expect."
            );
        }
        Bootstrap::Complete => {}
    }

    let _ = writeln!(
        out,
        "\n  Registration is {}. {}",
        if report.registration_disabled {
            "DISABLED"
        } else {
            "OPEN"
        },
        if report.registration_disabled {
            "New members join by invitation."
        } else {
            "Anyone who can reach this instance can sign up."
        }
    );
    out
}

/// Use the same completion check and token policy as the HTTP endpoint.
pub(crate) async fn bootstrap_state(ctx: &AppCtx) -> Bootstrap {
    let service = BootstrapService::new(ctx.clone());
    match service.state().await {
        Ok(BootstrapState::Complete) => Bootstrap::Complete,
        Ok(BootstrapState::Pending {
            source: TokenSource::NotRequired,
            ..
        }) => Bootstrap::NeededNoToken,
        Ok(BootstrapState::Pending { source, expires_at }) => {
            if source == TokenSource::DataDir
                && ensure_token(
                    &service,
                    expires_at.is_some_and(|deadline| deadline <= ctx.now()),
                )
                .is_err()
            {
                tracing::warn!("Cannot create the setup token. Check data directory permissions.");
                return Bootstrap::Unknown;
            }
            Bootstrap::NeededWithToken(source)
        }
        Err(_) => Bootstrap::Unknown,
    }
}

fn ensure_token(service: &BootstrapService, expired: bool) -> anyhow::Result<()> {
    use std::io::Write as _;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt as _;

    let path = service.token_path();
    if !expired && std::fs::read_to_string(&path).is_ok_and(|value| !value.trim().is_empty()) {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    options.mode(0o600);
    let token = tp_domain::auth::token::LinkToken::generate()
        .map_err(|_| anyhow::anyhow!("No random data for setup"))?;
    let temp = path.with_extension(format!("{}.tmp", uuid::Uuid::now_v7()));
    let mut file = options.open(&temp)?;
    let saved = writeln!(file, "{}", token.expose())
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temp, &path));
    if let Err(error) = saved {
        std::fs::remove_file(&temp)?;
        return Err(error.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> BootReport {
        BootReport {
            build: BuildInfo {
                version: "1.0.0",
                git_sha: Some("9f2c1ab"),
                built_at: None,
                migration_count: 76,
            },
            warnings: Vec::new(),
            server_version: Some("PostgreSQL 17.2".to_owned()),
            migrations: "applied 76 of 76".to_owned(),
            key_source: "env",
            key_version: Some(1),
            workers: Some(8),
            listening: Some(
                "0.0.0.0:3000"
                    .parse()
                    .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 3000))),
            ),
            public_url: "http://localhost:4020".to_owned(),
            registration_disabled: true,
            bootstrap: Bootstrap::Complete,
        }
    }

    #[test]
    fn the_banner_matches_the_documented_shape() {
        let text = render(&report());
        assert!(text.starts_with("outhey 1.0.0 (git 9f2c1ab)\n"));
        assert!(text.contains("preflight ........ ok"));
        assert!(text.contains("database ......... connected (PostgreSQL 17.2)"));
        assert!(text.contains("migrations ....... applied 76 of 76"));
        assert!(text.contains("encryption ....... key v1 loaded (env)"));
        assert!(text.contains("workers .......... 8"));
        assert!(
            text.contains(
                "listening ........ http://0.0.0.0:3000  (public: http://localhost:4020)"
            )
        );
    }

    #[test]
    fn warnings_are_counted_not_dumped() {
        // A wall of yellow at boot trains people to ignore boot output.
        let mut report = report();
        report.warnings = vec![
            "one very long warning about egress that nobody will read at boot".to_owned(),
            "another".to_owned(),
        ];
        let text = render(&report);
        assert!(text.contains("ok (2 warnings — run `outhey doctor` for detail)"));
        assert!(
            !text.contains("nobody will read at boot"),
            "the banner must summarise, not dump"
        );
    }

    #[test]
    fn one_warning_is_singular() {
        let mut report = report();
        report.warnings = vec!["just the one".to_owned()];
        assert!(render(&report).contains("ok (1 warning —"));
    }

    #[test]
    fn the_security_posture_is_stated_every_boot() {
        assert!(
            render(&report()).contains("Registration is DISABLED. New members join by invitation.")
        );

        let mut open = report();
        open.registration_disabled = false;
        let text = render(&open);
        assert!(text.contains("Registration is OPEN"));
        assert!(
            text.contains("Anyone who can reach this instance can sign up"),
            "an open instance must say what that means"
        );
    }

    #[test]
    fn a_pending_setup_names_the_token_source_and_keeps_credentials_out_of_logs() {
        let mut report = report();
        for (source, label) in [
            (TokenSource::Configured, "TP_BOOTSTRAP_TOKEN"),
            (TokenSource::DataDir, "bootstrap-token.txt"),
        ] {
            report.bootstrap = Bootstrap::NeededWithToken(source);
            let text = render(&report);
            assert!(text.contains("http://localhost:4020/setup\n"));
            assert!(text.contains(label));
            assert!(!text.contains("token="));
        }
    }

    #[test]
    fn a_loopback_setup_needs_no_token_in_the_url() {
        let mut report = report();
        report.bootstrap = Bootstrap::NeededNoToken;
        let text = render(&report);
        assert!(text.contains("http://localhost:4020/setup\n"));
        assert!(!text.contains("token="));
    }

    #[test]
    fn a_completed_setup_says_nothing_about_it() {
        let text = render(&report());
        assert!(!text.contains("/setup"));
        assert!(!text.contains("no users yet"));
    }

    #[test]
    fn an_unknown_bootstrap_state_is_admitted_rather_than_guessed() {
        let mut report = report();
        report.bootstrap = Bootstrap::Unknown;
        assert!(render(&report).contains("Could not tell whether this instance has any users"));
    }

    #[test]
    fn a_worker_only_process_prints_no_listening_line() {
        let mut report = report();
        report.listening = None;
        let text = render(&report);
        assert!(!text.contains("listening"));
        assert!(text.contains("workers"));
    }

    #[test]
    fn a_serve_only_process_prints_no_worker_line() {
        let mut report = report();
        report.workers = None;
        let text = render(&report);
        assert!(!text.contains("workers"));
        assert!(text.contains("listening"));
    }

    #[test]
    fn a_generated_key_is_labelled_as_such() {
        let mut report = report();
        report.key_source = "generated";
        assert!(render(&report).contains("key v1 loaded (generated)"));
    }

    #[test]
    fn the_labels_line_up() {
        let text = render(&report());
        // Only the dotted-leader lines; the prose below the table is not a column.
        let columns: Vec<usize> = text
            .lines()
            .filter(|line| line.starts_with("  ") && line.contains(" .."))
            .filter_map(|line| line.rfind(". ").map(|index| index + 2))
            .collect();
        assert!(columns.len() >= 5);
        assert!(
            columns.windows(2).all(|pair| pair.first() == pair.get(1)),
            "the dotted leaders must produce one aligned value column: {columns:?}"
        );
    }
}
