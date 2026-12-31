//! The command-line surface.
//!
//! One binary, several roles. SPEC.md §7.12 fixes the canonical set as
//! `run` / `serve` / `worker` / `migrate` / `doctor` / `config` / `key` /
//! `gen-secrets`, with `run` as the combined default.
//!
//! `healthcheck` is a ninth, required by the container healthcheck in
//! `docker-compose.yaml`. SPEC §7.12 did not list it, but
//! `design-ops-security.md` §3.1 and §5 both depend on it existing — without it
//! the app container never reports healthy and `depends_on: service_healthy`
//! never fires. Recorded in HANDOFF.md as a spec gap.
//!
//! # Where configuration goes
//!
//! Every setting is a **global** argument on the top-level command, so it may
//! be written before or after the subcommand and, far more importantly, comes
//! from the environment for every subcommand alike. There is no code path where
//! `serve` and `worker` disagree about configuration.
//!
//! Three subcommands run **before** configuration exists and must never load
//! it: `key` and `gen-secrets` are step two of the documented install, run
//! before `docker compose up`, and `healthcheck` runs inside a container whose
//! only job is to answer whether the server is up.

pub(crate) mod config;
pub(crate) mod doctor;
pub(crate) mod healthcheck;
pub(crate) mod migrate;
pub(crate) mod run;
pub(crate) mod secrets;
pub(crate) mod serve;
pub(crate) mod worker;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config::ConfigArgs;

#[derive(Debug, Parser)]
#[command(
    name = "outhey",
    version,
    about = "Self-hostable cold email outreach platform",
    long_about = "Self-hostable cold email outreach platform.\n\n\
                  Every setting has an environment variable; `outhey config` prints the \
                  effective configuration with its provenance and every secret redacted.",
    propagate_version = true
)]
pub(crate) struct Cli {
    /// Optional TOML config file. Values in it are overridden by the
    /// environment and by flags.
    #[arg(long, env = "TP_CONFIG_FILE", global = true, value_name = "PATH")]
    pub(crate) config_file: Option<PathBuf>,

    #[command(flatten)]
    pub(crate) config: ConfigArgs,

    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

/// The command definition, with **no environment variable's value rendered into
/// help output**.
///
/// `clap` prints the *current value* of an `env`-backed argument in `--help`:
/// without this, `outhey <any subcommand> --help` emits
/// `[env: DATABASE_URL=postgres://outhey:<password>@host/db]` and
/// `[env: TP_ENCRYPTION_KEY=v1:<base64>]` verbatim on stdout. `--help` output
/// routinely lands in CI logs, support threads and screen shares, and the
/// encryption key is the one secret whose loss is unrecoverable — a database
/// dump without it cannot be restored.
///
/// Applied to **every** argument rather than to a list of the secret-bearing
/// ones. Seventeen of the current one hundred and thirty-five `env` arguments
/// carry a credential, and several are non-obvious (`TP_SENTRY_DSN` embeds a
/// key, `TP_SMTP_URL` and `TP_OUTBOUND_PROXY_URL` can embed a password), so a
/// hand-maintained list is a list that eventually misses one. Hiding all of them
/// cannot: the variable *name* is still printed, only its value is withheld, and
/// `outhey config` already exists to print the effective configuration with
/// provenance and secrets redacted — which this binary's `long_about` points at.
pub(crate) fn command_definition() -> clap::Command {
    use clap::CommandFactory as _;
    Cli::command().mut_args(|arg| arg.hide_env_values(true))
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run the API and the workers in one process. The default.
    Run,
    /// Run the HTTP API only.
    Serve,
    /// Run background workers only: sending, warmup, IMAP sync, webhooks.
    Worker,
    /// Apply pending database migrations, then exit.
    Migrate(migrate::MigrateArgs),
    /// Check configuration, encryption, database, workers, queue and
    /// deliverability, then report. Exits 0 clean, 1 warnings, 2 fatal.
    Doctor(doctor::DoctorArgs),
    /// Print the effective configuration, with every secret redacted.
    Config(config::ConfigCommandArgs),
    /// Print a single fresh encryption key and exit.
    Key,
    /// Generate the secrets a new install needs.
    GenSecrets(secrets::GenSecretsArgs),
    /// Probe the local instance over loopback. Used by the container healthcheck.
    Healthcheck(healthcheck::HealthcheckArgs),
}

impl Command {
    /// Subcommands that still belong to a later work package.
    ///
    /// They fail loudly rather than pretending to start.
    ///
    /// **The set is now empty.** `doctor` was the last one, and it is
    /// implemented; the mechanism is kept because it is the honest way to ship
    /// a named-but-unbuilt subcommand, and because deleting it would mean the
    /// next one is added as a silent stub instead.
    pub(crate) fn pending_work_package(&self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Run
            | Self::Serve
            | Self::Worker
            | Self::Migrate(_)
            | Self::Doctor(_)
            | Self::Config(_)
            | Self::Key
            | Self::GenSecrets(_)
            | Self::Healthcheck(_) => None,
        }
    }

    /// Does this subcommand need a resolved configuration?
    pub(crate) fn needs_config(&self) -> bool {
        !matches!(self, Self::Key | Self::GenSecrets(_) | Self::Healthcheck(_))
    }

    /// Does this subcommand need the secrets to be present and valid?
    ///
    /// `config` does not: it must be able to print a configuration on a host
    /// where the key has not been generated and the database does not exist,
    /// because that is exactly when an operator reaches for it.
    pub(crate) fn requires_secrets(&self) -> bool {
        matches!(
            self,
            Self::Run | Self::Serve | Self::Worker | Self::Migrate(_) | Self::Doctor(_)
        )
    }

    /// The name, for messages.
    pub(crate) const fn name(&self) -> &'static str {
        match self {
            Self::Run => "run",
            Self::Serve => "serve",
            Self::Worker => "worker",
            Self::Migrate(_) => "migrate",
            Self::Doctor(_) => "doctor",
            Self::Config(_) => "config",
            Self::Key => "key",
            Self::GenSecrets(_) => "gen-secrets",
            Self::Healthcheck(_) => "healthcheck",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn container_probe_uses_the_server_bind_address() {
        let cli = Cli::try_parse_from([
            "outhey",
            "healthcheck",
            "--path",
            "/readyz",
            "--bind-addr",
            "0.0.0.0:4020",
        ])
        .expect("container probe arguments");
        assert!(matches!(
            cli.command,
            Some(Command::Healthcheck(ref probe))
                if probe.path == "/readyz"
                    && probe.bind_addr == cli.config.bind_addr
                    && probe.bind_addr.port() == 4020
        ));
    }

    #[test]
    fn every_canonical_subcommand_is_present() {
        // SPEC.md §7.12 fixes the set, plus `healthcheck` for the container.
        let command = Cli::command();
        let names: Vec<&str> = command
            .get_subcommands()
            .map(clap::Command::get_name)
            .collect();
        for expected in [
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
                names.contains(&expected),
                "`{expected}` is missing from --help"
            );
        }
    }

    #[test]
    fn all_is_not_a_subcommand() {
        // SPEC.md §7.12: `design-backend` called the combined mode `all`;
        // `run` won and `all` was dropped. An alias would leave two names.
        let command = Cli::command();
        assert!(
            !command.get_subcommands().any(|sub| sub.get_name() == "all"),
            "`all` was dropped in favour of `run`"
        );
    }

    #[test]
    fn every_subcommand_has_help_text() {
        for sub in Cli::command().get_subcommands() {
            assert!(
                sub.get_about().is_some(),
                "`{}` has no description",
                sub.get_name()
            );
        }
    }

    #[test]
    fn the_pre_install_subcommands_need_no_configuration() {
        // They run before `docker compose up`, so requiring TP_PUBLIC_URL would
        // make step two of the documented install impossible.
        assert!(!Command::Key.needs_config());
        assert!(!Command::GenSecrets(secrets::GenSecretsArgs { write: None }).needs_config());
        assert!(Command::Run.needs_config());
    }

    #[test]
    fn config_does_not_require_secrets_to_exist() {
        assert!(
            !Command::Config(config::ConfigCommandArgs {
                check: false,
                format: crate::config::Format::Table,
                changed_only: false,
            })
            .requires_secrets()
        );
        assert!(Command::Run.requires_secrets());
        assert!(
            Command::Migrate(migrate::MigrateArgs {
                dry_run: false,
                to: None
            })
            .requires_secrets()
        );
    }

    #[test]
    fn nothing_is_pending_any_more_including_doctor() {
        // `doctor` was the last stub. `pending_work_package` now matches every
        // variant explicitly rather than through a wildcard, so adding a
        // subcommand without deciding whether it is implemented is a compile
        // error rather than an accidental "ready".
        assert!(Command::Run.pending_work_package().is_none());
        assert!(Command::Serve.pending_work_package().is_none());
        assert!(Command::Worker.pending_work_package().is_none());
        assert!(
            Command::Migrate(migrate::MigrateArgs {
                dry_run: false,
                to: None
            })
            .pending_work_package()
            .is_none()
        );
        assert!(
            Command::Doctor(doctor::DoctorArgs { json: false })
                .pending_work_package()
                .is_none(),
            "`doctor` is implemented; it must not still name a work package"
        );
    }

    #[test]
    fn doctor_needs_configuration_and_a_valid_key_before_it_can_check_anything() {
        // It reads the database with the configured keyring and asks whether
        // that keyring covers the ciphertext already stored, so it cannot run
        // on an unresolved configuration the way `config` can.
        let doctor = Command::Doctor(doctor::DoctorArgs { json: false });
        assert!(doctor.needs_config());
        assert!(doctor.requires_secrets());
        assert_eq!(doctor.name(), "doctor");
    }

    #[test]
    fn doctor_accepts_json_for_a_monitoring_probe() {
        let parsed =
            Cli::try_parse_from(["outhey", "doctor", "--json"]).expect("--json is accepted");
        match parsed.command {
            Some(Command::Doctor(args)) => assert!(args.json),
            other => panic!("expected doctor, got {other:?}"),
        }
        let parsed = Cli::try_parse_from(["outhey", "doctor"]).expect("bare doctor is valid");
        match parsed.command {
            Some(Command::Doctor(args)) => assert!(!args.json),
            other => panic!("expected doctor, got {other:?}"),
        }
    }

    #[test]
    fn configuration_flags_are_global_so_order_does_not_matter() {
        let before = Cli::try_parse_from(["outhey", "--worker-concurrency", "16", "serve"])
            .expect("flags before the subcommand");
        assert_eq!(before.config.worker_concurrency, 16);

        let after = Cli::try_parse_from(["outhey", "serve", "--worker-concurrency", "16"])
            .expect("flags after the subcommand");
        assert_eq!(after.config.worker_concurrency, 16);
    }

    #[test]
    fn no_subcommand_means_run() {
        let parsed = Cli::try_parse_from(["outhey"]).expect("bare invocation is valid");
        assert!(
            parsed.command.is_none(),
            "`run` is applied by main, not by clap"
        );
    }

    #[test]
    fn migrate_accepts_its_documented_flags() {
        let parsed =
            Cli::try_parse_from(["outhey", "migrate", "--dry-run"]).expect("--dry-run accepted");
        match parsed.command {
            Some(Command::Migrate(args)) => {
                assert!(args.dry_run);
                assert_eq!(args.to, None);
            }
            other => panic!("expected migrate, got {other:?}"),
        }

        let parsed =
            Cli::try_parse_from(["outhey", "migrate", "--to", "60"]).expect("--to accepted");
        match parsed.command {
            Some(Command::Migrate(args)) => assert_eq!(args.to, Some(60)),
            other => panic!("expected migrate, got {other:?}"),
        }
    }

    #[test]
    fn config_accepts_its_documented_formats_and_no_others() {
        for format in ["table", "toml", "json", "env"] {
            let parsed = Cli::try_parse_from(["outhey", "config", "--format", format])
                .unwrap_or_else(|error| panic!("--format {format} rejected: {error}"));
            assert!(matches!(parsed.command, Some(Command::Config(_))));
        }
        assert!(Cli::try_parse_from(["outhey", "config", "--check"]).is_ok());
        assert!(Cli::try_parse_from(["outhey", "config", "--format", "yaml"]).is_err());
    }

    #[test]
    fn the_command_definition_is_internally_consistent() {
        // clap detects a duplicate id or an unparseable default only when the
        // command is built. With ninety settings, that check earns its keep.
        Cli::command().debug_assert();
    }
}
