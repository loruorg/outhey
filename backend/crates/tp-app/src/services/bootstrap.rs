//! The first setup transaction writes the owner and the single-use
//! `instance_bootstrap` record together. That record closes setup even if the
//! server cannot delete the token file.
//!
//! A configured token takes priority. Otherwise, a loopback installation
//! needs no token. Other installations read a file that expires after
//! [`FILE_TOKEN_TTL`]. The startup message names the source only.

use std::path::PathBuf;

use chrono::{DateTime, Duration, Utc};
use secrecy::ExposeSecret as _;
use tp_db::WorkspaceScope;
use tp_db::repo::api_key::digests_match;
use tp_db::repo::session::link_digest;
use tp_db::repo::user as user_repo;

use crate::AppCtx;
use crate::services::identity::{AuthError, ClientInfo, IdentityService, Registered, Registration};

/// A generated token expires seven days after the server writes it.
pub const FILE_TOKEN_TTL: Duration = Duration::days(7);

/// The file `src/banner.rs` writes a generated token to.
pub const TOKEN_FILENAME: &str = "bootstrap-token.txt";

/// Where the token this instance accepts comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    /// `TP_BOOTSTRAP_TOKEN`. Does not expire.
    Configured,
    /// `$TP_DATA_DIR/bootstrap-token.txt`. Expires [`FILE_TOKEN_TTL`] after it
    /// was written.
    DataDir,
    /// A loopback public URL needs none.
    NotRequired,
}

/// What setup needs right now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapState {
    /// A user already exists. `/setup` is `410` forever.
    Complete,
    /// Setup is still open, and this is what it wants.
    Pending {
        /// Where the accepted token comes from.
        source: TokenSource,
        /// When a generated token stops working.
        expires_at: Option<DateTime<Utc>>,
    },
}

/// First-run setup.
#[derive(Debug, Clone)]
pub struct BootstrapService {
    ctx: AppCtx,
}

impl BootstrapService {
    /// Build one.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        Self { ctx }
    }

    /// The path the banner writes a generated token to.
    #[must_use]
    pub fn token_path(&self) -> PathBuf {
        self.ctx.config().data_dir.join(TOKEN_FILENAME)
    }

    /// Has first-run setup already happened?
    ///
    /// One index probe on a one-row table, so it is cheap enough to ask on
    /// every `/setup` request rather than caching an answer that must never be
    /// stale in the permissive direction.
    pub async fn is_complete(&self) -> Result<bool, AuthError> {
        let mut conn = WorkspaceScope::system().acquire(self.ctx.pool()).await?;
        Ok(user_repo::bootstrap_completed(&mut conn).await?)
    }

    /// The startup banner and the setup form share this check.
    pub async fn state(&self) -> Result<BootstrapState, AuthError> {
        if self.is_complete().await? {
            return Ok(BootstrapState::Complete);
        }
        let (source, expires_at) = self.token_source();
        Ok(BootstrapState::Pending { source, expires_at })
    }

    /// Return the active token source and any expiration time.
    #[must_use]
    pub fn token_source(&self) -> (TokenSource, Option<DateTime<Utc>>) {
        if self.ctx.config().security.bootstrap_token.is_some() {
            return (TokenSource::Configured, None);
        }
        if self.ctx.config().is_loopback_public_url() {
            return (TokenSource::NotRequired, None);
        }
        let written_at = std::fs::metadata(self.token_path())
            .and_then(|meta| meta.modified())
            .ok()
            .map(DateTime::<Utc>::from);
        (
            TokenSource::DataDir,
            written_at.map(|at| at + FILE_TOKEN_TTL),
        )
    }

    /// The digest of the token this instance will accept, if there is one.
    ///
    /// The plaintext is read, digested and dropped: nothing above this line
    /// ever holds it, and the comparison below never sees it either.
    fn expected_digest(&self) -> Option<[u8; 32]> {
        if let Some(configured) = &self.ctx.config().security.bootstrap_token {
            return Some(link_digest(configured.expose_secret().as_bytes()));
        }
        let contents = std::fs::read_to_string(self.token_path()).ok()?;
        let trimmed = contents.trim();
        (!trimmed.is_empty()).then(|| link_digest(trimmed.as_bytes()))
    }

    /// Is `presented` the token this instance accepts, right now?
    ///
    /// Constant time, and the expiry is checked **after** the comparison so the
    /// time taken does not distinguish "wrong token" from "expired token".
    #[must_use]
    pub fn accepts(&self, presented: &str, now: DateTime<Utc>) -> bool {
        let (source, expires_at) = self.token_source();
        if matches!(source, TokenSource::NotRequired) {
            return true;
        }
        let Some(expected) = self.expected_digest() else {
            // No token established and one is required: fail closed. An
            // instance whose data directory is unreadable must not become
            // set-up-able by anybody who asks.
            return false;
        };
        let matches = digests_match(&expected, &link_digest(presented.as_bytes()));
        matches && expires_at.is_none_or(|at| now < at)
    }

    /// Redeem the token and create the first account.
    ///
    /// That user becomes the instance admin **and** the owner of the first
    /// workspace — two distinct things that happen to coincide exactly once. An
    /// instance admin is not an owner of every workspace; it gates `/system/*`
    /// and nothing tenant-scoped.
    pub async fn complete(
        &self,
        presented: &str,
        registration: Registration,
        client: &ClientInfo,
    ) -> Result<Registered, AuthError> {
        // The durable guard first. Even a valid, unexpired token is worth
        // nothing once `instance_bootstrap` exists.
        if self.is_complete().await? {
            return Err(AuthError::SetupComplete);
        }
        if !self.accepts(presented, self.ctx.now()) {
            return Err(AuthError::InvalidToken);
        }

        let identity = IdentityService::new(self.ctx.clone());
        let registered = identity.register_admin(registration, client).await?;
        // The durable claim is authoritative if cleanup fails.
        if let Err(error) = std::fs::remove_file(self.token_path())
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!("Cannot remove the expired setup token. Check directory permissions.");
        }
        Ok(registered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    fn at(days: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_700_000_000 + days * 86_400, 0).expect("valid instant")
    }

    /// A context on a temporary data directory, with a non-loopback public URL
    /// so a token is actually required.
    fn service_with(
        configure: impl FnOnce(&mut crate::config::AppConfig),
    ) -> (BootstrapService, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("a temp dir");
        let mut config = crate::config::AppConfig::for_tests();
        config.data_dir = dir.path().to_path_buf();
        config.public_url = "https://mail.acme.example".parse().expect("valid url");
        configure(&mut config);
        let ctx = crate::ctx::AppCtx::build(crate::ctx::CtxParts::new(
            tp_db::connect_lazy(&config.database, tp_db::Roles::SERVE).expect("lazy pool"),
            config,
            tokio_util::sync::CancellationToken::new(),
        ));
        (BootstrapService::new(ctx), dir)
    }

    #[tokio::test]
    async fn a_configured_token_is_accepted_and_never_expires() {
        // Its lifetime is the operator's to manage; silently invalidating it
        // would strand somebody mid-deploy.
        let (service, _dir) = service_with(|config| {
            config.security.bootstrap_token = Some(SecretString::from("operator-chosen"));
        });
        assert_eq!(service.token_source().0, TokenSource::Configured);
        assert_eq!(service.token_source().1, None);

        assert!(service.accepts("operator-chosen", at(0)));
        assert!(service.accepts("operator-chosen", at(3650)));
        assert!(!service.accepts("operator-chose", at(0)));
        assert!(!service.accepts("", at(0)));
    }

    #[tokio::test]
    async fn the_token_the_banner_wrote_is_the_token_that_is_accepted() {
        let (service, _dir) = service_with(|_| {});
        std::fs::write(service.token_path(), "b4nn3r-token\n").expect("writes");

        assert_eq!(service.token_source().0, TokenSource::DataDir);
        assert!(service.accepts("b4nn3r-token", at(0)));
        // Trailing whitespace in the file is not part of the token.
        assert!(!service.accepts("b4nn3r-token\n", at(0)));
        assert!(!service.accepts("something-else", at(0)));
    }

    #[tokio::test]
    async fn a_generated_token_stops_working_after_a_week() {
        let (service, _dir) = service_with(|_| {});
        std::fs::write(service.token_path(), "aging-token").expect("writes");

        let expires_at = service.token_source().1.expect("a file token expires");
        assert!(service.accepts("aging-token", expires_at - Duration::hours(1)));
        assert!(!service.accepts("aging-token", expires_at));
        assert!(!service.accepts("aging-token", expires_at + Duration::days(1)));
    }

    #[tokio::test]
    async fn an_instance_that_requires_a_token_and_has_none_fails_closed() {
        // An unreadable data directory must not make the instance
        // set-up-able by anybody who asks.
        let (service, _dir) = service_with(|_| {});
        assert!(!service.token_path().exists());
        assert!(!service.accepts("", at(0)));
        assert!(!service.accepts("anything", at(0)));
    }

    #[tokio::test]
    async fn a_loopback_instance_needs_no_token_at_all() {
        // The local trial stays frictionless, and nobody else can reach it.
        let (service, _dir) = service_with(|config| {
            config.public_url = "http://localhost:8080".parse().expect("valid url");
        });
        assert_eq!(service.token_source().0, TokenSource::NotRequired);
        assert!(service.accepts("", at(0)));
        assert!(service.accepts("whatever", at(0)));
    }

    #[tokio::test]
    async fn a_configured_token_wins_over_a_file_left_from_an_earlier_boot() {
        // The precedence has to match `src/banner.rs` exactly, or the instance
        // prints one token and accepts the other.
        let (service, _dir) = service_with(|config| {
            config.security.bootstrap_token = Some(SecretString::from("operator-chosen"));
        });
        std::fs::write(service.token_path(), "stale-file-token").expect("writes");

        assert!(service.accepts("operator-chosen", at(0)));
        assert!(!service.accepts("stale-file-token", at(0)));
    }

    #[tokio::test]
    async fn the_plaintext_token_is_never_held_on_the_service() {
        // Only a digest is ever compared, so a heap dump of a running process
        // does not hand over a credential that grants instance-admin.
        let (service, _dir) = service_with(|_| {});
        std::fs::write(service.token_path(), "secret-token").expect("writes");
        let printed = format!("{service:?}");
        assert!(!printed.contains("secret-token"));
    }
}
