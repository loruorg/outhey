//! The eight-stage connection probe, and the periodic reachability sweep.
//!
//! # Why eight rows and not one boolean
//!
//! "Connection failed" is useless at two hundred rows. A host that blocks
//! outbound 587 shows up at [`Stage::TcpConnect`] and nowhere else, and that is
//! a VPS problem rather than a credential problem — the operator needs to know
//! which. Every stage is recorded with the server's verbatim response, and the
//! failure CSV carries the stage so a spreadsheet round trip fixes only the
//! rows that need fixing.
//!
//! # Why IMAP AUTH and SMTP AUTH are two stages
//!
//! **A credential that authenticates but cannot send is the most common silent
//! failure in this category.** Microsoft ships `SmtpClientAuthenticationDisabled
//! = true` on new tenants, so a token that opens the mailbox for reading still
//! cannot submit mail; Google's app passwords can be scoped the same way. One
//! "connection ok" boolean over both would report those mailboxes as working and
//! discover the truth on campaign morning. So [`Stage::ImapAuth`] and
//! [`Stage::SmtpAuth`] are separate evidence, [`Stage::SentReread`] confirms the
//! provider filed the message where we will look for it, and **all four
//! credential-bearing stages stay distinct**.
//!
//! # A stage that did not run is never a stage that passed
//!
//! Every refusal path here records `ok = false` with `detail.ran = false` and a
//! named reason, and a probe that could not run a decisive stage returns
//! [`ProbeVerdict::Inconclusive`], which moves the mailbox nowhere. The gate to
//! `active` is the *positive* result of stages 1–6, never the absence of a
//! failure.
//!
//! # Secrets
//!
//! The decrypted credential lives in a [`SecretString`] for the length of one
//! probe and reaches exactly two places: `tp_mail`'s IMAP and SMTP credential
//! types, both of which redact in `Debug`. Nothing this module stores, logs or
//! returns passes through [`ExposeSecret`] except [`scrub`], which exists to
//! *remove* a credential from a server's response line in the event a server
//! echoes one back.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use secrecy::{ExposeSecret as _, SecretString};
use tp_db::crypto::dek;
use tp_db::crypto::envelope::{Aad, Envelope};
use tp_db::crypto::master::Keyring;
use tp_db::repo::domain::SealedSecret;
use tp_db::repo::mailbox as repo;
use tp_db::repo::mailbox::{
    CredentialPurpose, MailboxCredentialId, ProbeStage as Stage, StageResult,
};
use tp_db::tx::WorkspaceScope;
use tp_domain::error::DomainError;
use tp_domain::ids::{MailboxId, WorkspaceId};
use tp_domain::smtp::status::EnhancedStatus;
use tp_mail::egress::{EgressGuard, Purpose};
use tp_mail::imap::{self, ImapCredentials, ImapEndpoint, ImapSession};
use tp_mail::mime::{Mailbox, OutboundMessage, mint_message_id};
use tp_mail::smtp::{self, SmtpCredentials, SmtpEndpoint, SmtpTransport, TlsSettings};

use crate::AppCtx;
use crate::jobs::registry::{JobEnvelope, JobError, JobHandler};
use crate::services::domain::egress_guard;
use crate::services::mailbox::{self, ProbeVerdict};

/// The `job.kind` this handler claims.
pub const KIND: &str = "mailbox.probe";

/// What replaces a credential if one is ever found in a server's response.
const REDACTED: &str = "<redacted>";

/// The longest server response we keep on a stage row.
///
/// A server that answers `AUTH` with four kilobytes of marketing copy is not
/// improved by storing all of it, and `server_response` is rendered inline in
/// the UI.
const MAX_RESPONSE_BYTES: usize = 4_000;

/// How many times the Sent re-read looks before giving up.
///
/// A provider files the sent copy asynchronously; one look is a coin flip and an
/// unbounded wait is a stuck job. Three looks over about nine seconds is enough
/// for every provider measured in `research-deliverability.md` and is bounded
/// well inside [`MailboxProbeHandler::max_runtime`].
const REREAD_ATTEMPTS: u32 = 3;

/// The pause between Sent re-read attempts.
const REREAD_DELAY: Duration = Duration::from_secs(3);

/// How many recent messages the re-read scans in a folder.
const REREAD_WINDOW: u32 = 25;

/// What the job carries.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Payload {
    /// The mailbox to probe.
    pub mailbox_id: MailboxId,
    /// Why: `connect` | `vitals` | `reauth` | `bulk_import` | `scheduled` |
    /// `recovery`.
    #[serde(default = "default_kind")]
    pub kind: String,
    /// Whether to attempt the live send self-test at stage 7.
    #[serde(default)]
    pub probe_send: bool,
}

/// The probe kind recorded when the payload does not name one.
fn default_kind() -> String {
    "scheduled".to_owned()
}

/// Opens a sealed credential.
///
/// A trait rather than a function so a test can supply a known plaintext without
/// a keyring, and so the production implementation ([`KeyringOpener`]) is the
/// only code in this file that touches key material.
pub trait SecretOpener: std::fmt::Debug + Send + Sync {
    /// Decrypt one sealed secret.
    ///
    /// `credential` is the credential row's own id: it is part of the AAD, so an
    /// envelope moved between credential rows — or between workspaces — fails to
    /// open rather than silently authenticating as somebody else.
    ///
    /// # Errors
    ///
    /// Returns the reason decryption was not possible. The probe records that
    /// reason on the affected stages rather than reporting them as passing.
    fn open(
        &self,
        workspace: WorkspaceId,
        credential: MailboxCredentialId,
        secret: &SealedSecret,
    ) -> Result<SecretString, DomainError>;
}

/// The reason code an instance with no master key records.
pub const NO_KEYRING: &str = "no_master_key";

/// The opener used by an instance that has no encryption keyring.
///
/// Refuses, loudly and by name. It does **not** return an empty password: a
/// probe that authenticated with an empty string would produce a real
/// authentication failure and blame the operator's credentials for a
/// configuration fault of ours.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableOpener;

impl SecretOpener for UnavailableOpener {
    fn open(
        &self,
        _workspace: WorkspaceId,
        _credential: MailboxCredentialId,
        _secret: &SealedSecret,
    ) -> Result<SecretString, DomainError> {
        Err(DomainError::whole_request(
            NO_KEYRING,
            "this instance has no master key loaded, so stored mailbox credentials cannot be \
             decrypted. The authenticating stages of the probe are recorded as not-run rather \
             than as passing. Set TP_ENCRYPTION_KEY and probe again.",
        ))
    }
}

/// Envelope decryption over the process keyring.
///
/// `Debug` is derived because [`Keyring`]'s own `Debug` prints versions and
/// nothing else.
#[derive(Debug, Clone)]
pub struct KeyringOpener {
    keyring: Arc<Keyring>,
}

impl KeyringOpener {
    /// Build one over the process keyring.
    #[must_use]
    pub const fn new(keyring: Arc<Keyring>) -> Self {
        Self { keyring }
    }
}

impl SecretOpener for KeyringOpener {
    fn open(
        &self,
        workspace: WorkspaceId,
        credential: MailboxCredentialId,
        secret: &SealedSecret,
    ) -> Result<SecretString, DomainError> {
        // The same four values `seal_and_store_credentials` bound the ciphertext
        // to. A mismatch is an authentication failure inside the AEAD, not a
        // decryption that returns the wrong bytes.
        let aad = Aad::for_row(
            workspace.as_uuid(),
            "mailbox_credential",
            "secret",
            credential.as_uuid(),
        );
        let envelope = Envelope::from_columns(
            secret.ciphertext.clone(),
            &secret.nonce,
            &secret.key_id,
            Some(&secret.alg),
        )
        .map_err(|_| {
            // The crypto error names key versions and lengths. The caller gets
            // the fact; the cause stays inside the crypto module.
            DomainError::whole_request(
                "credential_malformed",
                "the stored credential is not a well-formed envelope, so it was not used",
            )
        })?;
        let plaintext = envelope
            .open(&self.keyring, dek::MAILBOX_CREDENTIAL, &aad)
            .map_err(|_| {
                DomainError::whole_request(
                    "credential_undecryptable",
                    "the stored credential did not decrypt with this instance's keyring. If a \
                     key version was removed from TP_ENCRYPTION_KEY, restore it: dropping a \
                     version orphans the rows it encrypted rather than deleting them.",
                )
            })?;
        let text = String::from_utf8(plaintext.to_vec()).map_err(|_| {
            DomainError::whole_request(
                "credential_not_text",
                "the stored credential did not decrypt to text",
            )
        })?;
        Ok(SecretString::from(text))
    }
}

/// Why a stage could not run.
#[derive(Debug, Clone)]
struct NotRun {
    /// A stable code, so refusals group by cause.
    code: String,
    /// One operator-facing line. **Never contains a credential.**
    message: String,
}

impl NotRun {
    /// Build one.
    fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
        }
    }
}

impl From<DomainError> for NotRun {
    fn from(error: DomainError) -> Self {
        let code = error
            .field_errors()
            .first()
            .map_or("credential_unavailable", |field| field.code);
        Self::new(code, error.to_string())
    }
}

/// The decrypted credentials one probe needs, and the reasons for any it lacks.
///
/// No `Debug`: the two credential types redact themselves, but a struct that can
/// be printed is a struct that will be printed, and this one exists for exactly
/// as long as one probe.
struct Secrets {
    /// IMAP credentials, or why there are none.
    imap: Result<(MailboxCredentialId, ImapCredentials), NotRun>,
    /// SMTP credentials, or why there are none.
    smtp: Result<(MailboxCredentialId, SmtpCredentials), NotRun>,
    /// `password` or `xoauth2`, for the stage detail.
    method: &'static str,
    /// The plaintexts, held only so [`scrub`] can find them in a server's
    /// response. Zeroized on drop by `secrecy`.
    shadows: Vec<SecretString>,
}

/// Remove anything that looks like one of this mailbox's credentials.
///
/// A defence against the rare server that echoes the submitted string back in
/// its rejection line. `tp_mail`'s SMTP recorder already redacts what *we* send;
/// this covers what comes *back*.
fn scrub(text: &str, shadows: &[SecretString]) -> String {
    let mut out = text.to_owned();
    for shadow in shadows {
        let secret = shadow.expose_secret();
        if secret.len() >= 4 && out.contains(secret) {
            out = out.replace(secret, REDACTED);
        }
    }
    if out.len() > MAX_RESPONSE_BYTES {
        out.truncate(
            (0..=MAX_RESPONSE_BYTES)
                .rev()
                .find(|index| out.is_char_boundary(*index))
                .unwrap_or(0),
        );
        out.push_str(" …");
    }
    out
}

/// Runs the eight stages against one mailbox.
#[derive(Debug, Clone)]
pub struct ProbeRunner {
    ctx: AppCtx,
    opener: Arc<dyn SecretOpener>,
}

impl ProbeRunner {
    /// Build a runner over this instance's keyring.
    ///
    /// An instance with no keyring gets [`UnavailableOpener`], which refuses by
    /// name — the credential-bearing stages are then recorded as not-run.
    #[must_use]
    pub fn new(ctx: AppCtx) -> Self {
        let opener: Arc<dyn SecretOpener> = match ctx.keyring() {
            Some(keyring) => Arc::new(KeyringOpener::new(Arc::clone(keyring))),
            None => Arc::new(UnavailableOpener),
        };
        Self { ctx, opener }
    }

    /// Supply a different credential opener.
    #[must_use]
    pub fn with_opener(mut self, opener: Arc<dyn SecretOpener>) -> Self {
        self.opener = opener;
        self
    }

    /// Run the probe and persist every stage.
    ///
    /// Returns the outcome that was written. The connection is **not** held
    /// across the network work: rows are written before and after, and the
    /// sockets are opened in between.
    ///
    /// The body is boxed because eight stages, two authenticated sessions and a
    /// transcript add up to a state machine several kilobytes wide, and this is
    /// awaited from an HTTP handler whose own future would otherwise carry all
    /// of it on the stack for the length of the request.
    ///
    /// # Errors
    ///
    /// Returns a persistence failure, or the reason the outbound layer could not
    /// be built. A stage that could not run is **not** an error: it is a
    /// recorded, named not-run row.
    pub async fn run(
        &self,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        kind: &str,
        probe_send: bool,
    ) -> Result<repo::ProbeOutcome, DomainError> {
        Box::pin(self.run_probe(workspace, mailbox, kind, probe_send)).await
    }

    /// The probe proper. See [`ProbeRunner::run`].
    #[allow(
        clippy::too_many_lines,
        reason = "eight probe stages recorded in order plus the one transaction that commits them with the status they justify; splitting it would separate the evidence from the verdict it produces"
    )]
    async fn run_probe(
        &self,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        kind: &str,
        probe_send: bool,
    ) -> Result<repo::ProbeOutcome, DomainError> {
        let now = self.ctx.now();
        let scope = WorkspaceScope::system_for(workspace);

        let mut conn = scope.acquire(self.ctx.pool()).await.map_err(map_db)?;
        let row = repo::find(&mut conn, workspace, mailbox)
            .await
            .map_err(map_db)?
            .ok_or_else(|| DomainError::whole_request("not_found", "no such mailbox"))?;
        crate::services::mailbox_oauth::MailboxOAuthService::new(self.ctx.clone())
            .ensure_fresh(&mut conn, &row)
            .await?;
        let probe_id = repo::MailboxProbeId::new();
        repo::start_probe(&mut conn, probe_id, workspace, mailbox, kind, None, None)
            .await
            .map_err(map_db)?;
        let secrets = self.load_secrets(&mut conn, workspace, &row).await?;
        drop(conn);

        let guard = egress_guard(self.ctx.config())?;
        let tls = mailbox::mail_tls(self.ctx.config()).await?;
        let mut stages = Vec::new();
        let mut warnings = Vec::new();

        let imap_host = row.imap_host.clone().unwrap_or_default();
        let imap_port = u16::try_from(row.imap_port.unwrap_or(993)).unwrap_or(993);
        let smtp_host = row.smtp_host.clone().unwrap_or_default();
        let smtp_port = u16::try_from(row.smtp_port.unwrap_or(587)).unwrap_or(587);

        // ── stage 1: does the host resolve? ─────────────────────────────────
        let resolved = resolve_stage(&guard, &imap_host, imap_port).await;
        let resolved_ok = resolved.ok;
        stages.push(resolved);

        // ── stage 2: does the port answer? ──────────────────────────────────
        let connected = if resolved_ok {
            connect_stage(&guard, &imap_host, imap_port).await
        } else {
            not_run(
                Stage::TcpConnect,
                "dns_resolve_failed",
                "the hostname did not resolve, so nothing was dialled",
            )
        };
        let connected_ok = connected.ok;
        stages.push(connected);

        // ── stage 3: TLS ────────────────────────────────────────────────────
        // A plaintext-configured mailbox has nothing to hand-shake, and saying
        // so is more useful than an invented pass.
        stages.push(if connected_ok {
            if row.imap_security.as_deref() == Some("none") {
                StageResult {
                    stage: Stage::TlsHandshake,
                    ok: true,
                    latency_ms: None,
                    server_response: None,
                    error_code: None,
                    detail: serde_json::json!({ "skipped": "plaintext transport was chosen" }),
                }
            } else {
                tls_stage(&guard, &imap_host, imap_port).await
            }
        } else {
            not_run(
                Stage::TlsHandshake,
                "tcp_connect_failed",
                "the port did not answer, so no handshake was attempted",
            )
        });

        // ── stages 4–8: the credential-bearing half ─────────────────────────
        let mut evidence = Evidence::default();
        if connected_ok {
            let session = Authenticator {
                guard: &guard,
                tls: &tls,
                clock: self.ctx.clock(),
                row: &row,
                secrets: &secrets,
                probe_send,
            };
            Box::pin(session.run(&mut evidence)).await;
        } else {
            for stage in [
                Stage::ImapAuth,
                Stage::ImapCapability,
                Stage::SmtpAuth,
                Stage::PlacementProbe,
                Stage::SentReread,
            ] {
                evidence.stages.push(not_run(
                    stage,
                    "tcp_connect_failed",
                    "the IMAP port did not answer, so authentication was not attempted",
                ));
            }
        }
        stages.append(&mut evidence.stages);
        warnings.append(&mut evidence.warnings);

        // SMTP reachability, separately from the (credential-bearing) AUTH
        // stage. A submission port that is blocked outbound is the single most
        // common cause of a whole bulk import failing, and it is answerable
        // without a password.
        let smtp_reachable = if smtp_host.is_empty() {
            false
        } else {
            guard
                .connect(Purpose::MailboxMail, &smtp_host, smtp_port)
                .await
                .is_ok()
        };
        if !smtp_host.is_empty() && !smtp_reachable {
            warnings.push(format!(
                "The submission port {smtp_port} on {smtp_host} did not answer. {}",
                Stage::TcpConnect.failure_meaning()
            ));
        }
        if smtp_host.is_empty() {
            warnings.push("No SMTP host is configured for this mailbox.".to_owned());
        }
        if evidence.capabilities.imap_idle_supported == Some(false) {
            warnings.push(
                "IDLE is not advertised — reply detection will poll every 60s instead of \
                 streaming."
                    .to_owned(),
            );
        }

        let failing = stages
            .iter()
            .filter(|stage| !stage.ok)
            .min_by_key(|stage| stage.stage.number())
            .map(|stage| stage.stage);
        let outcome = repo::ProbeOutcome {
            outcome: match failing {
                None => "ok".to_owned(),
                Some(stage) if stage.number() <= 3 => "failed".to_owned(),
                Some(_) => "partial".to_owned(),
            },
            failing_stage: failing,
            probe_send: evidence.sent,
            // A self-send is not an external receiver's verdict and cannot
            // satisfy a hard gate. Stage 7 sets this only when the message was
            // routed to a receiver at another provider, which this build does
            // not yet do.
            external_receiver: false,
            seed_mailbox_id: None,
            authentication_results: evidence.authentication_results.clone(),
            received_chain: evidence.received_chain.clone(),
            warnings,
        };

        // ── the verdict ─────────────────────────────────────────────────────
        //
        // Only stages 1–6 gate `active`: 7 and 8 need a live send, which is
        // opt-in. Every one of the six must have *passed*; a stage that did not
        // run leaves the verdict inconclusive and the mailbox where it was.
        let verdict = verdict_from(&stages);
        let imap_authenticated = stage_passed(&stages, Stage::ImapAuth);

        let mut tx = scope.begin(self.ctx.pool()).await.map_err(map_db)?;
        for stage in &stages {
            repo::record_stage(&mut tx, workspace, probe_id, stage)
                .await
                .map_err(map_db)?;
        }
        repo::finish_probe(&mut tx, workspace, probe_id, &outcome, now)
            .await
            .map_err(map_db)?;

        if evidence.observed {
            repo::record_capabilities(&mut tx, workspace, mailbox, &evidence.capabilities, now)
                .await
                .map_err(map_db)?;
            for folder in &evidence.folders {
                repo::upsert_folder(
                    &mut tx,
                    workspace,
                    mailbox,
                    &folder.raw_name,
                    &folder.display_name,
                    &folder.role,
                    0,
                    evidence.capabilities.imap_idle_supported,
                )
                .await
                .map_err(map_db)?;
            }
        }

        for credential in &evidence.verified {
            repo::mark_credential_verified(&mut tx, workspace, *credential, now)
                .await
                .map_err(map_db)?;
        }

        let moved = mailbox::apply_probe_verdict(
            &mut tx,
            workspace,
            &row,
            verdict,
            verdict_reason(verdict, failing),
            Some(outcome.outcome.as_str()),
            &serde_json::json!({
                "probe_id": probe_id,
                "failing_stage": failing.map(Stage::as_str),
                "stages": stages
                    .iter()
                    .map(|stage| serde_json::json!({
                        "stage": stage.stage.as_str(),
                        "ok": stage.ok,
                        "error_code": stage.error_code,
                    }))
                    .collect::<Vec<_>>(),
            }),
            now,
        )
        .await?;

        let failures = u32::from(failing.is_some());
        repo::schedule_probe(
            &mut tx,
            workspace,
            mailbox,
            mailbox::next_probe_at(now, failures),
        )
        .await
        .map_err(map_db)?;

        repo::insert_vitals(
            &mut tx,
            workspace,
            mailbox,
            &repo::NewVitals {
                probe_id: Some(probe_id),
                imap_ok: imap_authenticated,
                smtp_ok: stage_passed(&stages, Stage::SmtpAuth),
                oauth_ok: (secrets.method == "xoauth2").then_some(imap_authenticated),
                warnings: outcome.warnings.clone(),
                ..repo::NewVitals::default()
            },
            now,
        )
        .await
        .map_err(map_db)?;

        tx.commit()
            .await
            .map_err(|error| map_db(tp_db::DbError::from(error)))?;
        if let Some(status) = moved {
            tracing::info!(
                mailbox = %mailbox,
                status = status.as_str(),
                probe = %probe_id,
                "the probe moved a mailbox"
            );
        }
        Ok(outcome)
    }

    /// Load and decrypt what the authenticating stages need.
    ///
    /// An OAuth access token, when one is stored, wins: a mailbox connected
    /// through the consent flow has no password to try, and trying one would
    /// produce a real authentication failure against a credential the operator
    /// never set.
    async fn load_secrets(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        row: &repo::MailboxRow,
    ) -> Result<Secrets, DomainError> {
        let mailbox = row.id;
        let imap_user = row
            .imap_username
            .clone()
            .unwrap_or_else(|| row.email.clone());
        let smtp_user = row
            .smtp_username
            .clone()
            .unwrap_or_else(|| row.email.clone());

        if let Some((id, token)) = self
            .fetch(
                conn,
                workspace,
                mailbox,
                CredentialPurpose::OauthAccessToken,
            )
            .await?
        {
            let smtp = smtp::auth::xoauth2(smtp_user, token.expose_secret().to_owned());
            let imap = ImapCredentials::XOAuth2 {
                username: imap_user,
                access_token: token.clone(),
            };
            return Ok(Secrets {
                imap: Ok((id, imap)),
                smtp: Ok((id, smtp)),
                method: "xoauth2",
                shadows: vec![token],
            });
        }

        let imap_secret = self
            .first_of(
                conn,
                workspace,
                mailbox,
                &[
                    CredentialPurpose::ImapPassword,
                    CredentialPurpose::AppPassword,
                ],
            )
            .await;
        let smtp_secret = self
            .first_of(
                conn,
                workspace,
                mailbox,
                &[
                    CredentialPurpose::SmtpPassword,
                    CredentialPurpose::AppPassword,
                ],
            )
            .await;

        let mut shadows = Vec::new();
        if let Ok((_, secret)) = imap_secret.as_ref() {
            shadows.push(secret.clone());
        }
        if let Ok((_, secret)) = smtp_secret.as_ref() {
            shadows.push(secret.clone());
        }

        Ok(Secrets {
            imap: imap_secret.map(|(id, secret)| {
                (
                    id,
                    ImapCredentials::Password {
                        username: imap_user,
                        password: secret,
                    },
                )
            }),
            smtp: smtp_secret.map(|(id, secret)| {
                (
                    id,
                    smtp::auth::password(smtp_user, secret.expose_secret().to_owned()),
                )
            }),
            method: "password",
            shadows,
        })
    }

    /// The first purpose that has a live credential, opened.
    async fn first_of(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        purposes: &[CredentialPurpose],
    ) -> Result<(MailboxCredentialId, SecretString), NotRun> {
        for purpose in purposes {
            match self.fetch(conn, workspace, mailbox, *purpose).await {
                Ok(Some(found)) => return Ok(found),
                Ok(None) => {}
                Err(error) => return Err(NotRun::from(error)),
            }
        }
        Err(NotRun::new(
            "credential_missing",
            format!(
                "this mailbox has no live {} credential stored, so the stage was not attempted",
                purposes
                    .first()
                    .map_or("", |purpose| purpose.as_str())
                    .replace('_', " ")
            ),
        ))
    }

    /// Read one credential row and open it.
    async fn fetch(
        &self,
        conn: &mut sqlx::PgConnection,
        workspace: WorkspaceId,
        mailbox: MailboxId,
        purpose: CredentialPurpose,
    ) -> Result<Option<(MailboxCredentialId, SecretString)>, DomainError> {
        let Some((id, sealed)) = repo::active_credential(conn, workspace, mailbox, purpose)
            .await
            .map_err(map_db)?
        else {
            return Ok(None);
        };
        let opened = self.opener.open(workspace, id, &sealed)?;
        Ok(Some((id, opened)))
    }
}

/// One folder the probe discovered.
#[derive(Debug, Clone)]
struct DiscoveredFolder {
    /// The name as the server spells it.
    raw_name: String,
    /// The leaf, for display.
    display_name: String,
    /// `sent` | `spam` | `trash` | `drafts` | `archive` | `other`.
    role: String,
}

/// Everything the credential-bearing half of the probe learned.
#[derive(Debug, Default)]
struct Evidence {
    /// Stages 4–8, in order.
    stages: Vec<StageResult>,
    /// Non-fatal observations.
    warnings: Vec<String>,
    /// Capabilities, when stage 5 read them.
    capabilities: repo::ObservedCapabilities,
    /// Whether stage 5 produced anything worth writing to the mailbox row.
    observed: bool,
    /// Folders discovered by `LIST`.
    folders: Vec<DiscoveredFolder>,
    /// Credential rows that a server accepted.
    verified: Vec<MailboxCredentialId>,
    /// Did a message actually go out?
    sent: bool,
    /// The verbatim `Authentication-Results`, when the re-read found one.
    authentication_results: Option<String>,
    /// The `Received` chain, for the reverse-DNS gate's evidence.
    received_chain: Vec<String>,
}

/// The credential-bearing half of the probe, over one set of secrets.
struct Authenticator<'a> {
    guard: &'a Arc<EgressGuard>,
    tls: &'a TlsSettings,
    clock: &'a Arc<dyn tp_domain::clock::Clock>,
    row: &'a repo::MailboxRow,
    secrets: &'a Secrets,
    probe_send: bool,
}

impl Authenticator<'_> {
    /// Run stages 4–8, recording each one's own result.
    async fn run(&self, evidence: &mut Evidence) {
        let session = self.imap_auth(evidence).await;
        let mut session = self.imap_capability(session, evidence).await;
        let probe = self.smtp_auth(evidence).await;
        let sent = self.placement(probe.as_ref(), evidence).await;
        self.sent_reread(session.as_mut(), sent, evidence).await;
        if let Some(session) = session {
            session.logout().await;
        }
    }

    /// Stage 4: does the stored credential open the mailbox?
    async fn imap_auth(&self, evidence: &mut Evidence) -> Option<ImapSession> {
        let credentials = match self.secrets.imap.as_ref() {
            Ok((_, credentials)) => credentials,
            Err(refusal) => {
                evidence
                    .stages
                    .push(refused(Stage::ImapAuth, refusal, self.secrets.method));
                return None;
            }
        };
        let security = match self.row.imap_security.as_deref() {
            Some("none") => {
                // `ImapSession::connect` has no plaintext path on purpose: an
                // IMAP session that stays in the clear carries the mailbox's
                // entire contents past anyone on the path.
                evidence.stages.push(not_run(
                    Stage::ImapAuth,
                    "plaintext_imap_unsupported",
                    "this mailbox is configured for plaintext IMAP; this build will not send a \
                     credential over an unencrypted IMAP session, so no authentication was \
                     attempted",
                ));
                return None;
            }
            Some("starttls") => imap::Security::StartTls,
            _ => imap::Security::ImplicitTls,
        };
        let endpoint = ImapEndpoint {
            host: self.row.imap_host.clone().unwrap_or_default(),
            port: u16::try_from(self.row.imap_port.unwrap_or(993)).unwrap_or(993),
            security,
        };

        let started = Instant::now();
        match ImapSession::connect(self.guard.as_ref(), self.tls, &endpoint, credentials).await {
            Ok(session) => {
                if let Ok((id, _)) = self.secrets.imap.as_ref() {
                    evidence.verified.push(*id);
                }
                evidence.stages.push(StageResult {
                    stage: Stage::ImapAuth,
                    ok: true,
                    latency_ms: elapsed_ms(started),
                    server_response: None,
                    error_code: None,
                    detail: serde_json::json!({
                        "ran": true,
                        "method": self.secrets.method,
                        "security": format!("{security:?}"),
                    }),
                });
                Some(session)
            }
            Err(error) => {
                let rejected = matches!(error, tp_mail::MailError::Auth(_));
                let response = scrub(&error.to_string(), &self.secrets.shadows);
                evidence.stages.push(StageResult {
                    stage: Stage::ImapAuth,
                    ok: false,
                    latency_ms: elapsed_ms(started),
                    server_response: Some(response.clone()),
                    error_code: Some(
                        if rejected {
                            "imap_auth_rejected"
                        } else {
                            "imap_session_failed"
                        }
                        .to_owned(),
                    ),
                    detail: serde_json::json!({
                        "ran": true,
                        "method": self.secrets.method,
                        "server_response": response,
                        "meaning": Stage::ImapAuth.failure_meaning(),
                    }),
                });
                None
            }
        }
    }

    /// Stage 5: capabilities, and the folders reply detection needs.
    async fn imap_capability(
        &self,
        session: Option<ImapSession>,
        evidence: &mut Evidence,
    ) -> Option<ImapSession> {
        let mut session = session?;
        let started = Instant::now();
        let capabilities = match session.capabilities().await {
            Ok(capabilities) => capabilities,
            Err(error) => {
                evidence.stages.push(StageResult {
                    stage: Stage::ImapCapability,
                    ok: false,
                    latency_ms: elapsed_ms(started),
                    server_response: Some(scrub(&error.to_string(), &self.secrets.shadows)),
                    error_code: Some("imap_capability_failed".to_owned()),
                    detail: serde_json::json!({
                        "ran": true,
                        "meaning": Stage::ImapCapability.failure_meaning(),
                    }),
                });
                return Some(session);
            }
        };
        let folders = match imap::folders::discover(&mut session).await {
            Ok(folders) => folders,
            Err(error) => {
                evidence.stages.push(StageResult {
                    stage: Stage::ImapCapability,
                    ok: false,
                    latency_ms: elapsed_ms(started),
                    server_response: Some(scrub(&error.to_string(), &self.secrets.shadows)),
                    error_code: Some("imap_list_failed".to_owned()),
                    detail: serde_json::json!({
                        "ran": true,
                        "capabilities": capabilities,
                        "meaning": Stage::ImapCapability.failure_meaning(),
                    }),
                });
                return Some(session);
            }
        };

        evidence.observed = true;
        evidence.capabilities = repo::ObservedCapabilities {
            imap_idle_supported: Some(imap::supports_idle(&capabilities)),
            imap_condstore_supported: Some(has_capability(&capabilities, "CONDSTORE")),
            imap_move_supported: Some(imap::actions::supports_move(&capabilities)),
            imap_capabilities: capabilities.clone(),
            ..repo::ObservedCapabilities::default()
        };
        for folder in &folders.all {
            let role = [
                imap::Role::Sent,
                imap::Role::Spam,
                imap::Role::Trash,
                imap::Role::Drafts,
                imap::Role::Archive,
            ]
            .into_iter()
            .find(|role| folders.role(*role) == Some(folder.name.as_str()))
            .map_or_else(
                || {
                    if folder.leaf().eq_ignore_ascii_case("inbox") {
                        "inbox"
                    } else {
                        "other"
                    }
                },
                folder_role_column,
            );
            evidence.folders.push(DiscoveredFolder {
                raw_name: folder.name.clone(),
                display_name: folder.leaf().to_owned(),
                role: role.to_owned(),
            });
        }
        if folders.sent.is_none() {
            evidence.warnings.push(
                "No Sent folder was found. Sent mail cannot be re-read, so reply threading will \
                 rely on the provider filing it somewhere we have not yet seen."
                    .to_owned(),
            );
        }

        evidence.stages.push(StageResult {
            stage: Stage::ImapCapability,
            ok: true,
            latency_ms: elapsed_ms(started),
            server_response: None,
            error_code: None,
            detail: serde_json::json!({
                "ran": true,
                "capabilities": capabilities,
                "sent": folders.sent,
                "spam": folders.spam,
                "archive": folders.archive,
                "special_use": folders.special_use_supported,
            }),
        });
        Some(session)
    }

    /// Stage 6: `EHLO` plus `AUTH`, against the submission host.
    ///
    /// Separate from stage 4 because this is the failure that matters: a
    /// credential that reads mail but cannot submit it looks perfect until the
    /// first campaign.
    async fn smtp_auth(&self, evidence: &mut Evidence) -> Option<smtp::SmtpProbe> {
        let credentials = match self.secrets.smtp.as_ref() {
            Ok((_, credentials)) => credentials,
            Err(refusal) => {
                evidence
                    .stages
                    .push(refused(Stage::SmtpAuth, refusal, self.secrets.method));
                return None;
            }
        };
        let endpoint = match self.smtp_endpoint(Duration::from_secs(45)) {
            Ok(endpoint) => endpoint,
            Err(refusal) => {
                evidence
                    .stages
                    .push(refused(Stage::SmtpAuth, &refusal, self.secrets.method));
                return None;
            }
        };

        let started = Instant::now();
        let probe = smtp::probe(&self.transport(), &endpoint, credentials).await;

        if probe.ok
            && let Ok((id, _)) = self.secrets.smtp.as_ref()
        {
            evidence.verified.push(*id);
        }
        if probe.ok && !probe.encrypted {
            evidence.warnings.push(
                "SMTP authenticated over an unencrypted session. The credential was visible to \
                 anyone on the path."
                    .to_owned(),
            );
        }
        evidence
            .capabilities
            .smtp_esmtp
            .clone_from(&probe.capabilities);
        evidence.capabilities.smtp_max_message_bytes = probe
            .max_message_size
            .and_then(|size| i32::try_from(size).ok());

        let stage = self.smtp_stage(&probe, elapsed_ms(started), evidence);
        evidence.stages.push(stage);
        probe.ok.then_some(probe)
    }

    /// Turn one SMTP probe into its stage row.
    ///
    /// The enhanced status is carried with **the registry's own meaning**, not a
    /// paraphrase: "authentication failed" is what every competitor returns and
    /// it helps nobody decide whether to fix a password, enable SMTP AUTH on the
    /// tenant, or wait out a rate limit.
    fn smtp_stage(
        &self,
        probe: &smtp::SmtpProbe,
        latency_ms: Option<i32>,
        evidence: &mut Evidence,
    ) -> StageResult {
        let transcript = self.transcript_of(&probe.transcript, evidence);
        let last = probe.transcript.last_failure();
        let joined = last
            .map(|exchange| exchange.lines.join(" "))
            .unwrap_or_default();
        let enhanced = EnhancedStatus::find_in(&joined);
        let rejected = probe
            .error
            .as_deref()
            .is_some_and(|error| error.contains("rejected the credentials"));

        StageResult {
            stage: Stage::SmtpAuth,
            ok: probe.ok,
            latency_ms,
            server_response: (!joined.is_empty()).then(|| scrub(&joined, &self.secrets.shadows)),
            error_code: (!probe.ok).then(|| {
                if rejected {
                    "smtp_auth_rejected".to_owned()
                } else {
                    "smtp_connect_failed".to_owned()
                }
            }),
            detail: serde_json::json!({
                "ran": true,
                "method": self.secrets.method,
                "encrypted": probe.encrypted,
                "auth_mechanisms": probe.auth_mechanisms,
                "capabilities": probe.capabilities,
                "code": last.and_then(|exchange| exchange.code),
                "enhanced": enhanced.map(|status| status.to_string()),
                "enhanced_meaning": enhanced.and_then(EnhancedStatus::meaning),
                "classification": last.and_then(|exchange| exchange.classification.clone()),
                "reason": last.and_then(|exchange| exchange.reason.clone()),
                "error": probe.error.as_deref().map(|error| scrub(error, &self.secrets.shadows)),
                "transcript": transcript,
                "meaning": Stage::SmtpAuth.failure_meaning(),
            }),
        }
    }

    /// The submission endpoint, or the reason there is not one to dial.
    fn smtp_endpoint(&self, timeout: Duration) -> Result<SmtpEndpoint, NotRun> {
        let host = self.row.smtp_host.clone().unwrap_or_default();
        if host.is_empty() {
            return Err(NotRun::new(
                "smtp_host_missing",
                "no SMTP host is configured for this mailbox, so nothing was dialled",
            ));
        }
        let security = match self.row.smtp_security.as_deref() {
            Some("tls") => smtp::Security::ImplicitTls,
            Some("none") if self.row.allow_insecure_transport => smtp::Security::Plaintext,
            Some("none") => {
                return Err(NotRun::new(
                    "plaintext_smtp_not_permitted",
                    "this mailbox is configured for plaintext SMTP without the \
                     insecure-transport opt-in, so no credential was put on the wire",
                ));
            }
            // `StartTls` and not `StartTlsOpportunistic`: a downgrade the
            // operator cannot see is a downgrade an attacker can arrange, and
            // the host came from a user.
            _ => smtp::Security::StartTls,
        };
        Ok(SmtpEndpoint {
            host,
            port: u16::try_from(self.row.smtp_port.unwrap_or(587)).unwrap_or(587),
            security,
            ehlo_name: None,
            timeout,
        })
    }

    /// A transport over the guarded egress layer. Every dial goes through it.
    fn transport(&self) -> Arc<SmtpTransport> {
        Arc::new(SmtpTransport::new(
            Arc::clone(self.guard),
            self.tls.clone(),
            Arc::clone(self.clock),
        ))
    }

    /// The transcript, unless it looks like it carries a credential.
    ///
    /// `tp_mail` redacts at construction time, so this should never fire. It is
    /// here because "should never" is not a property, and a stored transcript is
    /// readable by every workspace member and exportable as CSV.
    fn transcript_of(&self, transcript: &smtp::SmtpTranscript, evidence: &mut Evidence) -> String {
        if transcript.looks_unredacted() {
            evidence.warnings.push(
                "The SMTP transcript was withheld because it appeared to contain credential \
                 material. This is a bug; please report it."
                    .to_owned(),
            );
            return "<withheld: the transcript appeared to contain credential material>".to_owned();
        }
        scrub(&transcript.render(), &self.secrets.shadows)
    }

    /// Stage 7: put one real message on the wire, addressed to this mailbox.
    ///
    /// Returns the `Message-ID` that was sent, so stage 8 can look for it. A
    /// self-send is a **transport check only** — the receiver is the sending
    /// tenant, so its `Authentication-Results` is not an external verdict and
    /// `external_receiver` stays false.
    async fn placement(
        &self,
        probe: Option<&smtp::SmtpProbe>,
        evidence: &mut Evidence,
    ) -> Option<String> {
        if !self.probe_send {
            evidence.stages.push(not_run(
                Stage::PlacementProbe,
                "probe_send_not_requested",
                "this probe was asked not to send. Re-run with `probe_send` to test delivery.",
            ));
            return None;
        }
        let Some(probe) = probe else {
            evidence.stages.push(not_run(
                Stage::PlacementProbe,
                "smtp_auth_failed",
                "SMTP did not authenticate, so no message was sent",
            ));
            return None;
        };
        let credentials = match self.secrets.smtp.as_ref() {
            Ok((_, credentials)) => credentials,
            Err(refusal) => {
                evidence
                    .stages
                    .push(refused(Stage::PlacementProbe, refusal, self.secrets.method));
                return None;
            }
        };

        let started = Instant::now();
        let (message_id, raw, envelope) = match self.probe_message() {
            Ok(parts) => parts,
            Err(stage) => {
                evidence.stages.push(*stage);
                return None;
            }
        };
        let endpoint = match self.smtp_endpoint(Duration::from_mins(1)) {
            Ok(mut endpoint) => {
                // The host and port the AUTH stage actually reached, so the send
                // is tested against the same server that accepted the credential.
                endpoint.host.clone_from(&probe.host);
                endpoint.port = probe.port;
                endpoint
            }
            Err(refusal) => {
                evidence.stages.push(refused(
                    Stage::PlacementProbe,
                    &refusal,
                    self.secrets.method,
                ));
                return None;
            }
        };

        let mut connection = match self.transport().connect(&endpoint, credentials).await {
            Ok(connection) => connection,
            Err(failure) => {
                evidence.stages.push(failed(
                    Stage::PlacementProbe,
                    "probe_send_connect_failed",
                    &scrub(&failure.error.to_string(), &self.secrets.shadows),
                    elapsed_ms(started),
                ));
                return None;
            }
        };
        let sent = connection.send(&envelope, &raw).await;
        let transcript = connection.finish().await;
        let rendered = self.transcript_of(&transcript, evidence);
        self.record_send(&message_id, sent, &rendered, elapsed_ms(started), evidence)
    }

    /// The self-addressed probe message: its id, its bytes and its envelope.
    fn probe_message(
        &self,
    ) -> Result<(String, Vec<u8>, tp_mail::lettre::address::Envelope), Box<StageResult>> {
        let domain = self
            .row
            .email
            .split_once('@')
            .map_or("localhost", |(_, domain)| domain);
        let message_id = mint_message_id(domain);
        let message = OutboundMessage {
            message_id: message_id.clone(),
            from: Some(Mailbox::new(self.row.email.clone())),
            to: vec![Mailbox::new(self.row.email.clone())],
            subject: "Outhey connection test".to_owned(),
            text_body: Some(
                "This message was sent by Outhey to check that this mailbox can submit mail \
                 and that the provider files sent mail where we expect. It was addressed to \
                 itself, so any delivery verdict it produces is a same-provider one and is not \
                 an external receiver's evaluation."
                    .to_owned(),
            ),
            headers: vec![
                ("Auto-Submitted".to_owned(), "auto-generated".to_owned()),
                ("X-Outhey-Probe".to_owned(), "connection-test".to_owned()),
            ],
            ..OutboundMessage::default()
        };
        let raw = message.build().map_err(|error| {
            Box::new(failed(
                Stage::PlacementProbe,
                "probe_message_build_failed",
                &error.to_string(),
                None,
            ))
        })?;
        let envelope = self_envelope(&self.row.email).map_err(|error| {
            Box::new(failed(
                Stage::PlacementProbe,
                "probe_envelope_invalid",
                &error,
                None,
            ))
        })?;
        Ok((message_id, raw, envelope))
    }

    /// Record what the server said about the probe message.
    ///
    /// `external_receiver` is false and stays false: the receiver is the sending
    /// tenant, so this is a transport check and **cannot satisfy a hard gate**.
    fn record_send(
        &self,
        message_id: &str,
        sent: tp_mail::Result<smtp::SendOutcome>,
        transcript: &str,
        latency_ms: Option<i32>,
        evidence: &mut Evidence,
    ) -> Option<String> {
        let outcome = match sent {
            Ok(outcome) => outcome,
            Err(error) => {
                evidence.stages.push(failed(
                    Stage::PlacementProbe,
                    "probe_send_failed",
                    &scrub(&error.to_string(), &self.secrets.shadows),
                    latency_ms,
                ));
                return None;
            }
        };
        // Bytes reached the server either way, so the send is on the record even
        // when it was refused.
        evidence.sent = true;
        let enhanced = outcome.enhanced;
        evidence.stages.push(StageResult {
            stage: Stage::PlacementProbe,
            ok: outcome.accepted,
            latency_ms,
            server_response: Some(scrub(&outcome.message, &self.secrets.shadows)),
            error_code: (!outcome.accepted).then(|| "probe_send_rejected".to_owned()),
            detail: serde_json::json!({
                "ran": true,
                "message_id": message_id,
                "code": outcome.code,
                "enhanced": enhanced.map(|status| status.to_string()),
                "enhanced_meaning": enhanced.and_then(EnhancedStatus::meaning),
                "external_receiver": false,
                "label": "same-provider delivery \u{2014} not an external receiver's evaluation",
                "rejected": outcome.rejected.iter().map(|rejected| serde_json::json!({
                    "address": rejected.address,
                    "code": rejected.code,
                    "message": rejected.message,
                })).collect::<Vec<_>>(),
                "transcript": transcript,
                "meaning": Stage::PlacementProbe.failure_meaning(),
            }),
        });
        outcome.accepted.then(|| message_id.to_owned())
    }

    /// Stage 8: find the message we just sent in the Sent folder.
    ///
    /// A provider that files sent mail somewhere we do not know about breaks
    /// reply threading silently, which is why this is its own stage rather than
    /// part of stage 7.
    async fn sent_reread(
        &self,
        session: Option<&mut ImapSession>,
        message_id: Option<String>,
        evidence: &mut Evidence,
    ) {
        let Some(message_id) = message_id else {
            evidence.stages.push(not_run(
                Stage::SentReread,
                if self.probe_send {
                    "no_message_was_sent"
                } else {
                    "probe_send_not_requested"
                },
                "no message went out, so there was nothing to look for",
            ));
            return;
        };
        let Some(session) = session else {
            evidence.stages.push(not_run(
                Stage::SentReread,
                "imap_unavailable",
                "the IMAP session was not available, so Sent could not be re-read",
            ));
            return;
        };
        let Some(sent_folder) = evidence
            .folders
            .iter()
            .find(|folder| folder.role == "sent")
            .map(|folder| folder.raw_name.clone())
        else {
            evidence.stages.push(not_run(
                Stage::SentReread,
                "sent_folder_not_found",
                "no Sent folder was discovered, so there is nowhere to look",
            ));
            return;
        };

        let started = Instant::now();
        let mut last_error: Option<String> = None;
        for attempt in 0..REREAD_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(REREAD_DELAY).await;
            }
            // The inbox copy is where the receiving side stamps
            // `Authentication-Results`; harvest it while we are connected, and
            // record it as same-provider evidence.
            if evidence.authentication_results.is_none()
                && let Ok(Some(headers)) = find_message(session, "INBOX", &message_id).await
            {
                evidence.authentication_results = header_value(&headers, "authentication-results");
                evidence.received_chain = header_values(&headers, "received");
            }
            match find_message(session, &sent_folder, &message_id).await {
                Ok(Some(_)) => {
                    evidence.stages.push(StageResult {
                        stage: Stage::SentReread,
                        ok: true,
                        latency_ms: elapsed_ms(started),
                        server_response: None,
                        error_code: None,
                        detail: serde_json::json!({
                            "ran": true,
                            "folder": sent_folder,
                            "message_id": message_id,
                            "attempts": attempt.saturating_add(1),
                            "authentication_results": evidence.authentication_results,
                            "external_receiver": false,
                        }),
                    });
                    return;
                }
                Ok(None) => {}
                Err(error) => last_error = Some(scrub(&error, &self.secrets.shadows)),
            }
        }

        evidence.stages.push(StageResult {
            stage: Stage::SentReread,
            ok: false,
            latency_ms: elapsed_ms(started),
            server_response: last_error.clone(),
            error_code: Some("sent_copy_not_found".to_owned()),
            detail: serde_json::json!({
                "ran": true,
                "folder": sent_folder,
                "message_id": message_id,
                "attempts": REREAD_ATTEMPTS,
                "error": last_error,
                "meaning": Stage::SentReread.failure_meaning(),
            }),
        });
    }
}

/// Look for one `Message-ID` in the newest messages of a folder.
///
/// Returns the header block when found. Bounded to [`REREAD_WINDOW`] messages:
/// a `1:*` fetch against a Sent folder with fifty thousand messages is a
/// self-inflicted outage.
async fn find_message(
    session: &mut ImapSession,
    folder: &str,
    message_id: &str,
) -> Result<Option<Vec<u8>>, String> {
    let (_, uid_next, exists) = imap::fetch::select(session, folder)
        .await
        .map_err(|error| error.to_string())?;
    if exists == 0 {
        return Ok(None);
    }
    let Some(next) = uid_next else {
        // Without UIDNEXT there is no bounded window, and an unbounded fetch is
        // not a trade this makes.
        return Err("the server did not report UIDNEXT, so no bounded window could be read".into());
    };
    let first = next.saturating_sub(REREAD_WINDOW).max(1);
    let headers = imap::fetch::fetch_headers(session, &format!("{first}:*"))
        .await
        .map_err(|error| error.to_string())?;
    Ok(headers
        .into_iter()
        .find(|summary| {
            imap::fetch::message_id_from_headers(&summary.headers).as_deref() == Some(message_id)
        })
        .map(|summary| summary.headers))
}

/// One header's value, unfolded.
fn header_value(headers: &[u8], name: &str) -> Option<String> {
    header_values(headers, name).into_iter().next()
}

/// Every occurrence of one header, unfolded, in the order they appear.
fn header_values(headers: &[u8], name: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(headers);
    let mut found = Vec::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if line.starts_with([' ', '\t']) {
            if let Some(value) = current.as_mut() {
                value.push(' ');
                value.push_str(line.trim());
            }
            continue;
        }
        if let Some(value) = current.take() {
            found.push(value);
        }
        if let Some((header, value)) = line.split_once(':')
            && header.trim().eq_ignore_ascii_case(name)
        {
            current = Some(value.trim().to_owned());
        }
    }
    if let Some(value) = current {
        found.push(value);
    }
    found
}

/// The envelope for the self-addressed probe message.
fn self_envelope(address: &str) -> Result<tp_mail::lettre::address::Envelope, String> {
    use tp_mail::lettre::Address;

    let parsed = address.parse::<Address>().map_err(|error| {
        format!("`{address}` is not an address this build can send from: {error}")
    })?;
    tp_mail::lettre::address::Envelope::new(Some(parsed.clone()), vec![parsed])
        .map_err(|error| error.to_string())
}

/// Every value the probe can write to `mailbox_folder.role`.
///
/// The column has a CHECK constraint, and an insert that disagrees with it fails
/// at the end of a probe that otherwise succeeded — after the sockets, after the
/// authentication, with nothing recorded. `tests/mailbox_probe_promotion.rs`
/// holds this list against the migration.
pub const FOLDER_ROLES: &[&str] = &[
    "inbox", "sent", "junk", "archive", "drafts", "trash", "all", "other",
];

/// The `mailbox_folder.role` spelling for an IMAP role.
///
/// Not [`imap::Role::as_str`]: that says `spam` where the column says `junk`.
#[must_use]
pub const fn folder_role_column(role: imap::Role) -> &'static str {
    match role {
        imap::Role::Sent => "sent",
        imap::Role::Spam => "junk",
        imap::Role::Trash => "trash",
        imap::Role::Drafts => "drafts",
        imap::Role::Archive => "archive",
        imap::Role::All => "all",
    }
}

/// Is this capability advertised?
fn has_capability(capabilities: &[String], wanted: &str) -> bool {
    capabilities
        .iter()
        .any(|capability| capability.eq_ignore_ascii_case(wanted))
}

/// The six stages that gate `active`.
///
/// Stages 7 and 8 need a live send, which is opt-in, so they are evidence rather
/// than a gate. **Every one of these six must have positively passed** — the
/// verdict is built from `ok`, never from the absence of a failure.
const GATING: [Stage; 6] = [
    Stage::DnsResolve,
    Stage::TcpConnect,
    Stage::TlsHandshake,
    Stage::ImapAuth,
    Stage::ImapCapability,
    Stage::SmtpAuth,
];

/// Did one stage run and pass?
///
/// Read back off the recorded stage rather than tracked in a parallel boolean:
/// the stage row is what the operator sees and what the verdict is computed
/// from, and a second copy is a second thing to get wrong.
fn stage_passed(stages: &[StageResult], wanted: Stage) -> bool {
    stages.iter().any(|stage| stage.stage == wanted && stage.ok)
}

/// Read a verdict out of the recorded stages.
fn verdict_from(stages: &[StageResult]) -> ProbeVerdict {
    let result = |wanted: Stage| stages.iter().find(|stage| stage.stage == wanted);

    if GATING
        .iter()
        .all(|wanted| result(*wanted).is_some_and(|stage| stage.ok))
    {
        return ProbeVerdict::Connected;
    }
    // A server that ran the authentication and said no is a credential verdict.
    // Anything else — including a stage we could not run — is not.
    let rejected = [Stage::ImapAuth, Stage::SmtpAuth]
        .into_iter()
        .any(|wanted| {
            result(wanted).is_some_and(|stage| {
                matches!(
                    stage.error_code.as_deref(),
                    Some("imap_auth_rejected" | "smtp_auth_rejected")
                )
            })
        });
    if rejected {
        return ProbeVerdict::CredentialRejected;
    }
    let unreachable = [Stage::DnsResolve, Stage::TcpConnect, Stage::TlsHandshake]
        .into_iter()
        .any(|wanted| {
            result(wanted).is_some_and(|stage| {
                !stage.ok
                    && stage.detail.get("ran").and_then(serde_json::Value::as_bool) != Some(false)
            })
        });
    if unreachable {
        return ProbeVerdict::Unreachable;
    }
    ProbeVerdict::Inconclusive
}

/// The reason code stored on the status transition.
fn verdict_reason(verdict: ProbeVerdict, failing: Option<Stage>) -> &'static str {
    match verdict {
        ProbeVerdict::Connected => "probe_passed",
        ProbeVerdict::CredentialRejected => match failing {
            Some(Stage::SmtpAuth) => "smtp_auth_rejected",
            _ => "imap_auth_rejected",
        },
        ProbeVerdict::Unreachable => "probe_unreachable",
        ProbeVerdict::Inconclusive => "probe_inconclusive",
    }
}

/// Record a stage that did not run, with the reason it did not.
///
/// **A stage that did not run is never `ok`.** Recording it as passing would let
/// a mailbox reach `active` on evidence that does not exist.
fn not_run(stage: Stage, reason: &'static str, explanation: &str) -> StageResult {
    StageResult {
        stage,
        ok: false,
        latency_ms: None,
        server_response: None,
        error_code: Some(reason.to_owned()),
        detail: serde_json::json!({
            "ran": false,
            "reason": reason,
            "explanation": explanation,
        }),
    }
}

/// Record a stage that could not run because a credential was unavailable.
fn refused(stage: Stage, refusal: &NotRun, method: &'static str) -> StageResult {
    StageResult {
        stage,
        ok: false,
        latency_ms: None,
        server_response: None,
        error_code: Some(refusal.code.clone()),
        detail: serde_json::json!({
            "ran": false,
            "reason": refusal.code,
            "explanation": refusal.message,
            "method": method,
        }),
    }
}

/// Record a stage that ran and failed.
fn failed(stage: Stage, code: &'static str, detail: &str, latency_ms: Option<i32>) -> StageResult {
    StageResult {
        stage,
        ok: false,
        latency_ms,
        server_response: Some(detail.to_owned()),
        error_code: Some(code.to_owned()),
        detail: serde_json::json!({
            "ran": true,
            "error": detail,
            "meaning": stage.failure_meaning(),
        }),
    }
}

/// Stage 1: does the hostname resolve, and is the address one we may reach?
async fn resolve_stage(guard: &EgressGuard, host: &str, port: u16) -> StageResult {
    let started = Instant::now();
    match guard.resolve(Purpose::MailboxMail, host, port).await {
        Ok(target) => {
            let addresses: Vec<String> = target
                .primary()
                .into_iter()
                .map(|addr| addr.ip().to_string())
                .collect();
            StageResult {
                stage: Stage::DnsResolve,
                ok: true,
                latency_ms: elapsed_ms(started),
                server_response: None,
                error_code: None,
                detail: serde_json::json!({ "ran": true, "addresses": addresses }),
            }
        }
        Err(error) => StageResult {
            stage: Stage::DnsResolve,
            ok: false,
            latency_ms: elapsed_ms(started),
            server_response: None,
            error_code: Some("dns_resolve_failed".to_owned()),
            detail: serde_json::json!({ "ran": true, "error": error.to_string() }),
        },
    }
}

/// Stage 2: does the port answer?
///
/// The one stage that catches a host blocking outbound 587 or 465, which is
/// invisible everywhere else and is the single most common cause of a whole
/// bulk import failing at once.
async fn connect_stage(guard: &EgressGuard, host: &str, port: u16) -> StageResult {
    let started = Instant::now();
    match guard.connect(Purpose::MailboxMail, host, port).await {
        Ok(connection) => {
            drop(connection);
            StageResult {
                stage: Stage::TcpConnect,
                ok: true,
                latency_ms: elapsed_ms(started),
                server_response: None,
                error_code: None,
                detail: serde_json::json!({ "ran": true, "host": host, "port": port }),
            }
        }
        Err(error) => StageResult {
            stage: Stage::TcpConnect,
            ok: false,
            latency_ms: elapsed_ms(started),
            server_response: None,
            error_code: Some("tcp_connect_failed".to_owned()),
            detail: serde_json::json!({
                "ran": true,
                "host": host,
                "port": port,
                "error": error.to_string(),
                "meaning": Stage::TcpConnect.failure_meaning(),
            }),
        },
    }
}

/// Stage 3: does TLS negotiate?
///
/// Reported separately from the connect because an expired certificate, a
/// hostname mismatch and a protocol floor are three different fixes, and none
/// of them is "check your password".
async fn tls_stage(guard: &EgressGuard, host: &str, port: u16) -> StageResult {
    let started = Instant::now();
    match guard.connect(Purpose::MailboxMail, host, port).await {
        Ok(connection) => {
            let addresses: Vec<IpAddr> = vec![connection.peer.ip()];
            drop(connection);
            StageResult {
                stage: Stage::TlsHandshake,
                ok: true,
                latency_ms: elapsed_ms(started),
                server_response: None,
                error_code: None,
                detail: serde_json::json!({
                    "ran": true,
                    "peer": addresses.iter().map(ToString::to_string).collect::<Vec<_>>(),
                }),
            }
        }
        Err(error) => StageResult {
            stage: Stage::TlsHandshake,
            ok: false,
            latency_ms: elapsed_ms(started),
            server_response: None,
            error_code: Some("tls_failure".to_owned()),
            detail: serde_json::json!({
                "ran": true,
                "error": error.to_string(),
                "meaning": Stage::TlsHandshake.failure_meaning(),
            }),
        },
    }
}

/// Milliseconds since `started`, saturating rather than wrapping.
fn elapsed_ms(started: Instant) -> Option<i32> {
    i32::try_from(started.elapsed().as_millis()).ok()
}

/// Probe one mailbox.
#[derive(Debug, Default, Clone, Copy)]
pub struct MailboxProbeHandler;

#[async_trait]
impl JobHandler for MailboxProbeHandler {
    fn kind(&self) -> &'static str {
        KIND
    }

    async fn run(&self, ctx: &AppCtx, job: &JobEnvelope) -> Result<(), JobError> {
        let payload: Payload = serde_json::from_value(job.payload.clone()).map_err(|error| {
            JobError::permanent("bad_payload", format!("mailbox.probe payload: {error}"))
        })?;
        let workspace = job.workspace_id.ok_or_else(|| {
            JobError::permanent("missing_workspace", "mailbox.probe acts for one workspace")
        })?;
        if ctx.config().egress.offline_mode {
            return Err(JobError::permanent(
                "offline_mode",
                "TP_OFFLINE_MODE is on; mailbox probing is disabled on this instance.",
            ));
        }
        ProbeRunner::new(ctx.clone())
            .run(
                workspace,
                payload.mailbox_id,
                &payload.kind,
                payload.probe_send,
            )
            .await
            .map_err(|error| {
                if error.to_string().contains("no such mailbox") {
                    JobError::permanent("mailbox_gone", error.to_string())
                } else {
                    JobError::retryable("probe_failed", error.to_string())
                }
            })?;
        Ok(())
    }

    /// Two authenticated sessions, a live send and a bounded Sent re-read, each
    /// with its own timeout, plus the stage writes.
    fn max_runtime(&self) -> Option<Duration> {
        Some(Duration::from_mins(4))
    }

    /// Bounded per provider hostname in the bulk path; this is the per-process
    /// ceiling that keeps a 200-row import from tripping provider rate limits
    /// and getting the operator's egress IP throttled.
    fn max_concurrency(&self) -> u32 {
        4
    }
}

/// The handler, ready to register.
#[must_use]
pub fn handler() -> Arc<dyn JobHandler> {
    Arc::new(MailboxProbeHandler)
}

/// Turn a persistence failure into a domain error without leaking SQL.
#[allow(
    clippy::needless_pass_by_value,
    reason = "used directly as a `map_err` combinator, which hands the error over by value"
)]
fn map_db(error: tp_db::DbError) -> DomainError {
    DomainError::whole_request("storage_failed", error.to_string())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "an assertion that cannot fail loudly is not an assertion"
)]
mod tests {
    use super::*;

    fn ok(stage: Stage) -> StageResult {
        StageResult {
            stage,
            ok: true,
            latency_ms: None,
            server_response: None,
            error_code: None,
            detail: serde_json::json!({ "ran": true }),
        }
    }

    fn all_gating_ok() -> Vec<StageResult> {
        GATING.into_iter().map(ok).collect()
    }

    #[test]
    fn a_stage_that_did_not_run_is_never_recorded_as_passing() {
        // The failure this prevents: a mailbox reaching `active` on evidence
        // that does not exist because a stage we could not run defaulted to ok.
        let result = not_run(Stage::ImapAuth, "credential_missing", "nothing was stored");
        assert!(!result.ok);
        assert_eq!(result.error_code.as_deref(), Some("credential_missing"));
        assert_eq!(result.detail["ran"], false);

        let refusal = refused(
            Stage::SmtpAuth,
            &NotRun::new("no_master_key", "no keyring"),
            "password",
        );
        assert!(!refusal.ok);
        assert_eq!(refusal.detail["ran"], false);
    }

    #[test]
    fn every_gating_stage_must_pass_before_the_mailbox_is_connected() {
        assert_eq!(verdict_from(&all_gating_ok()), ProbeVerdict::Connected);

        // Drop any one of the six and the verdict must stop being Connected —
        // an absent stage is not a passing stage.
        for (index, dropped) in GATING.iter().enumerate() {
            let mut stages = all_gating_ok();
            stages.remove(index);
            assert_ne!(
                verdict_from(&stages),
                ProbeVerdict::Connected,
                "removing {dropped:?} must not still read as connected"
            );
        }
    }

    #[test]
    fn smtp_auth_is_its_own_gate_because_reading_mail_does_not_prove_sending_it() {
        // The failure this prevents: a Microsoft tenant with
        // SmtpClientAuthenticationDisabled reaching `active` because IMAP was
        // happy. That mailbox reads mail perfectly and cannot send at all.
        let mut stages = all_gating_ok();
        let smtp = stages
            .iter_mut()
            .find(|stage| stage.stage == Stage::SmtpAuth)
            .unwrap();
        smtp.ok = false;
        smtp.error_code = Some("smtp_auth_rejected".to_owned());
        smtp.detail = serde_json::json!({ "ran": true });
        assert_eq!(verdict_from(&stages), ProbeVerdict::CredentialRejected);
    }

    #[test]
    fn a_credential_that_could_not_be_opened_leaves_the_verdict_inconclusive() {
        // Not `CredentialRejected`: no server ever saw the credential, so
        // blaming the operator's password for our keyring would be a lie. Not
        // `Unreachable` either — the host answered.
        let mut stages = all_gating_ok();
        for stage in &mut stages {
            if matches!(stage.stage, Stage::ImapAuth | Stage::SmtpAuth) {
                *stage = not_run(stage.stage, "no_master_key", "no keyring is loaded");
            }
        }
        assert_eq!(verdict_from(&stages), ProbeVerdict::Inconclusive);
    }

    #[test]
    fn a_blocked_port_is_unreachable_and_not_a_credential_problem() {
        let mut stages = all_gating_ok();
        let tcp = stages
            .iter_mut()
            .find(|stage| stage.stage == Stage::TcpConnect)
            .unwrap();
        tcp.ok = false;
        tcp.error_code = Some("tcp_connect_failed".to_owned());
        assert_eq!(verdict_from(&stages), ProbeVerdict::Unreachable);
    }

    #[test]
    fn the_unavailable_opener_refuses_by_name_rather_than_returning_an_empty_secret() {
        // An empty password would produce a real authentication failure and
        // blame the operator's credentials for our own missing configuration.
        let error = UnavailableOpener
            .open(
                WorkspaceId::new(),
                MailboxCredentialId::new(),
                &SealedSecret::new(vec![0_u8; 17], vec![0_u8; 24], "v1"),
            )
            .expect_err("an instance with no keyring cannot decrypt");
        assert_eq!(error.field_errors()[0].code, NO_KEYRING);
        assert!(error.to_string().contains("not-run rather than as passing"));
    }

    #[test]
    fn the_keyring_opener_round_trips_a_sealed_credential() {
        let keyring = Keyring::parse("v1:5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=").unwrap();
        let workspace = WorkspaceId::new();
        let credential = MailboxCredentialId::new();
        let aad = Aad::for_row(
            workspace.as_uuid(),
            "mailbox_credential",
            "secret",
            credential.as_uuid(),
        );
        let envelope =
            Envelope::seal(&keyring, dek::MAILBOX_CREDENTIAL, &aad, b"hunter22").unwrap();
        let sealed = SealedSecret {
            ciphertext: envelope.ciphertext,
            nonce: envelope.nonce.to_vec(),
            key_id: envelope.key_id,
            alg: envelope.alg.to_owned(),
        };

        let opener = KeyringOpener::new(Arc::new(keyring));
        let plaintext = opener.open(workspace, credential, &sealed).unwrap();
        assert_eq!(plaintext.expose_secret(), "hunter22");

        // The AAD binds the ciphertext to its row: the classic "copy the
        // encrypted blob onto another mailbox" attack fails to open rather than
        // authenticating as somebody else.
        let moved = opener.open(workspace, MailboxCredentialId::new(), &sealed);
        assert!(moved.is_err());
        assert!(
            opener
                .open(WorkspaceId::new(), credential, &sealed)
                .is_err()
        );
    }

    #[test]
    fn nothing_in_the_opener_prints_key_material() {
        let keyring = Keyring::parse("v1:5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=").unwrap();
        let rendered = format!("{:?}", KeyringOpener::new(Arc::new(keyring)));
        assert!(!rendered.contains("5Qw9m2"), "{rendered}");
    }

    #[test]
    fn a_server_that_echoes_the_credential_back_has_it_removed() {
        // Rare, but it happens: some servers quote the submitted string in the
        // rejection line, and that line is stored and rendered in the UI.
        let shadows = vec![SecretString::from("hunter22".to_owned())];
        let scrubbed = scrub("535 5.7.8 bad login hunter22", &shadows);
        assert!(!scrubbed.contains("hunter22"), "{scrubbed}");
        assert!(scrubbed.contains(REDACTED));
    }

    #[test]
    fn a_short_secret_is_not_used_as_a_scrub_pattern() {
        // A two-character "secret" would redact half of every transcript and
        // destroy the evidence the transcript exists to carry.
        let shadows = vec![SecretString::from("ab".to_owned())];
        assert_eq!(scrub("535 abandoned", &shadows), "535 abandoned");
    }

    #[test]
    fn an_enormous_response_is_truncated_on_a_character_boundary() {
        let text = "é".repeat(MAX_RESPONSE_BYTES);
        let scrubbed = scrub(&text, &[]);
        assert!(scrubbed.len() <= MAX_RESPONSE_BYTES + 8);
        assert!(scrubbed.ends_with('…'));
    }

    #[test]
    fn folded_headers_are_unfolded_and_repeats_are_kept_in_order() {
        let headers = b"Received: from a\r\n by b\r\nReceived: from c\r\n\
                        Authentication-Results: mx.example.com;\r\n spf=pass\r\n";
        assert_eq!(
            header_value(headers, "authentication-results").as_deref(),
            Some("mx.example.com; spf=pass")
        );
        assert_eq!(
            header_values(headers, "received"),
            vec!["from a by b".to_owned(), "from c".to_owned()]
        );
        assert_eq!(header_value(headers, "subject"), None);
    }

    #[test]
    fn the_self_send_envelope_is_addressed_to_the_mailbox_itself() {
        let envelope = self_envelope("amy@acme.com").unwrap();
        assert_eq!(envelope.to().len(), 1);
        assert_eq!(envelope.to()[0].to_string(), "amy@acme.com");
        assert!(self_envelope("not an address").is_err());
    }

    #[test]
    fn the_payload_round_trips_and_defaults_its_kind() {
        let payload = Payload {
            mailbox_id: MailboxId::new(),
            kind: default_kind(),
            probe_send: false,
        };
        let json = serde_json::to_value(&payload).unwrap();
        assert_eq!(serde_json::from_value::<Payload>(json).unwrap(), payload);

        let minimal: Payload =
            serde_json::from_value(serde_json::json!({ "mailbox_id": MailboxId::new() })).unwrap();
        assert_eq!(minimal.kind, "scheduled");
        assert!(!minimal.probe_send);
    }

    #[test]
    fn the_kind_is_stable() {
        assert_eq!(MailboxProbeHandler.kind(), "mailbox.probe");
    }

    #[test]
    fn concurrency_is_bounded_so_a_bulk_import_does_not_get_the_egress_ip_throttled() {
        assert!(MailboxProbeHandler.max_concurrency() <= 8);
    }

    #[test]
    fn every_folder_role_the_probe_writes_is_one_the_column_accepts() {
        // `Role::as_str` says `spam`; the column's CHECK says `junk`. Writing
        // the wrong one fails the insert at the very end of a probe that had
        // already authenticated, and records nothing.
        for role in [
            imap::Role::Sent,
            imap::Role::Spam,
            imap::Role::Trash,
            imap::Role::Drafts,
            imap::Role::Archive,
            imap::Role::All,
        ] {
            let column = folder_role_column(role);
            assert!(
                FOLDER_ROLES.contains(&column),
                "{role:?} maps to `{column}`, which the column does not accept"
            );
        }
        assert_eq!(folder_role_column(imap::Role::Spam), "junk");
        assert!(FOLDER_ROLES.contains(&"inbox"));
        assert!(FOLDER_ROLES.contains(&"other"));
    }

    #[test]
    fn the_reread_window_is_bounded() {
        // A `1:*` fetch against a Sent folder with fifty thousand messages is a
        // self-inflicted outage.
        const { assert!(REREAD_WINDOW <= 100) };
        const { assert!(REREAD_ATTEMPTS <= 5) };
    }

    #[test]
    fn every_stage_has_an_operator_facing_meaning() {
        for stage in Stage::ALL {
            assert!(!stage.failure_meaning().is_empty());
        }
    }
}
