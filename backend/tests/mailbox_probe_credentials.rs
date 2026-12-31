//! The seam the eight-stage probe was missing: loading the stored credential.
//!
//! Before this pass `jobs::mailbox_probe` called its opener with a **dummy**
//! sealed value purely to harvest the refusal string, then recorded IMAP AUTH,
//! SMTP AUTH, placement and the Sent re-read as not-run. A mailbox was created,
//! its credential was sealed and stored, and it sat in `setup_pending` forever.
//!
//! What is proven here, with no database and no provider:
//!
//! 1. **The probe opens exactly what the connect path sealed.** The test
//!    reproduces `v1/mailboxes.rs::seal_and_store_credentials` byte for byte —
//!    same field spec, same AAD — and hands the result to the probe's
//!    [`KeyringOpener`]. A drift on either side fails here rather than as four
//!    permanently not-run stages in production.
//! 2. **The AAD binding holds.** A ciphertext copied onto another credential
//!    row, or into another workspace, does not open. That is a second tenancy
//!    check underneath RLS, and it is the reason the credential row's own id is
//!    part of the opener's signature.
//! 3. **Nothing prints a credential.** Every type that touches one on this path
//!    is rendered with `{:?}` and checked.
//! 4. **An instance with no keyring refuses by name** rather than authenticating
//!    with an empty string — which would produce a real authentication failure
//!    and blame the operator's password for a configuration fault of ours.
//!
//! What is **not** proven here: no IMAP or SMTP server was contacted by any test
//! in this file, and none can be from this environment.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. `print_stderr` is
// allowed so a database-gated skip announces itself: a skip nobody can see is
// indistinguishable from a pass.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::Arc;

use secrecy::ExposeSecret as _;
use tp_app::jobs::mailbox_probe::{KeyringOpener, NO_KEYRING, SecretOpener, UnavailableOpener};
use tp_db::crypto::dek;
use tp_db::crypto::envelope::{Aad, Envelope};
use tp_db::crypto::master::Keyring;
use tp_db::repo::domain::SealedSecret;
use tp_db::repo::mailbox::{CredentialPurpose, MailboxCredentialId};
use tp_domain::ids::{MailboxId, WorkspaceId};

/// A keyring with one version, as a single-key instance has.
fn keyring() -> Arc<Keyring> {
    Arc::new(
        Keyring::parse("v1:5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=")
            .expect("a well-formed single-version keyring parses"),
    )
}

/// Exactly what `POST /mailboxes/imap` writes into `mailbox_credential`.
///
/// Deliberately duplicated rather than called: the point of this test is that
/// the two sides agree, and a test that calls the writer proves only that a
/// function is its own inverse.
fn seal_as_the_connect_path_does(
    keyring: &Keyring,
    workspace: WorkspaceId,
    credential: MailboxCredentialId,
    plaintext: &[u8],
) -> SealedSecret {
    let aad = Aad::for_row(
        workspace.as_uuid(),
        "mailbox_credential",
        "secret",
        credential.as_uuid(),
    );
    let envelope = Envelope::seal(keyring, dek::MAILBOX_CREDENTIAL, &aad, plaintext)
        .expect("a credential seals under a healthy keyring");
    SealedSecret {
        ciphertext: envelope.ciphertext,
        nonce: envelope.nonce.to_vec(),
        key_id: envelope.key_id,
        alg: envelope.alg.to_owned(),
    }
}

#[test]
fn the_probe_opens_what_the_connect_path_sealed() {
    // The whole bug in one assertion: this returning `Err` is what left four
    // probe stages permanently not-run and every mailbox in `setup_pending`.
    let keyring = keyring();
    let workspace = WorkspaceId::new();
    let credential = MailboxCredentialId::new();
    let sealed = seal_as_the_connect_path_does(&keyring, workspace, credential, b"hunter22");

    let opened = KeyringOpener::new(Arc::clone(&keyring))
        .open(workspace, credential, &sealed)
        .expect("the probe opens the credential the connect path stored");
    assert_eq!(opened.expose_secret(), "hunter22");
}

#[test]
fn a_credential_moved_between_rows_or_workspaces_does_not_open() {
    // The classic "swap the encrypted blob" attack against naive column
    // encryption. Decryption therefore *proves* the row's tenant: a second,
    // independent check sitting on top of RLS.
    let keyring = keyring();
    let workspace = WorkspaceId::new();
    let credential = MailboxCredentialId::new();
    let sealed = seal_as_the_connect_path_does(&keyring, workspace, credential, b"hunter22");
    let opener = KeyringOpener::new(keyring);

    assert!(
        opener
            .open(workspace, MailboxCredentialId::new(), &sealed)
            .is_err(),
        "a ciphertext copied onto another credential row opened"
    );
    assert!(
        opener
            .open(WorkspaceId::new(), credential, &sealed)
            .is_err(),
        "a ciphertext copied into another workspace opened"
    );
}

#[test]
fn a_credential_sealed_under_a_version_this_instance_lost_does_not_open_silently() {
    // Dropping a key version from TP_ENCRYPTION_KEY orphans the rows it
    // encrypted; it does not delete them. The refusal must be an error the
    // operator can act on, not an empty secret handed to a mail server.
    let original = keyring();
    let workspace = WorkspaceId::new();
    let credential = MailboxCredentialId::new();
    let sealed = seal_as_the_connect_path_does(&original, workspace, credential, b"hunter22");

    let different = Arc::new(
        Keyring::parse("v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=")
            .expect("a second well-formed keyring parses"),
    );
    let error = KeyringOpener::new(different)
        .open(workspace, credential, &sealed)
        .expect_err("a credential must not open under the wrong key");
    let text = error.to_string();
    assert!(!text.contains("hunter22"), "{text}");
}

#[test]
fn a_malformed_stored_envelope_is_refused_before_anything_is_dialled() {
    let opener = KeyringOpener::new(keyring());
    // A 24-byte nonce is the schema's CHECK; a 17-byte ciphertext is shorter
    // than the Poly1305 tag and cannot be authenticated.
    let malformed = SealedSecret::new(vec![0_u8; 17], vec![0_u8; 24], "v1");
    assert!(
        opener
            .open(WorkspaceId::new(), MailboxCredentialId::new(), &malformed)
            .is_err()
    );
}

#[test]
fn an_instance_with_no_keyring_refuses_by_name_rather_than_returning_an_empty_secret() {
    let error = UnavailableOpener
        .open(
            WorkspaceId::new(),
            MailboxCredentialId::new(),
            &SealedSecret::new(vec![0_u8; 48], vec![0_u8; 24], "v1"),
        )
        .expect_err("an instance with no keyring cannot decrypt");
    assert_eq!(
        error.field_errors()[0].code,
        NO_KEYRING,
        "the refusal must be named so the stage row groups by cause"
    );
    let text = error.to_string();
    assert!(
        text.contains("not-run rather than as passing"),
        "the refusal must say what it does to the stages: {text}"
    );
    assert!(
        text.contains("TP_ENCRYPTION_KEY"),
        "the refusal must name the fix: {text}"
    );
}

#[test]
fn nothing_on_the_credential_path_prints_a_credential() {
    let keyring = keyring();
    let workspace = WorkspaceId::new();
    let credential = MailboxCredentialId::new();
    let sealed = seal_as_the_connect_path_does(&keyring, workspace, credential, b"hunter22");

    let rendered = [
        format!("{sealed:?}"),
        format!("{:?}", KeyringOpener::new(Arc::clone(&keyring))),
        format!("{keyring:?}"),
        format!("{:?}", tp_mail::imap::password("amy@acme.com", "hunter22")),
        format!(
            "{:?}",
            tp_mail::smtp::password("amy@acme.com", "hunter22".to_owned())
        ),
        format!(
            "{:?}",
            tp_mail::imap::ImapCredentials::XOAuth2 {
                username: "amy@acme.com".to_owned(),
                access_token: secrecy::SecretString::from("ya29.hunter22".to_owned()),
            }
        ),
    ];
    for line in &rendered {
        assert!(
            !line.contains("hunter22"),
            "a credential was printed: {line}"
        );
        assert!(!line.contains("5Qw9m2"), "key material was printed: {line}");
    }
}

/// The purposes the probe asks for, in the order it asks for them.
///
/// An OAuth access token wins outright: a mailbox connected through the consent
/// flow has no password, and trying one would produce a real authentication
/// failure against a credential the operator never set.
#[test]
fn the_purposes_the_probe_reads_are_the_ones_the_connect_paths_write() {
    let written = [
        // `v1/mailboxes.rs::seal_and_store_credentials`
        CredentialPurpose::ImapPassword,
        CredentialPurpose::SmtpPassword,
        // `services/mailbox_oauth.rs::store_grant`
        CredentialPurpose::OauthAccessToken,
    ];
    let read = [
        CredentialPurpose::OauthAccessToken,
        CredentialPurpose::ImapPassword,
        CredentialPurpose::AppPassword,
        CredentialPurpose::SmtpPassword,
    ];
    for purpose in written {
        assert!(
            read.contains(&purpose),
            "{purpose:?} is written by a connect path but never read by the probe, so a \
             mailbox connected that way can never authenticate"
        );
    }
}

// ── the live half ───────────────────────────────────────────────────────────

/// `active_credential` resolves for every purpose the probe asks for.
///
/// It is the only reader of `secret_ciphertext` in the codebase, and the probe
/// is now its busiest caller. A renamed column fails here rather than as a
/// permanently not-run authentication stage.
#[tokio::test]
#[ignore = "needs OUTHEY_TEST_DATABASE_URL; see tests/common/mod.rs"]
async fn the_credential_read_behind_every_probe_stage_runs_against_the_real_schema() {
    let url = common::require_database_url();
    assert!(
        url.starts_with("postgres://") || url.starts_with("postgresql://"),
        "OUTHEY_TEST_DATABASE_URL must be a Postgres DSN"
    );

    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("the test database accepts a connection");

    let workspace = WorkspaceId::new();
    let mailbox = MailboxId::new();
    let scope = tp_db::tx::WorkspaceScope::authorized(workspace, tp_db::tx::Actor::System);
    let mut conn = scope
        .acquire(&pool)
        .await
        .expect("a scoped connection is available");

    for purpose in [
        CredentialPurpose::OauthAccessToken,
        CredentialPurpose::ImapPassword,
        CredentialPurpose::AppPassword,
        CredentialPurpose::SmtpPassword,
    ] {
        let found = tp_db::repo::mailbox::active_credential(&mut conn, workspace, mailbox, purpose)
            .await
            .expect("the probe's credential read resolves against the schema");
        assert!(
            found.is_none(),
            "a mailbox with no rows returned a {purpose:?} credential"
        );
    }
}
