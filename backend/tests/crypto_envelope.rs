//! Envelope encryption: what it guarantees, and what it refuses.
//!
//! Every assertion here is about a property an operator or an auditor is
//! entitled to rely on, stated as an executable claim rather than a paragraph:
//!
//! * a sealed value round-trips, and only under its own row's AAD;
//! * a single flipped bit — in the ciphertext, in the nonce, or in the AAD —
//!   fails authentication rather than yielding garbage plaintext;
//! * a ciphertext lifted from one row onto another does not open, which is the
//!   second, independent tenancy check sitting on top of RLS;
//! * two key versions coexist, so a rotation is a rollout and not an outage;
//! * a keyring missing a version rows were sealed under is **refused**, because
//!   dropping it does not delete those rows, it orphans them permanently;
//! * and the interim seal WP-04 shipped into `user_mfa_factor` opens through
//!   the real envelope, in both directions, byte for byte.
//!
//! No database is involved in any of it. The crypto is pure functions over
//! values, which is what makes it auditable.

// An integration test is its own crate, so `cfg(test)` is not set here and the
// workspace's deny-list applies as it would to shipping code. Tests may
// `expect`, index and panic: an assertion that cannot fail loudly is not one.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use tp_db::crypto::dek::{MAILBOX_CREDENTIAL, MFA_SECRET};
use tp_db::crypto::envelope::{ALG, Aad, CryptoError, Envelope, NONCE_LEN};
use tp_db::crypto::master::{KeyVersion, Keyring};
use tp_db::crypto::rotate::{ENCRYPTED_COLUMNS, needs_rotation, rewrap};
use uuid::Uuid;

/// Two structurally valid keys. They are the published-example values, which
/// the binary's `config::keys` refuses for a real instance and which are
/// therefore perfect here: nobody can mistake a test vector for a live key.
const V1: &str = "5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=";
const V2: &str = "9tQ2c0Fb7Kx1sVn4LpJ6HdG1sEuRfMoNiKlQwEaXbY0=";

fn keyring(spec: &str) -> Keyring {
    Keyring::parse(spec).expect("a well-formed keyring")
}

fn v1() -> Keyring {
    keyring(&format!("v1:{V1}"))
}

fn v2_and_v1() -> Keyring {
    keyring(&format!("v2:{V2},v1:{V1}"))
}

fn workspace() -> Uuid {
    Uuid::from_u128(0x1111_1111)
}

fn row(n: u128) -> Uuid {
    Uuid::from_u128(0xAAAA_0000 + n)
}

fn aad_for(row_id: Uuid) -> Aad {
    Aad::for_row(workspace(), "mailbox_credential", "secret", row_id)
}

// ── Round trip ──────────────────────────────────────────────────────────────

#[test]
fn a_credential_round_trips_through_the_four_stored_columns() {
    let ring = v1();
    let aad = aad_for(row(1));
    let sealed =
        Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad, b"correct horse battery").expect("seals");

    // The shape the schema's CHECK constraints require.
    assert_eq!(sealed.nonce.len(), NONCE_LEN);
    assert_eq!(sealed.alg, ALG);
    assert_eq!(sealed.key_id, "v1");
    assert!(sealed.ciphertext.len() >= 17, "ciphertext carries its tag");
    assert!(
        !sealed
            .ciphertext
            .windows(7)
            .any(|window| window == b"correct")
    );

    // What a repository does on the way back out.
    let reloaded = Envelope::from_columns(
        sealed.ciphertext.clone(),
        &sealed.nonce,
        &sealed.key_id,
        Some(ALG),
    )
    .expect("the group is well formed");
    let opened = reloaded
        .open(&ring, MAILBOX_CREDENTIAL, &aad)
        .expect("opens");
    assert_eq!(opened.as_slice(), b"correct horse battery");
}

#[test]
fn an_empty_and_a_large_value_both_round_trip() {
    let ring = v1();
    let aad = aad_for(row(1));
    for plaintext in [vec![], vec![0_u8; 1], vec![7_u8; 64 * 1024]] {
        let sealed = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad, &plaintext).expect("seals");
        let opened = sealed.open(&ring, MAILBOX_CREDENTIAL, &aad).expect("opens");
        assert_eq!(opened.as_slice(), plaintext.as_slice());
    }
}

// ── Tamper detection ────────────────────────────────────────────────────────

#[test]
fn a_flipped_bit_anywhere_in_the_ciphertext_fails_authentication() {
    let ring = v1();
    let aad = aad_for(row(1));
    let sealed = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad, b"hunter2").expect("seals");

    for index in 0..sealed.ciphertext.len() {
        let mut tampered = sealed.clone();
        tampered.ciphertext[index] ^= 0x01;
        assert_eq!(
            tampered.open(&ring, MAILBOX_CREDENTIAL, &aad).unwrap_err(),
            CryptoError::OpenFailed,
            "byte {index} of the ciphertext was not authenticated"
        );
    }
}

#[test]
fn a_flipped_bit_anywhere_in_the_nonce_fails_authentication() {
    let ring = v1();
    let aad = aad_for(row(1));
    let sealed = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad, b"hunter2").expect("seals");

    for index in 0..NONCE_LEN {
        let mut tampered = sealed.clone();
        tampered.nonce[index] ^= 0x01;
        assert_eq!(
            tampered.open(&ring, MAILBOX_CREDENTIAL, &aad).unwrap_err(),
            CryptoError::OpenFailed,
            "byte {index} of the nonce was not authenticated"
        );
    }
}

#[test]
fn a_truncated_ciphertext_is_refused_rather_than_opened() {
    let ring = v1();
    let aad = aad_for(row(1));
    let sealed = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad, b"hunter2").expect("seals");

    let mut truncated = sealed.clone();
    truncated.ciphertext.truncate(sealed.ciphertext.len() - 1);
    assert_eq!(
        truncated.open(&ring, MAILBOX_CREDENTIAL, &aad).unwrap_err(),
        CryptoError::OpenFailed
    );

    // And a group short enough to carry no tag never reaches the AEAD.
    assert!(matches!(
        Envelope::from_columns(vec![0; 16], &sealed.nonce, "v1", None).unwrap_err(),
        CryptoError::MalformedEnvelope { .. }
    ));
}

// ── The AAD binding ─────────────────────────────────────────────────────────

#[test]
fn a_ciphertext_does_not_open_under_a_different_rows_aad() {
    let ring = v1();
    let sealed =
        Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad_for(row(1)), b"hunter2").expect("seals");

    // The attack: copy the blob onto the neighbouring row.
    assert_eq!(
        sealed
            .open(&ring, MAILBOX_CREDENTIAL, &aad_for(row(2)))
            .unwrap_err(),
        CryptoError::OpenFailed
    );
}

#[test]
fn a_ciphertext_does_not_open_under_another_workspace_table_or_column() {
    let ring = v1();
    let row_id = row(1);
    let sealed =
        Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad_for(row_id), b"hunter2").expect("seals");

    let other_tenant = Aad::for_row(
        Uuid::from_u128(0x2222_2222),
        "mailbox_credential",
        "secret",
        row_id,
    );
    let other_table = Aad::for_row(workspace(), "provider", "secret", row_id);
    let other_column = Aad::for_row(workspace(), "mailbox_credential", "password", row_id);

    for (name, aad) in [
        ("another workspace", other_tenant),
        ("another table", other_table),
        ("another column", other_column),
    ] {
        assert_eq!(
            sealed.open(&ring, MAILBOX_CREDENTIAL, &aad).unwrap_err(),
            CryptoError::OpenFailed,
            "a blob moved to {name} opened; the AAD is not binding"
        );
    }
}

#[test]
fn no_two_registered_columns_share_an_aad() {
    // The AAD concatenates `table || column` with no separator, matching the
    // construction WP-04 shipped into `user_mfa_factor` — which cannot be
    // changed now without orphaning every enrolled second factor. That is
    // sound only because both names are compile-time constants: ("ab","c") and
    // ("a","bc") would collide, so the day anyone proposes an
    // operator-supplied column name, this is the test that says no.
    let mut pairs: Vec<String> = ENCRYPTED_COLUMNS
        .iter()
        .map(|column| format!("{}{}", column.table, column.aad_column))
        .collect();
    pairs.sort();
    let registered = pairs.len();
    pairs.dedup();
    assert_eq!(
        pairs.len(),
        registered,
        "two encrypted columns produce the same AAD"
    );

    let one = Aad::for_row(workspace(), "ab", "c", row(1));
    let two = Aad::for_row(workspace(), "a", "bc", row(1));
    assert_eq!(
        one.as_bytes(),
        two.as_bytes(),
        "the collision this property depends on avoiding"
    );
}

// ── Two key versions ────────────────────────────────────────────────────────

#[test]
fn a_value_sealed_under_v1_still_opens_when_v2_is_active() {
    let old = v1();
    let both = v2_and_v1();
    let aad = aad_for(row(1));

    let sealed = Envelope::seal(&old, MAILBOX_CREDENTIAL, &aad, b"hunter2").expect("seals");
    assert_eq!(sealed.key_id, "v1");
    assert_eq!(both.active().key_id(), "v2");

    let opened = sealed
        .open(&both, MAILBOX_CREDENTIAL, &aad)
        .expect("a v1 row opens while v2 is active");
    assert_eq!(opened.as_slice(), b"hunter2");

    // New writes go to the newest version, always.
    let fresh = Envelope::seal(&both, MAILBOX_CREDENTIAL, &aad, b"hunter2").expect("seals");
    assert_eq!(fresh.key_id, "v2");
    assert_eq!(
        fresh
            .open(&both, MAILBOX_CREDENTIAL, &aad)
            .expect("opens")
            .as_slice(),
        b"hunter2"
    );
}

#[test]
fn the_two_versions_do_not_open_each_others_ciphertext() {
    let both = v2_and_v1();
    let aad = aad_for(row(1));
    let sealed = Envelope::seal(&both, MAILBOX_CREDENTIAL, &aad, b"hunter2").expect("seals");
    assert_eq!(sealed.key_id, "v2");
    // Force the stored version label to lie about which key sealed it — the
    // shape of an operator hand-editing a row, or of a restore that mixed two
    // dumps together.
    let mut mislabelled = sealed.clone();
    mislabelled.key_id = "v1".to_owned();
    assert_eq!(
        mislabelled
            .open(&both, MAILBOX_CREDENTIAL, &aad)
            .unwrap_err(),
        CryptoError::OpenFailed
    );
}

#[test]
fn a_row_referencing_an_absent_version_names_the_version() {
    let aad = aad_for(row(1));
    let sealed = Envelope::seal(&v2_and_v1(), MAILBOX_CREDENTIAL, &aad, b"hunter2").expect("seals");
    // The operator dropped v2 from TP_ENCRYPTION_KEY.
    let shrunk = v1();
    assert_eq!(
        sealed.open(&shrunk, MAILBOX_CREDENTIAL, &aad).unwrap_err(),
        CryptoError::UnknownKeyVersion {
            version: KeyVersion::new(2).unwrap()
        }
    );
}

// ── Version regression ──────────────────────────────────────────────────────

#[test]
fn a_keyring_missing_a_version_the_database_uses_is_refused() {
    let shrunk = v1();
    // What a scan of every `*_key_id` column returned.
    let observed = ["v1", "v2"];
    let error = shrunk.check_covers(observed).unwrap_err();
    assert_eq!(
        error,
        CryptoError::VersionRegression {
            version: KeyVersion::new(2).unwrap()
        }
    );

    let message = error.to_string();
    assert!(message.contains("keyring is missing version v2"));
    assert!(message.contains("orphans them permanently"));
    assert!(message.contains("TP_ENCRYPTION_KEY"));

    // Restoring the version clears it.
    assert!(v2_and_v1().check_covers(observed).is_ok());
}

#[test]
fn the_legacy_bare_key_id_written_by_the_interim_seal_is_still_covered() {
    // `user_mfa_factor.secret_key_id` carries no shape CHECK and WP-04 wrote
    // `1` rather than `v1`. Refusing to parse it would orphan every enrolled
    // second factor on every existing instance.
    assert!(v1().check_covers(["1"]).is_ok());
    assert_eq!(
        KeyVersion::parse_key_id("1").unwrap(),
        KeyVersion::parse_key_id("v1").unwrap()
    );
    assert!(v1().check_covers(["v1", "rubbish"]).is_err());
}

// ── Rotation ────────────────────────────────────────────────────────────────

#[test]
fn rotation_moves_a_value_to_the_active_version_without_changing_it() {
    let old = v1();
    let both = v2_and_v1();
    let column = ENCRYPTED_COLUMNS
        .iter()
        .find(|column| column.table == "mailbox_credential")
        .expect("the registry lists mailbox_credential");
    let aad = column.aad(workspace(), row(1));

    let before = Envelope::seal(&old, column.spec, &aad, b"hunter2").expect("seals");
    assert!(needs_rotation(&both, &before).expect("a parseable key id"));

    let after = rewrap(&both, column.spec, &aad, &before)
        .expect("rewraps")
        .expect("the value moved");
    assert_eq!(after.key_id, "v2");
    assert_ne!(after.ciphertext, before.ciphertext);
    assert_eq!(
        after
            .open(&both, column.spec, &aad)
            .expect("opens")
            .as_slice(),
        b"hunter2"
    );

    // Idempotent: a resumed rotation does no work twice.
    assert!(!needs_rotation(&both, &after).expect("a parseable key id"));
    assert!(
        rewrap(&both, column.spec, &aad, &after)
            .expect("rewraps")
            .is_none()
    );

    // And once rotation is complete, retiring v1 is safe — which is the whole
    // point of doing it before dropping the version.
    let v2_only = keyring(&format!("v2:{V2}"));
    assert!(after.open(&v2_only, column.spec, &aad).is_ok());
    assert!(before.open(&v2_only, column.spec, &aad).is_err());
}

#[test]
fn rotation_normalises_the_legacy_bare_key_id() {
    let ring = v1();
    let aad = Aad::for_row(row(9), "user_mfa_factor", "secret", row(1));
    let sealed = Envelope::seal(&ring, MFA_SECRET, &aad, b"seed").expect("seals");

    let legacy = Envelope::from_columns(sealed.ciphertext.clone(), &sealed.nonce, "1", None)
        .expect("the legacy form parses");
    assert_eq!(legacy.key_id, "v1", "read back in the canonical form");
    assert!(
        !needs_rotation(&ring, &legacy).expect("a parseable key id"),
        "normalising the label is not a re-encryption"
    );
    assert_eq!(
        legacy
            .open(&ring, MFA_SECRET, &aad)
            .expect("opens")
            .as_slice(),
        b"seed"
    );
}

// ── Compatibility with WP-04's interim seal ─────────────────────────────────
//
// `tp_db::repo::session::{seal_totp_secret, open_totp_secret}` shipped before
// this module existed and has been writing `user_mfa_factor` rows since. The
// envelope inherits its HKDF label (`mfa-secret`), its salt, its AAD
// construction and its shared-per-column key derivation, so those rows open
// here and rows written here open there. If either side ever drifts, this test
// fails — instead of a user's second factor.

#[test]
fn a_seed_sealed_by_the_interim_seal_opens_through_the_envelope() {
    use tp_db::repo::session::seal_totp_secret;
    use tp_domain::ids::UserId;

    let user_id = UserId::from_uuid(row(9));
    let factor_id = row(1);
    let sealed = seal_totp_secret(V1.as_bytes(), 1, user_id, factor_id, b"JBSWY3DPEHPK3PXP")
        .expect("the interim seal works");

    let envelope = Envelope::from_columns(
        sealed.ciphertext.clone(),
        &sealed.nonce,
        &sealed.key_id,
        None,
    )
    .expect("the interim columns are a well-formed envelope");
    let aad = Aad::for_row(user_id.as_uuid(), "user_mfa_factor", "secret", factor_id);

    let opened = envelope
        .open(&v1(), MFA_SECRET, &aad)
        .expect("the envelope opens what the interim seal wrote");
    assert_eq!(opened.as_slice(), b"JBSWY3DPEHPK3PXP");
}

#[test]
fn a_seed_sealed_by_the_envelope_opens_through_the_interim_reader() {
    use tp_db::repo::session::{MfaFactorRow, open_totp_secret};
    use tp_domain::ids::UserId;

    let user_id = UserId::from_uuid(row(9));
    let factor_id = row(1);
    let aad = Aad::for_row(user_id.as_uuid(), "user_mfa_factor", "secret", factor_id);
    let sealed = Envelope::seal(&v1(), MFA_SECRET, &aad, b"JBSWY3DPEHPK3PXP").expect("seals");

    let factor = MfaFactorRow {
        id: factor_id,
        user_id,
        kind: "totp".to_owned(),
        name: "phone".to_owned(),
        secret_ciphertext: Some(sealed.ciphertext.clone()),
        secret_nonce: Some(sealed.nonce.to_vec()),
        secret_key_id: Some(sealed.key_id.clone()),
        algorithm: "SHA1".to_owned(),
        digits: 6,
        step_seconds: 30,
        last_accepted_step: None,
        confirmed_at: None,
        disabled_at: None,
        created_at: chrono::DateTime::UNIX_EPOCH,
    };

    let opened = open_totp_secret(V1.as_bytes(), &factor)
        .expect("the interim reader opens what the envelope wrote");
    assert_eq!(opened, b"JBSWY3DPEHPK3PXP");

    // And the row binding still holds on that path.
    let moved = MfaFactorRow {
        user_id: UserId::from_uuid(row(10)),
        ..factor
    };
    assert!(open_totp_secret(V1.as_bytes(), &moved).is_err());
}

// ── Key material never leaks ────────────────────────────────────────────────

#[test]
fn no_debug_output_anywhere_contains_key_material() {
    let ring = v2_and_v1();
    let aad = aad_for(row(1));
    let sealed = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad, b"hunter2").expect("seals");

    for rendered in [
        format!("{ring:?}"),
        format!("{sealed:?}"),
        format!("{aad:?}"),
    ] {
        assert!(!rendered.contains(V1), "key material in Debug output");
        assert!(!rendered.contains(V2), "key material in Debug output");
        assert!(!rendered.contains("hunter2"), "plaintext in Debug output");
    }

    // The fingerprint is publishable — it goes in the backup manifest — and is
    // not the key.
    let fingerprint = ring
        .fingerprint(KeyVersion::new(2).unwrap())
        .expect("v2 is loaded");
    assert_eq!(fingerprint.len(), 16);
    assert!(!V2.contains(&fingerprint));
}
