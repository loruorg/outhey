//! AEAD seal/open over a per-row data encryption key.
//!
//! `XChaCha20-Poly1305`, chosen in design-ops-security.md §10.2.2 because its
//! 192-bit nonce makes random nonces safe with no counter state to keep — there
//! is no nonce-reuse cliff to fall off in a system that writes credential rows
//! from several processes at once.
//!
//! # The stored shape is the schema's, not this module's
//!
//! Every encrypted column in `migrations/` is a group:
//! `(<name>_ciphertext bytea, <name>_nonce bytea check octet_length = 24,
//! <name>_key_id text[, <name>_alg text])`, with an all-or-none CHECK so a
//! half-written secret cannot exist. [`Envelope`] is exactly that group as a
//! value, and [`Envelope::from_columns`] is the only way to build one from a
//! row — it re-checks the shape rather than trusting that the CHECK was there.
//!
//! [`Envelope::to_compact`] renders the self-describing single-string form
//! `tp1.<version>.<nonce>.<ciphertext>` from §10.2.2, for the places that hold
//! one text column instead of a group (config files, the backup manifest, an
//! export). It is the same bytes, spelled differently.
//!
//! # AAD
//!
//! `owner_id || table || column || row_id`. Copying a ciphertext from one
//! mailbox row onto another — the classic "swap the encrypted blob" attack
//! against naive column encryption — fails authentication, and decryption
//! therefore *proves* the row's tenant: a second, independent check sitting on
//! top of RLS. Under [`super::dek::Derivation::Row`] the same bytes also feed
//! the key derivation, so a moved blob is decrypting under a key that was never
//! used to encrypt anything.
//!
//! `owner_id` is the `workspace_id` for workspace-scoped tables and the
//! `user_id` for the user-scoped identity tables — in both cases the tenant the
//! row belongs to, which is what the binding is for.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL;
use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::dek::FieldSpec;
use super::master::{KeyVersion, Keyring};
use crate::error::DbError;

/// The one algorithm the schema's CHECK constraints accept.
pub const ALG: &str = "xchacha20poly1305";

/// Bytes in an `XChaCha20-Poly1305` nonce.
pub const NONCE_LEN: usize = 24;

/// Bytes in a Poly1305 tag.
pub const TAG_LEN: usize = 16;

/// The prefix of the compact form. Bumping it is how a future format announces
/// itself; nothing parses a compact string without checking it.
pub const COMPACT_PREFIX: &str = "tp1";

/// Why a crypto operation failed.
///
/// Open failures are deliberately one opaque variant: a caller that could tell
/// "wrong key version" from "tampered ciphertext" from "wrong AAD" would learn
/// something about the key material and about which rows an attacker had
/// touched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    /// The keyring itself is unusable.
    #[error("the encryption keyring is unusable: {problem}")]
    MalformedKeyring {
        /// What is wrong with it.
        problem: String,
    },

    /// A row references a key version this process does not hold.
    ///
    /// The row-level face of [`CryptoError::VersionRegression`]: the same
    /// condition, found while opening one value rather than while checking the
    /// keyring against the database at boot.
    #[error(
        "this value was encrypted with key version {version}, which is not in TP_ENCRYPTION_KEY"
    )]
    UnknownKeyVersion {
        /// The version the row asked for.
        version: KeyVersion,
    },

    /// The keyring is missing a version that rows in this database were
    /// encrypted with.
    ///
    /// The message mirrors the binary's `config::keys::KeyError::VersionRegression`,
    /// which owns the operator-facing wording for the same condition.
    #[error(
        "keyring is missing version {version}, which encrypted rows in this database.\n\n  \
         Those rows cannot be decrypted without it, and dropping the version does not\n  \
         delete them — it orphans them permanently.\n\n  \
         Restore {version} to TP_ENCRYPTION_KEY, or run rotation to completion first."
    )]
    VersionRegression {
        /// The missing version.
        version: KeyVersion,
    },

    /// The stored group or compact string is not a well-formed envelope.
    #[error("the stored value is not a well-formed envelope: {problem}")]
    MalformedEnvelope {
        /// What is wrong with it.
        problem: String,
    },

    /// A row records an algorithm this build does not implement.
    #[error("the stored value uses algorithm `{alg}`; this build implements `{ALG}`")]
    UnsupportedAlgorithm {
        /// What the row said.
        alg: String,
    },

    /// The operating system would not supply a nonce.
    #[error("no entropy was available for a nonce")]
    Entropy,

    /// HKDF refused. Unreachable for a 32-byte output; it fails closed anyway.
    #[error("a key could not be derived")]
    Derivation,

    /// Encryption failed.
    #[error("the value could not be encrypted")]
    SealFailed,

    /// Decryption or authentication failed. No detail, on purpose.
    #[error("the value did not decrypt")]
    OpenFailed,
}

impl From<CryptoError> for DbError {
    fn from(error: CryptoError) -> Self {
        Self::Crypto(error.to_string())
    }
}

/// The additional authenticated data binding a ciphertext to one row.
///
/// `owner_id || table || column || row_id`. Built once and passed to both
/// [`Envelope::seal`] and [`Envelope::open`]; if the caller builds a different
/// one at open time, the open fails, which is the entire point.
#[derive(Clone, PartialEq, Eq)]
pub struct Aad(Vec<u8>);

impl core::fmt::Debug for Aad {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The AAD is not secret, but it is long and full of raw uuid bytes;
        // printing its length keeps a `{:?}` on a row struct readable.
        f.debug_struct("Aad").field("len", &self.0.len()).finish()
    }
}

impl Aad {
    /// Bind to a row: the tenant that owns it, the table, the logical column
    /// and the row's own id.
    ///
    /// `column` is the *logical* name — `secret`, `private_key` — not the
    /// physical `secret_ciphertext`. WP-04 chose that convention when it sealed
    /// `user_mfa_factor.secret`, and a stored ciphertext cannot be re-bound
    /// later, so it is the convention.
    #[must_use]
    pub fn for_row(owner_id: Uuid, table: &str, column: &str, row_id: Uuid) -> Self {
        let mut aad = Vec::with_capacity(
            32_usize
                .saturating_add(table.len())
                .saturating_add(column.len()),
        );
        aad.extend_from_slice(owner_id.as_bytes());
        aad.extend_from_slice(table.as_bytes());
        aad.extend_from_slice(column.as_bytes());
        aad.extend_from_slice(row_id.as_bytes());
        Self(aad)
    }

    /// The bytes, for the AEAD and for the per-row key derivation.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// One encrypted value: the four columns a row stores it in.
///
/// `Debug` shows the key version and the ciphertext length. Never the
/// ciphertext, which is short enough for some of these columns that logging it
/// next to a known plaintext would be a gift.
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    /// `<name>_ciphertext` — ciphertext with the Poly1305 tag appended.
    pub ciphertext: Vec<u8>,
    /// `<name>_nonce` — 24 bytes, random per seal.
    pub nonce: [u8; NONCE_LEN],
    /// `<name>_key_id` — the master key version, as `v<N>`.
    pub key_id: String,
    /// `<name>_alg` — always [`ALG`]. Present so a future algorithm is a
    /// migration of data rather than of code.
    pub alg: &'static str,
}

impl core::fmt::Debug for Envelope {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Envelope")
            .field("key_id", &self.key_id)
            .field("alg", &self.alg)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl Envelope {
    /// Encrypt under the keyring's **active** version.
    pub fn seal(
        keyring: &Keyring,
        spec: FieldSpec,
        aad: &Aad,
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        Self::seal_with(keyring, keyring.active(), spec, aad, plaintext)
    }

    /// Encrypt under a named version.
    ///
    /// Only rotation and its tests need this; everything else seals with the
    /// active version, because sealing with an older one on purpose is how a
    /// rotation never finishes.
    pub fn seal_with(
        keyring: &Keyring,
        version: KeyVersion,
        spec: FieldSpec,
        aad: &Aad,
        plaintext: &[u8],
    ) -> Result<Self, CryptoError> {
        use rand::TryRngCore as _;

        let key = keyring.data_key(version, spec, aad.as_bytes())?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
            .map_err(|_| CryptoError::SealFailed)?;

        let mut nonce_bytes = [0_u8; NONCE_LEN];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce_bytes)
            .map_err(|_| CryptoError::Entropy)?;

        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::SealFailed)?;

        Ok(Self {
            ciphertext,
            nonce: nonce_bytes,
            key_id: version.key_id(),
            alg: ALG,
        })
    }

    /// Decrypt, selecting the key by **this envelope's** `key_id` — not the
    /// active one. That asymmetry is what lets a rotation run while the
    /// product stays up.
    ///
    /// The plaintext comes back in [`Zeroizing`] so a dropped credential does
    /// not linger in the allocator.
    pub fn open(
        &self,
        keyring: &Keyring,
        spec: FieldSpec,
        aad: &Aad,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if self.alg != ALG {
            return Err(CryptoError::UnsupportedAlgorithm {
                alg: self.alg.to_owned(),
            });
        }
        let version = self.key_version()?;
        let key = keyring.data_key(version, spec, aad.as_bytes())?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_bytes())
            .map_err(|_| CryptoError::OpenFailed)?;

        let plaintext = cipher
            .decrypt(
                &XNonce::from(self.nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| CryptoError::OpenFailed)?;
        Ok(Zeroizing::new(plaintext))
    }

    /// The version this envelope was sealed under.
    pub fn key_version(&self) -> Result<KeyVersion, CryptoError> {
        KeyVersion::parse_key_id(&self.key_id)
    }

    /// Rebuild from the columns of a row.
    ///
    /// `alg` is `None` for the column groups whose table has no `_alg` column
    /// (`user_mfa_factor`, `webhook`, `notification_channel`, `sequence_step`);
    /// those tables were created when there was one algorithm and their CHECK
    /// constraints still allow only one, so an absent column reads as [`ALG`].
    pub fn from_columns(
        ciphertext: Vec<u8>,
        nonce: &[u8],
        key_id: &str,
        alg: Option<&str>,
    ) -> Result<Self, CryptoError> {
        if let Some(alg) = alg
            && alg != ALG
        {
            return Err(CryptoError::UnsupportedAlgorithm {
                alg: alg.to_owned(),
            });
        }
        if ciphertext.len() <= TAG_LEN {
            return Err(CryptoError::MalformedEnvelope {
                problem: format!(
                    "the ciphertext is {} bytes; an authenticated one is at least {}",
                    ciphertext.len(),
                    TAG_LEN.saturating_add(1)
                ),
            });
        }
        let nonce: [u8; NONCE_LEN] =
            nonce
                .try_into()
                .map_err(|_| CryptoError::MalformedEnvelope {
                    problem: format!(
                        "the nonce is {} bytes; {NONCE_LEN} are required",
                        nonce.len()
                    ),
                })?;
        // Validated here so a malformed `key_id` is a load-time error rather
        // than a surprise at open time.
        let version = KeyVersion::parse_key_id(key_id)?;
        Ok(Self {
            ciphertext,
            nonce,
            key_id: version.key_id(),
            alg: ALG,
        })
    }

    /// The self-describing single-string form: `tp1.v2.<nonce>.<ciphertext>`,
    /// both base64url without padding.
    #[must_use]
    pub fn to_compact(&self) -> String {
        format!(
            "{COMPACT_PREFIX}.{}.{}.{}",
            self.key_id,
            BASE64URL.encode(self.nonce),
            BASE64URL.encode(&self.ciphertext)
        )
    }

    /// Read the compact form back.
    pub fn parse_compact(text: &str) -> Result<Self, CryptoError> {
        let mut parts = text.split('.');
        let (Some(prefix), Some(key_id), Some(nonce), Some(ciphertext), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(CryptoError::MalformedEnvelope {
                problem: "expected four dot-separated fields".to_owned(),
            });
        };
        if prefix != COMPACT_PREFIX {
            return Err(CryptoError::MalformedEnvelope {
                problem: format!("`{prefix}` is not a format this build reads"),
            });
        }
        let decode = |field: &str, what: &str| {
            BASE64URL
                .decode(field)
                .map_err(|_| CryptoError::MalformedEnvelope {
                    problem: format!("the {what} is not base64url"),
                })
        };
        let nonce = decode(nonce, "nonce")?;
        let ciphertext = decode(ciphertext, "ciphertext")?;
        Self::from_columns(ciphertext, &nonce, key_id, None)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "a test assertion that cannot fail loudly is not one"
)]
mod tests {
    use super::*;
    use crate::crypto::dek::MAILBOX_CREDENTIAL;

    const V1: &str = "5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=";

    fn ring() -> Keyring {
        Keyring::parse(&format!("v1:{V1}")).unwrap()
    }

    fn aad() -> Aad {
        Aad::for_row(
            Uuid::from_u128(1),
            "mailbox_credential",
            "secret",
            Uuid::from_u128(2),
        )
    }

    /// What a variant's `Display` is allowed to interpolate.
    #[derive(Debug, Clone, Copy)]
    enum Renders {
        /// A fixed sentence and nothing else.
        Nothing,
        /// A [`KeyVersion`] — a newtype over `u32`. It cannot hold prose.
        AVersion,
        /// A free `String`, composed by this module or by `crypto/master.rs`.
        /// Always interpolated into an authored frame, never the whole message.
        AComposedString,
    }

    /// The tripwire that makes `DbError::Crypto`'s eight interpolating call
    /// sites safe by something other than a reading.
    ///
    /// # Why this test is in this file
    ///
    /// `DbError::Crypto` is `#[error("{0}")]` over a `String`: whatever lands in
    /// it *is* the message, and that message reaches `job.last_error`, which
    /// `v1/jobs.rs` serialises to every principal holding `Permission::JobRead`.
    /// That is the exact shape `DbError::Config` was changed away from.
    ///
    /// `Crypto` was deliberately **not** changed — 23 shipping construction
    /// sites, eight of which genuinely need the detail, and no leak ever
    /// measured. The reasoning is on
    /// `error::tests::the_two_remaining_string_payloads_are_deliberately_still_strings`.
    /// All eight of those sites are `.map_err(|error| DbError::Crypto(error.to_string()))`
    /// over a [`CryptoError`], so the whole argument reduces to one claim:
    /// **`CryptoError`'s `Display` is authored in this crate.**
    ///
    /// A claim about a closed set should be checked as one. The `match` below
    /// has no wildcard and `CryptoError` is not `#[non_exhaustive]`, so adding a
    /// variant is a compile error *here*, and whoever adds it has to say what
    /// its `Display` may contain in the same commit — next to the answers for
    /// the other nine.
    ///
    /// # What it does not claim
    ///
    /// Not that the `String` payloads are harmless in themselves — they are
    /// `String`s and could hold anything. What is asserted is that no variant's
    /// `Display` *is* its payload: every one interpolates into a sentence
    /// written here, so a `CryptoError` can never be a bare passthrough the way
    /// `Config(String)` was. The payloads' own producers are the ten
    /// `MalformedKeyring`/`MalformedEnvelope`/`UnsupportedAlgorithm` sites in
    /// `crypto/envelope.rs` and `crypto/master.rs`, all of which compose from
    /// lengths, counts and prefixes. That part is still a reading, and saying so
    /// is the point.
    #[test]
    fn every_crypto_error_variant_is_authored_in_this_crate() {
        let version = KeyVersion::new(3).expect("v3 is in range");
        let every = [
            CryptoError::MalformedKeyring {
                problem: "the keyring is empty".to_owned(),
            },
            CryptoError::UnknownKeyVersion { version },
            CryptoError::VersionRegression { version },
            CryptoError::MalformedEnvelope {
                problem: "expected four dot-separated fields".to_owned(),
            },
            CryptoError::UnsupportedAlgorithm {
                alg: "aes-256-gcm".to_owned(),
            },
            CryptoError::Entropy,
            CryptoError::Derivation,
            CryptoError::SealFailed,
            CryptoError::OpenFailed,
        ];

        for error in every {
            // No wildcard. This is the tripwire; see the doc comment.
            let renders = match &error {
                CryptoError::Entropy
                | CryptoError::Derivation
                | CryptoError::SealFailed
                | CryptoError::OpenFailed => Renders::Nothing,

                CryptoError::UnknownKeyVersion { .. } | CryptoError::VersionRegression { .. } => {
                    Renders::AVersion
                }

                CryptoError::MalformedKeyring { .. }
                | CryptoError::MalformedEnvelope { .. }
                | CryptoError::UnsupportedAlgorithm { .. } => Renders::AComposedString,
            };

            let rendered = error.to_string();
            assert!(
                !rendered.is_empty(),
                "a `CryptoError` with no message becomes an empty `DbError::Crypto`, \
                 which reaches `job.last_error` as a blank string"
            );

            match renders {
                Renders::Nothing | Renders::AVersion => {
                    assert!(
                        !rendered.contains("v3-"),
                        "sanity: nothing here should be splicing raw key material. Got \
                         {rendered}"
                    );
                }
                Renders::AComposedString => {
                    // The property that matters: the payload is never the whole
                    // message. `DbError::Config(String)` was dangerous precisely
                    // because it was.
                    let payload_only = matches!(
                        rendered.as_str(),
                        "the keyring is empty"
                            | "expected four dot-separated fields"
                            | "aes-256-gcm"
                    );
                    assert!(
                        !payload_only,
                        "a `CryptoError` variant's `Display` became a bare passthrough of \
                         its `String`. That is the `DbError::Config(String)` shape, and it \
                         is what makes `DbError::Crypto`'s eight \
                         `.map_err(|error| DbError::Crypto(error.to_string()))` sites into \
                         a passthrough of whatever composed the payload. Keep the authored \
                         frame. Got {rendered}"
                    );
                }
            }
        }
    }

    #[test]
    fn a_sealed_value_round_trips_through_the_column_group() {
        let ring = ring();
        let sealed = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad(), b"hunter2").unwrap();
        assert_eq!(sealed.key_id, "v1");
        assert_eq!(sealed.alg, ALG);
        assert_eq!(sealed.nonce.len(), NONCE_LEN);

        let reloaded = Envelope::from_columns(
            sealed.ciphertext.clone(),
            &sealed.nonce,
            &sealed.key_id,
            Some(ALG),
        )
        .unwrap();
        assert_eq!(reloaded, sealed);
        let opened = reloaded.open(&ring, MAILBOX_CREDENTIAL, &aad()).unwrap();
        assert_eq!(opened.as_slice(), b"hunter2");
    }

    #[test]
    fn the_compact_form_round_trips() {
        let ring = ring();
        let sealed = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad(), b"hunter2").unwrap();
        let text = sealed.to_compact();
        assert!(text.starts_with("tp1.v1."));
        let parsed = Envelope::parse_compact(&text).unwrap();
        assert_eq!(parsed, sealed);
        assert_eq!(
            parsed
                .open(&ring, MAILBOX_CREDENTIAL, &aad())
                .unwrap()
                .as_slice(),
            b"hunter2"
        );

        assert!(Envelope::parse_compact("tp2.v1.AA.AA").is_err());
        assert!(Envelope::parse_compact("tp1.v1.AA").is_err());
        assert!(Envelope::parse_compact(&format!("{text}.extra")).is_err());
    }

    #[test]
    fn a_malformed_group_is_refused_before_it_is_opened() {
        assert!(Envelope::from_columns(vec![0; 32], &[0; 23], "v1", None).is_err());
        assert!(Envelope::from_columns(vec![0; 16], &[0; 24], "v1", None).is_err());
        assert!(Envelope::from_columns(vec![0; 32], &[0; 24], "v1", Some("aes-gcm")).is_err());
        assert!(Envelope::from_columns(vec![0; 32], &[0; 24], "rubbish", None).is_err());
        assert!(Envelope::from_columns(vec![0; 32], &[0; 24], "v1", Some(ALG)).is_ok());
    }

    #[test]
    fn nothing_prints_a_ciphertext_or_an_aad() {
        let sealed = Envelope::seal(&ring(), MAILBOX_CREDENTIAL, &aad(), b"hunter2").unwrap();
        let rendered = format!("{sealed:?}");
        assert!(rendered.contains("key_id: \"v1\""));
        assert!(!rendered.contains(&format!("{:?}", sealed.ciphertext)));
        assert_eq!(format!("{:?}", aad()), "Aad { len: 56 }");
    }

    #[test]
    fn two_seals_of_the_same_value_differ() {
        // Random nonces, so identical plaintext in identical rows is not
        // detectable from the ciphertext.
        let ring = ring();
        let first = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad(), b"same").unwrap();
        let second = Envelope::seal(&ring, MAILBOX_CREDENTIAL, &aad(), b"same").unwrap();
        assert_ne!(first.nonce, second.nonce);
        assert_ne!(first.ciphertext, second.ciphertext);
    }
}
