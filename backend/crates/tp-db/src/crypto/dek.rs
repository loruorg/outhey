//! Data encryption keys: generation, wrapping, caching.
//!
//! # Why the DEK is derived rather than stored
//!
//! design-ops-security.md §10.2.5 rejects a stored, wrapped per-workspace DEK
//! for v1, and the schema follows it: every encrypted column group in
//! `migrations/` is exactly `(ciphertext, nonce, key_id[, alg])`. There is no
//! column anywhere that a wrapped DEK could live in, and adding one would be a
//! migration of the storage format the rest of the product is already written
//! against.
//!
//! So the data key is **derived, not stored**: it is
//! `HKDF-SHA256(ikm = master_v<N>, salt = "outhey/hkdf/v1", info = …)`, and
//! `key_id` records which master version produced it — which is the same
//! information a wrapped DEK would have carried, minus the bytes. Unwrapping is
//! a KDF call rather than a decryption, which is the only difference an auditor
//! should care about, and it is written down here rather than implied.
//!
//! Two derivations exist, and which one a column uses is a **compile-time**
//! property of that column ([`FieldSpec`]), never something read back from the
//! row — so there is no ambiguity to resolve at decrypt time and no scheme byte
//! to forge:
//!
//! | [`Derivation`] | `info` | Used by |
//! |---|---|---|
//! | [`Derivation::Field`] | `label` | `user_mfa_factor.secret` — the shape WP-04 already wrote rows in |
//! | [`Derivation::Row`] | `label`, `0x00`, `aad` | everything else |
//!
//! [`Derivation::Row`] gives a genuinely per-row key, so two rows never share
//! key *and* nonce space even in the impossible event of a nonce collision.
//! [`Derivation::Field`] exists because rows sealed by WP-04's interim seal are
//! already in databases, and orphaning them to make a table look tidier would
//! be the exact failure this package exists to prevent.

use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

use super::envelope::CryptoError;
use super::master::{HKDF_SALT, MasterKey};

/// Bytes in an `XChaCha20-Poly1305` key.
pub const KEY_LEN: usize = 32;

/// Separator between the label and the AAD in a per-row `info` string.
///
/// A zero byte cannot occur in a label (they are ASCII identifiers), so
/// `label || 0x00 || aad` is unambiguous: no two distinct (label, aad) pairs
/// produce the same `info`.
const INFO_SEPARATOR: u8 = 0x00;

/// How a column's key is derived from a master key version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Derivation {
    /// One key per (version, label). The AAD still binds the ciphertext to its
    /// row; the key itself is shared across rows of the column.
    ///
    /// Only `mfa-secret` uses this, and only because rows exist.
    Field,
    /// One key per (version, label, row). The default for every column added
    /// from here on.
    Row,
}

/// The identity of one encrypted column: its HKDF label and its derivation.
///
/// A label is chosen once and never changed. Changing one is not a refactor,
/// it is a decision to orphan every row that column holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FieldSpec {
    /// The HKDF `info` label (design-ops-security.md §10.2.2).
    pub label: &'static str,
    /// Which derivation the label uses.
    pub derivation: Derivation,
}

impl FieldSpec {
    /// A column whose key is shared across rows. Do not add new ones.
    #[must_use]
    pub const fn field(label: &'static str) -> Self {
        Self {
            label,
            derivation: Derivation::Field,
        }
    }

    /// A column with a per-row key. The default for anything new.
    #[must_use]
    pub const fn per_row(label: &'static str) -> Self {
        Self {
            label,
            derivation: Derivation::Row,
        }
    }
}

/// `user_mfa_factor.secret_ciphertext` — the TOTP seed.
///
/// The label and derivation are fixed by WP-04's interim seal
/// (`crate::repo::session::MFA_SECRET_INFO`). `tests/crypto_envelope.rs`
/// asserts that a seed sealed by that function opens through this module and
/// vice versa; if either side ever drifts, that test fails rather than a user's
/// second factor.
pub const MFA_SECRET: FieldSpec = FieldSpec::field("mfa-secret");

/// `mailbox_credential.secret_ciphertext` — IMAP/SMTP passwords, OAuth tokens.
pub const MAILBOX_CREDENTIAL: FieldSpec = FieldSpec::per_row("mailbox-credential");

/// `provider_tenant_credential.secret_ciphertext`.
pub const PROVIDER_TENANT_CREDENTIAL: FieldSpec = FieldSpec::per_row("provider-tenant-credential");

/// `provider.secret_ciphertext` — per-workspace provider API keys.
pub const PROVIDER_SECRET: FieldSpec = FieldSpec::per_row("provider-secret");

/// `domain_dkim_key.private_key_ciphertext`.
pub const DKIM_PRIVATE_KEY: FieldSpec = FieldSpec::per_row("dkim-private-key");

/// `webhook.auth_header_ciphertext`.
pub const WEBHOOK_AUTH_HEADER: FieldSpec = FieldSpec::per_row("webhook-auth-header");

/// `notification_channel.credential_ciphertext`.
pub const NOTIFICATION_CREDENTIAL: FieldSpec = FieldSpec::per_row("notification-credential");

/// `sequence_step.webhook_secret_ciphertext`.
pub const SEQUENCE_WEBHOOK_SECRET: FieldSpec = FieldSpec::per_row("sequence-webhook-secret");

/// A key that encrypts one column of one row.
///
/// Zeroized on drop. `Debug` prints nothing: a key in a log line is every
/// credential the column holds, given the database.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DataKey([u8; KEY_LEN]);

impl core::fmt::Debug for DataKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DataKey(<redacted>)")
    }
}

impl DataKey {
    /// Derive the key for one column, and — under [`Derivation::Row`] — one row.
    pub(crate) fn derive(
        master: &MasterKey,
        spec: FieldSpec,
        aad: &[u8],
    ) -> Result<Self, CryptoError> {
        let label = spec.label.as_bytes();
        let info = match spec.derivation {
            Derivation::Field => label.to_vec(),
            Derivation::Row => {
                let mut info =
                    Vec::with_capacity(label.len().saturating_add(aad.len()).saturating_add(1));
                info.extend_from_slice(label);
                info.push(INFO_SEPARATOR);
                info.extend_from_slice(aad);
                info
            }
        };

        let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), master.ikm());
        let mut okm = [0_u8; KEY_LEN];
        // The only documented failure is an output longer than 255×32 bytes.
        // Ours is 32, so this is unreachable — but a zeroed `okm` would be a
        // fixed key rather than an absent one, so it fails closed instead.
        if hkdf.expand(&info, &mut okm).is_err() {
            okm.zeroize();
            return Err(CryptoError::Derivation);
        }
        Ok(Self(okm))
    }

    /// The raw bytes, for the AEAD constructor only.
    pub(crate) const fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// Derived keys for [`Derivation::Field`] columns, kept so the HKDF is not
/// recomputed per row.
///
/// Bounded by (versions in the keyring × labels), which is a handful of
/// entries; per-row keys are never cached, because caching one entry per row is
/// a memory leak with a key in it.
#[derive(Default)]
pub struct DekCache {
    entries: RwLock<HashMap<(u32, &'static str), Arc<DataKey>>>,
}

impl core::fmt::Debug for DekCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let len = self
            .entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("DekCache").field("entries", &len).finish()
    }
}

impl DekCache {
    /// Empty.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The key for this column, deriving and caching it when the column's
    /// derivation allows a cache.
    pub(crate) fn key(
        &self,
        version: u32,
        master: &MasterKey,
        spec: FieldSpec,
        aad: &[u8],
    ) -> Result<Arc<DataKey>, CryptoError> {
        if spec.derivation == Derivation::Row {
            return Ok(Arc::new(DataKey::derive(master, spec, aad)?));
        }

        let slot = (version, spec.label);
        if let Some(hit) = self
            .entries
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&slot)
        {
            return Ok(Arc::clone(hit));
        }

        let derived = Arc::new(DataKey::derive(master, spec, aad)?);
        let mut entries = self.entries.write().unwrap_or_else(PoisonError::into_inner);
        // Another thread may have derived the same key while this one was
        // deriving. Both values are identical, so either is correct; keeping
        // the stored one keeps the `Arc` sharing tight.
        let stored = entries.entry(slot).or_insert(derived);
        Ok(Arc::clone(stored))
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "a test assertion that cannot fail loudly is not one"
)]
mod tests {
    use super::*;

    fn master() -> MasterKey {
        MasterKey::from_ikm(b"5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=")
    }

    #[test]
    fn field_derivation_ignores_the_aad_and_row_derivation_does_not() {
        let master = master();
        let field_a = DataKey::derive(&master, MFA_SECRET, b"row-a").unwrap();
        let field_b = DataKey::derive(&master, MFA_SECRET, b"row-b").unwrap();
        assert_eq!(field_a.as_bytes(), field_b.as_bytes());

        let row_a = DataKey::derive(&master, MAILBOX_CREDENTIAL, b"row-a").unwrap();
        let row_b = DataKey::derive(&master, MAILBOX_CREDENTIAL, b"row-b").unwrap();
        assert_ne!(row_a.as_bytes(), row_b.as_bytes());
    }

    #[test]
    fn labels_do_not_collide() {
        let master = master();
        let mailbox = DataKey::derive(&master, MAILBOX_CREDENTIAL, b"same").unwrap();
        let dkim = DataKey::derive(&master, DKIM_PRIVATE_KEY, b"same").unwrap();
        assert_ne!(mailbox.as_bytes(), dkim.as_bytes());
    }

    #[test]
    fn the_separator_makes_label_and_aad_unambiguous() {
        // Without a separator, ("ab", "c") and ("a", "bc") would derive the
        // same key. The labels here deliberately overlap.
        let master = master();
        let ab = DataKey::derive(&master, FieldSpec::per_row("ab"), b"c").unwrap();
        let a = DataKey::derive(&master, FieldSpec::per_row("a"), b"bc").unwrap();
        assert_ne!(ab.as_bytes(), a.as_bytes());
    }

    #[test]
    fn a_key_never_prints_itself() {
        let key = DataKey::derive(&master(), MFA_SECRET, b"").unwrap();
        assert_eq!(format!("{key:?}"), "DataKey(<redacted>)");
    }

    #[test]
    fn the_cache_returns_the_same_key_and_skips_per_row_columns() {
        let cache = DekCache::new();
        let master = master();
        let first = cache.key(1, &master, MFA_SECRET, b"").unwrap();
        let second = cache.key(1, &master, MFA_SECRET, b"").unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert_eq!(format!("{cache:?}"), "DekCache { entries: 1 }");

        let row_first = cache.key(1, &master, MAILBOX_CREDENTIAL, b"r").unwrap();
        let row_second = cache.key(1, &master, MAILBOX_CREDENTIAL, b"r").unwrap();
        assert!(!Arc::ptr_eq(&row_first, &row_second));
        assert_eq!(row_first.as_bytes(), row_second.as_bytes());
        assert_eq!(format!("{cache:?}"), "DekCache { entries: 1 }");
    }

    #[test]
    fn different_versions_cache_separately() {
        let cache = DekCache::new();
        let one = MasterKey::from_ikm(b"first-version-material");
        let two = MasterKey::from_ikm(b"second-version-material");
        let from_one = cache.key(1, &one, MFA_SECRET, b"").unwrap();
        let from_two = cache.key(2, &two, MFA_SECRET, b"").unwrap();
        assert_ne!(from_one.as_bytes(), from_two.as_bytes());
    }
}
