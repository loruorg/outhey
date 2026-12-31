//! The master keyring: versions, derivation, the key check value.
//!
//! `TP_ENCRYPTION_KEY` is `v<N>:<base64>`, comma-separated during a rotation
//! and highest version first. The binary's `config::keys` module parses it and
//! refuses the five ways it can be wrong; this module is what the parsed result
//! becomes — the in-memory keyring every seal and open goes through.
//!
//! Two rules, and everything else follows from them:
//!
//! * **The highest version encrypts. Every loaded version decrypts.** That is
//!   what makes a key rotation a rollout instead of an outage.
//! * **A version that ciphertext still references may not be dropped.**
//!   [`Keyring::check_covers`] is the check, and
//!   [`super::rotate::check_keyring_covers_database`] is the boot-time caller.
//!
//! # The IKM is the encoded material, deliberately
//!
//! `EncryptionKey::material` carries the base64 *text*, and the derivations
//! already shipped in `crate::repo::session` (`Pepper::for_sessions`, the CSRF
//! pepper, the interim MFA seal) use those text bytes as HKDF input keying
//! material. Decoding first here would be marginally tidier and would silently
//! invalidate every session digest and every enrolled second factor in every
//! existing database. So [`MasterKey::from_ikm`] takes the material exactly as
//! configuration supplies it, and the entropy of the key is unchanged either
//! way — base64 is a bijection, not a loss.

use std::collections::BTreeMap;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::dek::{DataKey, DekCache, FieldSpec};
use super::envelope::CryptoError;

/// The HKDF salt every derived key in this product shares
/// (design-ops-security.md §10.2.2). It is deliberately identical to
/// `crate::repo::session::HKDF_SALT`.
pub const HKDF_SALT: &[u8] = b"outhey/hkdf/v1";

/// Bytes a decoded key must supply. `XChaCha20-Poly1305` takes 256 bits.
pub const REQUIRED_BYTES: usize = 32;

/// The highest version the schema's `key_id ~ '^v[0-9]{1,4}$'` check accepts.
pub const MAX_VERSION: u32 = 9999;

/// The HKDF label for the non-secret key-check value.
const KEY_CHECK_INFO: &[u8] = b"key-check";

/// Bytes of the key-check value that are published.
const KEY_CHECK_BYTES: usize = 8;

/// One version's key material.
///
/// Zeroized on drop, never serialized, and its `Debug` prints nothing — a
/// master key in a log line is every credential in the database.
#[derive(Clone)]
pub struct MasterKey {
    ikm: Zeroizing<Vec<u8>>,
}

impl core::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl MasterKey {
    /// Wrap input keying material.
    ///
    /// See the module docs: this is the base64 text as `TP_ENCRYPTION_KEY`
    /// supplies it, not the decoded bytes.
    #[must_use]
    pub fn from_ikm(ikm: &[u8]) -> Self {
        Self {
            ikm: Zeroizing::new(ikm.to_vec()),
        }
    }

    /// The keying material, for HKDF only.
    pub(crate) fn ikm(&self) -> &[u8] {
        &self.ikm
    }

    /// Derive `len` bytes under one label. The general form behind every
    /// derived key in §10.2.2 (`session`, `csrf`, `tracking-hmac`, …).
    pub fn derive_bytes(&self, info: &[u8], out: &mut [u8]) -> Result<(), CryptoError> {
        let hkdf = Hkdf::<Sha256>::new(Some(HKDF_SALT), self.ikm());
        hkdf.expand(info, out).map_err(|_| CryptoError::Derivation)
    }
}

/// A master key version — the `N` in `v<N>`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyVersion(u32);

// `Debug` renders `v2`, not `KeyVersion(2)`: a version appears in log lines,
// in `Keyring`'s `Debug` and inside error messages, and it should read the same
// way in all of them as it does in `TP_ENCRYPTION_KEY`.
impl core::fmt::Debug for KeyVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "v{}", self.0)
    }
}

impl KeyVersion {
    /// Versions start at v1 and stop where the schema's CHECK stops.
    #[must_use]
    pub const fn new(version: u32) -> Option<Self> {
        if version == 0 || version > MAX_VERSION {
            None
        } else {
            Some(Self(version))
        }
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }

    /// The `key_id` text a row stores: `v1`, `v2`, ….
    #[must_use]
    pub fn key_id(self) -> String {
        format!("v{}", self.0)
    }

    /// Read a `key_id` back.
    ///
    /// Accepts the canonical `v<N>` and, for rows written by WP-04's interim
    /// seal into `user_mfa_factor` (whose column carries no shape CHECK), the
    /// bare `<N>`. Accepting it is what keeps those second factors working;
    /// nothing writes that form any more.
    pub fn parse_key_id(key_id: &str) -> Result<Self, CryptoError> {
        let digits = key_id.strip_prefix('v').unwrap_or(key_id);
        let parsed = digits
            .parse::<u32>()
            .ok()
            .and_then(Self::new)
            .ok_or_else(|| CryptoError::MalformedEnvelope {
                problem: format!("`{key_id}` is not a key version"),
            })?;
        Ok(parsed)
    }
}

impl core::fmt::Display for KeyVersion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// Every master key version this process holds, and which one encrypts.
///
/// Cheap to clone the `Arc` around; the cache is shared with the clones.
pub struct Keyring {
    keys: BTreeMap<KeyVersion, MasterKey>,
    active: KeyVersion,
    cache: Arc<DekCache>,
}

impl core::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // Versions are safe and are the only part worth logging.
        f.debug_struct("Keyring")
            .field("active", &self.active)
            .field("versions", &self.versions())
            .finish_non_exhaustive()
    }
}

impl Clone for Keyring {
    fn clone(&self) -> Self {
        Self {
            keys: self.keys.clone(),
            active: self.active,
            cache: Arc::clone(&self.cache),
        }
    }
}

impl Keyring {
    /// Build from already-parsed versions. The highest becomes active.
    ///
    /// This is the constructor the application uses: it hands over
    /// `(key.version, key.material.expose_secret().as_bytes())` for each
    /// configured key, so parsing and validation stay in the one place that
    /// owns the operator-facing messages.
    pub fn from_versions<'a, I>(versions: I) -> Result<Self, CryptoError>
    where
        I: IntoIterator<Item = (u32, &'a [u8])>,
    {
        let mut keys = BTreeMap::new();
        for (version, ikm) in versions {
            let version = KeyVersion::new(version).ok_or(CryptoError::MalformedKeyring {
                problem: format!("v{version} is not a usable version; versions run v1..=v9999"),
            })?;
            if keys.insert(version, MasterKey::from_ikm(ikm)).is_some() {
                return Err(CryptoError::MalformedKeyring {
                    problem: format!("{version} is listed twice"),
                });
            }
        }
        let active = *keys
            .keys()
            .next_back()
            .ok_or(CryptoError::MalformedKeyring {
                problem: "the keyring is empty".to_owned(),
            })?;
        Ok(Self {
            keys,
            active,
            cache: Arc::new(DekCache::new()),
        })
    }

    /// Parse a `TP_ENCRYPTION_KEY` value: `v2:<base64>,v1:<base64>`.
    ///
    /// Structural checks only — the format, the version range and the decoded
    /// length. The placeholder and entropy refusals live in the binary's
    /// `config::keys`, which owns the operator-facing wording; a library that
    /// duplicated them would be a second place to keep in step.
    pub fn parse(value: &str) -> Result<Self, CryptoError> {
        let mut parsed: Vec<(u32, Vec<u8>)> = Vec::new();
        for part in value.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (prefix, encoded) =
                part.split_once(':')
                    .ok_or_else(|| CryptoError::MalformedKeyring {
                        problem: "an entry is missing its `v<N>:` prefix".to_owned(),
                    })?;
            let digits = prefix
                .strip_prefix('v')
                .ok_or_else(|| CryptoError::MalformedKeyring {
                    problem: format!("an entry starts with `{prefix}:`, not `v<N>:`"),
                })?;
            let version = digits
                .parse::<u32>()
                .map_err(|_| CryptoError::MalformedKeyring {
                    problem: format!("`{digits}` is not a version number"),
                })?;
            let decoded = BASE64
                .decode(encoded)
                .map_err(|_| CryptoError::MalformedKeyring {
                    problem: format!("the material for v{version} is not valid base64"),
                })?;
            if decoded.len() < REQUIRED_BYTES {
                return Err(CryptoError::MalformedKeyring {
                    problem: format!(
                        "the material for v{version} decodes to {} bytes; {REQUIRED_BYTES} are required",
                        decoded.len()
                    ),
                });
            }
            // The IKM is the encoded text — see the module docs.
            parsed.push((version, encoded.as_bytes().to_vec()));
        }
        Self::from_versions(parsed.iter().map(|(v, ikm)| (*v, ikm.as_slice())))
    }

    /// The version that new ciphertext is sealed under.
    #[must_use]
    pub const fn active(&self) -> KeyVersion {
        self.active
    }

    /// Every loaded version, ascending.
    #[must_use]
    pub fn versions(&self) -> Vec<KeyVersion> {
        self.keys.keys().copied().collect()
    }

    /// Whether a version is loaded.
    #[must_use]
    pub fn contains(&self, version: KeyVersion) -> bool {
        self.keys.contains_key(&version)
    }

    /// One version's material.
    pub fn master(&self, version: KeyVersion) -> Result<&MasterKey, CryptoError> {
        self.keys
            .get(&version)
            .ok_or(CryptoError::UnknownKeyVersion { version })
    }

    /// The data key for one column of one row, cached where cacheable.
    pub(crate) fn data_key(
        &self,
        version: KeyVersion,
        spec: FieldSpec,
        aad: &[u8],
    ) -> Result<Arc<DataKey>, CryptoError> {
        let master = self.master(version)?;
        self.cache.key(version.get(), master, spec, aad)
    }

    /// Refuse a keyring that is missing a version rows were encrypted with.
    ///
    /// This is the check that stops an operator silently orphaning ciphertext:
    /// dropping `v1` from `TP_ENCRYPTION_KEY` does not delete the rows sealed
    /// under it, it makes them permanently unreadable. The lowest missing
    /// version is reported, so the message is stable rather than dependent on
    /// which table happened to be scanned first.
    ///
    /// The rendered message deliberately mirrors the binary's
    /// `config::keys::KeyError::VersionRegression`, which owns the operator
    /// wording for the same condition.
    pub fn check_covers<'a, I>(&self, observed: I) -> Result<(), CryptoError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut missing: Option<KeyVersion> = None;
        for key_id in observed {
            let version = KeyVersion::parse_key_id(key_id)?;
            if !self.contains(version) && missing.is_none_or(|lowest| version < lowest) {
                missing = Some(version);
            }
        }
        match missing {
            None => Ok(()),
            Some(version) => Err(CryptoError::VersionRegression { version }),
        }
    }

    /// A short, non-secret fingerprint of one version.
    ///
    /// `HKDF(info = "key-check")` truncated to 8 bytes. It is written into the
    /// backup manifest (§10.2.6) so a restore can fail fast — "this dump was
    /// encrypted by a different v2 than the one you have" — instead of
    /// succeeding into a database whose credentials silently do not open. It
    /// is a KDF output over 256 bits of key, so publishing it reveals nothing
    /// about the key.
    pub fn fingerprint(&self, version: KeyVersion) -> Result<String, CryptoError> {
        let mut out = [0_u8; KEY_CHECK_BYTES];
        self.master(version)?
            .derive_bytes(KEY_CHECK_INFO, &mut out)?;
        Ok(hex::encode(out))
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

    const V1: &str = "5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=";
    const V2: &str = "9tQ2c0Fb7Kx1sVn4LpJ6HdG1sEuRfMoNiKlQwEaXbY0=";

    #[test]
    fn the_highest_version_is_active_whatever_the_order() {
        let ring = Keyring::parse(&format!("v1:{V1},v2:{V2}")).unwrap();
        assert_eq!(ring.active(), KeyVersion::new(2).unwrap());
        assert_eq!(
            ring.versions(),
            vec![KeyVersion::new(1).unwrap(), KeyVersion::new(2).unwrap()]
        );
    }

    #[test]
    fn a_short_or_malformed_key_is_refused() {
        assert!(Keyring::parse("v1:c2hvcnQ=").is_err());
        assert!(Keyring::parse(&format!("1:{V1}")).is_err());
        assert!(Keyring::parse(&format!("v1:{V1},v1:{V2}")).is_err());
        assert!(Keyring::parse("").is_err());
        assert!(Keyring::parse(&format!("v0:{V1}")).is_err());
        assert!(Keyring::parse(&format!("v10000:{V1}")).is_err());
        assert!(Keyring::parse("v1:not base64!!").is_err());
    }

    #[test]
    fn key_ids_round_trip_including_the_legacy_bare_form() {
        let version = KeyVersion::new(7).unwrap();
        assert_eq!(version.key_id(), "v7");
        assert_eq!(KeyVersion::parse_key_id("v7").unwrap(), version);
        assert_eq!(KeyVersion::parse_key_id("7").unwrap(), version);
        assert!(KeyVersion::parse_key_id("v0").is_err());
        assert!(KeyVersion::parse_key_id("latest").is_err());
    }

    #[test]
    fn nothing_prints_key_material() {
        let ring = Keyring::parse(&format!("v2:{V2},v1:{V1}")).unwrap();
        let rendered = format!("{ring:?}");
        assert!(!rendered.contains(V1));
        assert!(!rendered.contains(V2));
        assert!(rendered.contains("active: v2"));
        assert_eq!(
            format!("{:?}", MasterKey::from_ikm(V1.as_bytes())),
            "MasterKey(<redacted>)"
        );
    }

    #[test]
    fn a_missing_version_is_a_regression_and_names_the_lowest() {
        let ring = Keyring::parse(&format!("v3:{V2}")).unwrap();
        let err = ring.check_covers(["v3", "v2", "v1"]).unwrap_err();
        match err {
            CryptoError::VersionRegression { version } => {
                assert_eq!(version, KeyVersion::new(1).unwrap());
            }
            other => panic!("expected a regression, got {other:?}"),
        }
        assert!(ring.check_covers(["v3"]).is_ok());
        assert!(ring.check_covers(std::iter::empty()).is_ok());
    }

    #[test]
    fn a_fingerprint_is_stable_per_version_and_is_not_the_key() {
        let ring = Keyring::parse(&format!("v2:{V2},v1:{V1}")).unwrap();
        let one = ring.fingerprint(KeyVersion::new(1).unwrap()).unwrap();
        let two = ring.fingerprint(KeyVersion::new(2).unwrap()).unwrap();
        assert_eq!(one.len(), KEY_CHECK_BYTES * 2);
        assert_ne!(one, two);
        assert_eq!(one, ring.fingerprint(KeyVersion::new(1).unwrap()).unwrap());
        assert!(!V1.contains(&one));
        assert!(ring.fingerprint(KeyVersion::new(9).unwrap()).is_err());
    }
}
