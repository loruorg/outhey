//! `TP_ENCRYPTION_KEY` — parsing, and the five ways it can be wrong.
//!
//! This key protects every mailbox password, OAuth refresh token, DKIM private
//! key and provider credential in the database. Everything else the product
//! signs is derived from it. Losing it means a database backup cannot be
//! restored into a working instance, and *publishing* it means a stolen dump is
//! a stolen mailbox.
//!
//! So the checks here are not defensive programming, they are the direct answer
//! to a defect the baseline product shipped: booting happily on the example key
//! from its own README. design-ops-security.md §6.2 fixes the table:
//!
//! | Condition | Result |
//! |---|---|
//! | Missing | name the variable and the command that generates one |
//! | Not `v<N>:<base64>` | name the format and what is missing from theirs |
//! | Decodes to < 32 bytes | name how many bytes theirs decodes to |
//! | A known placeholder | say plainly that anyone can decrypt this instance |
//! | Low entropy | say it does not look random |
//! | A version regression | name the version whose rows would be orphaned |
//!
//! Five distinct messages, because five distinct mistakes need five distinct
//! fixes, and "invalid encryption key" tells an operator nothing.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use secrecy::SecretString;
use sha2::{Digest as _, Sha256};
use tp_app::config::EncryptionKey;

/// Bytes of key material. XChaCha20-Poly1305 takes a 256-bit key.
pub(crate) const REQUIRED_BYTES: usize = 32;

/// Distinct byte values below which 32 bytes cannot plausibly be random.
///
/// 32 uniform random bytes have ~29 distinct values on average; the chance of
/// fewer than 16 is vanishingly small, while every hand-typed or repeated-pattern
/// key falls below it.
const MIN_DISTINCT_BYTES: usize = 16;

/// Shannon entropy floor, in bits per byte, over the 32 decoded bytes.
///
/// The theoretical maximum for a 32-byte sample is 5 bits/byte (32 distinct
/// symbols), and real random keys land around 4.8. A repeated word or a
/// keyboard walk lands well under 4.
const MIN_SHANNON_BITS: f64 = 4.0;

/// Every literal ever shipped in our own documentation or examples.
///
/// Compared as the base64 text, because that is what an operator copies. Adding
/// an example key to a document means adding it here in the same change — a
/// published example that still boots is the whole defect this list exists for.
const PUBLISHED_EXAMPLES: &[&str] = &[
    // design-ops-security.md §6.2, the `gen-secrets` sample output.
    "5Qw9m2rT8kZ0aXbY7cVn4LpJ6HdG1sEuRfMoNiKlQwE=",
    // The README quick-start illustration.
    "9tQ2c0Fb7Kx1sVn4LpJ6HdG1sEuRfMoNiKlQwEaXbY0=",
];

/// Placeholder words. Matched against the decoded material read as ASCII, so
/// `base64("changeme changeme changeme chang")` is caught as readily as the
/// literal.
const PLACEHOLDER_WORDS: &[&str] = &[
    "changeme",
    "change-me",
    "change_me",
    "replaceme",
    "yourkeyhere",
    "secret",
    "password",
    "passw0rd",
    "hunter2",
    "insecure",
    "placeholder",
    "example",
    "notasecret",
    "outhey",
    "0123456789",
    "abcdefgh",
    "aaaaaaaa",
    "12345678",
    "qwertyui",
];

/// Why a key was refused.
///
/// Each variant renders the exact message design-ops-security.md §6.2 specifies.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum KeyError {
    /// Nothing was supplied, and the generated-key fallback was unavailable.
    #[error(
        "TP_ENCRYPTION_KEY is not set.\n\n  \
         This key encrypts every mailbox password, OAuth refresh token and DKIM private\n  \
         key in the database. It is not recoverable if lost, and the database cannot be\n  \
         read without it.\n\n  \
         Generate one:   outhey gen-secrets --write .env\n  \
         Then restart.   BACK IT UP — a database backup without this key cannot be\n  \
         \x20               restored into a working instance.\n\n  \
         Docs: docs/self-host/secrets.md"
    )]
    Missing,

    /// The `v<N>:` prefix is absent or unparseable.
    #[error(
        "TP_ENCRYPTION_KEY must look like v1:<base64>. {problem}\n\n  \
         The version prefix is part of the format: every encrypted row records which key\n  \
         version produced it, so a key can be rotated without a flag day.\n\n  \
         Generate a correctly formatted key:   outhey key"
    )]
    Malformed {
        /// What specifically is wrong with the value as supplied.
        problem: String,
    },

    /// Valid base64, but not enough of it.
    #[error(
        "TP_ENCRYPTION_KEY (version v{version}) decodes to {actual} bytes; {REQUIRED_BYTES} are required.\n\n  \
         Generate a key of the right length:   outhey key"
    )]
    TooShort {
        /// Which version was short.
        version: u32,
        /// How many bytes it actually decoded to.
        actual: usize,
    },

    /// A value we have published, or an obvious placeholder.
    #[error(
        "TP_ENCRYPTION_KEY is a published example value. Anyone can decrypt this instance.\n\n  \
         {reason}\n\n  \
         Generate a real one:   outhey gen-secrets --write .env"
    )]
    Placeholder {
        /// Which check matched, so the operator can see it is not a false alarm.
        reason: String,
    },

    /// Structurally fine, but not random.
    #[error(
        "TP_ENCRYPTION_KEY does not look random.\n\n  \
         {reason}\n\n  \
         A key that is guessable is a key that protects nothing. Generate one from the\n  \
         operating system's random source:   outhey gen-secrets --write .env"
    )]
    LowEntropy {
        /// What made it look non-random.
        reason: String,
    },

    /// Two entries claim the same version.
    #[error(
        "TP_ENCRYPTION_KEY lists version v{version} twice.\n\n  \
         Each version appears once. During rotation, list them comma-separated with the\n  \
         new one highest:   TP_ENCRYPTION_KEY=v2:<new>,v1:<old>"
    )]
    DuplicateVersion {
        /// The repeated version.
        version: u32,
    },

    /// A version that encrypted existing rows is no longer present.
    ///
    /// Constructed by WP-02's boot-time key check against the database, not
    /// here — but its message belongs with the other four so the whole table
    /// reads in one place.
    #[allow(
        dead_code,
        reason = "constructed by WP-02's key check; the message is owned here"
    )]
    #[error(
        "keyring is missing version v{version}, which encrypted rows in this database.\n\n  \
         Those rows cannot be decrypted without it, and dropping the version does not\n  \
         delete them — it orphans them permanently.\n\n  \
         Restore v{version} to TP_ENCRYPTION_KEY, or run rotation to completion first."
    )]
    VersionRegression {
        /// The missing version.
        version: u32,
    },
}

/// Parse and validate `TP_ENCRYPTION_KEY`.
///
/// Accepts several comma-separated versions during rotation. The result is
/// sorted highest-version-first, which is the order the crypto layer wants:
/// **the highest version encrypts, every version decrypts.**
pub(crate) fn parse(value: &str) -> Result<Vec<EncryptionKey>, KeyError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(KeyError::Missing);
    }

    let mut keys = Vec::new();
    for part in trimmed.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        keys.push(parse_one(part)?);
    }
    if keys.is_empty() {
        return Err(KeyError::Missing);
    }

    keys.sort_by_key(|key| std::cmp::Reverse(key.version));
    for pair in keys.windows(2) {
        if let [first, second] = pair
            && first.version == second.version
        {
            return Err(KeyError::DuplicateVersion {
                version: first.version,
            });
        }
    }
    Ok(keys)
}

fn parse_one(text: &str) -> Result<EncryptionKey, KeyError> {
    let Some((prefix, encoded)) = text.split_once(':') else {
        return Err(KeyError::Malformed {
            problem: "Yours is missing the version prefix.".to_owned(),
        });
    };
    let Some(digits) = prefix.strip_prefix('v') else {
        return Err(KeyError::Malformed {
            problem: format!("Yours starts with `{prefix}:`, not `v<N>:`."),
        });
    };
    let version: u32 = digits.parse().map_err(|_| KeyError::Malformed {
        problem: format!("`{digits}` is not a version number."),
    })?;
    if version == 0 {
        return Err(KeyError::Malformed {
            problem: "Versions start at v1.".to_owned(),
        });
    }

    let raw = BASE64.decode(encoded).map_err(|_| KeyError::Malformed {
        problem: "The part after the prefix is not valid base64.".to_owned(),
    })?;

    if raw.len() < REQUIRED_BYTES {
        return Err(KeyError::TooShort {
            version,
            actual: raw.len(),
        });
    }

    check_not_published(encoded)?;
    check_not_placeholder(&raw)?;
    check_entropy(&raw)?;

    Ok(EncryptionKey {
        version,
        material: SecretString::from(encoded.to_owned()),
    })
}

/// Refuse a value we have printed in our own documentation.
fn check_not_published(encoded: &str) -> Result<(), KeyError> {
    if PUBLISHED_EXAMPLES.contains(&encoded) {
        return Err(KeyError::Placeholder {
            reason: "This exact value appears in outhey's own documentation.".to_owned(),
        });
    }
    // Also compare by digest, so a value can be listed without the list itself
    // becoming a place to read example keys from.
    let digest = hex(&Sha256::digest(encoded.as_bytes()));
    if PUBLISHED_EXAMPLE_DIGESTS.contains(&digest.as_str()) {
        return Err(KeyError::Placeholder {
            reason: "This value is on the bundled list of published example keys.".to_owned(),
        });
    }
    Ok(())
}

/// SHA-256 of example keys that must never boot, for values we prefer not to
/// reprint. Empty today; the literal list above covers what we have published.
const PUBLISHED_EXAMPLE_DIGESTS: &[&str] = &[];

/// Refuse decoded material that reads as a placeholder.
fn check_not_placeholder(raw: &[u8]) -> Result<(), KeyError> {
    let as_text = String::from_utf8_lossy(raw).to_lowercase();
    for word in PLACEHOLDER_WORDS {
        if as_text.contains(word) {
            return Err(KeyError::Placeholder {
                reason: format!(
                    "The key material spells `{word}`. Real key material is 32 bytes from \
                     the operating system's random source and does not spell anything."
                ),
            });
        }
    }
    Ok(())
}

/// Refuse material that cannot plausibly have come from a CSPRNG.
fn check_entropy(raw: &[u8]) -> Result<(), KeyError> {
    let Some(first) = raw.first() else {
        return Err(KeyError::LowEntropy {
            reason: "It decodes to nothing.".to_owned(),
        });
    };
    if raw.iter().all(|byte| byte == first) {
        return Err(KeyError::LowEntropy {
            reason: format!("Every one of its {} bytes is identical.", raw.len()),
        });
    }

    let mut seen = [false; 256];
    for byte in raw {
        if let Some(slot) = seen.get_mut(usize::from(*byte)) {
            *slot = true;
        }
    }
    let distinct = seen.iter().filter(|present| **present).count();
    if distinct < MIN_DISTINCT_BYTES {
        return Err(KeyError::LowEntropy {
            reason: format!(
                "Its {} bytes contain only {distinct} distinct values; random material of \
                 this length has around 29.",
                raw.len()
            ),
        });
    }

    if raw.iter().all(|byte| (0x20..0x7f).contains(byte)) {
        return Err(KeyError::LowEntropy {
            reason: "Every byte is a printable ASCII character. For 32 random bytes that \
                     has a probability of about one in a hundred trillion, so this is \
                     almost certainly a passphrase rather than a key."
                .to_owned(),
        });
    }

    let entropy = shannon_bits_per_byte(raw);
    if entropy < MIN_SHANNON_BITS {
        return Err(KeyError::LowEntropy {
            reason: format!(
                "Its Shannon entropy is {entropy:.2} bits per byte; random material of this \
                 length measures about 4.8."
            ),
        });
    }
    Ok(())
}

/// Shannon entropy of the byte distribution, in bits per byte.
fn shannon_bits_per_byte(raw: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for byte in raw {
        if let Some(slot) = counts.get_mut(usize::from(*byte)) {
            *slot = slot.saturating_add(1);
        }
    }
    let total = f64::from(u32::try_from(raw.len()).unwrap_or(u32::MAX));
    if total <= 0.0 {
        return 0.0;
    }
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let p = f64::from(*count) / total;
            -p * p.log2()
        })
        .sum()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret as _;

    /// 32 bytes with a realistic distribution, produced deterministically so
    /// the test does not depend on the OS random source.
    fn good_key(seed: u8) -> String {
        let mut material = Vec::with_capacity(REQUIRED_BYTES);
        let mut state = u64::from(seed).wrapping_add(0x9E37_79B9_7F4A_7C15);
        while material.len() < REQUIRED_BYTES {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            material.push(u8::try_from((state >> 33) & 0xff).unwrap_or(0));
        }
        BASE64.encode(&material)
    }

    #[test]
    fn a_well_formed_key_is_accepted() {
        let keys = parse(&format!("v1:{}", good_key(7))).expect("a good key is accepted");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys.first().map(|key| key.version), Some(1));
    }

    #[test]
    fn an_absent_value_names_the_variable_and_the_command() {
        for empty in ["", "   ", ","] {
            let error = parse(empty).expect_err("must refuse");
            assert_eq!(error, KeyError::Missing);
            let text = error.to_string();
            assert!(text.contains("TP_ENCRYPTION_KEY is not set"));
            assert!(text.contains("outhey gen-secrets"));
            assert!(text.contains("BACK IT UP"));
        }
    }

    #[test]
    fn a_missing_version_prefix_says_exactly_that() {
        let error = parse(&good_key(3)).expect_err("must refuse");
        assert!(matches!(error, KeyError::Malformed { .. }));
        let text = error.to_string();
        assert!(text.contains("must look like v1:<base64>"));
        assert!(text.contains("missing the version prefix"));
    }

    #[test]
    fn a_wrong_prefix_is_named() {
        let error = parse(&format!("key:{}", good_key(3))).expect_err("must refuse");
        assert!(error.to_string().contains("`key:`"));

        let error = parse(&format!("vX:{}", good_key(3))).expect_err("must refuse");
        assert!(error.to_string().contains("`X` is not a version number"));

        let error = parse(&format!("v0:{}", good_key(3))).expect_err("must refuse");
        assert!(error.to_string().contains("Versions start at v1"));
    }

    #[test]
    fn non_base64_after_the_prefix_is_named() {
        let error = parse("v1:this is not base64!!").expect_err("must refuse");
        assert!(error.to_string().contains("not valid base64"));
    }

    #[test]
    fn a_short_key_reports_how_many_bytes_it_actually_has() {
        let short = BASE64.encode([0x11, 0x9f, 0x3c, 0x77, 0xa1, 0x52, 0xde, 0x08]);
        let error = parse(&format!("v1:{short}")).expect_err("must refuse");
        assert_eq!(
            error,
            KeyError::TooShort {
                version: 1,
                actual: 8
            }
        );
        assert!(
            error
                .to_string()
                .contains("decodes to 8 bytes; 32 are required")
        );
    }

    #[test]
    fn eighteen_bytes_produces_the_message_from_the_specification() {
        let raw: Vec<u8> = (0..18u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let error = parse(&format!("v1:{}", BASE64.encode(&raw))).expect_err("must refuse");
        assert!(
            error
                .to_string()
                .contains("decodes to 18 bytes; 32 are required")
        );
    }

    #[test]
    fn a_published_example_key_is_refused_by_name() {
        for example in PUBLISHED_EXAMPLES {
            let error = parse(&format!("v1:{example}")).expect_err("must refuse");
            assert!(matches!(error, KeyError::Placeholder { .. }), "{example}");
            assert!(
                error
                    .to_string()
                    .contains("Anyone can decrypt this instance"),
                "the message must be blunt about what it means"
            );
        }
    }

    #[test]
    fn key_material_that_spells_a_placeholder_is_refused() {
        // 32 bytes that happen to be readable.
        let material = b"changeme-changeme-changeme-chang";
        assert_eq!(material.len(), REQUIRED_BYTES);
        let error = parse(&format!("v1:{}", BASE64.encode(material))).expect_err("must refuse");
        assert!(matches!(error, KeyError::Placeholder { .. }));
        assert!(error.to_string().contains("spells `changeme`"));
    }

    #[test]
    fn a_single_repeated_byte_is_refused() {
        let error = parse(&format!("v1:{}", BASE64.encode([0xABu8; 32]))).expect_err("must refuse");
        assert!(matches!(error, KeyError::LowEntropy { .. }));
        assert!(
            error
                .to_string()
                .contains("Every one of its 32 bytes is identical")
        );
    }

    #[test]
    fn a_short_repeating_pattern_is_refused_for_too_few_distinct_values() {
        let material: Vec<u8> = (0..32u8)
            .map(|i| [0x01, 0x02, 0x03, 0x04][usize::from(i % 4)])
            .collect();
        let error = parse(&format!("v1:{}", BASE64.encode(&material))).expect_err("must refuse");
        assert!(error.to_string().contains("only 4 distinct values"));
    }

    #[test]
    fn an_all_ascii_key_is_refused_as_a_passphrase() {
        // A perfectly reasonable-looking password. 32 characters, mixed case,
        // digits — and 128 bits weaker than it looks, because it is text.
        let material = b"Tr0ub4dor-Xk9Zq-Wm2Ph-Vc7Ln-Bd4G";
        assert_eq!(material.len(), REQUIRED_BYTES);
        let error = parse(&format!("v1:{}", BASE64.encode(material))).expect_err("must refuse");
        assert!(matches!(error, KeyError::LowEntropy { .. }));
        assert!(error.to_string().contains("printable ASCII"));
    }

    #[test]
    fn several_versions_are_accepted_highest_first() {
        let value = format!("v1:{},v3:{},v2:{}", good_key(1), good_key(3), good_key(2));
        let keys = parse(&value).expect("rotation keeps every version");
        let versions: Vec<u32> = keys.iter().map(|key| key.version).collect();
        assert_eq!(
            versions,
            vec![3, 2, 1],
            "highest version encrypts, so it must be first"
        );
    }

    #[test]
    fn a_repeated_version_is_refused() {
        let value = format!("v2:{},v2:{}", good_key(1), good_key(2));
        let error = parse(&value).expect_err("must refuse");
        assert_eq!(error, KeyError::DuplicateVersion { version: 2 });
        assert!(error.to_string().contains("v2:<new>,v1:<old>"));
    }

    #[test]
    fn a_version_regression_names_the_orphaned_rows() {
        // Raised by the boot-time key check against the database (WP-02); the
        // message lives here so the whole table reads in one place.
        let text = KeyError::VersionRegression { version: 2 }.to_string();
        assert!(text.contains("missing version v2"));
        assert!(text.contains("orphans them permanently"));
    }

    #[test]
    fn the_parsed_material_is_the_base64_not_the_whole_value() {
        let encoded = good_key(9);
        let keys = parse(&format!("v4:{encoded}")).expect("valid");
        let key = keys.first().expect("one key");
        assert_eq!(key.version, 4);
        assert_eq!(key.material.expose_secret(), encoded);
    }

    #[test]
    fn entropy_measurement_behaves_at_the_extremes() {
        assert!(shannon_bits_per_byte(&[7u8; 32]) < 0.001);
        let varied: Vec<u8> = (0..32u8).collect();
        assert!(shannon_bits_per_byte(&varied) > 4.9);
        assert!(shannon_bits_per_byte(&[]) < 0.001);
    }

    #[test]
    fn a_longer_than_required_key_is_accepted() {
        // 64 bytes is not wrong, just more than we need; the crypto layer takes
        // the first 32. Refusing it would be pedantry.
        let raw: Vec<u8> = (0..64u8)
            .map(|i| i.wrapping_mul(97).wrapping_add(13))
            .collect();
        assert!(parse(&format!("v1:{}", BASE64.encode(&raw))).is_ok());
    }
}
