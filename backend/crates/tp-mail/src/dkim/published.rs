//! Validate a DKIM DNS answer. This verifies publication, not message signatures.

use std::collections::HashSet;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::VerifyingKey;
use rsa::RsaPublicKey;
use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use tp_domain::deliverability::dkim::{DkimRecord, KeyType, MAX_RSA_KEY_BITS, MIN_RSA_KEY_BITS};

/// Public data actually observed at a selector.
#[derive(Debug, Clone)]
pub struct PublishedKey {
    /// Includes flags, service and hash restrictions.
    pub record: DkimRecord,
    /// RSA modulus length. Absent for Ed25519.
    pub bits: Option<i32>,
}

/// Why the record cannot establish DKIM publication.
#[derive(Debug, PartialEq, Eq)]
pub enum InvalidKey {
    /// Empty p= explicitly revokes the key.
    Revoked,
    /// The record or the public key is malformed.
    Malformed,
    /// Not usable with email and SHA-256.
    Restricted,
}

/// Parse a single, reassembled DNS TXT RR. Version and key type are optional.
pub fn parse(value: &str) -> Result<PublishedKey, InvalidKey> {
    if !value.is_ascii() || value.len() > 8192 || value.contains('\0') {
        return Err(InvalidKey::Malformed);
    }
    let record = DkimRecord::parse(value).map_err(|_| InvalidKey::Malformed)?;
    let mut seen = HashSet::new();
    for (name, tag) in &record.tags {
        if !seen.insert(name)
            || !name.starts_with(|c: char| c.is_ascii_alphabetic())
            || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || (matches!(name.as_str(), "s" | "h" | "t") && tag.is_empty())
        {
            return Err(InvalidKey::Malformed);
        }
    }
    let encoded = record
        .public_key_base64
        .as_deref()
        .ok_or(InvalidKey::Malformed)?;
    if encoded.is_empty() {
        return Err(InvalidKey::Revoked);
    }
    if !record
        .service_types
        .iter()
        .any(|s| matches!(s.as_str(), "*" | "email"))
        || (!record.acceptable_hashes.is_empty()
            && !record.acceptable_hashes.iter().any(|hash| hash == "sha256"))
    {
        return Err(InvalidKey::Restricted);
    }
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| InvalidKey::Malformed)?;
    let bits = match record.key_type {
        KeyType::Rsa => {
            let key = RsaPublicKey::from_public_key_der(&bytes)
                .or_else(|_| RsaPublicKey::from_pkcs1_der(&bytes))
                .map_err(|_| InvalidKey::Malformed)?;
            let size = u32::try_from(key.n().bits()).map_err(|_| InvalidKey::Malformed)?;
            if !(MIN_RSA_KEY_BITS..=MAX_RSA_KEY_BITS).contains(&size) {
                return Err(InvalidKey::Restricted);
            }
            Some(i32::try_from(size).map_err(|_| InvalidKey::Malformed)?)
        }
        KeyType::Ed25519 => {
            let data = bytes
                .as_slice()
                .try_into()
                .map_err(|_| InvalidKey::Malformed)?;
            let key = VerifyingKey::from_bytes(data).map_err(|_| InvalidKey::Malformed)?;
            if key.is_weak() {
                return Err(InvalidKey::Malformed);
            }
            None
        }
        _ => return Err(InvalidKey::Restricted),
    };
    Ok(PublishedKey { record, bits })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkim::{generate_ed25519, generate_rsa};
    use rsa::pkcs8::EncodePublicKey as _;

    #[test]
    fn provider_rsa_records_accept_spki_and_pkcs1_with_optional_tags() {
        let generated = generate_rsa(1024).expect("private fixture");
        let key = RsaPublicKey::from_pkcs1_der(&generated.public_der).expect("public fixture");
        let spki = key.to_public_key_der().expect("encode SPKI");
        for der in [spki.as_bytes(), generated.public_der.as_slice()] {
            let txt = format!("p={}", STANDARD.encode(der));
            assert_eq!(parse(&txt).expect("valid public key").bits, Some(1024));
            assert!(parse(&format!("v=DKIM1; k=rsa; {txt}")).is_ok());
        }
    }

    #[test]
    fn only_valid_email_keys_pass() {
        let generated = generate_ed25519().expect("private fixture");
        let txt = format!("k=ed25519; p={}", generated.public_base64());
        assert!(parse(&format!("v=DKIM1; s=email; h=sha256; {txt}")).is_ok());
        for prefix in ["h=sha1;", "s=other;", "k=rsa;", "v=DKIM2;", "p=AAAA;"] {
            assert!(parse(&format!("{prefix} {txt}")).is_err());
        }
        for raw in ["p=AAAA", "p=not-a-key", "v=DKIM1", "k=ed25519; p=AAAA"] {
            assert!(parse(raw).is_err());
        }
        assert_eq!(parse("p=").expect_err("revoked"), InvalidKey::Revoked);
    }
}
