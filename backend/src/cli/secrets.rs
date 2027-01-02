//! `outhey key` and `outhey gen-secrets`.
//!
//! Both must work before the database exists — `gen-secrets` is step 2 of the
//! documented install, run before `docker compose up`. So nothing here may
//! touch the pool, the config layer, or anything that expects a live instance.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

/// The current encryption key version. Ciphertext records the version that
/// produced it so rotation can proceed without a flag day.
const KEY_VERSION: u32 = 1;

/// Bytes of key material. XChaCha20-Poly1305 takes a 256-bit key.
const KEY_BYTES: usize = 32;

#[derive(Debug, clap::Args)]
pub(crate) struct GenSecretsArgs {
    /// Write the values into an env file instead of printing them.
    ///
    /// Idempotent: a name that already has a non-empty value is left alone, so
    /// running this twice never invalidates a running instance.
    #[arg(long, value_name = "PATH")]
    pub(crate) write: Option<PathBuf>,
}

/// Every secret a fresh install needs, in the order an operator reads them.
fn required_secrets() -> Result<Vec<(&'static str, String)>> {
    Ok(vec![
        ("TP_ENCRYPTION_KEY", encryption_key()?),
        ("POSTGRES_PASSWORD", token(20)?),
        ("POSTGRES_APP_PASSWORD", token(20)?),
        ("TP_INTERNAL_TOKEN", hex_token(16)?),
    ])
}

/// `v1:<base64 of 32 random bytes>` — the version prefix is part of the format,
/// and boot rejects a key without one.
fn encryption_key() -> Result<String> {
    let bytes = random_bytes(KEY_BYTES)?;
    Ok(format!("v{KEY_VERSION}:{}", BASE64.encode(&bytes)))
}

/// An alphanumeric secret. Deliberately excludes punctuation: this value ends up
/// inside a `postgres://user:password@host/db` URL in `docker-compose.yaml`, and
/// unescaped punctuation there is a genuine, hard-to-diagnose failure.
fn token(len: usize) -> Result<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

    // Rejection sampling. Taking a raw byte modulo 62 would bias the first
    // 8 letters upward, which is exactly the kind of quiet weakness nobody
    // notices in a password generator.
    let mut out = String::with_capacity(len);
    while out.len() < len {
        for byte in random_bytes(len * 2)? {
            if out.len() == len {
                break;
            }
            let limit = 256 - (256 % ALPHABET.len());
            if usize::from(byte) < limit {
                let idx = usize::from(byte) % ALPHABET.len();
                if let Some(&c) = ALPHABET.get(idx) {
                    out.push(char::from(c));
                }
            }
        }
    }
    Ok(out)
}

fn hex_token(bytes: usize) -> Result<String> {
    let raw = random_bytes(bytes)?;
    let mut out = String::with_capacity(bytes * 2);
    for byte in raw {
        let _ = write!(out, "{byte:02x}");
    }
    Ok(out)
}

/// Read from the OS CSPRNG.
///
/// `/dev/urandom` rather than a crate: this keeps `gen-secrets` free of any
/// dependency that could pull in initialization the pre-install path does not
/// need, and every platform this product ships on (Linux containers, macOS for
/// development) provides it. A failure here is fatal by design — silently
/// falling back to a weaker source would defeat the purpose.
fn random_bytes(n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    fs::File::open("/dev/urandom")
        .context("opening /dev/urandom to generate secrets")?
        .read_exact(&mut buf)
        .context("reading from /dev/urandom")?;
    Ok(buf)
}

pub(crate) fn run_key() -> Result<()> {
    println!("{}", encryption_key()?);
    Ok(())
}

pub(crate) fn run_gen_secrets(args: &GenSecretsArgs) -> Result<()> {
    let secrets = required_secrets()?;

    let Some(path) = args.write.as_deref() else {
        for (name, value) in &secrets {
            println!("{name}={value}");
        }
        return Ok(());
    };

    write_env(path, &secrets)
}

/// Merge secrets into an env file without ever changing an existing value.
fn write_env(path: &Path, secrets: &[(&'static str, String)]) -> Result<()> {
    if !path.exists() {
        bail!(
            "{} does not exist. Copy the template first:\n    cp .env.example .env",
            path.display()
        );
    }

    let original =
        fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let existing = parse_env(&original);

    let mut lines: Vec<String> = original.lines().map(str::to_owned).collect();
    let mut written = 0usize;

    for (name, value) in secrets {
        match existing.get(*name) {
            // Present and non-empty: never touch it. Overwriting a live
            // encryption key would orphan every encrypted row in the database.
            Some(current) if !current.trim().is_empty() => {
                println!("  {name:<18} left as-is (already set)");
            }
            // Present but empty: fill it in place, preserving position and
            // any comment block above it.
            Some(_) => {
                for line in &mut lines {
                    if line_key(line).as_deref() == Some(*name) {
                        *line = format!("{name}={value}");
                        break;
                    }
                }
                println!("  {name:<18} written");
                written += 1;
            }
            None => {
                lines.push(format!("{name}={value}"));
                println!("  {name:<18} written");
                written += 1;
            }
        }
    }

    let mut body = lines.join("\n");
    body.push('\n');
    // Before the write, so that no other user can read the new values.
    restrict_permissions(path)?;
    fs::write(path, body).with_context(|| format!("writing {}", path.display()))?;

    if written == 0 {
        println!("Nothing to do — every secret already had a value.");
    } else {
        println!(
            "Wrote {written} value{} to {}. Nothing existing was changed.",
            if written == 1 { "" } else { "s" },
            path.display()
        );
    }
    Ok(())
}

/// `NAME=value` → `NAME`, ignoring comments, blanks and `export ` prefixes.
fn line_key(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let trimmed = trimmed.strip_prefix("export ").unwrap_or(trimmed);
    let (name, _) = trimmed.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_owned())
    }
}

fn parse_env(contents: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in contents.lines() {
        if let Some(name) = line_key(line) {
            let value = line.split_once('=').map_or("", |(_, v)| v.trim());
            map.insert(name, value.to_owned());
        }
    }
    map
}

/// The file holds the key that protects every mailbox credential.
#[cfg(unix)]
fn restrict_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("setting 0600 on {}", path.display()))
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encryption_key_has_version_prefix_and_32_bytes() {
        let key = encryption_key().expect("generates");
        let (version, encoded) = key.split_once(':').expect("has a version prefix");
        assert_eq!(version, "v1");
        let raw = BASE64.decode(encoded).expect("valid base64");
        assert_eq!(raw.len(), KEY_BYTES);
    }

    #[test]
    fn tokens_are_the_requested_length_and_alphanumeric() {
        let value = token(20).expect("generates");
        assert_eq!(value.chars().count(), 20);
        assert!(value.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn two_calls_do_not_collide() {
        assert_ne!(
            encryption_key().expect("generates"),
            encryption_key().expect("generates")
        );
    }

    #[test]
    fn line_key_ignores_comments_and_blanks() {
        assert_eq!(line_key("# TP_X=1"), None);
        assert_eq!(line_key(""), None);
        assert_eq!(line_key("   "), None);
        assert_eq!(line_key("TP_X=1").as_deref(), Some("TP_X"));
        assert_eq!(line_key("export TP_Y=2").as_deref(), Some("TP_Y"));
        assert_eq!(line_key("TP_Z=").as_deref(), Some("TP_Z"));
    }

    #[test]
    fn write_is_idempotent_and_never_overwrites() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(".env");
        fs::write(
            &path,
            "TP_ENCRYPTION_KEY=v1:alreadyset\nPOSTGRES_PASSWORD=\n",
        )
        .expect("seed file");

        let secrets = required_secrets().expect("secrets");
        write_env(&path, &secrets).expect("first write");
        let after_first = fs::read_to_string(&path).expect("read back");

        // The pre-set key survived; the empty one was filled.
        assert!(after_first.contains("TP_ENCRYPTION_KEY=v1:alreadyset"));
        let parsed = parse_env(&after_first);
        assert!(!parsed["POSTGRES_PASSWORD"].is_empty());
        assert!(!parsed["TP_INTERNAL_TOKEN"].is_empty());

        // Running again changes nothing at all.
        write_env(&path, &required_secrets().expect("secrets")).expect("second write");
        assert_eq!(after_first, fs::read_to_string(&path).expect("read back"));
    }
}
