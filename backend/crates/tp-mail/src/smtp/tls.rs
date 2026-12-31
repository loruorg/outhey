//! TLS configuration for outbound mail connections.
//!
//! One `rustls::ClientConfig`, built once and shared. Building one per
//! connection re-parses the whole root store, which at a few hundred sends a
//! minute is measurable work for no benefit.
//!
//! `TP_EXTRA_CA_BUNDLE` **adds to** the webpki root set and never replaces it
//! (design-ops-security.md §5.8). An operator with an internal CA needs their
//! CA trusted; they do not need Gmail to stop being trusted.

use std::sync::Arc;

use base64::Engine as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::error::{MailError, Result};
use crate::smtp::transcript::TlsInfo;

/// Everything needed to start a TLS session, built once.
#[derive(Debug, Clone)]
pub struct TlsSettings {
    config: Arc<ClientConfig>,
}

impl TlsSettings {
    /// The webpki root set, nothing added.
    pub fn webpki() -> Result<Self> {
        Self::with_extra_roots(&[])
    }

    /// The webpki root set plus each PEM bundle in `extra_pem`.
    ///
    /// A bundle that contains no certificates is an operator error worth
    /// failing on: silently trusting only webpki when someone pointed us at
    /// their internal CA would produce a handshake failure they cannot explain.
    pub fn with_extra_roots(extra_pem: &[Vec<u8>]) -> Result<Self> {
        let mut roots = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .cloned()
            .collect::<RootCertStore>();
        for bundle in extra_pem {
            let certs = parse_pem_certificates(bundle);
            if certs.is_empty() {
                return Err(MailError::Config(
                    "TP_EXTRA_CA_BUNDLE contains no PEM certificates".into(),
                ));
            }
            for cert in certs {
                roots
                    .add(cert)
                    .map_err(|err| MailError::Config(format!("TP_EXTRA_CA_BUNDLE: {err}")))?;
            }
        }

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|err| MailError::Tls(err.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        Ok(Self {
            config: Arc::new(config),
        })
    }

    /// The shared client configuration.
    #[must_use]
    pub fn config(&self) -> Arc<ClientConfig> {
        Arc::clone(&self.config)
    }

    /// Perform a TLS handshake over `stream`, verifying against `server_name`.
    ///
    /// `server_name` is the **hostname**, deliberately, even though the socket
    /// was opened against a pinned IP. Certificate verification against an IP
    /// would fail for every real mail server, and the pinning already
    /// guarantees we are talking to the address we validated.
    pub async fn connect<S>(&self, stream: S, server_name: &str) -> Result<TlsStream<S>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let name = ServerName::try_from(server_name.to_owned()).map_err(|_| {
            MailError::Tls(format!("`{server_name}` is not a valid TLS server name"))
        })?;
        TlsConnector::from(self.config())
            .connect(name, stream)
            .await
            .map_err(|err| MailError::Tls(err.to_string()))
    }
}

/// Describe a completed handshake for the transcript.
#[must_use]
pub fn describe<S>(stream: &TlsStream<S>, implicit: bool) -> TlsInfo {
    let (_, connection) = stream.get_ref();
    TlsInfo {
        protocol: connection
            .protocol_version()
            .map_or_else(|| "unknown".to_owned(), |version| format!("{version:?}")),
        cipher_suite: connection.negotiated_cipher_suite().map_or_else(
            || "unknown".to_owned(),
            |suite| format!("{:?}", suite.suite()),
        ),
        peer_chain_len: connection.peer_certificates().map_or(0, <[_]>::len),
        implicit,
    }
}

/// Pull every `CERTIFICATE` block out of a PEM bundle.
///
/// Hand-rolled rather than pulling in `rustls-pemfile`: this is twenty lines,
/// it runs once at boot, and the dependency budget for a mail crate is better
/// spent elsewhere. Anything that is not a well-formed base64 `CERTIFICATE`
/// block is skipped, and an empty result is treated as an error by the caller.
fn parse_pem_certificates(bundle: &[u8]) -> Vec<CertificateDer<'static>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";

    let text = String::from_utf8_lossy(bundle);
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line == BEGIN {
            body = Some(String::new());
        } else if line == END {
            if let Some(encoded) = body.take()
                && let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&encoded)
            {
                out.push(CertificateDer::from(der));
            }
        } else if let Some(buffer) = body.as_mut() {
            buffer.push_str(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bundle_with_no_certificates_is_an_error() {
        let err = TlsSettings::with_extra_roots(&[b"# just a comment\n".to_vec()])
            .expect_err("an empty bundle means the operator's CA is silently not trusted");
        assert!(matches!(err, MailError::Config(_)));
    }

    #[test]
    fn pem_parsing_ignores_non_certificate_blocks() {
        let pem = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        assert!(parse_pem_certificates(pem).is_empty());
    }

    #[test]
    fn webpki_roots_build() {
        TlsSettings::webpki().expect("the bundled root set must always build");
    }
}
