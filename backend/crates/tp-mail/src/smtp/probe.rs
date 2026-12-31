//! The connectivity probe behind `outhey doctor` and "test connection".
//!
//! A mailbox that fails to send at 09:00 on campaign day is a bad time to find
//! out the password was wrong. The probe answers the same questions the send
//! path asks — does the host resolve, does the port answer, does TLS work, does
//! `AUTH` succeed, what does the server advertise — and returns the transcript
//! either way.

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::error::MailError;
use crate::smtp::auth::SmtpCredentials;
use crate::smtp::transcript::SmtpTranscript;
use crate::smtp::transport::{SmtpEndpoint, SmtpTransport};

/// What the probe found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpProbe {
    /// Did the whole sequence succeed?
    pub ok: bool,
    /// The host and port that were probed.
    pub host: String,
    /// The port.
    pub port: u16,
    /// Was the session encrypted by the time `AUTH` was sent?
    ///
    /// The one result worth failing a configuration over: sending credentials
    /// over an unencrypted session is worse than not connecting at all.
    pub encrypted: bool,
    /// The ESMTP capability lines.
    pub capabilities: Vec<String>,
    /// The `AUTH` mechanisms the server advertised, parsed out of the
    /// capability lines.
    pub auth_mechanisms: Vec<String>,
    /// The largest message the server will take, from `SIZE`.
    pub max_message_size: Option<u64>,
    /// The failure, when there was one.
    pub error: Option<String>,
    /// The whole conversation, always.
    pub transcript: SmtpTranscript,
}

impl SmtpProbe {
    /// Does the server advertise a mechanism we can use?
    #[must_use]
    pub fn supports(&self, mechanism: &str) -> bool {
        self.auth_mechanisms
            .iter()
            .any(|found| found.eq_ignore_ascii_case(mechanism))
    }
}

/// Connect, authenticate, and hang up — reporting everything seen.
pub async fn probe(
    transport: &Arc<SmtpTransport>,
    endpoint: &SmtpEndpoint,
    credentials: &SmtpCredentials,
) -> SmtpProbe {
    match transport.connect(endpoint, credentials).await {
        Ok(mut connection) => {
            let encrypted = connection.is_encrypted();
            let capabilities = connection.capabilities().to_vec();
            // A NOOP proves the session is genuinely usable and not just
            // successfully opened.
            let alive = connection.is_alive().await;
            let transcript = connection.finish().await;
            SmtpProbe {
                ok: alive,
                host: endpoint.host.clone(),
                port: endpoint.port,
                encrypted,
                auth_mechanisms: auth_mechanisms(&capabilities),
                max_message_size: max_size(&capabilities),
                capabilities,
                error: (!alive).then(|| "the server did not answer NOOP".to_owned()),
                transcript,
            }
        }
        Err(failure) => {
            let capabilities = failure.transcript.esmtp_capabilities.clone();
            SmtpProbe {
                ok: false,
                host: endpoint.host.clone(),
                port: endpoint.port,
                encrypted: failure.transcript.tls.is_some(),
                auth_mechanisms: auth_mechanisms(&capabilities),
                max_message_size: max_size(&capabilities),
                capabilities,
                error: Some(describe(&failure.error)),
                transcript: failure.transcript,
            }
        }
    }
}

/// Turn an error into something an operator can act on.
///
/// Deliberately more verbose than `Display`: "authentication rejected" is not
/// advice, and the four cases below are the four that actually happen.
fn describe(error: &MailError) -> String {
    match error {
        MailError::Auth(detail) => format!(
            "the server rejected the credentials ({detail}). \
             For Google and Microsoft this usually means the mailbox needs OAuth \
             rather than a password, or that an app password has been revoked."
        ),
        MailError::Tls(detail) => format!(
            "TLS could not be established ({detail}). \
             If this is an internal server with a private CA, set TP_EXTRA_CA_BUNDLE."
        ),
        MailError::Egress(denial) => format!(
            "the destination was refused by the egress policy ({denial}). \
             If this is an internal mail server, add its network to TP_EGRESS_ALLOW_CIDRS."
        ),
        other => other.to_string(),
    }
}

/// Parse `AUTH PLAIN LOGIN XOAUTH2` out of the capability lines.
fn auth_mechanisms(capabilities: &[String]) -> Vec<String> {
    capabilities
        .iter()
        .filter_map(|line| {
            let upper = line.to_ascii_uppercase();
            let rest = upper.strip_prefix("AUTH")?;
            Some(
                rest.split(['=', ' '])
                    .filter(|token| !token.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            )
        })
        .flatten()
        .collect()
}

/// Parse `SIZE 35882577`.
fn max_size(capabilities: &[String]) -> Option<u64> {
    capabilities.iter().find_map(|line| {
        let upper = line.to_ascii_uppercase();
        let rest = upper.strip_prefix("SIZE ")?;
        rest.trim().parse().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_mechanisms_are_parsed_from_both_shapes() {
        // RFC 4954 uses a space; some servers still emit the RFC 2554 `=`.
        let caps = vec![
            "PIPELINING".to_owned(),
            "AUTH PLAIN LOGIN XOAUTH2".to_owned(),
        ];
        let found = auth_mechanisms(&caps);
        assert_eq!(found, vec!["PLAIN", "LOGIN", "XOAUTH2"]);

        let caps = vec!["AUTH=PLAIN LOGIN".to_owned()];
        assert_eq!(auth_mechanisms(&caps), vec!["PLAIN", "LOGIN"]);
    }

    #[test]
    fn size_is_parsed() {
        assert_eq!(
            max_size(&["SIZE 35882577".to_owned()]),
            Some(35_882_577),
            "Gmail's advertised limit"
        );
        assert_eq!(max_size(&["PIPELINING".to_owned()]), None);
    }

    #[test]
    fn an_auth_failure_explains_the_oauth_case() {
        let text = describe(&MailError::Auth("535 5.7.8".into()));
        assert!(text.contains("OAuth"), "{text}");
    }
}
