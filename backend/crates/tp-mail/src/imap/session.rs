//! Connecting and authenticating to an IMAP server.
//!
//! Generic over the stream so a test can drive a session over an in-process
//! duplex pipe. In production it is always
//! `tokio_rustls::client::TlsStream<TcpStream>`: plaintext IMAP would put a
//! password or a bearer token on the wire, and there is no configuration that
//! makes that acceptable for a user-supplied host.
//!
//! # RFC 2971 `ID`
//!
//! Yahoo and a few other providers reject clients that do not identify
//! themselves, with an error that reads like an authentication failure.
//! [`ImapSession::identify`] sends `ID` immediately after login and tolerates
//! every failure, because a server that does not support `ID` must not lose us
//! the session.

use std::fmt;
use std::sync::Arc;

use async_imap::{Client, Session};
use secrecy::{ExposeSecret as _, SecretString};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::egress::{EgressGuard, Purpose};
use crate::error::{MailError, Result};
use crate::smtp::tls::TlsSettings;

/// The stream an IMAP session runs over in production.
pub type ImapStream = TlsStream<TcpStream>;

/// How the connection is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// TLS from the first byte — IMAPS, port 993.
    ImplicitTls,
    /// Plaintext to the greeting, then `STARTTLS`. Required, never optional:
    /// an IMAP session that silently stays in the clear carries the mailbox's
    /// entire contents past anyone on the path.
    StartTls,
}

/// How to authenticate.
#[derive(Clone)]
pub enum ImapCredentials {
    /// `LOGIN` with a username and password.
    Password {
        /// The username.
        username: String,
        /// The password.
        password: SecretString,
    },
    /// `AUTHENTICATE XOAUTH2`.
    XOAuth2 {
        /// The mailbox address the token was issued for.
        username: String,
        /// The access token.
        access_token: SecretString,
    },
}

impl fmt::Debug for ImapCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (variant, username) = match self {
            Self::Password { username, .. } => ("Password", username),
            Self::XOAuth2 { username, .. } => ("XOAuth2", username),
        };
        f.debug_struct("ImapCredentials")
            .field("kind", &variant)
            .field("username", username)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// The `XOAUTH2` responder `async-imap` drives.
struct XOAuth2 {
    payload: SecretString,
}

impl async_imap::Authenticator for XOAuth2 {
    type Response = String;

    fn process(&mut self, _challenge: &[u8]) -> Self::Response {
        self.payload.expose_secret().to_owned()
    }
}

/// Where and how to connect.
#[derive(Debug, Clone)]
pub struct ImapEndpoint {
    /// The hostname.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The encryption mode.
    pub security: Security,
}

impl ImapEndpoint {
    /// An IMAPS endpoint on port 993.
    #[must_use]
    pub fn imaps(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            port: 993,
            security: Security::ImplicitTls,
        }
    }
}

/// An authenticated IMAP session.
pub struct ImapSession<S = ImapStream>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    session: Session<S>,
    host: String,
}

impl<S> fmt::Debug for ImapSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapSession")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl<S> ImapSession<S>
where
    S: AsyncRead + AsyncWrite + Unpin + fmt::Debug + Send,
{
    /// Wrap an already-authenticated `async-imap` session.
    #[must_use]
    pub fn from_session(session: Session<S>, host: impl Into<String>) -> Self {
        Self {
            session,
            host: host.into(),
        }
    }

    /// Authenticate over an existing stream.
    ///
    /// Separated from connecting so the same code path serves a real TLS socket
    /// and a test pipe.
    pub async fn authenticate(
        stream: S,
        host: impl Into<String>,
        credentials: &ImapCredentials,
    ) -> Result<Self> {
        let mut client = Client::new(stream);
        // RFC 3501 §7.1.1: the server speaks first. Reading the greeting before
        // issuing a command keeps it out of the first command's response and
        // surfaces a `* BYE` — which is how a blocked IP is announced — as a
        // connection error rather than a parse error.
        let greeting = client
            .read_response()
            .await
            .map_err(|err| MailError::Imap(format!("reading greeting: {err}")))?;
        if let Some(greeting) = greeting
            && let async_imap::imap_proto::Response::Data {
                status: async_imap::imap_proto::Status::Bye,
                information,
                ..
            } = greeting.parsed()
        {
            return Err(MailError::Imap(format!(
                "the server refused the connection: {}",
                information.as_deref().unwrap_or("BYE")
            )));
        }

        let session = match credentials {
            ImapCredentials::Password { username, password } => client
                .login(username, password.expose_secret())
                .await
                .map_err(|(err, _)| MailError::Auth(err.to_string()))?,
            ImapCredentials::XOAuth2 {
                username,
                access_token,
            } => {
                let payload = SecretString::from(format!(
                    "user={username}\x01auth=Bearer {}\x01\x01",
                    access_token.expose_secret()
                ));
                client
                    .authenticate("XOAUTH2", XOAuth2 { payload })
                    .await
                    .map_err(|(err, _)| MailError::Auth(err.to_string()))?
            }
        };

        let mut session = Self::from_session(session, host);
        session.identify().await;
        Ok(session)
    }

    /// Send RFC 2971 `ID`. Failures are logged and swallowed.
    pub async fn identify(&mut self) {
        let result = self
            .session
            .id([
                ("name", Some("outhey")),
                ("version", Some(env!("CARGO_PKG_VERSION"))),
            ])
            .await;
        if let Err(err) = result {
            tracing::debug!(host = %self.host, error = %err, "IMAP ID not supported");
        }
    }

    /// The host this session is connected to.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The underlying `async-imap` session, for operations this wrapper does
    /// not model.
    pub fn inner(&mut self) -> &mut Session<S> {
        &mut self.session
    }

    /// Take ownership of the underlying session — needed to enter `IDLE`, which
    /// consumes it.
    #[must_use]
    pub fn into_inner(self) -> Session<S> {
        self.session
    }

    /// The server's advertised capabilities, uppercased.
    pub async fn capabilities(&mut self) -> Result<Vec<String>> {
        let capabilities = self
            .session
            .capabilities()
            .await
            .map_err(|err| MailError::Imap(err.to_string()))?;
        Ok(capabilities
            .iter()
            .map(|capability| format!("{capability:?}").to_ascii_uppercase())
            .collect())
    }

    /// Log out politely.
    pub async fn logout(mut self) {
        let _ = self.session.logout().await;
    }
}

impl ImapSession<ImapStream> {
    /// Resolve, validate, connect, negotiate TLS and authenticate.
    pub async fn connect(
        guard: &EgressGuard,
        tls: &TlsSettings,
        endpoint: &ImapEndpoint,
        credentials: &ImapCredentials,
    ) -> Result<Self> {
        let guarded = guard
            .connect(Purpose::MailboxMail, &endpoint.host, endpoint.port)
            .await?;

        let stream = match endpoint.security {
            Security::ImplicitTls => tls.connect(guarded.stream, &endpoint.host).await?,
            Security::StartTls => {
                let socket = starttls(guarded.stream).await?;
                tls.connect(socket, &endpoint.host).await?
            }
        };
        Self::authenticate(stream, endpoint.host.clone(), credentials).await
    }
}

/// Speak the plaintext prologue and issue `STARTTLS`.
///
/// Returns the socket ready for a handshake. Refuses if the server did not
/// advertise `STARTTLS` or answered anything but `OK`, and refuses if bytes
/// arrived before the handshake — RFC 2595 §3.1's command-injection case, the
/// IMAP twin of the STARTTLS injection bug.
async fn starttls(mut socket: TcpStream) -> Result<TcpStream> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];

    // Read the greeting.
    let read = socket.read(&mut chunk).await.map_err(MailError::Network)?;
    buffer.extend_from_slice(chunk.get(..read).unwrap_or_default());
    if !String::from_utf8_lossy(&buffer).starts_with("* OK") {
        return Err(MailError::Imap(format!(
            "unexpected greeting: {}",
            String::from_utf8_lossy(&buffer).trim()
        )));
    }

    socket
        .write_all(b"a001 STARTTLS\r\n")
        .await
        .map_err(MailError::Network)?;
    socket.flush().await.map_err(MailError::Network)?;

    buffer.clear();
    loop {
        let read = socket.read(&mut chunk).await.map_err(MailError::Network)?;
        if read == 0 {
            return Err(MailError::Imap("connection closed during STARTTLS".into()));
        }
        buffer.extend_from_slice(chunk.get(..read).unwrap_or_default());
        let text = String::from_utf8_lossy(&buffer);
        if let Some(line) = text.lines().find(|line| line.starts_with("a001 ")) {
            if !line.starts_with("a001 OK") {
                return Err(MailError::Imap(format!(
                    "STARTTLS refused: {}",
                    line.trim()
                )));
            }
            // Nothing may follow the tagged OK: anything buffered was sent
            // before the handshake and must not be treated as session data.
            let after = text.split_once(line).map_or("", |(_, rest)| rest);
            if !after.trim().is_empty() {
                return Err(MailError::Imap(
                    "the server sent data before the TLS handshake; refusing (RFC 2595 §3.1)"
                        .into(),
                ));
            }
            return Ok(socket);
        }
        if buffer.len() > 64 * 1024 {
            return Err(MailError::Imap("STARTTLS reply exceeded 64 KiB".into()));
        }
    }
}

/// Build the credentials for an OAuth mailbox from a token set.
#[must_use]
pub fn xoauth2(username: impl Into<String>, tokens: &crate::oauth::TokenSet) -> ImapCredentials {
    ImapCredentials::XOAuth2 {
        username: username.into(),
        access_token: SecretString::from(tokens.access().to_owned()),
    }
}

/// Build password credentials.
#[must_use]
pub fn password(username: impl Into<String>, password: impl Into<String>) -> ImapCredentials {
    ImapCredentials::Password {
        username: username.into(),
        password: SecretString::from(password.into()),
    }
}

/// Shared TLS settings, so a caller does not rebuild the root store per mailbox.
pub type SharedTls = Arc<TlsSettings>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_prints_a_password_or_a_token() {
        let creds = password("amy@acme.com", "hunter22");
        let rendered = format!("{creds:?}");
        assert!(rendered.contains("amy@acme.com"));
        assert!(!rendered.contains("hunter22"), "{rendered}");

        let creds = ImapCredentials::XOAuth2 {
            username: "amy@acme.com".into(),
            access_token: SecretString::from("ya29.secret".to_owned()),
        };
        assert!(!format!("{creds:?}").contains("ya29"));
    }

    #[test]
    fn the_xoauth2_payload_matches_the_smtp_one() {
        let mut responder = XOAuth2 {
            payload: SecretString::from("user=a@b.c\x01auth=Bearer t\x01\x01".to_owned()),
        };
        assert_eq!(
            async_imap::Authenticator::process(&mut responder, b""),
            "user=a@b.c\x01auth=Bearer t\x01\x01"
        );
    }

    #[test]
    fn imaps_defaults_to_993_with_implicit_tls() {
        let endpoint = ImapEndpoint::imaps("imap.gmail.com");
        assert_eq!(endpoint.port, 993);
        assert_eq!(endpoint.security, Security::ImplicitTls);
    }
}
