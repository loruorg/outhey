//! The stream wrapper that turns bytes into a transcript.
//!
//! # Why the tap sits here and not inside `lettre`
//!
//! `lettre` exposes `AsyncSmtpConnection::connect_with_transport`, which takes
//! any `Box<dyn AsyncTokioStream>`. Wrapping the socket in
//! [`RecordingStream`] before handing it over means every byte in both
//! directions is captured — including the ones `lettre` reads while parsing a
//! multi-line rejection it is about to collapse into an `Error` with no text.
//!
//! # Why the tap sits *above* TLS
//!
//! A recorder underneath the TLS layer records ciphertext, which is not
//! evidence of anything. So the layering is:
//!
//! ```text
//! AsyncSmtpConnection
//!   └── RecordingStream          ← the tap: plaintext SMTP
//!         └── TlsStream          ← encryption
//!               └── TcpStream    ← the pinned socket from the egress guard
//! ```
//!
//! Which is also why `tp-mail` performs the STARTTLS upgrade itself rather than
//! calling `AsyncSmtpConnection::starttls`: that method wraps whatever stream it
//! is holding in TLS, which would put the recorder underneath.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use lettre::transport::smtp::client::AsyncTokioStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::smtp::transcript::TranscriptHandle;

/// A stream that copies everything passing through it into a [`Recorder`].
///
/// [`Recorder`]: crate::smtp::transcript::Recorder
pub struct RecordingStream<S> {
    inner: S,
    peer: SocketAddr,
    recorder: TranscriptHandle,
}

impl<S> std::fmt::Debug for RecordingStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingStream")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl<S> RecordingStream<S> {
    /// Wrap `inner`, recording into `recorder`.
    pub fn new(inner: S, peer: SocketAddr, recorder: TranscriptHandle) -> Self {
        Self {
            inner,
            peer,
            recorder,
        }
    }

    /// The peer this stream is connected to — the address the egress guard
    /// validated and pinned, not a name that could be re-resolved.
    #[must_use]
    pub const fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// The shared recorder.
    #[must_use]
    pub fn recorder(&self) -> &TranscriptHandle {
        &self.recorder
    }

    /// Feed bytes to the recorder, ignoring a poisoned lock.
    ///
    /// A poisoned mutex means some other task panicked while recording. That is
    /// worth a log line, but it must never turn a send that is otherwise
    /// succeeding into a failure — losing a transcript is bad, losing the email
    /// is worse.
    fn record(&self, from_server: bool, bytes: &[u8]) {
        let Ok(mut recorder) = self.recorder.lock() else {
            tracing::warn!(
                "smtp transcript recorder is poisoned; the conversation is not captured"
            );
            return;
        };
        if from_server {
            recorder.observe_server(bytes);
        } else {
            recorder.observe_client(bytes);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RecordingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            // `filled()` is cumulative, so only the slice past `before` is new.
            let fresh = buf.filled().get(before..).unwrap_or_default().to_vec();
            if !fresh.is_empty() {
                self.record(true, &fresh);
            }
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RecordingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = result {
            // Only what was actually accepted; a short write must not appear in
            // the transcript as bytes the server never saw.
            let accepted = buf.get(..written).unwrap_or_default().to_vec();
            self.record(false, &accepted);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl<S> AsyncTokioStream for RecordingStream<S>
where
    S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static,
{
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smtp::transcript::{Direction, new_handle};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    #[tokio::test]
    async fn both_directions_are_captured_in_order() {
        let (client, mut server) = tokio::io::duplex(1024);
        let handle = new_handle(chrono::Utc::now());
        let peer: SocketAddr = "203.0.113.5:587".parse().unwrap();
        let mut stream = RecordingStream::new(client, peer, handle.clone());

        server
            .write_all(b"220 smtp.example.com ESMTP\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.unwrap();
        assert!(n > 0);
        stream.write_all(b"EHLO acme.com\r\n").await.unwrap();
        stream.flush().await.unwrap();

        let recorder = handle.lock().unwrap();
        let lines = recorder.lines();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].direction, Direction::Server);
        assert_eq!(lines[0].text, "220 smtp.example.com ESMTP");
        assert_eq!(lines[1].direction, Direction::Client);
        assert_eq!(lines[1].text, "EHLO acme.com");
    }
}
