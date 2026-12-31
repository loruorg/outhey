//! `outhey healthcheck` — the container healthcheck.
//!
//! Check the local HTTP server without a second HTTP client in the image.

use std::io::{Read as _, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::Duration;

use anyhow::{Context as _, Result, bail};

/// Matches the compose healthcheck's `timeout: 5s`, with margin so the process
/// reports a real answer instead of being killed mid-probe.
const TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Debug, clap::Args)]
pub(crate) struct HealthcheckArgs {
    #[arg(from_global)]
    pub(crate) bind_addr: SocketAddr,

    /// Path to request.
    #[arg(long, default_value = "/healthz")]
    pub(crate) path: String,
}

pub(crate) fn run(args: &HealthcheckArgs) -> Result<()> {
    let addr = loopback_target(args.bind_addr);
    let status = probe(addr, &args.path)?;

    if (200..300).contains(&status) {
        println!("ok ({status})");
        Ok(())
    } else {
        bail!("{} returned HTTP {status}", args.path)
    }
}

// A wildcard can accept connections but is not a portable destination.
fn loopback_target(mut address: SocketAddr) -> SocketAddr {
    if address.ip().is_unspecified() {
        address.set_ip(if address.is_ipv4() {
            Ipv4Addr::LOCALHOST.into()
        } else {
            Ipv6Addr::LOCALHOST.into()
        });
    }
    address
}

fn probe(addr: SocketAddr, path: &str) -> Result<u16> {
    let mut stream = TcpStream::connect_timeout(&addr, TIMEOUT)
        .with_context(|| format!("connecting to {addr}"))?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;

    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: outhey-healthcheck\r\nConnection: close\r\nAccept: */*\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .context("sending the probe request")?;
    stream.flush().context("flushing the probe request")?;

    // The status line is all we need, but the response must be drained enough
    // to get it. A bounded read keeps a misbehaving endpoint from hanging the
    // healthcheck.
    let mut buf = [0u8; 1024];
    let read = stream.read(&mut buf).context("reading the response")?;
    let head = String::from_utf8_lossy(buf.get(..read).unwrap_or_default());

    parse_status(&head).context("the response had no parseable HTTP status line")
}

fn parse_status(head: &str) -> Option<u16> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_binds_are_probed_over_loopback() {
        for (bind, expected) in [
            ("0.0.0.0:3000", "127.0.0.1:3000"),
            ("[::]:3000", "[::1]:3000"),
            ("127.0.0.1:4020", "127.0.0.1:4020"),
            ("[::1]:4020", "[::1]:4020"),
        ] {
            assert_eq!(
                loopback_target(bind.parse().expect("valid bind address")),
                expected.parse::<SocketAddr>().expect("valid local address")
            );
        }
    }

    #[test]
    fn status_lines_parse() {
        assert_eq!(parse_status("HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(
            parse_status("HTTP/1.0 503 Service Unavailable\r\n"),
            Some(503)
        );
        assert_eq!(parse_status("garbage"), None);
        assert_eq!(parse_status(""), None);
    }
}
