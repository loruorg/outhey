//! The visitor of a request that came through Cloudflare.
//!
//! The proxy in front of this server names the address that connected to it. Behind Cloudflare that
//! is an edge server, which many visitors share, so one visitor could use up the limits of all of
//! them. Cloudflare names the visitor in `CF-Connecting-IP` and replaces a value that the visitor
//! sent. From any other address the header is a claim, and it is ignored.

use std::net::IpAddr;
use std::sync::LazyLock;

use http::HeaderMap;
use tp_app::config::TrustedProxy;

/// The published ranges: <https://www.cloudflare.com/ips/>.
static EDGE: LazyLock<Vec<TrustedProxy>> = LazyLock::new(|| {
    [
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    ]
    .into_iter()
    .filter_map(|range| TrustedProxy::parse(range).ok())
    .collect()
});

/// The visitor behind `addr`, or `addr` itself when it is not a Cloudflare server.
#[must_use]
pub fn visitor(addr: IpAddr, headers: &HeaderMap) -> IpAddr {
    if !EDGE.iter().any(|range| range.contains(addr)) {
        return addr;
    }
    headers
        .get("cf-connecting-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", http::HeaderValue::from_static(value));
        headers
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("valid address")
    }

    #[test]
    fn each_range_is_valid() {
        assert_eq!(EDGE.len(), 22);
    }

    #[test]
    fn cloudflare_names_the_visitor() {
        for edge in ["104.22.28.144", "172.71.146.182", "2606:4700::1"] {
            assert_eq!(
                visitor(ip(edge), &named("198.51.100.4")),
                ip("198.51.100.4")
            );
        }
        assert_eq!(
            visitor(ip("104.22.28.144"), &named("2001:db8::9")),
            ip("2001:db8::9")
        );
    }

    #[test]
    fn nobody_else_can_name_a_visitor() {
        assert_eq!(
            visitor(ip("203.0.113.9"), &named("198.51.100.4")),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn a_missing_or_broken_name_leaves_the_server_address() {
        let edge = ip("104.22.28.144");
        assert_eq!(visitor(edge, &HeaderMap::new()), edge);
        assert_eq!(visitor(edge, &named("unknown")), edge);
    }
}
