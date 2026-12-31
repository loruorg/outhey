//! IP range arithmetic and the built-in reserved denylist.
//!
//! Everything here is pure and synchronous, which is deliberate: the denylist
//! is the part of the SSRF guard that must be exhaustively table-tested, and a
//! table test should not need a runtime or a socket.
//!
//! # The bypass this module exists to prevent
//!
//! An IPv6 address can *contain* an IPv4 address. A checker that only compares
//! IPv6 prefixes will happily route to `127.0.0.1` through
//! `::ffff:127.0.0.1`, `2002:7f00:1::` (6to4), `2001:0:*:*:*:*:7f00:1`
//! (Teredo) or `64:ff9b::7f00:1` (NAT64). design-ops-security.md §10.7.2 calls
//! skipping the unwrap step "the single most common bypass", so
//! [`expand`] returns *every* address a packet could actually reach and the
//! guard checks all of them.

use core::fmt;
use core::str::FromStr;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A CIDR block. Parsed from `10.0.0.0/8`, `2001:db8::/32`, or a bare address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    network: IpAddr,
    prefix_len: u8,
}

/// Why a CIDR string could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CidrParseError(String);

impl IpCidr {
    /// Build from an address and a prefix length, normalising host bits away.
    ///
    /// Returns `None` if the prefix is longer than the address family allows.
    #[must_use]
    pub fn new(network: IpAddr, prefix_len: u8) -> Option<Self> {
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix_len > max {
            return None;
        }
        Some(Self {
            network: mask(network, prefix_len),
            prefix_len,
        })
    }

    /// The (host-bits-cleared) network address.
    #[must_use]
    pub const fn network(&self) -> IpAddr {
        self.network
    }

    /// The prefix length in bits.
    #[must_use]
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Does this block contain `addr`?
    ///
    /// Cross-family comparisons are always `false`; unwrapping IPv4-in-IPv6 is
    /// [`expand`]'s job, not this function's, so that the denylist can name
    /// `::ffff:0:0/96` explicitly and have the entry mean what it says.
    #[must_use]
    pub fn contains(&self, addr: IpAddr) -> bool {
        match (self.network, addr) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let shift = 32u32.saturating_sub(u32::from(self.prefix_len));
                let net_bits = u32::from(net);
                let ip_bits = u32::from(ip);
                if shift >= 32 {
                    true
                } else {
                    net_bits >> shift == ip_bits >> shift
                }
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let shift = 128u32.saturating_sub(u32::from(self.prefix_len));
                let net_bits = u128::from(net);
                let ip_bits = u128::from(ip);
                if shift >= 128 {
                    true
                } else {
                    net_bits >> shift == ip_bits >> shift
                }
            }
            _ => false,
        }
    }
}

impl FromStr for IpCidr {
    type Err = CidrParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix)),
            None => (text, None),
        };
        let network: IpAddr = addr_text
            .parse()
            .map_err(|_| CidrParseError(format!("`{addr_text}` is not an IP address")))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        let prefix_len = match prefix_text {
            None => max,
            Some(prefix) => prefix
                .trim()
                .parse::<u8>()
                .map_err(|_| CidrParseError(format!("`{prefix}` is not a prefix length")))?,
        };
        Self::new(network, prefix_len).ok_or_else(|| {
            CidrParseError(format!("prefix /{prefix_len} is too long for {network}"))
        })
    }
}

impl fmt::Display for IpCidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len)
    }
}

/// Clear the host bits of `addr` below `prefix_len`.
fn mask(addr: IpAddr, prefix_len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(ip) => {
            let shift = 32u32.saturating_sub(u32::from(prefix_len));
            if shift >= 32 {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(Ipv4Addr::from((u32::from(ip) >> shift) << shift))
            }
        }
        IpAddr::V6(ip) => {
            let shift = 128u32.saturating_sub(u32::from(prefix_len));
            if shift >= 128 {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::from((u128::from(ip) >> shift) << shift))
            }
        }
    }
}

/// The IPv4 reserved denylist, verbatim from design-ops-security.md §10.7.2.
///
/// Each entry is `(cidr, reason)`; the reason is what an operator sees, so it
/// names the RFC concept rather than the prefix they already typed.
pub const DENY_V4: &[(&str, &str)] = &[
    ("0.0.0.0/8", "this network"),
    ("10.0.0.0/8", "private (RFC 1918)"),
    ("100.64.0.0/10", "carrier-grade NAT (RFC 6598)"),
    ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local, includes cloud metadata"),
    ("172.16.0.0/12", "private (RFC 1918)"),
    ("192.0.0.0/24", "IETF protocol assignments"),
    ("192.0.2.0/24", "TEST-NET-1"),
    ("192.88.99.0/24", "6to4 relay anycast"),
    ("192.168.0.0/16", "private (RFC 1918)"),
    ("198.18.0.0/15", "benchmarking (RFC 2544)"),
    ("198.51.100.0/24", "TEST-NET-2"),
    ("203.0.113.0/24", "TEST-NET-3"),
    ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"),
    ("255.255.255.255/32", "broadcast"),
];

/// The IPv6 reserved denylist, verbatim from design-ops-security.md §10.7.2.
///
/// The transition ranges — `::ffff:0:0/96`, `64:ff9b::/96`, `2001::/32`,
/// `2002::/16` — are denied outright *and* unwrapped by [`expand`]. Both,
/// because an operator may legitimately allow-list a 6to4 prefix in
/// `TP_EGRESS_ALLOW_CIDRS` and the unwrapped check must still run.
pub const DENY_V6: &[(&str, &str)] = &[
    ("::/128", "unspecified"),
    ("::1/128", "loopback"),
    ("::ffff:0:0/96", "IPv4-mapped"),
    ("64:ff9b::/96", "NAT64"),
    ("64:ff9b:1::/48", "local-use NAT64"),
    ("100::/64", "discard-only (RFC 6666)"),
    ("2001::/32", "Teredo"),
    ("2001:20::/28", "ORCHIDv2"),
    ("2001:db8::/32", "documentation"),
    ("2002::/16", "6to4"),
    ("fc00::/7", "unique local"),
    ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
];

/// The cloud instance-metadata endpoints, called out by name.
///
/// They are already inside `169.254.0.0/16` and `fd00:ec2::/32` ⊂ `fc00::/7`,
/// so this list changes no decision. It exists so the *reason* string an
/// operator or an auditor sees says "cloud metadata endpoint" rather than
/// "link-local", which is the difference between a shrug and an incident.
pub const METADATA_ENDPOINTS: &[(&str, &str)] = &[
    ("169.254.169.254/32", "cloud instance metadata endpoint"),
    ("169.254.170.2/32", "ECS task metadata endpoint"),
    ("fd00:ec2::254/128", "EC2 IMDSv6 metadata endpoint"),
    ("100.100.100.200/32", "Alibaba Cloud metadata endpoint"),
    ("192.0.0.192/32", "Oracle Cloud metadata endpoint"),
];

/// The parsed denylist, built once.
///
/// The table is a `&'static [(&str, &str)]` so it reads as data in the source;
/// parsing it once at first use keeps the hot path free of string work. Entries
/// that fail to parse are dropped rather than panicking, and
/// [`denylist_is_complete`] asserts in tests that none did.
static DENYLIST: std::sync::LazyLock<Vec<(IpCidr, &'static str)>> =
    std::sync::LazyLock::new(|| {
        DENY_V4
            .iter()
            .chain(DENY_V6.iter())
            .chain(METADATA_ENDPOINTS.iter())
            .filter_map(|(text, reason)| text.parse::<IpCidr>().ok().map(|cidr| (cidr, *reason)))
            .collect()
    });

/// Every parsed reserved range, most specific reason first.
///
/// The metadata endpoints are appended last but matched first by
/// [`reserved_reason`], so `169.254.169.254` reports "cloud instance metadata
/// endpoint" and not "link-local".
#[must_use]
pub fn denylist() -> &'static [(IpCidr, &'static str)] {
    &DENYLIST
}

/// True when every entry in the static tables parsed. Tests assert on it.
#[must_use]
pub fn denylist_is_complete() -> bool {
    DENYLIST.len() == DENY_V4.len() + DENY_V6.len() + METADATA_ENDPOINTS.len()
}

/// If `addr` is in a reserved range, the human-readable reason.
///
/// Checks the named metadata endpoints before the broad ranges so the most
/// specific explanation wins.
#[must_use]
pub fn reserved_reason(addr: IpAddr) -> Option<&'static str> {
    let list = denylist();
    let split = DENY_V4.len().saturating_add(DENY_V6.len());
    let (broad, specific) = list.split_at(split.min(list.len()));
    specific
        .iter()
        .chain(broad.iter())
        .find(|(cidr, _)| cidr.contains(addr))
        .map(|(_, reason)| *reason)
}

/// Every address a packet sent to `addr` could actually reach.
///
/// Always includes `addr` itself. Additionally yields the embedded IPv4 address
/// for the four IPv6 shapes that carry one:
///
/// | Shape | Example | Embedded |
/// |---|---|---|
/// | IPv4-mapped `::ffff:0:0/96` | `::ffff:127.0.0.1` | `127.0.0.1` |
/// | IPv4-compatible `::/96` (deprecated) | `::127.0.0.1` | `127.0.0.1` |
/// | NAT64 `64:ff9b::/96` | `64:ff9b::7f00:1` | `127.0.0.1` |
/// | 6to4 `2002::/16` | `2002:7f00:1::` | `127.0.0.1` |
/// | Teredo `2001::/32` | `2001:0:...:7f00:1` | complement of the low 32 bits |
///
/// The Teredo case is the subtle one: RFC 4380 §4 stores the client's IPv4
/// address **bitwise-inverted** in the last 32 bits, so a naive extraction
/// yields `128.255.254.254` for `127.0.0.1` and lets the address through.
#[must_use]
pub fn expand(addr: IpAddr) -> Vec<IpAddr> {
    // 64:ff9b::/96 — well-known NAT64 prefix (RFC 6052 §2.1). The prefix sits in
    // the top 32 bits of the address, so as a 96-bit value it is shifted left by
    // 64, not compared bare.
    const NAT64_HIGH96: u128 = 0x0064_ff9b << 64;

    let mut out = vec![addr];
    let IpAddr::V6(ip) = addr else {
        return out;
    };
    let bits = u128::from(ip);
    let low32 = (bits & 0xffff_ffff) as u32;

    // ::ffff:0:0/96 (IPv4-mapped) and ::/96 (IPv4-compatible, deprecated).
    // `::` and `::1` are excluded: they are not encoded IPv4 addresses, they
    // are the unspecified and loopback addresses, and both are denied by name.
    let high96 = bits >> 32;
    if high96 == 0x0000_ffff || (high96 == 0 && low32 > 1) {
        out.push(IpAddr::V4(Ipv4Addr::from(low32)));
    }
    // 64:ff9b::/96 — well-known NAT64 prefix.
    if high96 == NAT64_HIGH96 {
        out.push(IpAddr::V4(Ipv4Addr::from(low32)));
    }
    // 2002::/16 — 6to4 (RFC 3056 §2): the IPv4 address is bits 16..48.
    if bits >> 112 == 0x2002 {
        let embedded = ((bits >> 80) & 0xffff_ffff) as u32;
        out.push(IpAddr::V4(Ipv4Addr::from(embedded)));
    }
    // 2001::/32 — Teredo (RFC 4380 §4): the client IPv4 is the *complement*
    // of the low 32 bits; the server IPv4 is bits 32..64 uncomplemented.
    if bits >> 96 == 0x2001_0000 {
        out.push(IpAddr::V4(Ipv4Addr::from(!low32)));
        let server = ((bits >> 64) & 0xffff_ffff) as u32;
        out.push(IpAddr::V4(Ipv4Addr::from(server)));
    }
    out
}

/// Is this address globally routable as far as we are concerned?
///
/// The inverse of "matches the reserved denylist". Separate from the guard so
/// that a caller with an already-known IP — a `Received:` header, a webhook
/// source address — can ask the same question without building a policy.
#[must_use]
pub fn is_public(addr: IpAddr) -> bool {
    expand(addr)
        .into_iter()
        .all(|a| reserved_reason(a).is_none())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_static_entry_parses() {
        assert!(
            denylist_is_complete(),
            "a hard-coded CIDR in DENY_V4/DENY_V6/METADATA_ENDPOINTS failed to parse"
        );
    }

    #[test]
    fn cidr_contains_boundaries() {
        let block: IpCidr = "10.0.0.0/8".parse().unwrap();
        assert!(block.contains("10.0.0.0".parse().unwrap()));
        assert!(block.contains("10.255.255.255".parse().unwrap()));
        assert!(!block.contains("11.0.0.0".parse().unwrap()));
        assert!(!block.contains("9.255.255.255".parse().unwrap()));
    }

    #[test]
    fn cidr_zero_prefix_matches_everything_in_family() {
        let all: IpCidr = "0.0.0.0/0".parse().unwrap();
        assert!(all.contains("8.8.8.8".parse().unwrap()));
        assert!(!all.contains("::1".parse().unwrap()), "families do not mix");
    }

    #[test]
    fn bare_address_is_a_host_route() {
        let one: IpCidr = "169.254.169.254".parse().unwrap();
        assert_eq!(one.prefix_len(), 32);
        assert!(one.contains("169.254.169.254".parse().unwrap()));
        assert!(!one.contains("169.254.169.253".parse().unwrap()));
    }

    #[test]
    fn host_bits_are_normalised_away() {
        let block: IpCidr = "10.1.2.3/8".parse().unwrap();
        assert_eq!(block.network(), "10.0.0.0".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn metadata_endpoint_reports_the_specific_reason() {
        assert_eq!(
            reserved_reason("169.254.169.254".parse().unwrap()),
            Some("cloud instance metadata endpoint")
        );
        assert_eq!(
            reserved_reason("169.254.1.1".parse().unwrap()),
            Some("link-local, includes cloud metadata")
        );
    }

    #[test]
    fn teredo_complement_is_applied() {
        // 2001:0:4136:e378:8000:63bf:3fff:fdd2 — the RFC 4380 example; the low
        // 32 bits 3fff:fdd2 complement to 192.0.2.45.
        let addr: IpAddr = "2001:0:4136:e378:8000:63bf:3fff:fdd2".parse().unwrap();
        let expanded = expand(addr);
        assert!(
            expanded.contains(&"192.0.2.45".parse::<IpAddr>().unwrap()),
            "expected the complemented client address, got {expanded:?}"
        );
    }

    #[test]
    fn every_ipv4_in_ipv6_shape_unwraps_to_loopback() {
        for text in [
            "::ffff:127.0.0.1",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
        ] {
            let addr: IpAddr = text.parse().unwrap();
            assert!(
                expand(addr).contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)),
                "{text} did not unwrap to 127.0.0.1"
            );
            assert!(!is_public(addr), "{text} must not be considered public");
        }
    }

    #[test]
    fn unspecified_and_loopback_v6_are_not_treated_as_encoded_ipv4() {
        assert_eq!(expand("::".parse().unwrap()).len(), 1);
        assert_eq!(expand("::1".parse().unwrap()).len(), 1);
        assert!(!is_public("::".parse().unwrap()));
        assert!(!is_public("::1".parse().unwrap()));
    }

    #[test]
    fn public_addresses_stay_public() {
        for text in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700:4700::1111",
            "93.184.216.34",
        ] {
            assert!(is_public(text.parse().unwrap()), "{text} should be public");
        }
    }

    #[test]
    fn rejects_overlong_prefix() {
        assert!("10.0.0.0/33".parse::<IpCidr>().is_err());
        assert!("::/129".parse::<IpCidr>().is_err());
    }
}
