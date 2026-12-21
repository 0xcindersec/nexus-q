//! Upstream destination validation (SSRF protection).
//!
//! The upstream is fixed by the operator, but its host name is still
//! resolved and *every* resolved address is checked before connecting,
//! and the connection is made to the validated address directly. That
//! closes DNS-rebinding/TOCTOU tricks: the address that was checked is
//! the address that is dialled. Redirects are never followed by the
//! proxy; a 3xx response is passed back to the client as-is.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::time::Duration;

use tokio::net::{TcpStream, lookup_host};

/// An IPv4 or IPv6 CIDR range explicitly allowed by the operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Whether `ip` is inside this range. Address families must match
    /// (after unwrapping an IPv4-mapped IPv6 `ip`). Never panics: a
    /// prefix longer than the address width matches nothing. The
    /// parser rejects IPv4-mapped IPv6 networks outright, so a stored
    /// prefix always belongs to the stored family; the checked shifts
    /// here are defence in depth.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (normalize(self.network), normalize(ip)) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                let Some(mask) = mask32(self.prefix) else {
                    return false;
                };
                u32::from(net) & mask == u32::from(addr) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                let Some(mask) = mask128(self.prefix) else {
                    return false;
                };
                u128::from(net) & mask == u128::from(addr) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (addr, prefix) = s
            .split_once('/')
            .ok_or_else(|| format!("invalid CIDR {s:?}: expected address/prefix"))?;
        let network: IpAddr = addr
            .parse()
            .map_err(|_| format!("invalid CIDR {s:?}: bad address"))?;
        // IPv4-mapped IPv6 networks are rejected: `normalize` would
        // unwrap the address to IPv4 while the prefix stays an IPv6
        // length (e.g. ::ffff:127.0.0.0/120), which is ambiguous and
        // could overflow the IPv4 mask shift. Operators write the
        // plain IPv4 CIDR instead (127.0.0.0/24).
        if let IpAddr::V6(v6) = network
            && v6.to_ipv4_mapped().is_some()
        {
            return Err(format!(
                "invalid CIDR {s:?}: IPv4-mapped IPv6 networks are not \
                 accepted; use the plain IPv4 CIDR"
            ));
        }
        let prefix: u8 = prefix
            .parse()
            .map_err(|_| format!("invalid CIDR {s:?}: bad prefix length"))?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            return Err(format!("invalid CIDR {s:?}: prefix longer than {max}"));
        }
        Ok(Self { network, prefix })
    }
}

/// IPv4 prefix mask, `None` if the prefix exceeds 32 bits.
fn mask32(prefix: u8) -> Option<u32> {
    match prefix {
        0 => Some(0),
        1..=32 => u32::MAX.checked_shl(32 - u32::from(prefix)),
        _ => None,
    }
}

/// IPv6 prefix mask, `None` if the prefix exceeds 128 bits.
fn mask128(prefix: u8) -> Option<u128> {
    match prefix {
        0 => Some(0),
        1..=128 => u128::MAX.checked_shl(128 - u32::from(prefix)),
        _ => None,
    }
}

/// Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) so policy and CIDR
/// matching apply to the embedded IPv4 address. Without this,
/// `::ffff:169.254.169.254` could evade the IPv4 checks.
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Cloud metadata addresses that must never be dialled. The IPv4 one
/// is link-local (already forbidden); the IPv6 one sits inside
/// unique-local space, so it needs an explicit carve-out.
const METADATA_V4: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);
const METADATA_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x254);

/// Categories that are forbidden unconditionally. `--allow-upstream`
/// can never re-enable any of these: the allowlist only restricts
/// which loopback/private destinations are permitted, it cannot widen
/// the policy to public or otherwise dangerous addresses.
fn is_forbidden(ip: IpAddr) -> bool {
    match normalize(ip) {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4 == METADATA_V4
                // Everything that is not loopback/RFC 1918 is public,
                // reserved, documentation, CGNAT, benchmarking, etc.
                || !(v4.is_loopback() || v4.is_private())
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6 == METADATA_V6
                || !(v6.is_loopback() || v6.is_unique_local())
        }
    }
}

/// Default policy: loopback and RFC 1918 / unique-local private
/// addresses only (IPv4-mapped IPv6 is unwrapped first).
pub fn is_default_allowed(ip: IpAddr) -> bool {
    !is_forbidden(ip)
}

/// Whether `ip` may be dialled as upstream under the operator policy.
///
/// Semantics of `extra` (`--allow-upstream`): when empty, any
/// loopback/RFC 1918/unique-local address is allowed. When non-empty
/// it *restricts* the permitted set to the listed CIDRs (loopback
/// included only if a listed CIDR covers it). It can never enable a
/// forbidden category — public, link-local, multicast, broadcast,
/// unspecified and cloud-metadata addresses are rejected even if an
/// allowlist CIDR expressly covers them.
pub fn is_allowed(ip: IpAddr, extra: &[Cidr]) -> bool {
    if is_forbidden(ip) {
        return false;
    }
    extra.is_empty() || extra.iter().any(|cidr| cidr.contains(ip))
}

#[derive(Debug, thiserror::Error)]
pub enum UpstreamError {
    #[error("upstream {0:?} must be host:port")]
    InvalidTarget(String),
    #[error("cannot resolve upstream {host:?}: {source}")]
    Resolve {
        host: String,
        #[source]
        source: std::io::Error,
    },
    #[error("upstream {host:?} resolved to no addresses")]
    NoAddresses { host: String },
    #[error("upstream DNS resolution timed out")]
    ResolveTimeout,
    #[error(
        "upstream {host:?} resolves to {ip}, which is outside the \
         loopback/private upstream policy; refusing (SSRF protection)"
    )]
    ForbiddenAddress { host: String, ip: IpAddr },
    #[error("upstream connect timed out")]
    ConnectTimeout,
    #[error("upstream connect failed: {0}")]
    Connect(#[source] std::io::Error),
}

/// Split `host:port`, accepting `[v6]:port`.
fn split_host_port(target: &str) -> Result<(&str, u16), UpstreamError> {
    let invalid = || UpstreamError::InvalidTarget(target.to_string());
    if let Some(rest) = target.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or_else(invalid)?;
        let port: u16 = port.parse().map_err(|_| invalid())?;
        return Ok((host, port));
    }
    let (host, port) = target.rsplit_once(':').ok_or_else(invalid)?;
    if host.is_empty() || host.contains(':') {
        return Err(invalid());
    }
    let port: u16 = port.parse().map_err(|_| invalid())?;
    Ok((host, port))
}

/// Run a resolution future under an explicit timeout, mapping expiry
/// to `ResolveTimeout` (distinct from a resolution error). Factored
/// out so the timeout mapping is unit-testable without a real DNS
/// server: tests inject a future that never completes.
async fn resolve_with_timeout<F>(
    fut: F,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, UpstreamError>
where
    F: std::future::Future<Output = Result<Vec<SocketAddr>, UpstreamError>>,
{
    match tokio::time::timeout(timeout, fut).await {
        Ok(result) => result,
        Err(_) => Err(UpstreamError::ResolveTimeout),
    }
}

/// Resolve the upstream and validate *every* resulting address.
/// Resolution itself is bounded by `timeout`. Returns the validated
/// socket addresses to dial directly.
pub async fn resolve_validated(
    target: &str,
    extra: &[Cidr],
    timeout: Duration,
) -> Result<Vec<SocketAddr>, UpstreamError> {
    let (host, port) = split_host_port(target)?;
    let host = host.to_string();
    let addrs = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else {
        let lookup_host_name = host.clone();
        resolve_with_timeout(
            async move {
                lookup_host((lookup_host_name.as_str(), port))
                    .await
                    .map(|iter| iter.collect::<Vec<_>>())
                    .map_err(|source| UpstreamError::Resolve {
                        host: lookup_host_name,
                        source,
                    })
            },
            timeout,
        )
        .await?
    };
    if addrs.is_empty() {
        return Err(UpstreamError::NoAddresses { host });
    }
    for addr in &addrs {
        if !is_allowed(addr.ip(), extra) {
            return Err(UpstreamError::ForbiddenAddress {
                host,
                ip: addr.ip(),
            });
        }
    }
    Ok(addrs)
}

/// Resolve, validate and connect to the upstream. The *whole*
/// operation — DNS resolution plus every connect attempt — is bounded
/// by `timeout`, so a slow resolver cannot hold the connection task
/// (and its permit) indefinitely. Resolution expiry is
/// `ResolveTimeout`, connect expiry is `ConnectTimeout`; both map to
/// a controlled 504 for the client.
pub async fn connect(
    target: &str,
    extra: &[Cidr],
    timeout: Duration,
) -> Result<TcpStream, UpstreamError> {
    let deadline = tokio::time::Instant::now() + timeout;
    let remaining = |deadline: tokio::time::Instant| {
        deadline.saturating_duration_since(tokio::time::Instant::now())
    };
    let addrs = resolve_validated(target, extra, remaining(deadline)).await?;
    let mut last_err: Option<std::io::Error> = None;
    for addr in addrs {
        let budget = remaining(deadline);
        if budget.is_zero() {
            return Err(UpstreamError::ConnectTimeout);
        }
        match tokio::time::timeout(budget, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(err)) => last_err = Some(err),
            Err(_) => return Err(UpstreamError::ConnectTimeout),
        }
    }
    Err(UpstreamError::Connect(
        last_err.expect("at least one address was tried"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_allows_loopback_and_private_only() {
        for ok in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.1.1",
            "192.168.1.1",
            "::1",
            "fd00::1",
        ] {
            assert!(is_default_allowed(ok.parse().unwrap()), "{ok}");
        }
        for no in [
            "8.8.8.8",
            "1.1.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "fe80::1",
            "::",
            "2606:4700:4700::1111",
        ] {
            assert!(!is_default_allowed(no.parse().unwrap()), "{no}");
        }
    }

    #[test]
    fn cidr_parsing_and_membership() {
        let cidr: Cidr = "203.0.113.0/24".parse().unwrap();
        assert!(cidr.contains("203.0.113.9".parse().unwrap()));
        assert!(!cidr.contains("203.0.114.9".parse().unwrap()));
        assert!(!cidr.contains("::1".parse().unwrap()));
        assert!("203.0.113.0/33".parse::<Cidr>().is_err());
        assert!("nonsense".parse::<Cidr>().is_err());
        assert!("203.0.113.0".parse::<Cidr>().is_err());
    }

    #[test]
    fn cidr_prefix_boundaries_and_mapped_networks() {
        // Boundary prefixes parse; one past the width is rejected.
        for ok in ["0.0.0.0/0", "127.0.0.1/32", "::/0", "::1/128", "fd00::/8"] {
            assert!(ok.parse::<Cidr>().is_ok(), "{ok}");
        }
        for no in ["127.0.0.0/33", "::1/129", "127.0.0.0/255"] {
            assert!(no.parse::<Cidr>().is_err(), "{no}");
        }
        // IPv4-mapped IPv6 networks are rejected at every prefix,
        // including the ones that used to overflow the IPv4 mask
        // shift (96/120/128) and small ones (0/24).
        for no in [
            "::ffff:127.0.0.0/0",
            "::ffff:127.0.0.0/24",
            "::ffff:127.0.0.0/96",
            "::ffff:127.0.0.0/120",
            "::ffff:127.0.0.1/128",
        ] {
            let err = no.parse::<Cidr>().unwrap_err();
            assert!(err.contains("IPv4-mapped"), "{no}: {err}");
        }
        // Membership at the boundaries.
        let all4: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(all4.contains("203.0.113.9".parse().unwrap()));
        let host4: Cidr = "127.0.0.1/32".parse().unwrap();
        assert!(host4.contains("127.0.0.1".parse().unwrap()));
        assert!(!host4.contains("127.0.0.2".parse().unwrap()));
        let all6: Cidr = "::/0".parse().unwrap();
        assert!(all6.contains("fd00::1".parse().unwrap()));
        let host6: Cidr = "::1/128".parse().unwrap();
        assert!(host6.contains("::1".parse().unwrap()));
        assert!(!host6.contains("::2".parse().unwrap()));
    }

    #[test]
    fn cidr_contains_never_panics() {
        // Every constructible prefix against both families, including
        // mapped addresses: contains must return, never panic on a
        // mask shift.
        let ips: Vec<IpAddr> = ["127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        for prefix in 0..=u8::MAX {
            for network in ["127.0.0.0", "::1", "::ffff:127.0.0.0"] {
                let cidr = Cidr {
                    network: network.parse().unwrap(),
                    prefix,
                };
                for ip in &ips {
                    let _ = cidr.contains(*ip);
                }
            }
        }
        // An over-long prefix matches nothing rather than wrapping.
        let bad = Cidr {
            network: "127.0.0.0".parse().unwrap(),
            prefix: 120,
        };
        assert!(!bad.contains("127.0.0.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn public_upstream_is_refused_before_connecting() {
        let err = resolve_validated("8.8.8.8:80", &[], Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(matches!(err, UpstreamError::ForbiddenAddress { .. }));
    }

    #[test]
    fn allowlist_can_never_enable_forbidden_categories() {
        // Even CIDRs that expressly cover the address must not enable
        // public, link-local, multicast, broadcast, unspecified or
        // cloud-metadata destinations.
        for (ip, cidr) in [
            ("8.8.8.8", "8.8.8.0/24"),
            ("8.8.8.8", "0.0.0.0/0"),
            ("169.254.169.254", "169.254.0.0/16"),
            ("169.254.1.1", "169.254.0.0/16"),
            ("224.0.0.1", "224.0.0.0/4"),
            ("255.255.255.255", "255.255.255.255/32"),
            ("0.0.0.0", "0.0.0.0/0"),
            ("100.64.0.1", "100.64.0.0/10"),
            ("192.0.2.1", "192.0.2.0/24"),
            ("fe80::1", "fe80::/10"),
            ("ff02::1", "ff00::/8"),
            ("::", "::/0"),
            ("fd00:ec2::254", "fd00::/8"),
            ("2606:4700:4700::1111", "::/0"),
            // IPv4-mapped IPv6 forms of dangerous IPv4 addresses.
            ("::ffff:8.8.8.8", "8.8.8.0/24"),
            ("::ffff:169.254.169.254", "169.254.0.0/16"),
            ("::ffff:224.0.0.1", "224.0.0.0/4"),
        ] {
            let allow: Cidr = cidr.parse().unwrap();
            assert!(
                !is_allowed(ip.parse().unwrap(), &[allow]),
                "{ip} must stay forbidden despite allowlist {cidr}"
            );
            assert!(!is_default_allowed(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn allowlist_restricts_private_destinations() {
        // Empty allowlist: loopback + RFC 1918 + ULA allowed.
        for ok in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "::1",
            "fd00::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(is_allowed(ok.parse().unwrap(), &[]), "{ok}");
        }
        // Non-empty allowlist restricts: only covered private
        // destinations pass, loopback included only if covered.
        let lan: Cidr = "192.168.1.0/24".parse().unwrap();
        assert!(is_allowed("192.168.1.10".parse().unwrap(), &[lan]));
        assert!(!is_allowed("192.168.2.10".parse().unwrap(), &[lan]));
        assert!(!is_allowed("10.0.0.5".parse().unwrap(), &[lan]));
        assert!(!is_allowed("127.0.0.1".parse().unwrap(), &[lan]));
        let lo: Cidr = "127.0.0.0/8".parse().unwrap();
        assert!(is_allowed("127.0.0.1".parse().unwrap(), &[lo]));
        assert!(is_allowed("::ffff:127.0.0.1".parse().unwrap(), &[lo]));
    }

    #[tokio::test]
    async fn resolution_timeout_is_distinct_from_resolution_error() {
        // Injected never-completing resolver: no external DNS needed.
        let err = resolve_with_timeout(
            std::future::pending::<Result<Vec<SocketAddr>, UpstreamError>>(),
            Duration::from_millis(10),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, UpstreamError::ResolveTimeout));
        // A resolver that fails fast keeps its own error kind.
        let err = resolve_with_timeout(
            async {
                Err(UpstreamError::Resolve {
                    host: "nope.invalid".to_string(),
                    source: std::io::Error::new(std::io::ErrorKind::NotFound, "nx"),
                })
            },
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, UpstreamError::Resolve { .. }));
    }
}
