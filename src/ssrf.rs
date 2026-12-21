//! DNS-pinned SSRF guard blocking private, loopback, link-local, metadata,
//! ULA, IPv4-mapped IPv6, and NAT64 IP ranges (Task 3.2 `[MASTER-ONLY]`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;
use tokio::net::lookup_host;
use url::Url;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SsrfError {
    #[error("only https:// URLs are permitted")]
    InsecureScheme,

    #[error("URL must specify a valid hostname")]
    MissingHost,

    #[error("direct IP literals and localhost targets are prohibited: {host}")]
    BlockedHost { host: String },

    #[error("DNS resolution failed for {host}: {reason}")]
    DnsFailed { host: String, reason: String },

    #[error("resolved address {ip} for {host} falls in a blocked private/internal IP range")]
    BlockedIp { host: String, ip: IpAddr },
}

/// Returns `true` if `ip` belongs to ANY non-public / internal / metadata address range.
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        // 100.64.0.0/10 (Carrier-Grade NAT / Tailscale / shared space)
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
        // 192.0.0.0/24 (IETF protocol assignments)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 (benchmarking)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        // 240.0.0.0/4 (reserved)
        || o[0] >= 240
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(mapped);
    }
    let segs = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 -> embedded IPv4 in low 32 bits
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }
    // Deprecated IPv4-compatible ::w.x.y.z
    if segs[0..6] == [0, 0, 0, 0, 0, 0] && (segs[6] != 0 || segs[7] > 1) {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xff) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xff) as u8,
        );
        return is_blocked_ipv4(embedded);
    }

    v6.is_loopback()
        || v6.is_unspecified()
        || v6.is_multicast()
        // Unique Local Addresses fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // Documentation 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

/// Validate a URL's scheme (`https`), host (non-IP, non-localhost), resolve DNS,
/// validate EVERY resolved IP, and return the pinned `Vec<SocketAddr>`.
pub async fn resolve_and_pin_public(url: &Url) -> Result<(String, Vec<SocketAddr>), SsrfError> {
    if url.scheme() != "https" {
        return Err(SsrfError::InsecureScheme);
    }
    let host = url
        .host_str()
        .ok_or(SsrfError::MissingHost)?
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if host.is_empty()
        || host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.parse::<IpAddr>().is_ok()
        || (host.starts_with('[') && host.ends_with(']'))
    {
        return Err(SsrfError::BlockedHost { host });
    }

    let port = url.port_or_known_default().unwrap_or(443);
    let resolved: Vec<SocketAddr> = lookup_host((host.as_str(), port))
        .await
        .map_err(|err| SsrfError::DnsFailed {
            host: host.clone(),
            reason: err.to_string(),
        })?
        .collect();

    if resolved.is_empty() {
        return Err(SsrfError::DnsFailed {
            host,
            reason: "DNS returned no addresses".to_owned(),
        });
    }

    for addr in &resolved {
        if is_blocked_ip(addr.ip()) {
            return Err(SsrfError::BlockedIp {
                host,
                ip: addr.ip(),
            });
        }
    }

    Ok((host, resolved))
}
