//! Standalone SSRF Protection Guard (Threat Model T-07):
//! - Host allowlist enforcement
//! - Rejects URLs with embedded credentials or non-http/https schemes
//! - Canonicalizes IPv4-mapped IPv6 (`::ffff:x.x.x.x`), blocks loopback, RFC1918, link-local,
//!   0.0.0.0/8, CGNAT (100.64/10), IPv6 ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`), multicast,
//!   and numeric/octal IP host spoofing
//! - Resolves DNS once and returns a pinned `SocketAddr` (HTTP redirects disabled by default).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use thiserror::Error;
use tokio::net::lookup_host;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SsrfError {
    #[error("invalid URL syntax")]
    InvalidUrl,
    #[error("disallowed scheme (only https/http permitted)")]
    DisallowedScheme,
    #[error("credentials in upstream URL are forbidden")]
    CredentialsInUrl,
    #[error("host '{0}' is not in the upstream allowlist")]
    HostNotAllowed(String),
    #[error("obfuscated numeric/octal IP literal forbidden")]
    ObfuscatedIpLiteral,
    #[error("resolved IP '{0}' is in a forbidden private/loopback/link-local/NAT64 range")]
    ForbiddenIp(IpAddr),
    #[error("DNS resolution failed: {0}")]
    DnsFailed(String),
}

#[derive(Debug, Clone)]
pub struct ValidatedUpstream {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub pinned_addr: SocketAddr,
}

pub fn is_ip_forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_ipv4_forbidden(v4),
        IpAddr::V6(v6) => is_ipv6_forbidden(v6),
    }
}

pub fn is_ipv4_forbidden(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()                      // 127.0.0.0/8
        || ip.is_private()                // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()             // 169.254.0.0/16 (AWS/GCP/Azure metadata!)
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || ip.is_unspecified()            // 0.0.0.0
        || o[0] == 0                      // 0.0.0.0/8 ("this network")
        || (o[0] == 100 && (o[1] & 0b1100_0000) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)     // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
        || o[0] >= 240 // 240.0.0.0/4 reserved
}

pub fn is_ipv6_forbidden(ip: Ipv6Addr) -> bool {
    // Canonicalize IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:169.254.169.254`)
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        return is_ipv4_forbidden(mapped_v4);
    }
    if let Some(compat_v4) = ip.to_ipv4() {
        if !ip.is_loopback() && !ip.is_unspecified() {
            return is_ipv4_forbidden(compat_v4);
        }
    }
    let seg = ip.segments();
    // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48
    if seg[0] == 0x0064 && seg[1] == 0xff9b {
        return true;
    }
    // 6to4 (2002::/16 — embeds IPv4 in segments 1..2) & Teredo (2001:0000::/32)
    if seg[0] == 0x2002 || (seg[0] == 0x2001 && seg[1] == 0x0000) {
        return true;
    }
    ip.is_loopback()                      // ::1
        || ip.is_unspecified()            // ::
        || ip.is_multicast()              // ff00::/8
        || (seg[0] & 0xfe00) == 0xfc00    // fc00::/7 Unique Local Address (ULA)
        || (seg[0] & 0xffc0) == 0xfe80    // fe80::/10 Link-Local
        || (seg[0] & 0xffc0) == 0xfec0    // fec0::/10 deprecated site-local
        || (seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
}

fn is_obfuscated_ip_host(host: &str) -> bool {
    // Reject single-integer decimal IPs (e.g. 2130706433) or single-label hex integer (0x7f000001)
    // WITHOUT falsely rejecting legitimate domains like `0xide.com`.
    if host.is_empty() {
        return false;
    }
    if host.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if !host.contains('.')
        && (host.starts_with("0x") || host.starts_with("0X"))
        && host.len() > 2
        && host[2..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2
        && parts.len() <= 4
        && parts.iter().all(|p| {
            if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
                !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
            } else {
                !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())
            }
        })
    {
        for p in &parts {
            if (p.len() > 1 && p.starts_with('0')) || p.starts_with("0x") || p.starts_with("0X") {
                return true;
            }
        }
    }
    false
}

/// Parse, allowlist-check, DNS-resolve, IP-validate, and pin an upstream provider URL.
pub async fn validate_and_pin_upstream(
    raw_url: &str,
    allowed_hosts: &[String],
    allow_loopback_for_local_test: bool,
) -> Result<ValidatedUpstream, SsrfError> {
    let (scheme, rest) = raw_url.split_once("://").ok_or(SsrfError::InvalidUrl)?;
    let scheme_lc = scheme.to_ascii_lowercase();
    if scheme_lc != "https" && scheme_lc != "http" {
        return Err(SsrfError::DisallowedScheme);
    }

    let (authority, path_and_query) = match rest.find('/') {
        Some(pos) => (&rest[..pos], rest[pos..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(SsrfError::InvalidUrl);
    }
    if authority.contains('@') {
        return Err(SsrfError::CredentialsInUrl);
    }

    let default_port: u16 = if scheme_lc == "https" { 443 } else { 80 };
    let (host, port) = if authority.starts_with('[') {
        let end = authority.find(']').ok_or(SsrfError::InvalidUrl)?;
        let h = &authority[1..end];
        let rem = &authority[end + 1..];
        let p = if let Some(ps) = rem.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| SsrfError::InvalidUrl)?
        } else if rem.is_empty() {
            default_port
        } else {
            return Err(SsrfError::InvalidUrl);
        };
        (h.to_ascii_lowercase(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| SsrfError::InvalidUrl)?;
        (h.to_ascii_lowercase(), p)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if host.is_empty() {
        return Err(SsrfError::InvalidUrl);
    }
    if is_obfuscated_ip_host(&host) {
        return Err(SsrfError::ObfuscatedIpLiteral);
    }

    // Check literal IP immediately before allowlist/DNS
    // Note: `allow_loopback_for_local_test` ONLY exempts loopback (`127.0.0.0/8`, `::1`);
    // private/metadata/link-local/NAT64 ranges remain strictly forbidden even in test mode!
    if let Ok(ip) = host.parse::<IpAddr>() {
        let allowed_local = allow_loopback_for_local_test && ip.is_loopback();
        if !allowed_local && is_ip_forbidden(ip) {
            return Err(SsrfError::ForbiddenIp(ip));
        }
    }

    if !allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        return Err(SsrfError::HostNotAllowed(host));
    }

    // Resolve DNS once and validate EVERY returned address (anti-DNS-rebinding)
    let addrs: Vec<SocketAddr> = lookup_host((host.as_str(), port))
        .await
        .map_err(|e| SsrfError::DnsFailed(e.to_string()))?
        .collect();
    if addrs.is_empty() {
        return Err(SsrfError::DnsFailed("no addresses returned".into()));
    }
    for addr in &addrs {
        let allowed_local = allow_loopback_for_local_test && addr.ip().is_loopback();
        if !allowed_local && is_ip_forbidden(addr.ip()) {
            return Err(SsrfError::ForbiddenIp(addr.ip()));
        }
    }

    Ok(ValidatedUpstream {
        scheme: scheme_lc,
        host,
        port,
        path_and_query,
        pinned_addr: addrs[0],
    })
}

/// Connect directly to the DNS-pinned `SocketAddr` after SSRF validation (prevents DNS rebinding
/// and enforces connect timeout; caller MUST disable HTTP redirects!).
pub async fn connect_validated_upstream(
    raw_url: &str,
    allowed_hosts: &[String],
    allow_loopback_for_local_test: bool,
    connect_timeout: std::time::Duration,
) -> Result<(ValidatedUpstream, tokio::net::TcpStream), SsrfError> {
    let validated =
        validate_and_pin_upstream(raw_url, allowed_hosts, allow_loopback_for_local_test).await?;
    let stream = tokio::time::timeout(
        connect_timeout,
        tokio::net::TcpStream::connect(validated.pinned_addr),
    )
    .await
    .map_err(|_| SsrfError::DnsFailed("upstream connect timeout".into()))?
    .map_err(|e| SsrfError::DnsFailed(format!("upstream tcp connect: {e}")))?;
    Ok((validated, stream))
}
