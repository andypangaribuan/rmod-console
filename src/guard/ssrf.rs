/*
 * Copyright (c) 2026.
 * Created by Andy Pangaribuan (iam.pangaribuan@gmail.com)
 * https://github.com/apangaribuan
 *
 * This product is protected by copyright and distributed under
 * licenses restricting copying, distribution and decompilation.
 * All Rights Reserved.
 */

//! SSRF URL validation and post-DNS `reqwest` resolver blocking cloud metadata,
//! link-local, unspecified, multicast, IPv4-mapped/compatible/translated IPv6, NAT64,
//! 6to4, and deprecated site-local targets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

const BLOCKED_METADATA_HOSTS: &[&str] =
    &["metadata.google.internal", "metadata.goog", "metadata", "instance-data", "instance-data.ec2.internal", "metadata.azure.internal"];

/// Configurable SSRF policy for outbound HTTP clients.
///
/// Default policy allows internal VPC/Docker/loopback targets (needed by consoles communicating
/// with self-hosted Mattermost or local services) while unconditionally blocking all cloud metadata,
/// link-local, multicast, unspecified, and IPv6-tunnelled metadata addresses, and disabling
/// ambient `HTTP_PROXY`/`HTTPS_PROXY` environment overrides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsrfPolicy {
    pub allow_loopback: bool,
    pub allow_private: bool,
    pub allow_env_proxy: bool,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self { allow_loopback: true, allow_private: true, allow_env_proxy: false }
    }
}

impl SsrfPolicy {
    /// Strict public-internet-only policy blocking loopback (`127.0.0.0/8`, `::1`), RFC 1918 / ULA
    /// private subnets, CGNAT (`100.64.0.0/10`), and ambient proxy env vars.
    pub fn strict_public() -> Self {
        Self { allow_loopback: false, allow_private: false, allow_env_proxy: false }
    }
}

pub fn is_blocked_metadata_host(host: &str) -> bool {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    BLOCKED_METADATA_HOSTS.iter().any(|b| clean == *b || clean.ends_with(&format!(".{}", b)))
}

/// Validates an outbound `http`/`https` URL against cloud metadata, link-local,
/// embedded credentials, control characters, and non-HTTP schemes using [`SsrfPolicy::default()`].
/// Returns the canonicalized URL string produced by `url::Url` (never raw un-normalized input).
pub fn validate_http_url_ssrf(raw: &str, label: &str) -> Result<String, String> {
    validate_http_url_ssrf_with_policy(raw, label, SsrfPolicy::default())
}

/// Validates an outbound `http`/`https` URL against an explicit [`SsrfPolicy`].
pub fn validate_http_url_ssrf_with_policy(raw: &str, label: &str, policy: SsrfPolicy) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(format!("invalid {}: empty or contains control characters", label));
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("invalid {}: {}", label, e))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("{} scheme '{}' is not allowed (use http or https)", label, other)),
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{} must not include embedded credentials", label));
    }
    let host_raw = parsed.host_str().ok_or_else(|| format!("{} is missing host", label))?;
    let host = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if is_blocked_metadata_host(&host) {
        return Err(format!("{} host '{}' is blocked by SSRF metadata protection", label, host));
    }
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<IpAddr>()
        && is_blocked_ip_with_policy(ip, policy)
    {
        return Err(format!("{} IP '{}' is blocked by SSRF protection", label, ip));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    is_blocked_ip_with_policy(ip, SsrfPolicy::default())
}

pub fn is_blocked_ip_with_policy(ip: IpAddr, policy: SsrfPolicy) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4, policy),
        IpAddr::V6(v6) => is_blocked_v6(v6, policy),
    }
}

fn is_blocked_v4(v4: Ipv4Addr, policy: SsrfPolicy) -> bool {
    let [a, b, c, d] = v4.octets();
    // Always block link-local/cloud metadata (169.254.0.0/16), Alibaba Cloud metadata (100.100.100.200),
    // unspecified (0.0.0.0/8), and multicast/reserved/broadcast (224.0.0.0/4..=255.255.255.255).
    if (a == 169 && b == 254) || (a == 100 && b == 100 && c == 100 && d == 200) || a == 0 || a >= 224 {
        return true;
    }
    if !policy.allow_loopback && a == 127 {
        return true;
    }
    if !policy.allow_private
        && (a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) || (a == 100 && (64..=127).contains(&b)))
    {
        return true;
    }
    false
}

fn is_blocked_v6(v6: Ipv6Addr, policy: SsrfPolicy) -> bool {
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    if !policy.allow_loopback && v6.is_loopback() {
        return true;
    }
    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
    if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
        return is_blocked_v4(v4, policy);
    }
    let s = v6.segments();
    // SIIT IPv4-translated (::ffff:0:a.b.c.d, RFC 2765)
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
        let embedded = Ipv4Addr::new((s[6] >> 8) as u8, (s[6] & 0xff) as u8, (s[7] >> 8) as u8, (s[7] & 0xff) as u8);
        return is_blocked_v4(embedded, policy);
    }
    // Well-known NAT64 (64:ff9b::/96, RFC 6052) and local-use NAT64 (64:ff9b:1::/48, RFC 8215)
    if s[0] == 0x0064 && s[1] == 0xff9b && ((s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) || s[2] == 0x0001) {
        let embedded = Ipv4Addr::new((s[6] >> 8) as u8, (s[6] & 0xff) as u8, (s[7] >> 8) as u8, (s[7] & 0xff) as u8);
        return is_blocked_v4(embedded, policy);
    }
    // 6to4 (2002::/16, RFC 3056) embeds IPv4 in s[1]..s[2]
    if s[0] == 0x2002 {
        let embedded = Ipv4Addr::new((s[1] >> 8) as u8, (s[1] & 0xff) as u8, (s[2] >> 8) as u8, (s[2] & 0xff) as u8);
        return is_blocked_v4(embedded, policy);
    }
    // Link-local (fe80::/10), deprecated site-local (fec0::/10), AWS EC2 IMDSv2 (fd00:ec2::254)
    if (s[0] & 0xffc0) == 0xfe80 || (s[0] & 0xffc0) == 0xfec0 || s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return true;
    }
    // Unique Local Addresses (fc00::/7) when private addresses are blocked
    if !policy.allow_private && (s[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    false
}

#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
async fn resolve_with_policy(host: String, policy: SsrfPolicy) -> Result<reqwest::dns::Addrs, Box<dyn std::error::Error + Send + Sync>> {
    let clean = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    if is_blocked_metadata_host(&clean) {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("host '{}' blocked by SSRF metadata protection", clean),
        )));
    }
    let addrs: Vec<std::net::SocketAddr> = rmod::tokio::net::lookup_host((clean.as_str(), 0)).await?.collect();
    if addrs.is_empty() {
        return Err(Box::new(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            format!("DNS lookup returned no addresses for '{}'", clean),
        )));
    }
    for addr in &addrs {
        if is_blocked_ip_with_policy(addr.ip(), policy) {
            return Err(Box::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("resolved IP '{}' blocked by SSRF protection", addr.ip()),
            )));
        }
    }
    Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
}

/// Custom `reqwest::dns::Resolve` enforcing post-DNS SSRF blocking (defends against DNS rebinding).
#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
pub struct SsrfReqwestResolver;

#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
impl reqwest::dns::Resolve for SsrfReqwestResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(resolve_with_policy(name.as_str().to_string(), SsrfPolicy::default()))
    }
}

/// Policy-configurable `reqwest::dns::Resolve` enforcing post-DNS SSRF blocking.
#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
pub struct PolicySsrfResolver {
    policy: SsrfPolicy,
}

#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
impl PolicySsrfResolver {
    pub fn new(policy: SsrfPolicy) -> Self {
        Self { policy }
    }
}

#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
impl reqwest::dns::Resolve for PolicySsrfResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let policy = self.policy;
        Box::pin(resolve_with_policy(name.as_str().to_string(), policy))
    }
}

/// Builds a `reqwest::Client` pre-configured with no redirects, `.no_proxy()`, and post-DNS SSRF blocking.
///
/// **Important Security Invariant:** Because `reqwest`/`hyper` bypasses custom DNS resolvers when a
/// request URL contains a direct IP literal (e.g. `http://169.254.169.254/`), callers MUST always
/// validate dynamic URLs with [`validate_http_url_ssrf`] before sending requests through this client.
#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
pub fn build_ssrf_http_client(
    connect_timeout: std::time::Duration,
    request_timeout: std::time::Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    build_ssrf_http_client_with_policy(connect_timeout, request_timeout, SsrfPolicy::default())
}

/// Builds a `reqwest::Client` configured with an explicit [`SsrfPolicy`].
#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
pub fn build_ssrf_http_client_with_policy(
    connect_timeout: std::time::Duration,
    request_timeout: std::time::Duration,
    policy: SsrfPolicy,
) -> Result<reqwest::Client, reqwest::Error> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(PolicySsrfResolver::new(policy)));
    if !policy.allow_env_proxy {
        builder = builder.no_proxy();
    }
    builder.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_cloud_metadata_link_local_ipv6_tricks_control_bytes_and_policies() {
        assert!(validate_http_url_ssrf("http://169.254.169.254/latest", "url").is_err());
        assert!(validate_http_url_ssrf("http://0xa9fea9fe/latest", "url").is_err());
        assert!(validate_http_url_ssrf("http://2852039166/latest", "url").is_err());
        assert!(validate_http_url_ssrf("http://100.100.100.200/latest", "url").is_err());
        assert!(validate_http_url_ssrf("http://metadata.google.internal", "url").is_err());
        assert!(validate_http_url_ssrf("http://sub.metadata.goog/x", "url").is_err());
        assert!(validate_http_url_ssrf("http://[fe80::1]:8080", "url").is_err());
        assert!(validate_http_url_ssrf("http://[fec0::1]:8080", "url").is_err());
        assert!(validate_http_url_ssrf("http://[::ffff:169.254.169.254]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[::169.254.169.254]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[::ffff:0:169.254.169.254]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[64:ff9b::169.254.169.254]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[64:ff9b:1::169.254.169.254]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[2002:a9fe:a9fe::1]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[fd00:ec2::254]/latest", "url").is_err());
        assert!(validate_http_url_ssrf("http://user:pass@127.0.0.1:8080", "url").is_err());
        assert!(validate_http_url_ssrf("http://example.com/\r\nX-Injected: 1", "url").is_err());
        assert!(validate_http_url_ssrf("ftp://127.0.0.1:21", "url").is_err());

        // Canonical URL returned (not raw backslash form)
        assert_eq!(validate_http_url_ssrf("http://127.0.0.1:8081/", "url").unwrap(), "http://127.0.0.1:8081");
        assert_eq!(validate_http_url_ssrf("https://chat.internal\\path", "url").unwrap(), "https://chat.internal/path");

        // Strict public policy also blocks loopback and private subnets
        let strict = SsrfPolicy::strict_public();
        assert!(validate_http_url_ssrf_with_policy("http://127.0.0.1:8081/", "url", strict).is_err());
        assert!(validate_http_url_ssrf_with_policy("http://[::1]:8081/", "url", strict).is_err());
        assert!(validate_http_url_ssrf_with_policy("http://10.0.0.5:8080/", "url", strict).is_err());
        assert!(validate_http_url_ssrf_with_policy("http://[fd12::1]/", "url", strict).is_err());
    }
}
