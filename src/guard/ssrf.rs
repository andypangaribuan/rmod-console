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
//! link-local, unspecified, multicast, IPv4-mapped/IPv4-compatible IPv6, and NAT64 targets.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use url::Url;

const BLOCKED_METADATA_HOSTS: &[&str] =
    &["metadata.google.internal", "metadata.goog", "metadata", "instance-data", "instance-data.ec2.internal"];

pub fn is_blocked_metadata_host(host: &str) -> bool {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
    BLOCKED_METADATA_HOSTS.iter().any(|b| clean == *b || clean.ends_with(&format!(".{}", b)))
}

/// Validates an outbound `http`/`https` URL against cloud metadata, link-local,
/// embedded credentials, and non-HTTP schemes.
pub fn validate_http_url_ssrf(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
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
        && is_blocked_ip(ip)
    {
        return Err(format!("{} IP '{}' is blocked by SSRF metadata/link-local protection", label, ip));
    }
    Ok(trimmed.trim_end_matches('/').to_string())
}

pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(v4: Ipv4Addr) -> bool {
    let [a, b, _, _] = v4.octets();
    (a == 169 && b == 254) || a == 0 || a >= 224
}

fn is_blocked_v6(v6: Ipv6Addr) -> bool {
    if v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
        return is_blocked_v4(v4);
    }
    let s = v6.segments();
    // Well-known NAT64 prefix 64:ff9b::/96 carrying an embedded IPv4 address in the lower 32 bits
    if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
        let embedded = Ipv4Addr::new((s[6] >> 8) as u8, (s[6] & 0xff) as u8, (s[7] >> 8) as u8, (s[7] & 0xff) as u8);
        return is_blocked_v4(embedded);
    }
    (s[0] & 0xffc0) == 0xfe80 || s == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254]
}

/// Custom `reqwest::dns::Resolve` enforcing post-DNS SSRF blocking (defends against DNS rebinding).
#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
pub struct SsrfReqwestResolver;

#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
impl reqwest::dns::Resolve for SsrfReqwestResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let clean = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
            if is_blocked_metadata_host(&clean) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("host '{}' blocked by SSRF metadata protection", clean),
                )) as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Vec<std::net::SocketAddr> = rmod::tokio::net::lookup_host((clean.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            for addr in &addrs {
                if is_blocked_ip(addr.ip()) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        format!("resolved IP '{}' blocked by SSRF protection", addr.ip()),
                    )) as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Builds a `reqwest::Client` pre-configured with no redirects and post-DNS SSRF blocking.
#[cfg(any(feature = "oauth-google", feature = "twofa-mattermost"))]
pub fn build_ssrf_http_client(
    connect_timeout: std::time::Duration,
    request_timeout: std::time::Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(std::sync::Arc::new(SsrfReqwestResolver))
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_cloud_metadata_link_local_and_ipv6_tricks() {
        assert!(validate_http_url_ssrf("http://169.254.169.254/latest", "url").is_err());
        assert!(validate_http_url_ssrf("http://metadata.google.internal", "url").is_err());
        assert!(validate_http_url_ssrf("http://sub.metadata.goog/x", "url").is_err());
        assert!(validate_http_url_ssrf("http://[fe80::1]:8080", "url").is_err());
        assert!(validate_http_url_ssrf("http://[::ffff:169.254.169.254]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[::169.254.169.254]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[64:ff9b::169.254.169.254]/", "url").is_err());
        assert!(validate_http_url_ssrf("http://[fd00:ec2::254]/latest", "url").is_err());
        assert!(validate_http_url_ssrf("http://user:pass@127.0.0.1:8080", "url").is_err());
        assert!(validate_http_url_ssrf("ftp://127.0.0.1:21", "url").is_err());
        assert_eq!(validate_http_url_ssrf("http://127.0.0.1:8081/", "url").unwrap(), "http://127.0.0.1:8081");
    }
}
