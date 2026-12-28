//! Fail-closed SSRF, scheme, and origin validation for Chrome browser relay targets
//! (RFC-0001 `B5`, `R13`, `CS-34`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};
use url::Url;

use crate::error::RelayError;

/// Validated, normalized `<scheme>://<host>[:<non-default-port>]` origin.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NormalizedOrigin {
    scheme: String,
    host: String,
    port: u16,
    canonical: String,
}

impl NormalizedOrigin {
    /// Parse and normalize an origin or URL into canonical `<scheme>://<host>[:<port>]` form.
    ///
    /// Does not apply SSRF or scheme filtering by itself; call [`validate_relay_url`] for
    /// untrusted tab URLs.
    pub fn parse(raw: &str) -> Result<Self, RelayError> {
        let parsed = Url::parse(raw.trim()).map_err(|error| {
            RelayError::InvalidArgument(format!("invalid URL or origin `{raw}`: {error}"))
        })?;
        Self::from_url(&parsed)
    }

    /// Extract a canonical origin from an already-parsed [`Url`].
    pub fn from_url(url: &Url) -> Result<Self, RelayError> {
        let scheme = url.scheme().to_ascii_lowercase();
        let raw_host = url
            .host_str()
            .ok_or_else(|| RelayError::InvalidArgument(format!("URL `{url}` is missing a host")))?;
        let host = normalize_host_str(raw_host);
        let default_port = match scheme.as_str() {
            "http" | "ws" => Some(80),
            "https" | "wss" => Some(443),
            _ => None,
        };
        let port = match (url.port(), default_port) {
            (Some(explicit), _) => explicit,
            (None, Some(fallback)) => fallback,
            (None, None) => {
                return Err(RelayError::InvalidArgument(format!(
                    "URL `{url}` has no default or explicit port"
                )));
            }
        };
        let formatted_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let canonical = if Some(port) == default_port {
            format!("{scheme}://{formatted_host}")
        } else {
            format!("{scheme}://{formatted_host}:{port}")
        };
        Ok(Self {
            scheme,
            host,
            port,
            canonical,
        })
    }

    /// Lowercase URL scheme (`http` or `https`).
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Lowercase normalized host without brackets or trailing dot.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Resolved TCP port number.
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Canonical `<scheme>://<host>[:<port>]` string.
    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

pub(crate) fn normalize_host_str(raw: &str) -> String {
    let stripped = raw
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(raw);
    stripped.trim_end_matches('.').to_ascii_lowercase()
}

/// Check whether `raw_url` targets a strictly loopback relay endpoint (`127.0.0.1`, `localhost`,
/// or `::1`).
pub fn is_loopback_relay_endpoint(raw_url: &str) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    let Ok(parsed) = Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https" | "ws" | "wss") {
        return false;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let norm = normalize_host_str(host);
    matches!(norm.as_str(), "127.0.0.1" | "localhost" | "::1")
}

/// Unconditionally blocked cloud-metadata hostnames.
const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.azure.internal",
    "metadata.packet.net",
];

/// Standard loopback hostnames.
const LOOPBACK_HOSTS: &[&str] = &[
    "ip6-localhost",
    "ip6-loopback",
    "localhost",
    "localhost.localdomain",
    "localhost4",
    "localhost4.localdomain4",
    "localhost6",
    "localhost6.localdomain6",
];

/// Domains reserved for local or private networks.
const PRIVATE_DOMAINS: &[&str] = &["home.arpa", "internal", "local"];

fn ipv4_from_u16_pair(hi: u16, lo: u16) -> Ipv4Addr {
    let [first, second] = hi.to_be_bytes();
    let [third, fourth] = lo.to_be_bytes();
    Ipv4Addr::new(first, second, third, fourth)
}

fn check_ipv4_ssrf(
    ip: Ipv4Addr,
    raw_url: &str,
    allow_loopback: bool,
    allow_private_networks: bool,
) -> Result<(), RelayError> {
    let [first, second, third, fourth] = ip.octets();

    if first == 0 {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("unspecified/zero IPv4 address `{ip}` (0.0.0.0/8) is forbidden"),
        });
    }

    if ip.is_loopback() && !allow_loopback {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("IPv4 loopback address `{ip}` (127.0.0.0/8) is forbidden"),
        });
    }

    if ip.is_private() && !allow_private_networks {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("RFC1918 private IPv4 address `{ip}` is forbidden"),
        });
    }

    // 169.254.0.0/16 link-local & AWS/GCP/Azure IMDS (169.254.169.254).
    if first == 169 && second == 254 {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!(
                "IPv4 link-local / cloud metadata endpoint `{ip}` (169.254.0.0/16) is forbidden"
            ),
        });
    }

    // Alibaba Cloud IMDS (100.100.100.200).
    if [first, second, third, fourth] == [100, 100, 100, 200] {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: "Alibaba Cloud metadata endpoint `100.100.100.200` is forbidden".to_owned(),
        });
    }

    // CGNAT / Shared Address Space 100.64.0.0/10 (RFC 6598).
    if first == 100 && (second & 0xc0) == 64 {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("CGNAT IPv4 address `{ip}` (100.64.0.0/10) is forbidden"),
        });
    }

    // Oracle Cloud IMDS (192.0.0.192).
    if [first, second, third, fourth] == [192, 0, 0, 192] {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: "cloud metadata endpoint `192.0.0.192` is forbidden".to_owned(),
        });
    }

    // IETF Protocol Assignments 192.0.0.0/24.
    if first == 192 && second == 0 && third == 0 {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("reserved IPv4 address `{ip}` (192.0.0.0/24) is forbidden"),
        });
    }

    // Benchmarking 198.18.0.0/15 (RFC 2544).
    if first == 198 && (second & 0xfe) == 18 {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("benchmarking IPv4 address `{ip}` (198.18.0.0/15) is forbidden"),
        });
    }

    // Reserved / broadcast 240.0.0.0/4.
    if (first & 0xf0) == 240 || ip.is_broadcast() || ip.is_multicast() {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("reserved/broadcast/multicast IPv4 `{ip}` is forbidden"),
        });
    }

    Ok(())
}

fn check_ipv6_ssrf(
    ip: Ipv6Addr,
    raw_url: &str,
    allow_loopback: bool,
    allow_private_networks: bool,
) -> Result<(), RelayError> {
    if ip.is_unspecified() {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: "unspecified IPv6 address `::` is forbidden".to_owned(),
        });
    }

    if ip.is_multicast() {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("multicast IPv6 `{ip}` is forbidden"),
        });
    }

    if ip.is_loopback() {
        if !allow_loopback {
            return Err(RelayError::SsrfBlocked {
                url: raw_url.to_owned(),
                reason: "IPv6 loopback address `::1` is forbidden".to_owned(),
            });
        }
        return Ok(());
    }

    let [seg0, seg1, seg2, seg3, seg4, seg5, seg6, seg7] = ip.segments();

    // AWS EC2 IPv6 IMDS (`fd00:ec2::254`) — always forbidden.
    if [seg0, seg1, seg2, seg3, seg4, seg5, seg6, seg7] == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: "AWS EC2 IPv6 metadata endpoint `fd00:ec2::254` is forbidden".to_owned(),
        });
    }

    // IPv6 Unique Local Address (ULA) `fc00::/7`.
    if (seg0 & 0xfe00) == 0xfc00 && !allow_private_networks {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("IPv6 unique-local address `{ip}` ([fc00::]/7) is forbidden"),
        });
    }

    // IPv6 link-local `fe80::/10` — always forbidden.
    if (seg0 & 0xffc0) == 0xfe80 {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("IPv6 link-local address `{ip}` ([fe80::]/10) is forbidden"),
        });
    }

    // Deprecated site-local `fec0::/10`.
    if (seg0 & 0xffc0) == 0xfec0 {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("IPv6 site-local address `{ip}` ([fec0::]/10) is forbidden"),
        });
    }

    // IPv4-mapped `::ffff:0:0/96`.
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        check_ipv4_ssrf(mapped_v4, raw_url, allow_loopback, allow_private_networks)?;
    }

    // Deprecated IPv4-compatible `::/96`.
    if let Some(compat_v4) = ip.to_ipv4() {
        check_ipv4_ssrf(compat_v4, raw_url, allow_loopback, allow_private_networks)?;
    }

    // NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`.
    if seg0 == 0x0064
        && seg1 == 0xff9b
        && ((seg2 == 0 && seg3 == 0 && seg4 == 0 && seg5 == 0) || seg2 == 0x0001)
    {
        let embedded = ipv4_from_u16_pair(seg6, seg7);
        check_ipv4_ssrf(embedded, raw_url, allow_loopback, allow_private_networks)?;
    }

    // IPv4-translated `::ffff:0:0:0/96` (SIIT).
    if seg0 == 0 && seg1 == 0 && seg2 == 0 && seg3 == 0 && seg4 == 0xffff && seg5 == 0 {
        let embedded = ipv4_from_u16_pair(seg6, seg7);
        check_ipv4_ssrf(embedded, raw_url, allow_loopback, allow_private_networks)?;
    }

    // 6to4 `2002::/16`.
    if seg0 == 0x2002 {
        let embedded = ipv4_from_u16_pair(seg1, seg2);
        check_ipv4_ssrf(embedded, raw_url, allow_loopback, allow_private_networks)?;
    }

    // Teredo `2001:0000::/32` (RFC 4380): server IPv4 in `(seg2, seg3)` and XOR-inverted client
    // IPv4 in `(!seg6, !seg7)` (e.g. `[2001:0:4136:e378:8000:63bf:5601:5601]` -> `169.254.169.254`).
    if seg0 == 0x2001 && seg1 == 0x0000 {
        let client_v4 = ipv4_from_u16_pair(!seg6, !seg7);
        check_ipv4_ssrf(client_v4, raw_url, allow_loopback, allow_private_networks)?;
        let server_v4 = ipv4_from_u16_pair(seg2, seg3);
        check_ipv4_ssrf(server_v4, raw_url, allow_loopback, allow_private_networks)?;
    }

    Ok(())
}

fn check_hostname_ssrf(
    raw_host: &str,
    raw_url: &str,
    allow_loopback: bool,
    allow_private_networks: bool,
) -> Result<(), RelayError> {
    let host = normalize_host_str(raw_host);
    if host.is_empty() {
        return Err(RelayError::InvalidArgument(format!(
            "relay URL `{raw_url}` has an empty host"
        )));
    }

    if BLOCKED_METADATA_HOSTS.contains(&host.as_str())
        || host.ends_with(".metadata.google.internal")
    {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("cloud metadata hostname `{host}` is forbidden"),
        });
    }

    if !allow_loopback && (LOOPBACK_HOSTS.contains(&host.as_str()) || host.ends_with(".localhost"))
    {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("loopback hostname `{host}` is forbidden"),
        });
    }

    let is_private_domain = PRIVATE_DOMAINS.iter().any(|domain| {
        host.strip_suffix(domain)
            .is_some_and(|prefix| prefix.is_empty() || prefix.ends_with('.'))
    });
    let is_single_label = !host.contains(['.', ':']) && !LOOPBACK_HOSTS.contains(&host.as_str());
    if !allow_private_networks && (is_private_domain || is_single_label) {
        return Err(RelayError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("internal/private hostname `{host}` is forbidden"),
        });
    }

    Ok(())
}

/// Fail-closed validation of a browser tab URL for relay attachment or inspection (`B5`, `R13`).
///
/// Unconditionally rejects `chrome://`, `chrome-extension://`, `chrome-untrusted://`, `file://`,
/// `devtools://`, `javascript:`, `vbscript:`, `data:`, `blob:`, `about:`, `view-source:`, `ftp:`,
/// `ws:`, `wss:`, URL userinfo credentials, and cloud-metadata / link-local origins. Loopback and
/// private-network origins are rejected by default unless explicitly opted in.
pub fn validate_relay_url(
    raw_url: &str,
    allow_loopback: bool,
    allow_private_networks: bool,
) -> Result<NormalizedOrigin, RelayError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(RelayError::InvalidArgument(
            "relay tab URL must not be empty".to_owned(),
        ));
    }

    if trimmed.chars().any(char::is_control) {
        return Err(RelayError::InvalidArgument(
            "relay tab URL contains forbidden control characters".to_owned(),
        ));
    }

    let parsed = Url::parse(trimmed).map_err(|error| {
        RelayError::InvalidArgument(format!("malformed relay tab URL `{trimmed}`: {error}"))
    })?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "http" | "https" => {}
        other => {
            return Err(RelayError::SchemeDenied {
                scheme: other.to_owned(),
                url: trimmed.to_owned(),
            });
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(RelayError::SsrfBlocked {
            url: trimmed.to_owned(),
            reason: "URL userinfo credentials (`user:pass@host`) are forbidden".to_owned(),
        });
    }

    let raw_host = parsed
        .host_str()
        .ok_or_else(|| RelayError::InvalidArgument(format!("URL `{trimmed}` is missing a host")))?;
    check_hostname_ssrf(raw_host, trimmed, allow_loopback, allow_private_networks)?;

    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => {
            check_ipv4_ssrf(v4, trimmed, allow_loopback, allow_private_networks)?;
        }
        Some(url::Host::Ipv6(v6)) => {
            check_ipv6_ssrf(v6, trimmed, allow_loopback, allow_private_networks)?;
        }
        Some(url::Host::Domain(dom)) => {
            let norm_dom = normalize_host_str(dom);
            if let Ok(ip) = norm_dom.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        check_ipv4_ssrf(v4, trimmed, allow_loopback, allow_private_networks)?;
                    }
                    IpAddr::V6(v6) => {
                        check_ipv6_ssrf(v6, trimmed, allow_loopback, allow_private_networks)?;
                    }
                }
            }
            if norm_dom.chars().all(|ch| ch.is_ascii_digit())
                || norm_dom
                    .strip_prefix("0x")
                    .is_some_and(|hex_part| hex_part.chars().all(|ch| ch.is_ascii_hexdigit()))
            {
                return Err(RelayError::SsrfBlocked {
                    url: trimmed.to_owned(),
                    reason: format!("ambiguous integer IP encoding `{norm_dom}` is forbidden"),
                });
            }
        }
        None => {
            return Err(RelayError::InvalidArgument(format!(
                "URL `{trimmed}` has no host"
            )));
        }
    }

    NormalizedOrigin::from_url(&parsed)
}
