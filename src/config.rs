//! Environment configuration and trusted-proxy client IP resolution.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::http::HeaderMap;
use ipnet::IpNet;
use tokio::sync::RwLock;

/// Default maximum request body size in bytes (10 MiB).
pub const DEFAULT_MAX_BODY_MIB: usize = 10;

/// Environment variable for initial Master API key.
pub const INITIAL_MASTER_KEY_ENV: &str = "INITIAL_MASTER_KEY";

/// Environment variable for initial Master HMAC signing secret.
pub const INITIAL_MASTER_SIGNING_SECRET_ENV: &str = "INITIAL_MASTER_SIGNING_SECRET";

/// Maximum byte length accepted when reading a secret from `<VAR>_FILE` or `/run/secrets/<var>`.
const MAX_SECRET_FILE_BYTES: u64 = 64 * 1024;

/// Origin of a secret lookup, kept free of raw filesystem paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretSource {
    /// Explicit `<VAR>_FILE` environment variable.
    FileEnvVar,
    /// Mounted secret entry under `/run/secrets/<var_lowercase>`.
    DefaultSecretFile,
    /// Direct `<VAR>` environment variable.
    DirectEnvVar,
}

impl std::fmt::Display for SecretSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FileEnvVar => f.write_str("configured *_FILE path"),
            Self::DefaultSecretFile => f.write_str("mounted /run/secrets entry"),
            Self::DirectEnvVar => f.write_str("environment variable"),
        }
    }
}

/// Failure modes when reading a secret from `<VAR>_FILE` or a mounted `/run/secrets/` entry.
///
/// Raw filesystem paths are intentionally omitted from every error message so diagnostics never
/// echo operator file paths.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretLoadError {
    /// `<VAR>_FILE` was set to an empty or whitespace-only value.
    #[error("{var_name}_FILE is set but empty")]
    EmptyPath {
        /// Environment variable name being resolved.
        var_name: String,
    },
    /// The secret file could not be inspected, opened, or read.
    #[error("failed to read {var_name} from {source_kind}: {reason}")]
    Unreadable {
        /// Environment variable name being resolved.
        var_name: String,
        /// Origin of the secret-file lookup.
        source_kind: SecretSource,
        /// I/O error classification (never the raw path).
        reason: std::io::ErrorKind,
    },
    /// The target path was not a regular file.
    #[error("{var_name} from {source_kind} is not a regular file")]
    NotRegularFile {
        /// Environment variable name being resolved.
        var_name: String,
        /// Origin of the secret-file lookup.
        source_kind: SecretSource,
    },
    /// The secret file exceeded [`MAX_SECRET_FILE_BYTES`].
    #[error(
        "{var_name} from {source_kind} exceeds maximum secret size of {MAX_SECRET_FILE_BYTES} bytes"
    )]
    TooLarge {
        /// Environment variable name being resolved.
        var_name: String,
        /// Origin of the secret-file lookup.
        source_kind: SecretSource,
    },
    /// The secret file contents were not valid UTF-8.
    #[error("{var_name} from {source_kind} is not valid UTF-8")]
    InvalidUtf8 {
        /// Environment variable name being resolved.
        var_name: String,
        /// Origin of the secret-file lookup.
        source_kind: SecretSource,
    },
    /// The secret file was empty or whitespace-only after trimming.
    #[error("{var_name} from {source_kind} is empty")]
    Empty {
        /// Environment variable name being resolved.
        var_name: String,
        /// Origin of the secret-file lookup.
        source_kind: SecretSource,
    },
}

#[cfg(unix)]
fn open_secret_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;

    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

#[cfg(not(unix))]
fn open_secret_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    std::fs::File::open(path)
}

fn read_secret_file_optional(
    var_name: &str,
    path: &std::path::Path,
    source_kind: SecretSource,
    allow_not_found: bool,
) -> Result<Option<String>, SecretLoadError> {
    use std::io::Read;

    let file = match open_secret_file(path) {
        Ok(file) => file,
        Err(err) if allow_not_found && err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(err) => {
            return Err(SecretLoadError::Unreadable {
                var_name: var_name.to_owned(),
                source_kind,
                reason: err.kind(),
            });
        }
    };
    let meta = file.metadata().map_err(|err| SecretLoadError::Unreadable {
        var_name: var_name.to_owned(),
        source_kind,
        reason: err.kind(),
    })?;
    if !meta.is_file() {
        return Err(SecretLoadError::NotRegularFile {
            var_name: var_name.to_owned(),
            source_kind,
        });
    }

    let mut bytes = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|err| SecretLoadError::Unreadable {
            var_name: var_name.to_owned(),
            source_kind,
            reason: err.kind(),
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_SECRET_FILE_BYTES {
        return Err(SecretLoadError::TooLarge {
            var_name: var_name.to_owned(),
            source_kind,
        });
    }

    let content = String::from_utf8(bytes).map_err(|_| SecretLoadError::InvalidUtf8 {
        var_name: var_name.to_owned(),
        source_kind,
    })?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return Err(SecretLoadError::Empty {
            var_name: var_name.to_owned(),
            source_kind,
        });
    }
    Ok(Some(trimmed.to_owned()))
}

fn resolve_secret_from_sources(
    var_name: &str,
    file_env: Option<&std::ffi::OsStr>,
    default_path: &std::path::Path,
    direct_env: Option<&str>,
) -> Result<Option<String>, SecretLoadError> {
    if let Some(raw_path) = file_env {
        let path_buf = if let Some(path_str) = raw_path.to_str() {
            let trimmed = path_str.trim();
            if trimmed.is_empty() {
                return Err(SecretLoadError::EmptyPath {
                    var_name: var_name.to_owned(),
                });
            }
            std::path::PathBuf::from(trimmed)
        } else {
            if raw_path.is_empty() {
                return Err(SecretLoadError::EmptyPath {
                    var_name: var_name.to_owned(),
                });
            }
            std::path::PathBuf::from(raw_path)
        };
        return read_secret_file_optional(var_name, &path_buf, SecretSource::FileEnvVar, false);
    }

    if let Some(secret) = read_secret_file_optional(
        var_name,
        default_path,
        SecretSource::DefaultSecretFile,
        true,
    )? {
        return Ok(Some(secret));
    }

    Ok(direct_env
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned))
}

/// Reads a secret using an explicit environment-lookup closure and secrets directory.
///
/// Fails closed whenever `<VAR>_FILE` is set or opening `<secrets_dir>/<var_lowercase>` yields
/// any error other than [`std::io::ErrorKind::NotFound`]. Error messages never echo raw paths.
///
/// # Errors
/// Returns [`SecretLoadError`] if a configured `<VAR>_FILE` or mounted secret entry is missing,
/// empty, unreadable, a symlink, non-regular, larger than 64 KiB, or invalid UTF-8.
pub fn get_secret_from<F>(
    var_name: &str,
    lookup_env: F,
    secrets_dir: &std::path::Path,
) -> Result<Option<String>, SecretLoadError>
where
    F: Fn(&str) -> Option<String>,
{
    let file_env = lookup_env(&format!("{var_name}_FILE")).map(std::ffi::OsString::from);
    let default_path = secrets_dir.join(var_name.to_ascii_lowercase());
    let direct_env = lookup_env(var_name);
    resolve_secret_from_sources(
        var_name,
        file_env.as_deref(),
        &default_path,
        direct_env.as_deref(),
    )
}

fn decode_direct_env(
    var_name: &str,
    value: Option<std::ffi::OsString>,
) -> Result<Option<String>, SecretLoadError> {
    match value {
        Some(raw) => raw
            .into_string()
            .map(Some)
            .map_err(|_| SecretLoadError::InvalidUtf8 {
                var_name: var_name.to_owned(),
                source_kind: SecretSource::DirectEnvVar,
            }),
        None => Ok(None),
    }
}

/// Reads a secret from `<VAR>_FILE`, `/run/secrets/<var_lowercase>`, or `<VAR>`.
///
/// Precedence:
/// 1. `<VAR_NAME>_FILE` path content (fails closed on any error)
/// 2. `/run/secrets/<lowercase_var_name>` (fails closed on any error other than `NotFound`)
/// 3. `<VAR_NAME>` direct environment variable (if set and non-empty; fails closed on non-UTF-8)
///
/// # Errors
/// Returns [`SecretLoadError`] if a configured `<VAR>_FILE` or mounted `/run/secrets/` entry is
/// missing, empty, unreadable, a symlink, non-regular, larger than 64 KiB, or invalid UTF-8, or if
/// `<VAR>` contains invalid UTF-8.
pub fn get_secret_or_env(var_name: &str) -> Result<Option<String>, SecretLoadError> {
    let file_env = std::env::var_os(format!("{var_name}_FILE"));
    let default_path =
        std::path::PathBuf::from(format!("/run/secrets/{}", var_name.to_ascii_lowercase()));
    let direct_env = decode_direct_env(var_name, std::env::var_os(var_name))?;
    resolve_secret_from_sources(
        var_name,
        file_env.as_deref(),
        &default_path,
        direct_env.as_deref(),
    )
}

/// Returns maximum request body bytes from `MAX_BODY_SIZE_MIB` (default 10 MiB).
#[must_use]
pub fn max_body_bytes() -> usize {
    std::env::var("MAX_BODY_SIZE_MIB")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&mib| (1..=100).contains(&mib))
        .unwrap_or(DEFAULT_MAX_BODY_MIB)
        * 1024
        * 1024
}

/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to canonical IPv4.
#[must_use]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
}

fn normalize_ipnet(net: IpNet) -> IpNet {
    match normalize_ip(net.addr()) {
        IpAddr::V4(v4) => {
            if let IpNet::V6(v6net) = net {
                if v6net.prefix_len() < 96 {
                    return net.trunc();
                }
                let prefix = v6net.prefix_len() - 96;
                if let Ok(v4net) = ipnet::Ipv4Net::new(v4, prefix.min(32)) {
                    return IpNet::V4(v4net.trunc());
                }
            }
            net.trunc()
        }
        IpAddr::V6(_) => net.trunc(),
    }
}

/// A single parsed `TRUSTED_PROXIES` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyMatcher {
    /// Literal IPv4/IPv6 network CIDR.
    Network(IpNet),
    /// Hostname (e.g. a Docker service name `traefik`) resolved asynchronously with caching.
    Hostname(String),
}

impl std::fmt::Display for ProxyMatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(net) => write!(f, "{net}"),
            Self::Hostname(host) => write!(f, "{host}"),
        }
    }
}

/// Startup refusal: `TRUSTED_PROXIES` contains syntactically invalid entry/entries.
#[derive(Debug, Clone, thiserror::Error)]
#[error("invalid TRUSTED_PROXIES configuration: {details}")]
pub struct InvalidTrustedProxies {
    /// Human-readable description of invalid entries.
    details: String,
}

fn is_valid_proxy_hostname(token: &str) -> bool {
    if token.is_empty() || token.len() > 253 || token.starts_with('.') || token.ends_with('.') {
        return false;
    }
    let labels: Vec<&str> = token.split('.').collect();
    // Require at least one alphabetic character in the final label so malformed IPs (e.g.
    // `999.999.999.999`) or bad CIDRs are never misclassified as hostnames.
    let Some(last) = labels.last() else {
        return false;
    };
    if !last.chars().any(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// Cached DNS resolution result for hostname-based `TRUSTED_PROXIES` entries.
#[derive(Debug, Default)]
struct DnsCache {
    entries: RwLock<HashMap<String, (Vec<IpNet>, Instant)>>,
}

impl DnsCache {
    const POSITIVE_TTL: Duration = Duration::from_secs(30);
    const NEGATIVE_TTL: Duration = Duration::from_secs(5);

    async fn resolve(&self, host: &str) -> Vec<IpNet> {
        let now = Instant::now();
        {
            let guard = self.entries.read().await;
            if let Some((nets, expires_at)) = guard.get(host)
                && *expires_at > now
            {
                return nets.clone();
            }
        }

        let resolved: Vec<IpNet> = match tokio::net::lookup_host((host, 0)).await {
            Ok(addrs) => addrs.map(|sa| IpNet::from(normalize_ip(sa.ip()))).collect(),
            Err(err) => {
                tracing::debug!(proxy_host = %host, "DNS lookup failed for trusted proxy: {err}");
                Vec::new()
            }
        };
        let ttl = if resolved.is_empty() {
            Self::NEGATIVE_TTL
        } else {
            Self::POSITIVE_TTL
        };
        let mut guard = self.entries.write().await;
        guard.insert(host.to_owned(), (resolved.clone(), Instant::now() + ttl));
        resolved
    }
}

/// Trusted reverse proxy networks/hostnames permitted to supply `X-Forwarded-For` / `X-Real-IP`.
#[derive(Clone, Debug, Default)]
pub struct TrustedProxies {
    matchers: Arc<Vec<ProxyMatcher>>,
    dns_cache: Arc<DnsCache>,
}

impl TrustedProxies {
    /// Parses `TRUSTED_PROXIES` environment variable (comma-separated IPs, CIDRs, or hostnames).
    ///
    /// # Errors
    /// Returns [`InvalidTrustedProxies`] if any token is syntactically invalid.
    pub fn from_env() -> Result<Self, InvalidTrustedProxies> {
        let raw = std::env::var("TRUSTED_PROXIES").unwrap_or_default();
        Self::parse_list(&raw)
    }

    /// Parses a comma-separated list of IP/CIDR/hostname entries.
    ///
    /// # Errors
    /// Returns [`InvalidTrustedProxies`] if any entry is invalid.
    pub fn parse_list(raw: &str) -> Result<Self, InvalidTrustedProxies> {
        let mut matchers = Vec::new();
        let mut invalid = Vec::new();
        for token in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(net) = token.parse::<IpNet>() {
                matchers.push(ProxyMatcher::Network(normalize_ipnet(net)));
            } else if let Ok(ip) = token.parse::<IpAddr>() {
                matchers.push(ProxyMatcher::Network(IpNet::from(normalize_ip(ip))));
            } else if is_valid_proxy_hostname(token) {
                matchers.push(ProxyMatcher::Hostname(token.to_owned()));
            } else {
                invalid.push(token.to_owned());
            }
        }
        if !invalid.is_empty() {
            return Err(InvalidTrustedProxies {
                details: invalid.join(", "),
            });
        }
        Ok(Self {
            matchers: Arc::new(matchers),
            dns_cache: Arc::new(DnsCache::default()),
        })
    }

    /// Returns static CIDR/IP networks configured in `TRUSTED_PROXIES`.
    #[must_use]
    pub fn networks(&self) -> Vec<IpNet> {
        self.matchers
            .iter()
            .filter_map(|m| match m {
                ProxyMatcher::Network(net) => Some(*net),
                ProxyMatcher::Hostname(_) => None,
            })
            .collect()
    }

    /// Returns display strings for all configured `TRUSTED_PROXIES` entries.
    #[must_use]
    pub fn matchers_display(&self) -> Vec<String> {
        self.matchers.iter().map(ToString::to_string).collect()
    }

    /// Resolves all configured `TRUSTED_PROXIES` entries (including DNS hostnames) to IP networks.
    pub async fn resolved(&self) -> Vec<IpNet> {
        let mut out = Vec::new();
        for matcher in self.matchers.iter() {
            match matcher {
                ProxyMatcher::Network(net) => out.push(*net),
                ProxyMatcher::Hostname(host) => out.extend(self.dns_cache.resolve(host).await),
            }
        }
        out
    }

    /// Spawns a non-blocking boot probe for configured hostnames, retrying once after a 60s grace
    /// period to handle container startup ordering cleanly.
    pub fn prime_with_grace(&self) {
        let hosts: Vec<String> = self
            .matchers
            .iter()
            .filter_map(|m| match m {
                ProxyMatcher::Hostname(h) => Some(h.clone()),
                ProxyMatcher::Network(_) => None,
            })
            .collect();
        if hosts.is_empty() {
            return;
        }
        let cache = Arc::clone(&self.dns_cache);
        tokio::spawn(async move {
            let mut unresolved = Vec::new();
            for host in &hosts {
                if cache.resolve(host).await.is_empty() {
                    unresolved.push(host.clone());
                }
            }
            if unresolved.is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(60)).await;
            for host in unresolved {
                if cache.resolve(&host).await.is_empty() {
                    tracing::warn!(
                        proxy_host = %host,
                        "TRUSTED_PROXIES hostname did not resolve after 60s boot grace period"
                    );
                }
            }
        });
    }
}

/// Resolves the listening [`SocketAddr`] from `LISTEN_ADDR` or `BIND_HOST`/`HOST` + `PORT`.
///
/// # Errors
/// Returns an error string if the configured bind address or port cannot be parsed.
pub fn resolve_bind_addr() -> Result<SocketAddr, String> {
    if let Ok(raw) = std::env::var("LISTEN_ADDR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return trimmed
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid LISTEN_ADDR '{trimmed}': {e}"));
        }
    }

    let host_raw = std::env::var("BIND_HOST")
        .or_else(|_| std::env::var("HOST"))
        .unwrap_or_else(|_| "0.0.0.0".to_owned());
    let host_trimmed = host_raw.trim();
    let host: IpAddr = if host_trimmed.is_empty() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        host_trimmed
            .parse()
            .map_err(|e| format!("invalid BIND_HOST/HOST '{host_trimmed}': {e}"))?
    };

    let port: u16 = match std::env::var("PORT") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse()
            .map_err(|e| format!("invalid PORT '{}': {e}", raw.trim()))?,
        _ => 3000,
    };

    Ok(SocketAddr::new(host, port))
}

/// Resolves the effective client IP from socket peer address and forwarding headers when the
/// peer is in `trusted`.
#[must_use]
pub fn resolve_client_ip(peer_ip: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let peer = normalize_ip(peer_ip);
    if !trusted.iter().any(|net| net.contains(&peer)) {
        return peer;
    }
    let hops: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|xff| xff.split(','))
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .map(normalize_ip)
        .collect();
    for hop in hops.into_iter().rev() {
        if !trusted.iter().any(|net| net.contains(&hop)) {
            return hop;
        }
    }
    if let Some(real_ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<IpAddr>().ok())
    {
        return normalize_ip(real_ip);
    }
    peer
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::str::FromStr;

    #[test]
    fn normalize_ip_unwraps_ipv4_mapped_ipv6() {
        let mapped = IpAddr::from_str("::ffff:192.168.1.10").unwrap();
        assert_eq!(
            normalize_ip(mapped),
            IpAddr::from_str("192.168.1.10").unwrap()
        );

        let pure_v4 = IpAddr::from_str("10.0.0.1").unwrap();
        assert_eq!(normalize_ip(pure_v4), pure_v4);

        let pure_v6 = IpAddr::from_str("2001:db8::1").unwrap();
        assert_eq!(normalize_ip(pure_v6), pure_v6);
    }

    #[test]
    fn trusted_proxies_parse_list_cidrs_and_bare_ips() {
        let trusted = TrustedProxies::parse_list(
            " 10.0.0.0/8, 192.168.1.1 ,, 2001:db8::/64 , ::ffff:192.0.2.0/120 , traefik ",
        )
        .unwrap();
        let nets = trusted.networks();
        assert_eq!(nets.len(), 4);
        assert_eq!(nets[0], "10.0.0.0/8".parse::<IpNet>().unwrap());
        assert_eq!(nets[1], "192.168.1.1/32".parse::<IpNet>().unwrap());
        assert_eq!(nets[2], "2001:db8::/64".parse::<IpNet>().unwrap());
        assert_eq!(nets[3], "192.0.2.0/24".parse::<IpNet>().unwrap());
        assert_eq!(
            trusted.matchers_display(),
            vec![
                "10.0.0.0/8",
                "192.168.1.1/32",
                "2001:db8::/64",
                "192.0.2.0/24",
                "traefik"
            ]
        );

        assert!(TrustedProxies::parse_list("10.0.0.0/99").is_err());
        assert!(TrustedProxies::parse_list("999.999.999.999").is_err());
        assert!(TrustedProxies::parse_list("bad host!").is_err());
    }

    #[test]
    fn resolve_client_ip_walks_multiple_xff_headers() {
        let trusted = vec![
            "10.0.0.0/8".parse::<IpNet>().unwrap(),
            "172.16.0.0/12".parse::<IpNet>().unwrap(),
        ];
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            HeaderValue::from_static("198.51.100.77, 10.0.0.5"),
        );
        headers.append("x-forwarded-for", HeaderValue::from_static("172.16.1.2"));

        let trusted_peer = IpAddr::from_str("10.0.0.1").unwrap();
        let client = resolve_client_ip(trusted_peer, &headers, &trusted);
        assert_eq!(client, IpAddr::from_str("198.51.100.77").unwrap());
    }

    #[test]
    fn resolve_client_ip_ignores_untrusted_peer_headers() {
        let trusted = vec!["10.0.0.0/8".parse::<IpNet>().unwrap()];
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.insert("x-real-ip", HeaderValue::from_static("5.6.7.8"));

        let untrusted_peer = IpAddr::from_str("198.51.100.1").unwrap();
        let client = resolve_client_ip(untrusted_peer, &headers, &trusted);
        assert_eq!(client, untrusted_peer);
    }

    #[test]
    fn resolve_client_ip_walks_xff_right_to_left_skipping_trusted_hops() {
        let trusted = vec![
            "10.0.0.0/8".parse::<IpNet>().unwrap(),
            "172.16.0.0/12".parse::<IpNet>().unwrap(),
        ];
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.195, 10.0.0.5, 172.16.1.2"),
        );

        let trusted_peer = IpAddr::from_str("10.0.0.1").unwrap();
        let client = resolve_client_ip(trusted_peer, &headers, &trusted);
        assert_eq!(client, IpAddr::from_str("203.0.113.195").unwrap());
    }

    #[test]
    fn resolve_client_ip_falls_back_to_x_real_ip_when_xff_absent() {
        let trusted = vec!["10.0.0.0/8".parse::<IpNet>().unwrap()];
        let mut headers = HeaderMap::new();
        headers.insert("x-real-ip", HeaderValue::from_static("198.51.100.42"));

        let trusted_peer = IpAddr::from_str("10.0.0.1").unwrap();
        let client = resolve_client_ip(trusted_peer, &headers, &trusted);
        assert_eq!(client, IpAddr::from_str("198.51.100.42").unwrap());
    }

    #[test]
    fn resolve_client_ip_falls_back_to_peer_when_headers_empty_or_all_trusted() {
        let trusted = vec!["10.0.0.0/8".parse::<IpNet>().unwrap()];
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("10.0.0.99, 10.0.0.88"),
        );

        let trusted_peer = IpAddr::from_str("10.0.0.1").unwrap();
        let client = resolve_client_ip(trusted_peer, &headers, &trusted);
        assert_eq!(client, trusted_peer);
    }

    #[test]
    fn get_secret_or_env_reads_env_and_file() {
        let mut env_map = std::collections::BTreeMap::new();
        let temp_dir = tempfile::tempdir().unwrap();
        let secrets_dir = temp_dir.path().join("run_secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();

        let test_var = "TEST_SECRET_DIRECT_VAL_123";
        env_map.insert(test_var.to_owned(), "direct_secret_value".to_owned());
        assert_eq!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir).unwrap(),
            Some("direct_secret_value".to_owned())
        );

        // /run/secrets/<lowercase> overrides direct env
        std::fs::write(
            secrets_dir.join("test_secret_direct_val_123"),
            "dir_secret\n",
        )
        .unwrap();
        assert_eq!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir).unwrap(),
            Some("dir_secret".to_owned())
        );

        // <VAR>_FILE overrides both
        let file_path = temp_dir.path().join("secret.txt");
        std::fs::write(&file_path, "file_secret_value\n").unwrap();
        env_map.insert(format!("{test_var}_FILE"), file_path.display().to_string());
        assert_eq!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir).unwrap(),
            Some("file_secret_value".to_owned())
        );
    }

    #[test]
    fn get_secret_from_fails_closed_on_invalid_file_env_and_does_not_echo_path() {
        let temp_dir = tempfile::tempdir().unwrap();
        let secrets_dir = temp_dir.path().join("run_secrets");
        std::fs::create_dir_all(&secrets_dir).unwrap();
        let test_var = "FAIL_CLOSED_SECRET";

        // Empty <VAR>_FILE fails closed even when direct env is set
        let mut env_map = std::collections::BTreeMap::new();
        env_map.insert(test_var.to_owned(), "direct".to_owned());
        env_map.insert(format!("{test_var}_FILE"), "   ".to_owned());
        assert!(matches!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir),
            Err(SecretLoadError::EmptyPath { .. })
        ));

        // Missing <VAR>_FILE fails closed and omits raw path
        let missing_path = temp_dir.path().join("does-not-exist-sensitive-name");
        env_map.insert(
            format!("{test_var}_FILE"),
            missing_path.display().to_string(),
        );
        let err = get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir)
            .expect_err("missing _FILE must fail closed");
        assert!(!err.to_string().contains("does-not-exist-sensitive-name"));

        // Empty file after trim fails closed
        let empty_path = temp_dir.path().join("empty_secret");
        std::fs::write(&empty_path, " \n\t ").unwrap();
        env_map.insert(format!("{test_var}_FILE"), empty_path.display().to_string());
        assert!(matches!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir),
            Err(SecretLoadError::Empty { .. })
        ));

        // Invalid UTF-8 fails closed
        let bad_utf8_path = temp_dir.path().join("bad_utf8_secret");
        std::fs::write(&bad_utf8_path, [0xff, 0xfe]).unwrap();
        env_map.insert(
            format!("{test_var}_FILE"),
            bad_utf8_path.display().to_string(),
        );
        assert!(matches!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir),
            Err(SecretLoadError::InvalidUtf8 { .. })
        ));

        // Oversized (>64 KiB) file fails closed; exact 64 KiB boundary succeeds
        let exact_path = temp_dir.path().join("exact_secret");
        std::fs::write(&exact_path, vec![b'a'; 64 * 1024]).unwrap();
        env_map.insert(format!("{test_var}_FILE"), exact_path.display().to_string());
        assert_eq!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir)
                .unwrap()
                .map(|s| s.len()),
            Some(64 * 1024)
        );

        let big_path = temp_dir.path().join("big_secret");
        std::fs::write(&big_path, vec![b'a'; (64 * 1024) + 1]).unwrap();
        env_map.insert(format!("{test_var}_FILE"), big_path.display().to_string());
        assert!(matches!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir),
            Err(SecretLoadError::TooLarge { .. })
        ));

        // Directory (non-regular file) fails closed with NotRegularFile
        let dir_path = temp_dir.path().join("dir_secret");
        std::fs::create_dir_all(&dir_path).unwrap();
        env_map.insert(format!("{test_var}_FILE"), dir_path.display().to_string());
        assert!(matches!(
            get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir),
            Err(SecretLoadError::NotRegularFile { .. })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;

            // Non-UTF-8 direct environment variable fails closed
            let non_utf8_env = std::ffi::OsString::from_vec(vec![0xff, 0xfe]);
            assert!(matches!(
                decode_direct_env(test_var, Some(non_utf8_env)),
                Err(SecretLoadError::InvalidUtf8 {
                    source_kind: SecretSource::DirectEnvVar,
                    ..
                })
            ));

            let target_path = temp_dir.path().join("target_secret");
            std::fs::write(&target_path, "secret-value").unwrap();
            let link_path = temp_dir.path().join("link_secret");
            std::os::unix::fs::symlink(&target_path, &link_path).unwrap();

            // Symlink via <VAR>_FILE fails closed via O_NOFOLLOW
            env_map.insert(format!("{test_var}_FILE"), link_path.display().to_string());
            let err = get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir)
                .expect_err("symlink via _FILE must fail closed via O_NOFOLLOW");
            assert!(!err.to_string().contains("link_secret"));

            // Symlink at default /run/secrets/<var_lowercase> fails closed via O_NOFOLLOW
            env_map.remove(&format!("{test_var}_FILE"));
            let default_link = secrets_dir.join(test_var.to_ascii_lowercase());
            std::os::unix::fs::symlink(&target_path, &default_link).unwrap();
            let err = get_secret_from(test_var, |k| env_map.get(k).cloned(), &secrets_dir)
                .expect_err("symlink at default secret path must fail closed via O_NOFOLLOW");
            assert!(!err.to_string().contains("target_secret"));
        }
    }

    #[test]
    fn normalize_ipnet_does_not_collapse_short_v6_prefix_to_v4_any() {
        let short_v6: IpNet = "::ffff:0.0.0.0/64".parse().unwrap();
        assert_eq!(normalize_ipnet(short_v6), short_v6.trunc());

        let mapped_v6: IpNet = "::ffff:192.0.2.0/120".parse().unwrap();
        assert_eq!(normalize_ipnet(mapped_v6), "192.0.2.0/24".parse().unwrap());
    }
}
