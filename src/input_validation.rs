//! Strict grammar validation and SSRF guards for firewall settings, rules, paths, and URLs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Component, Path, PathBuf};

use ipnet::IpNet;
use reqwest::Url;

use crate::error::AppError;

const FORBIDDEN_BASH_CHARS: &[char] = &[
    '"', '\'', '`', '$', '&', '|', '<', '>', '\\', '\r', '\n', '\0', '(', ')', '{', '}', '*', '?',
    '!', '#',
];

const FORBIDDEN_URL_CHARS: &[char] = &[
    '"', '\'', '`', '$', ';', '&', '|', '\\', '<', '>', '(', ')', '{', '}', '\r', '\n', '\0',
];

/// Returns `true` when `raw` contains ASCII control chars, whitespace, or Bash metacharacters.
#[must_use]
pub fn has_shell_metachars(raw: &str, allow_semicolon: bool) -> bool {
    raw.chars().any(|c| {
        c.is_ascii_control()
            || c.is_whitespace()
            || FORBIDDEN_BASH_CHARS.contains(&c)
            || (!allow_semicolon && c == ';')
    })
}

fn validate_ident(
    field: &str,
    raw: &str,
    max_len: usize,
    allow_colon: bool,
    kind_label: &str,
) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(AppError::InvalidInput(format!(
            "{field} must be between 1 and {max_len} characters"
        )));
    }
    let mut chars = trimmed.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_alphanumeric());
    let rest_ok = chars.all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') || (allow_colon && c == ':')
    });
    if !first_ok || !rest_ok {
        return Err(AppError::InvalidInput(format!(
            "{field} contains invalid {kind_label} '{trimmed}'"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Validates a Linux network interface identifier (e.g. `out`, `eth0`, `enp0s3.10`).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if empty, too long, or containing illegal characters.
pub fn validate_interface_name(field: &str, raw: &str) -> Result<String, AppError> {
    validate_ident(field, raw, 32, true, "interface name")
}

/// Validates an interface specification entry (`iface` or `iface;cidr_or_set;cidr6_or_set`).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if malformed or containing shell metacharacters.
pub fn validate_interface_spec(field: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_shell_metachars(trimmed, true) {
        return Err(AppError::InvalidInput(format!(
            "{field} contains invalid characters in interface spec"
        )));
    }
    let parts: Vec<&str> = trimmed.split(';').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err(AppError::InvalidInput(format!(
            "{field} entry '{trimmed}' must have 1 to 3 semicolon-separated parts"
        )));
    }
    let _ = validate_interface_name(field, parts[0])?;
    for extra in &parts[1..] {
        if extra.is_empty() {
            continue;
        }
        if extra.parse::<IpNet>().is_ok() {
            continue;
        }
        let ok = extra
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric())
            && extra
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '/' | '-'));
        if !ok {
            return Err(AppError::InvalidInput(format!(
                "{field} contains invalid subnet/set token '{extra}'"
            )));
        }
    }
    Ok(trimmed.to_owned())
}

/// Validates a Docker container or network name (`[a-zA-Z0-9][a-zA-Z0-9._-]*`).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if empty or containing invalid characters.
pub fn validate_docker_name(field: &str, raw: &str) -> Result<String, AppError> {
    validate_ident(field, raw, 128, false, "identifier")
}

/// Validates a hook identifier (`[a-zA-Z0-9][a-zA-Z0-9._-]*`).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if malformed.
pub fn validate_hook_name(field: &str, raw: &str) -> Result<String, AppError> {
    validate_docker_name(field, raw)
}

/// Validates an IPv4/IPv6 address or CIDR range via [`IpNet`] / [`IpAddr`].
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if unparseable.
pub fn validate_ip_or_cidr(field: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.parse::<IpNet>().is_ok() || trimmed.parse::<IpAddr>().is_ok() {
        Ok(trimmed.to_owned())
    } else {
        Err(AppError::InvalidInput(format!(
            "{field} contains invalid IP or CIDR '{trimmed}'"
        )))
    }
}

fn parse_nonzero_port(field: &str, token: &str) -> Result<u16, AppError> {
    if !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::InvalidInput(format!(
            "{field} invalid port '{token}'"
        )));
    }
    let port: u16 = token
        .parse()
        .map_err(|_| AppError::InvalidInput(format!("{field} invalid port '{token}'")))?;
    if port == 0 {
        return Err(AppError::InvalidInput(format!("{field} port must be >= 1")));
    }
    Ok(port)
}

/// Validates a TCP/UDP port (`1..=65535`) or iptables range (`start:end` or `start-end`).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if invalid or inverted.
pub fn validate_port_or_range(field: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "{field} port cannot be empty"
        )));
    }
    let sep = if trimmed.contains(':') {
        Some(':')
    } else if trimmed.contains('-') {
        Some('-')
    } else {
        None
    };

    if let Some(delim) = sep {
        let Some((left, right)) = trimmed.split_once(delim) else {
            return Err(AppError::InvalidInput(format!(
                "{field} invalid port range '{trimmed}'"
            )));
        };
        let start = parse_nonzero_port(field, left)?;
        let end = parse_nonzero_port(field, right)?;
        if start > end {
            return Err(AppError::InvalidInput(format!(
                "{field} port range '{trimmed}' must satisfy 1 <= start <= end <= 65535"
            )));
        }
        Ok(trimmed.to_owned())
    } else {
        let _ = parse_nonzero_port(field, trimmed)?;
        Ok(trimmed.to_owned())
    }
}

/// Validates a `portIN,portTarget` redirect rule.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if malformed.
pub fn validate_redirect_spec(field: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(',').collect();
    if parts.len() != 2 {
        return Err(AppError::InvalidInput(format!(
            "{field} RedirectPort rule must have format 'port_in,port_target'"
        )));
    }
    let p_in = validate_port_or_range(field, parts[0])?;
    let p_out = validate_port_or_range(field, parts[1])?;
    Ok(format!("{p_in},{p_out}"))
}

/// Validates a `portIN,interOUT,IPv4,IPv6,portTarget` DNAT rule.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if any field violates iptables/ip6tables grammar.
pub fn validate_dnat_spec(field: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() != 5 {
        return Err(AppError::InvalidInput(format!(
            "{field} DNAT rule must have 5 fields 'portIN,interOUT,IPv4,IPv6,portTarget'"
        )));
    }
    let port_in = validate_port_or_range(field, parts[0])?;
    let inter_out = if parts[1].is_empty() {
        String::new()
    } else {
        validate_interface_name(field, parts[1])?
    };
    let ipv4 = if parts[2].is_empty() {
        String::new()
    } else {
        parts[2]
            .parse::<Ipv4Addr>()
            .map_err(|_| AppError::InvalidInput(format!("{field} invalid IPv4 '{}'", parts[2])))?
            .to_string()
    };
    let ipv6 = if parts[3].is_empty() {
        String::new()
    } else {
        parts[3]
            .parse::<Ipv6Addr>()
            .map_err(|_| AppError::InvalidInput(format!("{field} invalid IPv6 '{}'", parts[3])))?
            .to_string()
    };
    if ipv4.is_empty() && ipv6.is_empty() {
        return Err(AppError::InvalidInput(format!(
            "{field} DNAT rule must specify IPv4 and/or IPv6 target"
        )));
    }
    let port_target = validate_port_or_range(field, parts[4])?;
    Ok(format!("{port_in},{inter_out},{ipv4},{ipv6},{port_target}"))
}

/// Validates a `portIN,network,container,portTarget` Docker zone rule, returning `(normalized, container)`.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if any component violates syntax rules.
pub fn validate_docker_port_rule(field: &str, raw: &str) -> Result<(String, String), AppError> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() != 4 {
        return Err(AppError::InvalidInput(format!(
            "{field} rule must have format 'ext_port,network,container,container_port'"
        )));
    }
    let ext_port = validate_port_or_range(field, parts[0])?;
    let network = validate_docker_name("network", parts[1])?;
    let container = validate_docker_name("container", parts[2])?;
    let target_port = validate_port_or_range(field, parts[3])?;
    Ok((
        format!("{ext_port},{network},{container},{target_port}"),
        container,
    ))
}

/// Validates any zone rule value according to its `rule_kind`.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if the value does not match `rule_kind` grammar.
pub fn validate_zone_rule_value(
    rule_kind: &str,
    raw_value: &str,
) -> Result<(String, Option<String>), AppError> {
    match rule_kind {
        "OpenPortsTCP" | "OpenPortsUDP" => {
            let norm = validate_port_or_range(rule_kind, raw_value)?;
            Ok((norm, None))
        }
        "RedirectPortTCP" | "RedirectPortUDP" => {
            let norm = validate_redirect_spec(rule_kind, raw_value)?;
            Ok((norm, None))
        }
        "DnatPortTCP" | "DnatPortUDP" => {
            let norm = validate_dnat_spec(rule_kind, raw_value)?;
            Ok((norm, None))
        }
        "DockerTCP" | "DockerUDP" => {
            let (norm, container) = validate_docker_port_rule(rule_kind, raw_value)?;
            Ok((norm, Some(container)))
        }
        other => Err(AppError::InvalidInput(format!(
            "Unsupported rule_kind '{other}'"
        ))),
    }
}

/// Validates all fields of an inter-container Docker rule (`fw_docker_inter_rules`).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if any container/network/proto/port token is invalid.
pub fn validate_docker_inter_rule(
    src: &str,
    dst: &str,
    net: &str,
    proto: &str,
    ports: &str,
) -> Result<(String, String, String, String, String), AppError> {
    let src = validate_docker_name("source_container", src)?;
    let dst = validate_docker_name("destination_container", dst)?;
    let net = validate_docker_name("network_name", net)?;
    let proto_norm = proto.trim().to_ascii_lowercase();
    if proto_norm != "tcp" && proto_norm != "udp" {
        return Err(AppError::InvalidInput(
            "proto must be 'tcp' or 'udp'".to_owned(),
        ));
    }
    let trimmed_ports = ports.trim();
    if trimmed_ports.is_empty() {
        return Err(AppError::InvalidInput("ports cannot be empty".to_owned()));
    }
    let mut norm_ports = Vec::new();
    for seg in trimmed_ports.split(';') {
        norm_ports.push(validate_port_or_range("ports", seg)?);
    }
    Ok((src, dst, net, proto_norm, norm_ports.join(";")))
}

/// Validates comma-separated uppercase ISO 3166-1 alpha-2 country codes (e.g. `FR,CH` or empty).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if any segment is not `[A-Z]{2}`.
pub fn validate_country_codes(field: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut normalized = Vec::new();
    for seg in trimmed.split(',').map(str::trim) {
        if seg.len() != 2 || !seg.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(AppError::InvalidInput(format!(
                "{field} must be a comma-separated list of 2-letter uppercase country codes (e.g. 'FR,CH'); got '{seg}'"
            )));
        }
        normalized.push(seg.to_owned());
    }
    Ok(normalized.join(","))
}

/// Validates filesystem path settings (`output_dir`, `tools_script_path`) against metachars and `..`.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if unsafe characters or parent-directory traversal is present.
pub fn validate_safe_path(field: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || has_shell_metachars(trimmed, false)
        || Path::new(trimmed)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(AppError::InvalidInput(format!(
            "{field} contains an unsafe or disallowed path '{trimmed}'"
        )));
    }
    Ok(trimmed.to_owned())
}

const ALLOWED_DOCKER_SOCKETS: &[&str] = &[
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/run/docker-socket-proxy.sock",
];

const ALLOWED_DOCKER_TCP_PROXY_HOSTS: &[&str] = &["dockersocprox", "socket-proxy", "socket_proxy"];

fn normalize_endpoint_for_compare(raw: &str) -> &str {
    raw.trim().trim_end_matches('/')
}

/// Returns `true` when `ALLOW_PRIVATE_DOCKER_ENDPOINT` explicitly opts into private/loopback
/// Docker HTTP/TCP endpoints.
#[must_use]
pub fn allow_private_docker_endpoint() -> bool {
    std::env::var("ALLOW_PRIVATE_DOCKER_ENDPOINT")
        .is_ok_and(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
}

/// Returns `true` when `raw` matches the boot-time `DOCKER_ENDPOINT` environment variable.
#[must_use]
pub fn is_docker_endpoint_env_trusted(raw: &str) -> bool {
    std::env::var("DOCKER_ENDPOINT").is_ok_and(|env_ep| {
        let env_norm = normalize_endpoint_for_compare(&env_ep);
        !env_norm.is_empty() && normalize_endpoint_for_compare(raw) == env_norm
    })
}

/// Returns `true` if `ip` is a cloud metadata / link-local, `0.0.0.0/8`, CGNAT
/// (`100.64.0.0/10`, incl. `100.100.100.200`), AWS IPv6 IMDS (`fd00:ec2::254`), broadcast,
/// multicast, or reserved address that must never be targeted by Docker endpoint discovery
/// (even on `tcp://`).
#[must_use]
pub fn is_always_blocked_docker_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            let is_this_network = a == 0;
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            v4.is_link_local()
                || is_this_network
                || is_cgnat
                || v4.is_broadcast()
                || v4.is_multicast()
                || a >= 240
        }
        IpAddr::V6(v6) => {
            let is_aws_imds = v6.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254];
            v6.is_unicast_link_local() || v6.is_unspecified() || v6.is_multicast() || is_aws_imds
        }
    }
}

fn check_docker_tcp_host(
    http_equiv: &str,
    allow_loopback: bool,
) -> Result<(String, u16, Option<IpAddr>), AppError> {
    let parsed = Url::parse(http_equiv)
        .map_err(|_| AppError::InvalidInput("Invalid docker_endpoint URL".to_owned()))?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| AppError::InvalidInput("docker_endpoint missing host".to_owned()))?;
    let clean_host = host_str
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let trimmed_host = clean_host.trim_end_matches('.');
    let port = parsed.port().ok_or_else(|| {
        AppError::InvalidInput("docker_endpoint tcp:// must specify a port".to_owned())
    })?;
    if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
        if is_always_blocked_docker_ip(ip) || (!allow_loopback && ip.to_canonical().is_loopback()) {
            return Err(AppError::InvalidInput(format!(
                "docker_endpoint host IP '{ip}' is in a restricted range"
            )));
        }
        return Ok((trimmed_host.to_owned(), port, Some(ip)));
    }
    let lower = trimmed_host.to_ascii_lowercase();
    if lower.is_empty()
        || (!allow_loopback && (lower == "localhost" || lower.ends_with(".localhost")))
    {
        return Err(AppError::InvalidInput(format!(
            "docker_endpoint host '{clean_host}' is restricted"
        )));
    }
    Ok((clean_host, port, None))
}

/// Resolves DNS for a Docker HTTP/TCP endpoint and validates every address before connecting.
///
/// For `is_tcp == true` (`tcp://` socket-proxy on `isolate`), RFC1918/ULA private addresses are
/// permitted while link-local/metadata (`169.254.0.0/16`, `fe80::/10`), unspecified, broadcast,
/// multicast, reserved, and (unless `allow_private`) loopback addresses are rejected.
/// For `http://` / `https://`, full [`resolve_safe_blocklist_addrs`] rules apply unless
/// `allow_private` is `true` (though link-local/metadata remain blocked unconditionally).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] on restricted targets or [`AppError::Upstream`] on DNS failure.
pub async fn resolve_safe_docker_addrs(
    base_url: &str,
    is_tcp: bool,
    allow_private: bool,
) -> Result<Option<(String, Vec<SocketAddr>)>, AppError> {
    if !is_tcp && !allow_private {
        return resolve_safe_blocklist_addrs(base_url, false).await;
    }

    let (clean_host, port, literal_ip) = if is_tcp {
        check_docker_tcp_host(base_url, allow_private)?
    } else {
        let parsed = Url::parse(base_url)
            .map_err(|_| AppError::InvalidInput("Invalid docker_endpoint URL".to_owned()))?;
        let host_str = parsed
            .host_str()
            .ok_or_else(|| AppError::InvalidInput("docker_endpoint missing host".to_owned()))?;
        let clean = host_str
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let port = parsed.port_or_known_default().unwrap_or(80);
        let lit = clean.trim_end_matches('.').parse::<IpAddr>().ok();
        if let Some(ip) = lit
            && is_always_blocked_docker_ip(ip)
        {
            return Err(AppError::InvalidInput(format!(
                "docker_endpoint host IP '{ip}' is in a restricted range"
            )));
        }
        (clean, port, lit)
    };

    if let Some(ip) = literal_ip {
        return Ok(Some((clean_host, vec![SocketAddr::new(ip, port)])));
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((clean_host.as_str(), port))
        .await
        .map_err(|e| AppError::Upstream(format!("DNS lookup failed for {clean_host}: {e}")))?
        .collect();
    if resolved.is_empty() {
        return Err(AppError::Upstream(format!(
            "DNS lookup returned no addresses for {clean_host}"
        )));
    }
    for sa in &resolved {
        let ip = sa.ip();
        if is_always_blocked_docker_ip(ip)
            || (is_tcp && !allow_private && ip.to_canonical().is_loopback())
        {
            return Err(AppError::InvalidInput(format!(
                "docker_endpoint host '{clean_host}' resolved to restricted IP {ip}"
            )));
        }
    }
    Ok(Some((clean_host, resolved)))
}

/// Validates Docker daemon endpoint against explicit socket/proxy allowlists and SSRF restrictions,
/// keeping approved `tcp://` socket-proxy hosts on port `2375` usable on `isolate` while
/// unconditionally blocking link-local/metadata addresses (`169.254.0.0/16`, `100.64.0.0/10`,
/// `fe80::/10`, `fd00:ec2::254`, `0.0.0.0/8`, unspecified, multicast, broadcast).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if malformed, unsafe, using an unapproved Unix socket,
/// specifying a non-empty URL path, or targeting a restricted host/port.
pub fn validate_docker_endpoint_with(
    raw: &str,
    configured_endpoint: Option<&str>,
    allow_private: bool,
) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || has_shell_metachars(trimmed, false) {
        return Err(AppError::InvalidInput(
            "docker_endpoint contains invalid characters".to_owned(),
        ));
    }

    let env_match = configured_endpoint.is_some_and(|env_ep| {
        let env_norm = normalize_endpoint_for_compare(env_ep);
        !env_norm.is_empty() && normalize_endpoint_for_compare(trimmed) == env_norm
    });

    if let Some(socket_path) = trimmed
        .strip_prefix("unix://")
        .or_else(|| trimmed.starts_with('/').then_some(trimmed))
    {
        if !socket_path.starts_with('/')
            || Path::new(socket_path)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        {
            return Err(AppError::InvalidInput(
                "docker_endpoint unix:// path must be absolute without '..'".to_owned(),
            ));
        }
        if !ALLOWED_DOCKER_SOCKETS.contains(&socket_path) && !env_match {
            return Err(AppError::InvalidInput(format!(
                "docker_endpoint socket '{socket_path}' is not in the permitted allowlist"
            )));
        }
        return Ok(trimmed.to_owned());
    }

    let parsed = Url::parse(trimmed)
        .map_err(|_| AppError::InvalidInput("Invalid docker_endpoint URL".to_owned()))?;
    if !matches!(parsed.scheme(), "http" | "https" | "tcp") || !parsed.has_host() {
        return Err(AppError::InvalidInput(
            "docker_endpoint must use unix://, http://, https://, or tcp://".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::InvalidInput(
            "docker_endpoint must not embed credentials in the URL".to_owned(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AppError::InvalidInput(
            "docker_endpoint must not include query strings or fragments".to_owned(),
        ));
    }
    if !matches!(parsed.path(), "" | "/") {
        return Err(AppError::InvalidInput(
            "docker_endpoint must not include a URL path".to_owned(),
        ));
    }

    let http_equiv = match trimmed.get(..6).zip(trimmed.get(6..)) {
        Some((prefix, rest)) if prefix.eq_ignore_ascii_case("tcp://") => {
            format!("http://{rest}")
        }
        _ => trimmed.to_owned(),
    };

    if parsed.scheme() == "tcp" {
        // Always block metadata/link-local/0.0.0.0/8/CGNAT/AWS-IMDS even on tcp://; allow
        // loopback only with opt-in or env match, and restrict host/port to approved socket
        // proxies unless explicitly opted in or matching DOCKER_ENDPOINT.
        let (clean_host, port, _) = check_docker_tcp_host(&http_equiv, allow_private || env_match)?;
        if !allow_private && !env_match {
            let host_norm = clean_host.trim_end_matches('.').to_ascii_lowercase();
            if !ALLOWED_DOCKER_TCP_PROXY_HOSTS.contains(&host_norm.as_str()) || port != 2375 {
                return Err(AppError::InvalidInput(format!(
                    "docker_endpoint tcp://{clean_host}:{port} is not an allowed socket-proxy host/port"
                )));
            }
        }
    } else if let Some(host_str) = parsed.host_str()
        && let Ok(ip) = host_str
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .parse::<IpAddr>()
        && is_always_blocked_docker_ip(ip)
    {
        return Err(AppError::InvalidInput(format!(
            "docker_endpoint host IP '{ip}' is in a restricted range"
        )));
    } else if !allow_private && !env_match {
        let _ = check_ssrf_host(&http_equiv)?;
    }

    Ok(trimmed.to_owned())
}

/// Validates Docker daemon endpoint (`unix:///...`, `http://...`, `https://...`, `tcp://...`)
/// using the current environment's `DOCKER_ENDPOINT` and `ALLOW_PRIVATE_DOCKER_ENDPOINT`.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if malformed, unsafe, or disallowed.
pub fn validate_docker_endpoint(raw: &str) -> Result<String, AppError> {
    let env_endpoint = std::env::var("DOCKER_ENDPOINT").ok();
    validate_docker_endpoint_with(
        raw,
        env_endpoint.as_deref(),
        allow_private_docker_endpoint(),
    )
}

/// Validates an HTTP/HTTPS URL and ensures it contains no Bash metacharacters or userinfo.
///
/// Query delimiters such as `?` and `=` are allowed for legitimate feed URLs (e.g. `?full`),
/// while quotes, whitespace, control characters, command substitutions (`$`, `` ` ``), escapes
/// (`\`), and shell control operators (`;`, `&`, `|`, `<`, `>`, `(`, `)`, `{`, `}`) are rejected.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if the URL is invalid, non-HTTP(S), or unsafe.
pub fn validate_http_url(field: &str, raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .chars()
            .any(|c| c.is_ascii_control() || c.is_whitespace() || FORBIDDEN_URL_CHARS.contains(&c))
    {
        return Err(AppError::InvalidInput(format!(
            "{field} contains invalid URL characters"
        )));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| AppError::InvalidInput(format!("{field} is not a valid URL")))?;
    if (parsed.scheme() != "http" && parsed.scheme() != "https") || !parsed.has_host() {
        return Err(AppError::InvalidInput(format!(
            "{field} must use http:// or https:// with a valid host"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AppError::InvalidInput(format!(
            "{field} must not embed credentials in the URL"
        )));
    }
    Ok(trimmed.to_owned())
}

/// Returns `true` if `ip` belongs to loopback, private RFC1918, CGNAT, link-local, ULA,
/// documentation, unspecified, multicast, or reserved ranges.
#[must_use]
pub fn is_non_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let is_this_network = a == 0;
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            let is_benchmark = a == 198 && (b == 18 || b == 19);
            let is_ietf_protocol = a == 192 && b == 0 && c == 0;
            let is_reserved = a >= 240;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || is_this_network
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat
                || is_benchmark
                || is_ietf_protocol
                || is_reserved
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            let is_doc = segs[0] == 0x2001 && segs[1] == 0x0db8;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || is_doc
        }
    }
}

fn check_ssrf_host(url: &str) -> Result<(String, u16, Option<IpAddr>), AppError> {
    let parsed =
        Url::parse(url).map_err(|_| AppError::InvalidInput("Invalid blocklist URL".to_owned()))?;
    let host_str = parsed
        .host_str()
        .ok_or_else(|| AppError::InvalidInput("Blocklist URL missing host".to_owned()))?;
    let clean_host = host_str
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let trimmed_host = clean_host.trim_end_matches('.');
    let port = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = trimmed_host.parse::<IpAddr>() {
        if is_non_public_ip(ip) {
            return Err(AppError::InvalidInput(format!(
                "Blocklist host IP '{ip}' is in a restricted internal/private range"
            )));
        }
        return Ok((trimmed_host.to_owned(), port, Some(ip)));
    }
    let lower = trimmed_host.to_ascii_lowercase();
    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || std::path::Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("local"))
        || lower == "internal"
        || lower.ends_with(".internal")
    {
        return Err(AppError::InvalidInput(format!(
            "Blocklist host '{clean_host}' is restricted"
        )));
    }
    Ok((clean_host, port, None))
}

/// Checks syntactic SSRF host restrictions (literal private/loopback IPs and local hostnames).
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if `allow_private_urls` is `false` and the host targets a
/// local or non-public destination.
pub fn validate_blocklist_host_ssrf(url: &str, allow_private_urls: bool) -> Result<(), AppError> {
    if allow_private_urls {
        return Ok(());
    }
    let _ = check_ssrf_host(url)?;
    Ok(())
}

/// Resolves DNS for `url` and validates that EVERY resolved address is globally routable when
/// `allow_private_urls` is `false`, returning `(host, resolved_socket_addrs)` for pinned HTTP calls.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] on SSRF-restricted targets or [`AppError::Upstream`] if DNS
/// resolution fails.
pub async fn resolve_safe_blocklist_addrs(
    url: &str,
    allow_private_urls: bool,
) -> Result<Option<(String, Vec<SocketAddr>)>, AppError> {
    if allow_private_urls {
        return Ok(None);
    }

    let (clean_host, port, literal_ip) = check_ssrf_host(url)?;
    if let Some(ip) = literal_ip {
        return Ok(Some((clean_host, vec![SocketAddr::new(ip, port)])));
    }

    let resolved: Vec<SocketAddr> = tokio::net::lookup_host((clean_host.as_str(), port))
        .await
        .map_err(|e| AppError::Upstream(format!("DNS lookup failed for {clean_host}: {e}")))?
        .collect();

    if resolved.is_empty() {
        return Err(AppError::Upstream(format!(
            "DNS lookup returned no addresses for {clean_host}"
        )));
    }
    for sa in &resolved {
        if is_non_public_ip(sa.ip()) {
            return Err(AppError::InvalidInput(format!(
                "Blocklist host '{clean_host}' resolved to restricted IP {}",
                sa.ip()
            )));
        }
    }
    Ok(Some((clean_host, resolved)))
}

/// Validates and confines `POST /api/firewall/import` `source_dir` against arbitrary host path
/// traversal / file disclosure.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] or [`AppError::Forbidden`] if `raw_dir` attempts parent
/// traversal or escapes allowed import directories.
pub fn confine_import_dir(raw_dir: &str) -> Result<PathBuf, AppError> {
    let trimmed = raw_dir.trim();
    if trimmed.is_empty()
        || has_shell_metachars(trimmed, false)
        || Path::new(trimmed)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(AppError::InvalidInput(
            "Invalid source_dir: traversal or unsafe characters are disallowed".to_owned(),
        ));
    }

    let configured_import = std::env::var("FW_IMPORT_DIR")
        .unwrap_or_else(|_| "example/MainServ/etc_firewall".to_owned());
    let candidate = Path::new(trimmed);

    // Allow the non-existent embedded-fixture sentinel paths cleanly.
    if trimmed == configured_import || trimmed == "example/MainServ/etc_firewall" {
        return Ok(candidate.to_path_buf());
    }

    if !candidate.exists() || !candidate.is_dir() {
        return Err(AppError::InvalidInput(format!(
            "Import directory '{}' does not exist",
            candidate.display()
        )));
    }

    let canon_target = std::fs::canonicalize(candidate).map_err(|e| {
        AppError::InvalidInput(format!(
            "Cannot access import directory '{}': {e}",
            candidate.display()
        ))
    })?;

    let mut allowed_bases: Vec<PathBuf> = vec![PathBuf::from("/etc/firewall")];
    if let Ok(cwd) = std::env::current_dir() {
        allowed_bases.push(cwd.join("fixtures"));
        allowed_bases.push(cwd.join("example"));
    }
    allowed_bases.push(PathBuf::from(&configured_import));

    for base in allowed_bases {
        if let Ok(canon_base) = std::fs::canonicalize(&base)
            && canon_target.starts_with(&canon_base)
        {
            return Ok(canon_target);
        }
    }

    Err(AppError::Forbidden(
        "Import directory is outside permitted configuration roots".to_owned(),
    ))
}

fn parse_env_dir_list(var_name: &str) -> Vec<PathBuf> {
    std::env::var(var_name)
        .ok()
        .map(|raw| {
            raw.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default()
}

fn canonicalize_with_tail(path: &Path) -> Result<PathBuf, AppError> {
    let mut existing = path;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let resolved_base = loop {
        match std::fs::symlink_metadata(existing) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    // Reject dangling symlinks and symlink loops immediately while allowing
                    // existing system ancestor symlinks (e.g. `/var/run` -> `/run`) to resolve
                    // so callers can check confinement and reject symlinks at or under the root.
                    break std::fs::canonicalize(existing).map_err(|_| {
                        AppError::InvalidInput(format!(
                            "Path '{}' must not be a symlink",
                            existing.display()
                        ))
                    })?;
                }
                break std::fs::canonicalize(existing).map_err(|e| {
                    AppError::InvalidInput(format!(
                        "Cannot access path '{}': {e}",
                        existing.display()
                    ))
                })?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(name) = existing.file_name() {
                    tail.push(name.to_os_string());
                }
                let Some(parent) = existing.parent() else {
                    return Err(AppError::InvalidInput(format!(
                        "Cannot resolve path '{}'",
                        path.display()
                    )));
                };
                if parent.as_os_str().is_empty() {
                    return Err(AppError::InvalidInput(format!(
                        "Cannot resolve path '{}'",
                        path.display()
                    )));
                }
                existing = parent;
            }
            Err(e) => {
                return Err(AppError::InvalidInput(format!(
                    "Cannot access path '{}': {e}",
                    existing.display()
                )));
            }
        }
    };

    let mut resolved = resolved_base;
    for segment in tail.into_iter().rev() {
        resolved.push(segment);
    }
    Ok(resolved)
}

fn has_symlink_at_or_under_root(path: &Path, canon_base: &Path) -> bool {
    for ancestor in path.ancestors() {
        let Ok(meta) = std::fs::symlink_metadata(ancestor) else {
            continue;
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        if ancestor == path {
            return true;
        }
        let Some(parent) = ancestor.parent() else {
            continue;
        };
        if let Ok(canon_parent) = std::fs::canonicalize(parent)
            && canon_parent.starts_with(canon_base)
        {
            return true;
        }
    }
    false
}

/// Returns the default permitted root directories for generated firewall files:
/// `"/etc/firewall"`, the resolved `FW_OUTPUT_DIR`, and any comma-separated entries in
/// `FW_ALLOWED_OUTPUT_DIRS`.
#[must_use]
pub fn default_allowed_output_roots() -> Vec<PathBuf> {
    let mut roots = vec![
        PathBuf::from("/etc/firewall"),
        PathBuf::from(crate::api::system::default_output_dir()),
    ];
    roots.extend(parse_env_dir_list("FW_ALLOWED_OUTPUT_DIRS"));
    roots
}

/// Validates and confines `output_dir` strictly inside `allowed_roots`, rejecting traversal,
/// relative paths, non-directory targets, and symlink escapes.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] on malformed/relative/non-directory paths, or
/// [`AppError::Forbidden`] if the canonical path escapes `allowed_roots`.
pub fn confine_output_dir_with(
    raw_dir: &str,
    allowed_roots: &[PathBuf],
) -> Result<PathBuf, AppError> {
    let clean = validate_safe_path("output_dir", raw_dir)?;
    let candidate = Path::new(&clean);
    if !candidate.is_absolute() {
        return Err(AppError::InvalidInput(
            "output_dir must be an absolute path".to_owned(),
        ));
    }
    if candidate.exists() && !candidate.is_dir() {
        return Err(AppError::InvalidInput(format!(
            "output_dir '{}' is not a directory",
            candidate.display()
        )));
    }

    let canon_target = canonicalize_with_tail(candidate)?;
    for base in allowed_roots {
        if let Ok(canon_base) = canonicalize_with_tail(base)
            && canon_target.starts_with(&canon_base)
        {
            if has_symlink_at_or_under_root(candidate, &canon_base) {
                return Err(AppError::InvalidInput(format!(
                    "output_dir '{}' must not contain symlinks",
                    candidate.display()
                )));
            }
            return Ok(canon_target);
        }
    }

    Err(AppError::Forbidden(
        "output_dir is outside permitted firewall output roots".to_owned(),
    ))
}

/// Validates and confines `output_dir` using [`default_allowed_output_roots`].
///
/// # Errors
/// Returns [`AppError::InvalidInput`] or [`AppError::Forbidden`] if unsafe or outside allowed roots.
pub fn confine_output_dir(raw_dir: &str) -> Result<PathBuf, AppError> {
    confine_output_dir_with(raw_dir, &default_allowed_output_roots())
}

/// Returns the default permitted directories and optional exact `FW_TOOLS_PATH` override for
/// `tools_script_path`.
#[must_use]
pub fn default_allowed_tools_config() -> (Vec<PathBuf>, Option<PathBuf>) {
    let mut dirs = vec![PathBuf::from("/etc/firewall")];
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("scripts_etc"));
    }
    dirs.extend(parse_env_dir_list("FW_ALLOWED_TOOLS_DIRS"));
    let exact = std::env::var("FW_TOOLS_PATH")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    (dirs, exact)
}

/// Validates and confines `tools_script_path` strictly inside `allowed_dirs` or matching
/// `exact_tool_path`, rejecting traversal, directory targets, and symlink escapes.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] on malformed/directory paths, or [`AppError::Forbidden`]
/// if the canonical path escapes permitted roots.
pub fn confine_tools_script_path_with(
    raw_path: &str,
    allowed_dirs: &[PathBuf],
    exact_tool_path: Option<&Path>,
) -> Result<PathBuf, AppError> {
    let clean = validate_safe_path("tools_script_path", raw_path)?;
    let raw_candidate = Path::new(&clean);
    let candidate = if raw_candidate.is_absolute() {
        raw_candidate.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| AppError::Internal)?
            .join(raw_candidate)
    };
    if candidate.exists() && candidate.is_dir() {
        return Err(AppError::InvalidInput(format!(
            "tools_script_path '{}' must reference a file, not a directory",
            candidate.display()
        )));
    }

    let canon_target = canonicalize_with_tail(&candidate)?;
    if let Some(exact) = exact_tool_path
        && let Ok(canon_exact) = canonicalize_with_tail(exact)
        && canon_target == canon_exact
    {
        if std::fs::symlink_metadata(&candidate).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(AppError::InvalidInput(format!(
                "tools_script_path '{}' must not be a symlink",
                candidate.display()
            )));
        }
        return Ok(canon_target);
    }
    for base in allowed_dirs {
        if let Ok(canon_base) = canonicalize_with_tail(base)
            && canon_target.starts_with(&canon_base)
        {
            if has_symlink_at_or_under_root(&candidate, &canon_base) {
                return Err(AppError::InvalidInput(format!(
                    "tools_script_path '{}' must not contain symlinks",
                    candidate.display()
                )));
            }
            return Ok(canon_target);
        }
    }

    Err(AppError::Forbidden(
        "tools_script_path is outside permitted configuration roots".to_owned(),
    ))
}

/// Validates and confines `tools_script_path` using [`default_allowed_tools_config`].
///
/// # Errors
/// Returns [`AppError::InvalidInput`] or [`AppError::Forbidden`] if unsafe or outside allowed roots.
pub fn confine_tools_script_path(raw_path: &str) -> Result<PathBuf, AppError> {
    let (dirs, exact) = default_allowed_tools_config();
    confine_tools_script_path_with(raw_path, &dirs, exact.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bash_injection_in_settings_and_rules() {
        assert!(validate_interface_name("main_inter", "out$(id)").is_err());
        assert!(validate_interface_name("main_inter", "out\"; touch /tmp/pwn; #").is_err());
        assert!(validate_interface_spec("inter_out", "eth0;id>/tmp/pwn").is_err());
        assert!(validate_ip_or_cidr("ip_autor", "1.2.3.4;id").is_err());
        assert!(validate_port_or_range("openPortTCP", "80;curl evil").is_err());
        assert!(validate_country_codes("blocked_country", "CN,RU;id").is_err());
        assert!(validate_country_codes("blocked_country", "cn").is_err());
        assert!(validate_docker_name("network", "ext$(whoami)").is_err());
        assert!(validate_http_url("url", "https://example.org/$(id).txt").is_err());
        assert!(validate_http_url("url", "https://example.org/a\"b.txt").is_err());
        assert!(validate_zone_rule_value("DockerTCP", "443,ext,traefik$(id),443").is_err());
        assert!(validate_docker_inter_rule("traefik", "app", "ext", "tcp", "80;id").is_err());
    }

    #[test]
    fn preserves_all_legitimate_fixture_formats() {
        assert_eq!(validate_interface_name("main_inter", "out").unwrap(), "out");
        assert_eq!(
            validate_interface_spec("inter_out", "eth0;192.168.1.0/24;2001:db8::/64").unwrap(),
            "eth0;192.168.1.0/24;2001:db8::/64"
        );
        assert_eq!(
            validate_country_codes("country_open_port", "FR,CH").unwrap(),
            "FR,CH"
        );
        assert_eq!(validate_country_codes("blocked_country_2", "").unwrap(), "");
        assert_eq!(
            validate_zone_rule_value("DockerTCP", "443,ext,traefik,443").unwrap(),
            ("443,ext,traefik,443".to_owned(), Some("traefik".to_owned()))
        );
        assert_eq!(
            validate_zone_rule_value("DnatPortTCP", "8080,eth0,192.168.1.10,,80")
                .unwrap()
                .0,
            "8080,eth0,192.168.1.10,,80"
        );
        assert_eq!(
            validate_docker_inter_rule(
                "traefik",
                "jellyfin_theatre",
                "isolate",
                "tcp",
                "8096;8443"
            )
            .unwrap()
            .4,
            "8096;8443"
        );
    }

    #[test]
    fn ssrf_blocks_private_loopback_link_local_cgnat_and_ula() {
        assert!(validate_blocklist_host_ssrf("http://127.0.0.1:8080/list.txt", false).is_err());
        assert!(
            validate_blocklist_host_ssrf("http://169.254.169.254/latest/meta-data/", false)
                .is_err()
        );
        assert!(validate_blocklist_host_ssrf("http://10.0.0.1/feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://172.16.5.4/feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://192.168.1.1/feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://100.64.0.1/feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://[fc00::1]/feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://[::ffff:127.0.0.1]/feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://localhost/feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://localhost./feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://sub.localhost./feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://printer.local./feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("http://meta.internal./feed.txt", false).is_err());
        assert!(validate_blocklist_host_ssrf("https://rules.example.org/drop.txt", false).is_ok());
    }

    #[test]
    fn docker_endpoint_allowlist_and_ssrf_guard() {
        assert!(validate_docker_endpoint_with("unix:///var/run/docker.sock", None, false).is_ok());
        assert!(validate_docker_endpoint_with("unix:///run/docker.sock", None, false).is_ok());
        assert!(validate_docker_endpoint_with("unix:///tmp/evil.sock", None, false).is_err());
        assert!(validate_docker_endpoint_with("http://127.0.0.1:2375", None, false).is_err());
        assert!(validate_docker_endpoint_with("http://169.254.169.254:80", None, false).is_err());
        assert!(validate_docker_endpoint_with("http://169.254.169.254:80", None, true).is_err());
        assert!(validate_docker_endpoint_with("tcp://169.254.169.254:2375", None, true).is_err());
        assert!(validate_docker_endpoint_with("tcp://[fe80::1]:2375", None, true).is_err());
        assert!(validate_docker_endpoint_with("tcp://0.0.0.0:2375", None, true).is_err());
        assert!(validate_docker_endpoint_with("tcp://0.0.0.1:2375", None, true).is_err());
        assert!(validate_docker_endpoint_with("tcp://100.100.100.200:2375", None, true).is_err());
        assert!(validate_docker_endpoint_with("tcp://[fd00:ec2::254]:2375", None, true).is_err());
        assert!(validate_docker_endpoint_with("http://10.0.0.5:2375", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://dockersocprox:2375", None, false).is_ok());
        assert!(validate_docker_endpoint_with("tcp://socket-proxy:2375", None, false).is_ok());
        assert!(validate_docker_endpoint_with("tcp://socket_proxy:2375", None, false).is_ok());
        assert!(validate_docker_endpoint_with("TCP://dockersocprox:2375", None, false).is_ok());
        assert!(validate_docker_endpoint_with("tcp://DOCKERSOCPROX.:2375", None, false).is_ok());
        assert!(validate_docker_endpoint_with("tcp://198.51.100.10:2375", None, false).is_err());
        assert!(
            validate_docker_endpoint_with(
                "tcp://198.51.100.10:2375",
                Some("tcp://198.51.100.10:2375"),
                false
            )
            .is_ok()
        );
        assert!(validate_docker_endpoint_with("tcp://10.0.0.5:2375", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://100.100.100.200:80", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://[fd00:ec2::254]:80", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://internal.service:5432", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://evil.local:2375", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://dockersocprox:8080", None, false).is_err());
        assert!(
            validate_docker_endpoint_with("tcp://dockersocprox:2375/v1.45", None, false).is_err()
        );
        assert!(
            validate_docker_endpoint_with("http://docker.example.org:2375/extra", None, false)
                .is_err()
        );
        assert!(validate_docker_endpoint_with("tcp://socket-proxy", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://localhost:2375", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://127.0.0.1:2375", None, false).is_err());
        assert!(validate_docker_endpoint_with("tcp://127.0.0.1:2375", None, true).is_ok());
        assert!(
            validate_docker_endpoint_with("http://user:pass@docker.example.org:2375", None, false)
                .is_err()
        );
        assert!(
            validate_docker_endpoint_with("http://docker.example.org:2375?x=1", None, false)
                .is_err()
        );
        assert!(
            validate_docker_endpoint_with(
                "http://socket_proxy:2375",
                Some("http://socket_proxy:2375/"),
                false
            )
            .is_ok()
        );
        assert!(validate_docker_endpoint_with("http://127.0.0.1:2375", None, true).is_ok());
        assert!(
            validate_docker_endpoint_with("http://docker.example.org:2375", None, false).is_ok()
        );
    }

    #[test]
    fn output_and_tools_paths_are_confined_and_block_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let allowed = root.path().join("fw");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let escape_link = allowed.join("escape");
        std::os::unix::fs::symlink(&outside, &escape_link).unwrap();

        let sub = allowed.join("nested");
        assert!(
            confine_output_dir_with(sub.to_str().unwrap(), std::slice::from_ref(&allowed)).is_ok()
        );
        assert!(
            confine_output_dir_with(outside.to_str().unwrap(), std::slice::from_ref(&allowed))
                .is_err()
        );
        assert!(
            confine_output_dir_with(
                escape_link.join("x").to_str().unwrap(),
                std::slice::from_ref(&allowed)
            )
            .is_err()
        );
        let dangling_link = allowed.join("dangling");
        std::os::unix::fs::symlink(outside.join("missing"), &dangling_link).unwrap();
        assert!(
            confine_output_dir_with(
                dangling_link.to_str().unwrap(),
                std::slice::from_ref(&allowed)
            )
            .is_err()
        );
        assert!(
            confine_output_dir_with(
                dangling_link.join("sub").to_str().unwrap(),
                std::slice::from_ref(&allowed)
            )
            .is_err()
        );
        let real_inner = allowed.join("real_inner");
        std::fs::create_dir_all(&real_inner).unwrap();
        let internal_link = allowed.join("internal_link");
        std::os::unix::fs::symlink(&real_inner, &internal_link).unwrap();
        assert!(
            confine_output_dir_with(
                internal_link.to_str().unwrap(),
                std::slice::from_ref(&allowed)
            )
            .is_err()
        );
        assert!(confine_output_dir_with("relative/fw", std::slice::from_ref(&allowed)).is_err());

        let exact_tool = outside.join("firewall.tools");
        std::fs::write(&exact_tool, "# tools\n").unwrap();
        assert!(
            confine_tools_script_path_with(
                exact_tool.to_str().unwrap(),
                std::slice::from_ref(&allowed),
                Some(&exact_tool)
            )
            .is_ok()
        );
        let tool_symlink = allowed.join("tools.link");
        std::os::unix::fs::symlink(&exact_tool, &tool_symlink).unwrap();
        assert!(
            confine_tools_script_path_with(
                tool_symlink.to_str().unwrap(),
                std::slice::from_ref(&allowed),
                Some(&exact_tool)
            )
            .is_err()
        );
        assert!(
            confine_tools_script_path_with(
                outside.join("other").to_str().unwrap(),
                std::slice::from_ref(&allowed),
                Some(&exact_tool)
            )
            .is_err()
        );
    }

    #[test]
    fn restricted_ip_blocklists_cover_this_network_cgnat_and_aws_ipv6_imds() {
        for raw in [
            "0.0.0.1",
            "0.1.2.3",
            "::ffff:0.0.0.1",
            "100.100.100.200",
            "fd00:ec2::254",
        ] {
            let ip: IpAddr = raw.parse().unwrap();
            assert!(
                is_always_blocked_docker_ip(ip),
                "{raw} must be blocked for Docker endpoints"
            );
            assert!(
                is_non_public_ip(ip),
                "{raw} must be classified as non-public"
            );
        }
    }
}
