//! Docker Engine discovery client supporting both local Unix domain sockets
//! (`unix:///var/run/docker.sock` or `/var/run/docker.sock`) and TCP/HTTP endpoints
//! (`http://127.0.0.1:2375` / `tcp://dockersocprox:2375`).

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Summary of one discovered Docker container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredContainer {
    /// Primary container name (without leading `/`).
    pub name: String,
    /// Container state (`running`, `exited`, `paused`, etc.).
    pub state: String,
    /// Human-readable status string (`Up 2 hours`, `Exited (0) ...`).
    pub status: String,
    /// Image name.
    pub image: String,
    /// Attached networks and the container's IPv4/IPv6 addresses on each.
    pub networks: BTreeMap<String, ContainerNetworkAttachment>,
}

/// Network attachment details for a container.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContainerNetworkAttachment {
    /// Assigned IPv4 address, if any.
    pub ipv4: String,
    /// Assigned global IPv6 address, if any.
    pub ipv6: String,
}

/// Summary of one discovered Docker network.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredNetwork {
    /// Network name (`ext`, `isolate`, `pihole`, `bridge`, etc.).
    pub name: String,
    /// Network driver (`bridge`, `host`, `macvlan`, etc.).
    pub driver: String,
    /// Configured IPv4/IPv6 subnets.
    pub subnets: Vec<String>,
}

/// Complete Docker discovery snapshot returned to the `WebUI` and generator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerDiscoverySnapshot {
    /// Endpoint queried.
    pub endpoint: String,
    /// True if the Docker daemon responded successfully.
    pub reachable: bool,
    /// Optional error message if unreachable.
    pub error: Option<String>,
    /// Discovered containers (running and stopped).
    pub containers: Vec<DiscoveredContainer>,
    /// Discovered networks.
    pub networks: Vec<DiscoveredNetwork>,
}

impl DockerDiscoverySnapshot {
    /// Returns the set of container names whose state is `"running"`.
    #[must_use]
    pub fn running_container_names(&self) -> HashSet<String> {
        self.containers
            .iter()
            .filter(|c| c.state.eq_ignore_ascii_case("running"))
            .map(|c| c.name.clone())
            .collect()
    }

    /// Returns the state of `container_name`: `"running"`, `"stopped"`, or `"unknown"` when
    /// the Docker daemon is unreachable.
    #[must_use]
    pub fn container_status(&self, container_name: &str) -> &'static str {
        if !self.reachable {
            return "unknown";
        }
        match self.containers.iter().find(|c| c.name == container_name) {
            Some(c) if c.state.eq_ignore_ascii_case("running") => "running",
            Some(_) => "stopped",
            None => "missing",
        }
    }
}

#[derive(Deserialize)]
struct RawDockerContainer {
    #[serde(rename = "Names", default)]
    names: Vec<String>,
    #[serde(rename = "Image", default)]
    image: String,
    #[serde(rename = "State", default)]
    state: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "NetworkSettings")]
    network_settings: Option<RawNetworkSettings>,
}

#[derive(Deserialize)]
struct RawNetworkSettings {
    #[serde(rename = "Networks", default)]
    networks: BTreeMap<String, RawEndpointSettings>,
}

#[derive(Deserialize)]
struct RawEndpointSettings {
    #[serde(rename = "IPAddress", default)]
    ip_address: String,
    #[serde(rename = "GlobalIPv6Address", default)]
    global_ipv6_address: String,
}

#[derive(Deserialize)]
struct RawDockerNetwork {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Driver", default)]
    driver: String,
    #[serde(rename = "IPAM")]
    ipam: Option<RawIpam>,
}

#[derive(Deserialize)]
struct RawIpam {
    #[serde(rename = "Config", default)]
    config: Vec<RawIpamConfig>,
}

#[derive(Deserialize)]
struct RawIpamConfig {
    #[serde(rename = "Subnet")]
    subnet: Option<String>,
}

use crate::input_validation::{
    allow_private_docker_endpoint, is_docker_endpoint_env_trusted, resolve_safe_docker_addrs,
    validate_docker_endpoint_with,
};

/// Returns the default Docker endpoint from `DOCKER_ENDPOINT` (trimmed, if non-empty),
/// falling back to `"unix:///var/run/docker.sock"`.
#[must_use]
pub fn default_docker_endpoint() -> String {
    resolve_default_docker_endpoint(std::env::var("DOCKER_ENDPOINT").ok().as_deref())
}

fn resolve_default_docker_endpoint(env_val: Option<&str>) -> String {
    env_val
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unix:///var/run/docker.sock")
        .to_owned()
}

/// Queries the configured Docker endpoint (`unix://...` or `http://...` / `tcp://...`)
/// for all containers (`?all=1`) and networks, applying default env-based trust rules.
pub async fn discover_docker(http: &Client, endpoint: &str) -> DockerDiscoverySnapshot {
    discover_docker_with(http, endpoint, allow_private_docker_endpoint()).await
}

/// Queries the configured Docker endpoint (`unix://...` or `http://...` / `tcp://...`)
/// for all containers (`?all=1`) and networks with an explicit `allow_private` setting.
pub async fn discover_docker_with(
    http: &Client,
    endpoint: &str,
    allow_private: bool,
) -> DockerDiscoverySnapshot {
    let endpoint = endpoint.trim();
    let env_endpoint = std::env::var("DOCKER_ENDPOINT").ok();
    let result =
        match validate_docker_endpoint_with(endpoint, env_endpoint.as_deref(), allow_private) {
            Err(err) => Err(err.to_string()),
            Ok(validated) => {
                if let Some(sock_path) = validated
                    .strip_prefix("unix://")
                    .or_else(|| validated.starts_with('/').then_some(validated.as_str()))
                {
                    fetch_via_unix_socket(Path::new(sock_path)).await
                } else {
                    let (is_tcp, base) = match validated.get(..6).zip(validated.get(6..)) {
                        Some((prefix, rest)) if prefix.eq_ignore_ascii_case("tcp://") => {
                            (true, format!("http://{rest}"))
                        }
                        _ => (false, validated.clone()),
                    };
                    let trusted_env = is_docker_endpoint_env_trusted(&validated);
                    fetch_via_http(
                        http,
                        base.trim_end_matches('/'),
                        is_tcp,
                        allow_private || trusted_env,
                    )
                    .await
                }
            }
        };

    match result {
        Ok((containers, networks)) => DockerDiscoverySnapshot {
            endpoint: endpoint.to_owned(),
            reachable: true,
            error: None,
            containers,
            networks,
        },
        Err(err) => DockerDiscoverySnapshot {
            endpoint: endpoint.to_owned(),
            reachable: false,
            error: Some(err),
            containers: Vec::new(),
            networks: Vec::new(),
        },
    }
}

async fn read_bounded_http_body(
    mut resp: reqwest::Response,
    label: &str,
) -> Result<Vec<u8>, String> {
    if !resp.status().is_success() {
        return Err(format!("Docker HTTP {label} returned {}", resp.status()));
    }
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_DOCKER_SOCKET_BYTES_U64)
    {
        return Err(format!(
            "Docker HTTP {label} response exceeded {MAX_DOCKER_SOCKET_BYTES} byte limit"
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading Docker {label} body: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_DOCKER_SOCKET_BYTES {
            return Err(format!(
                "Docker HTTP {label} response exceeded {MAX_DOCKER_SOCKET_BYTES} byte limit"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn fetch_via_http(
    http: &Client,
    base_url: &str,
    is_tcp: bool,
    allow_private: bool,
) -> Result<(Vec<DiscoveredContainer>, Vec<DiscoveredNetwork>), String> {
    let client = match resolve_safe_docker_addrs(base_url, is_tcp, allow_private).await {
        Ok(Some((host, addrs))) => Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host, &addrs)
            .build()
            .map_err(|e| format!("Failed constructing pinned Docker HTTP client: {e}"))?,
        Ok(None) => http.clone(),
        Err(err) => return Err(err.to_string()),
    };

    let containers_url = format!("{base_url}/containers/json?all=1");
    let networks_url = format!("{base_url}/networks");

    let c_resp = client
        .get(&containers_url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| format!("Docker HTTP request failed: {e}"))?;
    let c_bytes = read_bounded_http_body(c_resp, "containers").await?;

    let n_resp = client
        .get(&networks_url)
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .map_err(|e| format!("Docker HTTP networks request failed: {e}"))?;
    let n_bytes = read_bounded_http_body(n_resp, "networks").await?;

    parse_docker_payloads(&c_bytes, &n_bytes)
}

async fn fetch_via_unix_socket(
    socket_path: &Path,
) -> Result<(Vec<DiscoveredContainer>, Vec<DiscoveredNetwork>), String> {
    let c_bytes = unix_http_get(socket_path, "/containers/json?all=1").await?;
    let n_bytes = unix_http_get(socket_path, "/networks").await?;
    parse_docker_payloads(&c_bytes, &n_bytes)
}

const MAX_DOCKER_SOCKET_BYTES: usize = 16 * 1024 * 1024;
const MAX_DOCKER_SOCKET_BYTES_U64: u64 = 16 * 1024 * 1024;

async fn unix_http_get(socket_path: &Path, path: &str) -> Result<Vec<u8>, String> {
    let mut stream = tokio::time::timeout(Duration::from_secs(4), UnixStream::connect(socket_path))
        .await
        .map_err(|_| format!("Timed out connecting to {}", socket_path.display()))?
        .map_err(|e| format!("Cannot connect to {}: {e}", socket_path.display()))?;

    let request = format!("GET {path} HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let raw = tokio::time::timeout(Duration::from_secs(5), async {
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("Socket write error: {e}"))?;

        let mut buf = Vec::new();
        let mut limited = stream.take(MAX_DOCKER_SOCKET_BYTES_U64 + 1);
        limited
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("Socket read error: {e}"))?;
        Ok::<Vec<u8>, String>(buf)
    })
    .await
    .map_err(|_| format!("Timed out reading from {}", socket_path.display()))??;

    if raw.len() > MAX_DOCKER_SOCKET_BYTES {
        return Err(format!(
            "Docker socket response exceeded {MAX_DOCKER_SOCKET_BYTES} byte limit"
        ));
    }

    let Some(header_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("Malformed HTTP response from Docker socket".to_owned());
    };
    let status_line = std::str::from_utf8(&raw[..header_end])
        .ok()
        .and_then(|hdrs| hdrs.lines().next())
        .unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Malformed HTTP status line from Docker socket".to_owned())?;
    if !(200..300).contains(&status_code) {
        return Err(format!("Docker socket HTTP returned {status_code}"));
    }
    Ok(raw[header_end + 4..].to_vec())
}

fn parse_docker_payloads(
    containers_json: &[u8],
    networks_json: &[u8],
) -> Result<(Vec<DiscoveredContainer>, Vec<DiscoveredNetwork>), String> {
    let raw_containers: Vec<RawDockerContainer> = serde_json::from_slice(containers_json)
        .map_err(|e| format!("Failed parsing Docker containers JSON: {e}"))?;
    let raw_networks: Vec<RawDockerNetwork> = serde_json::from_slice(networks_json)
        .map_err(|e| format!("Failed parsing Docker networks JSON: {e}"))?;

    let mut containers: Vec<DiscoveredContainer> = raw_containers
        .into_iter()
        .map(|rc| {
            let name = rc
                .names
                .first()
                .map_or_default(|n| n.trim_start_matches('/').to_owned());
            let mut networks = BTreeMap::new();
            if let Some(ns) = rc.network_settings {
                for (net_name, ep) in ns.networks {
                    networks.insert(
                        net_name,
                        ContainerNetworkAttachment {
                            ipv4: ep.ip_address,
                            ipv6: ep.global_ipv6_address,
                        },
                    );
                }
            }
            DiscoveredContainer {
                name,
                state: rc.state,
                status: rc.status,
                image: rc.image,
                networks,
            }
        })
        .collect();
    containers.sort_by(|a, b| a.name.cmp(&b.name));

    let mut networks: Vec<DiscoveredNetwork> = raw_networks
        .into_iter()
        .map(|rn| {
            let subnets = rn.ipam.map_or_default(|ipam| {
                ipam.config
                    .into_iter()
                    .filter_map(|c| c.subnet)
                    .collect::<Vec<_>>()
            });
            DiscoveredNetwork {
                name: rn.name,
                driver: rn.driver,
                subnets,
            }
        })
        .collect();
    networks.sort_by(|a, b| a.name.cmp(&b.name));

    Ok((containers, networks))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[test]
    fn resolve_default_docker_endpoint_prefers_non_empty_env() {
        assert_eq!(
            resolve_default_docker_endpoint(None),
            "unix:///var/run/docker.sock"
        );
        assert_eq!(
            resolve_default_docker_endpoint(Some("   ")),
            "unix:///var/run/docker.sock"
        );
        assert_eq!(
            resolve_default_docker_endpoint(Some("  tcp://dockersocprox:2375  ")),
            "tcp://dockersocprox:2375"
        );
    }

    #[tokio::test]
    async fn fetch_via_http_rejects_oversized_and_error_responses() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0_u8; 512];
                let _ = stream.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    MAX_DOCKER_SOCKET_BYTES + 1
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let http = Client::new();
        let err = fetch_via_http(&http, &format!("http://{addr}"), false, true)
            .await
            .expect_err("oversized body must fail");
        let _ = server_task.await;
        assert!(err.contains("byte limit"), "unexpected error: {err}");

        let err_server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/containers/json"))
            .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
            .mount(&err_server)
            .await;
        Mock::given(method("GET"))
            .and(path("/networks"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&err_server)
            .await;
        let err = fetch_via_http(&http, &err_server.uri(), false, true)
            .await
            .expect_err("non-2xx networks must fail");
        assert!(err.contains("500"), "unexpected error: {err}");
    }

    #[tokio::test]
    async fn fetch_via_http_rejects_oversized_streamed_body() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0_u8; 512];
                let _ = stream.read(&mut req_buf).await;
                let headers =
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if stream.write_all(headers.as_bytes()).await.is_err() {
                    return;
                }
                let chunk = vec![b'a'; 64 * 1024];
                let chunk_header = format!("{:x}\r\n", chunk.len());
                let mut sent = 0_usize;
                while sent <= MAX_DOCKER_SOCKET_BYTES {
                    if stream.write_all(chunk_header.as_bytes()).await.is_err()
                        || stream.write_all(&chunk).await.is_err()
                        || stream.write_all(b"\r\n").await.is_err()
                    {
                        return;
                    }
                    sent = sent.saturating_add(chunk.len());
                }
                let _ = stream.write_all(b"0\r\n\r\n").await;
            }
        });

        let http = Client::new();
        let err = fetch_via_http(&http, &format!("http://{addr}"), false, true)
            .await
            .expect_err("oversized chunked streamed body must fail");
        let _ = server_task.await;
        assert!(err.contains("byte limit"), "unexpected error: {err}");
    }
}
