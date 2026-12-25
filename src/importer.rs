//! Importer for existing `/etc/firewall/` configuration files (`firewall.settings`,
//! `firewall.rules.special`, `firewall.get.list`).
//!
//! Automatically seeds the database on first startup if `fw_settings` does not exist yet,
//! and can also be invoked via `POST /api/firewall/import`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use sea_orm::{ActiveModelTrait, ActiveValue, DatabaseConnection, EntityTrait, Set};
use time::OffsetDateTime;
use uuid::Uuid;

static QUOTED_ITEM_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r#""([^"]*)""#).ok());
static ASSOC_DHCP_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"\["([^"]+)"\]=(\d+)"#).ok());
static GET_LIST_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^(#?)\s*generate_list\s+"([^"]+)"\s+"([^"]+)""#).ok());

use crate::entities::{
    fw_blocklist, fw_docker_inter_rule, fw_settings, fw_special_rules, fw_zone_rule,
};

/// Summary of an import operation.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportSummary {
    /// Directory imported from.
    pub source_dir: String,
    /// Number of Docker inter-container rules imported.
    pub docker_inter_rules_imported: usize,
    /// Number of zone rules imported.
    pub zone_rules_imported: usize,
    /// Number of blocklist feeds imported.
    pub blocklists_imported: usize,
    /// Whether `firewall.rules.special` was imported and refactored.
    pub special_rules_imported: bool,
}

/// Embedded synthetic default settings used when no custom files are provided on disk.
pub const DEFAULT_SETTINGS: &str = include_str!("../fixtures/default_firewall/firewall.settings");

/// Embedded synthetic default special rules script.
pub const DEFAULT_SPECIAL_RULES: &str =
    include_str!("../fixtures/default_firewall/firewall.rules.special");

/// Embedded synthetic default blocklist feeds configuration.
pub const DEFAULT_GET_LIST: &str = include_str!("../fixtures/default_firewall/firewall.get.list");

/// Seeds the database from `default_example_dir` if `fw_settings` (id=1) is not yet present.
///
/// # Errors
/// Returns [`sea_orm::DbErr`] if database operations fail.
pub async fn seed_if_empty(
    db: &DatabaseConnection,
) -> Result<Option<ImportSummary>, sea_orm::DbErr> {
    if fw_settings::Entity::find_by_id(1).one(db).await?.is_some() {
        return Ok(None);
    }

    let example_dir = std::env::var("FW_IMPORT_DIR")
        .unwrap_or_else(|_| "example/MainServ/etc_firewall".to_owned());
    let summary = import_from_directory(db, Path::new(&example_dir), true).await?;
    Ok(Some(summary))
}

fn json_set<T: serde::Serialize>(val: &T) -> ActiveValue<String> {
    Set(serde_json::to_string(val).unwrap_or_default())
}

fn resolve_import_cipher(
    result: Result<crate::crypto::SecretCipher, crate::crypto::CryptoError>,
) -> Result<crate::crypto::SecretCipher, sea_orm::DbErr> {
    result.map_err(|e| {
        tracing::error!("Refusing firewall import: invalid encryption configuration: {e}");
        sea_orm::DbErr::Custom(format!("invalid encryption configuration: {e}"))
    })
}

fn load_sealed_secret(
    cipher: &crate::crypto::SecretCipher,
    var_name: &str,
) -> Result<Option<String>, sea_orm::DbErr> {
    let Some(raw) = crate::config::get_secret_or_env(var_name)
        .map_err(|e| sea_orm::DbErr::Custom(e.to_string()))?
    else {
        return Ok(None);
    };
    cipher
        .seal(&raw)
        .map(Some)
        .map_err(|e| sea_orm::DbErr::Custom(format!("failed to seal {var_name}: {e}")))
}

struct ResolvedHookSecrets {
    url: Option<String>,
    sealed_api_key: Option<String>,
    sealed_signing_secret: Option<String>,
}

fn resolve_hook_secrets_from_env() -> Result<ResolvedHookSecrets, sea_orm::DbErr> {
    let cipher = resolve_import_cipher(crate::crypto::SecretCipher::from_env())?;
    let sealed_api_key = load_sealed_secret(&cipher, "HOOK_EXECUTOR_API_KEY")?;
    let sealed_signing_secret = load_sealed_secret(&cipher, "HOOK_EXECUTOR_SIGNING_SECRET")?;
    let url = crate::config::get_secret_or_env("HOOK_EXECUTOR_URL")
        .map_err(|e| sea_orm::DbErr::Custom(e.to_string()))?
        .map(|raw| crate::api::system::redact_url_credentials(&raw));
    Ok(ResolvedHookSecrets {
        url,
        sealed_api_key,
        sealed_signing_secret,
    })
}

async fn upsert_imported_settings(
    db: &DatabaseConnection,
    parsed: ParsedFirewallSettings,
    hook_secrets: ResolvedHookSecrets,
    now: OffsetDateTime,
) -> Result<(), sea_orm::DbErr> {
    let output_dir = crate::api::system::default_output_dir();
    let tools_path = std::env::var("FW_TOOLS_PATH")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "scripts_etc/firewall.tools".to_owned());
    let docker_endpoint = crate::docker::default_docker_endpoint();

    let settings_model = fw_settings::ActiveModel {
        id: Set(1),
        main_inter: Set(parsed.main_inter),
        inter_out_json: json_set(&parsed.inter_out),
        interface_to_go_outside_json: json_set(&parsed.interface_to_go_outside),
        intern_interface_have_access_as_local_json: json_set(
            &parsed.intern_interface_have_access_as_local,
        ),
        interface_local_json: json_set(&parsed.interface_local),
        interface_with_dhcp_json: json_set(&parsed.interface_with_dhcp),
        interface_with_no_rules_json: json_set(&parsed.interface_with_no_rules),
        docker_network_with_internet_access_json: json_set(
            &parsed.docker_network_with_internet_access,
        ),
        docker_network_with_access_json: json_set(&parsed.docker_network_with_access),
        ip_autor_json: json_set(&parsed.ip_autor),
        ip_autor_dnat_port_tcp_json: json_set(&parsed.ip_autor_dnat_port_tcp),
        ip_autor_dnat_port_udp_json: json_set(&parsed.ip_autor_dnat_port_udp),
        country_open_port: Set(parsed.country_open_port),
        blocked_country: Set(parsed.blocked_country),
        blocked_country_2: Set(parsed.blocked_country_2),
        docker_endpoint: Set(docker_endpoint),
        output_dir: Set(output_dir),
        tools_script_path: Set(tools_path),
        hook_executor_url: Set(hook_secrets.url),
        hook_executor_api_key: Set(hook_secrets.sealed_api_key),
        hook_executor_signing_secret: Set(hook_secrets.sealed_signing_secret),
        hook_reload_name: Set("firewall-reload".to_owned()),
        hook_update_containers_name: Set("docker-update-containers".to_owned()),
        updated_at: Set(now),
    };

    if fw_settings::Entity::find_by_id(1).one(db).await?.is_some() {
        settings_model.update(db).await?;
    } else {
        settings_model.insert(db).await?;
    }
    Ok(())
}

async fn insert_imported_docker_rules(
    db: &DatabaseConnection,
    entries: &[String],
    now: OffsetDateTime,
) -> Result<usize, sea_orm::DbErr> {
    let mut docker_inter_rows = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let parts: Vec<&str> = entry.split(';').collect();
        if parts.len() >= 5 {
            let rule_ports = parts[4..].join(";");
            docker_inter_rows.push(fw_docker_inter_rule::ActiveModel {
                id: Set(Uuid::new_v4()),
                source_container: Set(parts[0].trim().to_owned()),
                destination_container: Set(parts[1].trim().to_owned()),
                network_name: Set(parts[2].trim().to_owned()),
                proto: Set(parts[3].trim().to_owned()),
                ports: Set(rule_ports),
                enabled: Set(true),
                comment: Set(None),
                sort_order: Set(i32::try_from(idx).unwrap_or(0)),
                created_at: Set(now),
                updated_at: Set(now),
            });
        }
    }
    let count = docker_inter_rows.len();
    if !docker_inter_rows.is_empty() {
        fw_docker_inter_rule::Entity::insert_many(docker_inter_rows)
            .exec(db)
            .await?;
    }
    Ok(count)
}

async fn insert_imported_zone_rules(
    db: &DatabaseConnection,
    entries: Vec<(String, String, String)>,
    now: OffsetDateTime,
) -> Result<usize, sea_orm::DbErr> {
    let mut zone_rows = Vec::new();
    for (idx, (zone, rule_kind, val)) in entries.into_iter().enumerate() {
        let container_name = if rule_kind == "DockerTCP" || rule_kind == "DockerUDP" {
            val.split(',').nth(2).map(|s| s.trim().to_owned())
        } else {
            None
        };
        zone_rows.push(fw_zone_rule::ActiveModel {
            id: Set(Uuid::new_v4()),
            zone: Set(zone),
            rule_kind: Set(rule_kind),
            value: Set(val),
            container_name: Set(container_name),
            enabled: Set(true),
            comment: Set(None),
            sort_order: Set(i32::try_from(idx).unwrap_or(0)),
            created_at: Set(now),
            updated_at: Set(now),
        });
    }
    let count = zone_rows.len();
    if !zone_rows.is_empty() {
        fw_zone_rule::Entity::insert_many(zone_rows)
            .exec(db)
            .await?;
    }
    Ok(count)
}

async fn upsert_imported_special_rules(
    db: &DatabaseConnection,
    special_raw: &str,
    now: OffsetDateTime,
) -> Result<(), sea_orm::DbErr> {
    let refactored_special = refactor_special_rules_script(special_raw);
    let special_model = fw_special_rules::ActiveModel {
        id: Set(1),
        script_content: Set(refactored_special),
        last_validation_ok: Set(true),
        last_validation_json: Set(None),
        updated_at: Set(now),
    };
    if fw_special_rules::Entity::find_by_id(1)
        .one(db)
        .await?
        .is_some()
    {
        special_model.update(db).await?;
    } else {
        special_model.insert(db).await?;
    }
    Ok(())
}

async fn insert_imported_blocklists(
    db: &DatabaseConnection,
    get_list_raw: &str,
    now: OffsetDateTime,
) -> Result<usize, sea_orm::DbErr> {
    let blocklists = parse_get_list_feeds(get_list_raw);
    let mut blocklist_rows = Vec::new();
    for (idx, (name, url, enabled)) in blocklists.into_iter().enumerate() {
        blocklist_rows.push(fw_blocklist::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(name),
            url: Set(url),
            enabled: Set(enabled),
            description: Set(None),
            last_test_ok: Set(None),
            last_test_entries: Set(None),
            last_test_at: Set(None),
            sort_order: Set(i32::try_from(idx).unwrap_or(0)),
            created_at: Set(now),
            updated_at: Set(now),
        });
    }
    let count = blocklist_rows.len();
    if !blocklist_rows.is_empty() {
        fw_blocklist::Entity::insert_many(blocklist_rows)
            .exec(db)
            .await?;
    }
    Ok(count)
}

/// Parses `firewall.settings`, `firewall.rules.special`, and `firewall.get.list` from `dir`
/// and populates the database tables.
///
/// # Errors
/// Returns [`sea_orm::DbErr`] if database persistence fails.
pub async fn import_from_directory(
    db: &DatabaseConnection,
    dir: &Path,
    replace_existing: bool,
) -> Result<ImportSummary, sea_orm::DbErr> {
    let fallback_to_defaults = dir == Path::new("example/MainServ/etc_firewall") || !dir.exists();
    let read_or_default = |name: &str, default_val: &str| {
        std::fs::read_to_string(dir.join(name)).unwrap_or_else(|_| {
            if fallback_to_defaults {
                default_val.to_owned()
            } else {
                String::new()
            }
        })
    };

    let settings_raw = read_or_default("firewall.settings", DEFAULT_SETTINGS);
    let special_raw = read_or_default("firewall.rules.special", DEFAULT_SPECIAL_RULES);
    let get_list_raw = read_or_default("firewall.get.list", DEFAULT_GET_LIST);

    let mut parsed = parse_firewall_settings(&settings_raw);
    // Validate and seal encryption/hook secrets before any destructive table replacement.
    let hook_secrets = resolve_hook_secrets_from_env()?;

    if replace_existing {
        fw_docker_inter_rule::Entity::delete_many().exec(db).await?;
        fw_zone_rule::Entity::delete_many().exec(db).await?;
        fw_blocklist::Entity::delete_many().exec(db).await?;
    }

    let now = OffsetDateTime::now_utc();
    let docker_access = std::mem::take(&mut parsed.docker_access_between_them);
    let zone_rules = std::mem::take(&mut parsed.zone_rules);
    upsert_imported_settings(db, parsed, hook_secrets, now).await?;
    let docker_inter_count = insert_imported_docker_rules(db, &docker_access, now).await?;
    let zone_count = insert_imported_zone_rules(db, zone_rules, now).await?;
    upsert_imported_special_rules(db, &special_raw, now).await?;
    let bl_count = insert_imported_blocklists(db, &get_list_raw, now).await?;

    Ok(ImportSummary {
        source_dir: dir.display().to_string(),
        docker_inter_rules_imported: docker_inter_count,
        zone_rules_imported: zone_count,
        blocklists_imported: bl_count,
        special_rules_imported: !special_raw.is_empty(),
    })
}

/// Parsed representation of `firewall.settings`.
#[derive(Debug, Default)]
pub struct ParsedFirewallSettings {
    /// Primary outbound network interface (`mainInter`).
    pub main_inter: String,
    /// Outbound NAT interfaces (`INTEROut`).
    pub inter_out: Vec<String>,
    /// Interfaces routed outside (`interfaceToGoOutSide`).
    pub interface_to_go_outside: Vec<String>,
    /// Internal interfaces with local access (`internInterfaceHaveAccessAsLocal`).
    pub intern_interface_have_access_as_local: Vec<String>,
    /// Local host interfaces (`interfaceLocal`).
    pub interface_local: Vec<String>,
    /// DHCP flag map per interface (`interfaceWithDHCP`).
    pub interface_with_dhcp: BTreeMap<String, bool>,
    /// Unfiltered interfaces (`interfaceWithNoRules`).
    pub interface_with_no_rules: Vec<String>,
    /// Docker networks allowed Internet egress (`dockerNetworkWithInternetAccess`).
    pub docker_network_with_internet_access: Vec<String>,
    /// Docker networks allowed host access (`dockerNetworkWithAccess`).
    pub docker_network_with_access: Vec<String>,
    /// Inter-container Docker rules (`dockerAccessBetweenThem`).
    pub docker_access_between_them: Vec<String>,
    /// Trusted administrator IP/CIDRs (`IPAutor`).
    pub ip_autor: Vec<String>,
    /// Trusted DNAT TCP rules (`IPAutorDnatPortTCP`).
    pub ip_autor_dnat_port_tcp: Vec<String>,
    /// Trusted DNAT UDP rules (`IPAutorDnatPortUDP`).
    pub ip_autor_dnat_port_udp: Vec<String>,
    /// GeoIP-allowed country codes (`countryOpenPort`).
    pub country_open_port: String,
    /// Primary GeoIP-blocked country codes (`blockedCountry`).
    pub blocked_country: String,
    /// Secondary GeoIP-blocked country codes (`blockedCountry2`).
    pub blocked_country_2: String,
    /// `(zone, rule_kind, value)` tuples.
    pub zone_rules: Vec<(String, String, String)>,
}

fn extract_quoted_items(raw: &str) -> Vec<String> {
    let Some(re) = QUOTED_ITEM_RE.as_ref() else {
        return Vec::new();
    };
    re.captures_iter(raw)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str().to_owned()))
        .collect()
}

const ZONE_MAPPINGS: &[(&str, &str, &str)] = &[
    ("IPAutorDockerTCP=(", "ip_autor", "DockerTCP"),
    ("IPAutorDockerUDP=(", "ip_autor", "DockerUDP"),
    ("internalOpenPortsTCP=(", "internal", "OpenPortsTCP"),
    ("internalOpenPortsUDP=(", "internal", "OpenPortsUDP"),
    ("internalRedirectPortTCP=(", "internal", "RedirectPortTCP"),
    ("internalRedirectPortUDP=(", "internal", "RedirectPortUDP"),
    ("internalDnatPortTCP=(", "internal", "DnatPortTCP"),
    ("internalDnatPortUDP=(", "internal", "DnatPortUDP"),
    ("internalDockerTCP=(", "internal", "DockerTCP"),
    ("internalDockerUDP=(", "internal", "DockerUDP"),
    ("localOpenPortsTCP=(", "local", "OpenPortsTCP"),
    ("localOpenPortsUDP=(", "local", "OpenPortsUDP"),
    ("localRedirectPortTCP=(", "local", "RedirectPortTCP"),
    ("localRedirectPortUDP=(", "local", "RedirectPortUDP"),
    ("localDnatPortTCP=(", "local", "DnatPortTCP"),
    ("localDnatPortUDP=(", "local", "DnatPortUDP"),
    ("localDockerTCP=(", "local", "DockerTCP"),
    ("localDockerUDP=(", "local", "DockerUDP"),
    ("WWopenPortTCP=(", "ww", "OpenPortsTCP"),
    ("WWopenPortUDP=(", "ww", "OpenPortsUDP"),
    ("WWredirectPortTCP=(", "ww", "RedirectPortTCP"),
    ("WWredirectPortUDP=(", "ww", "RedirectPortUDP"),
    ("WWdnatPortTCP=(", "ww", "DnatPortTCP"),
    ("WWdnatPortUDP=(", "ww", "DnatPortUDP"),
    ("WWDockerTCP=(", "ww", "DockerTCP"),
    ("WWDockerUDP=(", "ww", "DockerUDP"),
    ("openPortTCP=(", "open", "OpenPortsTCP"),
    ("openPortUDP=(", "open", "OpenPortsUDP"),
    ("redirectPortTCP=(", "open", "RedirectPortTCP"),
    ("redirectPortUDP=(", "open", "RedirectPortUDP"),
    ("dnatPortTCP=(", "open", "DnatPortTCP"),
    ("dnatPortUDP=(", "open", "DnatPortUDP"),
    ("openDockerTCP=(", "open", "DockerTCP"),
    ("openDockerUDP=(", "open", "DockerUDP"),
];

fn apply_parsed_settings_line(out: &mut ParsedFirewallSettings, code_part: &str) {
    if let Some(rest) = code_part.strip_prefix("mainInter=") {
        rest.trim_matches('"').clone_into(&mut out.main_inter);
        return;
    }
    if code_part.contains("interfaceWithDHCP=(") {
        if let Some(re) = ASSOC_DHCP_RE.as_ref() {
            for cap in re.captures_iter(code_part) {
                if let (Some(k), Some(v)) = (cap.get(1), cap.get(2)) {
                    out.interface_with_dhcp
                        .insert(k.as_str().to_owned(), v.as_str() == "1");
                }
            }
        }
        return;
    }
    let array_fields: [(&str, &mut Vec<String>); 11] = [
        ("INTEROut=(", &mut out.inter_out),
        ("interfaceToGoOutSide=(", &mut out.interface_to_go_outside),
        (
            "internInterfaceHaveAccessAsLocal=(",
            &mut out.intern_interface_have_access_as_local,
        ),
        ("interfaceLocal=(", &mut out.interface_local),
        ("interfaceWithNoRules=(", &mut out.interface_with_no_rules),
        (
            "dockerNetworkWithInternetAccess=(",
            &mut out.docker_network_with_internet_access,
        ),
        (
            "dockerNetworkWithAccess=(",
            &mut out.docker_network_with_access,
        ),
        (
            "dockerAccessBetweenThem=(",
            &mut out.docker_access_between_them,
        ),
        ("IPAutor=(", &mut out.ip_autor),
        ("IPAutorDnatPortTCP=(", &mut out.ip_autor_dnat_port_tcp),
        ("IPAutorDnatPortUDP=(", &mut out.ip_autor_dnat_port_udp),
    ];
    for (needle, target) in array_fields {
        if code_part.contains(needle) {
            *target = extract_quoted_items(code_part);
            return;
        }
    }
    let country_fields: [(&str, &mut String); 3] = [
        ("countryOpenPort=", &mut out.country_open_port),
        ("blockedCountry=", &mut out.blocked_country),
        ("blockedCountry2=", &mut out.blocked_country_2),
    ];
    for (needle, target) in country_fields {
        if code_part.contains(needle) {
            if let Some(first) = extract_quoted_items(code_part).into_iter().next() {
                *target = first;
            }
            return;
        }
    }
    for &(prefix, zone, kind) in ZONE_MAPPINGS {
        if code_part.contains(prefix) {
            for val in extract_quoted_items(code_part) {
                out.zone_rules.push((zone.to_owned(), kind.to_owned(), val));
            }
            break;
        }
    }
}

/// Parses a `firewall.settings` file into structured domain settings.
#[must_use]
pub fn parse_firewall_settings(content: &str) -> ParsedFirewallSettings {
    let mut out = ParsedFirewallSettings {
        main_inter: "out".to_owned(),
        country_open_port: "FR,CH".to_owned(),
        ..Default::default()
    };

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Strip inline comment after closing parenthesis or quote
        let code_part = line.split(" #").next().unwrap_or(line).trim();
        apply_parsed_settings_line(&mut out, code_part);
    }

    out
}

const DOCKER_INSPECT_REPLACEMENTS: &[(&str, &str)] = &[
    (
        r#"$(${DOCKER} container inspect -f "{{ .NetworkSettings.Networks.ext.IPAddress }}" traefik)"#,
        r#"$(get_container_ipv4_on_network "traefik" "ext")"#,
    ),
    (
        r#"$(${DOCKER} container inspect -f "{{ .NetworkSettings.Networks.ext.IPAddress }}" plexmediaserver)"#,
        r#"$(get_container_ipv4_on_network "plexmediaserver" "ext")"#,
    ),
    (
        r#"$(${DOCKER} container inspect -f "{{ .NetworkSettings.Networks.ext.GlobalIPv6Address }}" plexmediaserver)"#,
        r#"$(get_container_ipv6_on_network "plexmediaserver" "ext")"#,
    ),
    (
        r#"$(${DOCKER} container inspect -f "{{ .NetworkSettings.Networks.pihole.IPAddress }}" pihole)"#,
        r#"$(get_container_ipv4_on_network "pihole" "pihole")"#,
    ),
];

/// Refactors `firewall.rules.special` to replace manual `docker container inspect` calls
/// in `add_cloud`, `add_plex`, and `add_pihole` with the generic helper functions from
/// `firewall.tools` (`get_container_ipv4_on_network` and `get_container_ipv6_on_network`).
#[must_use]
pub fn refactor_special_rules_script(raw: &str) -> String {
    if raw.trim().is_empty() {
        return "#! /bin/bash\n\nsource /etc/firewall/firewall.tools\nsource /etc/firewall/firewall.settings\n\nwait\nexit 0\n".to_owned();
    }
    let mut out = raw.to_owned();
    for &(from, to) in DOCKER_INSPECT_REPLACEMENTS {
        out = out.replace(from, to);
    }
    out
}

/// Extracts `(name, url, enabled)` tuples from `firewall.get.list`, ignoring the legacy
/// `AbuseIPDB` `curl`/`jq` block.
#[must_use]
pub fn parse_get_list_feeds(raw: &str) -> Vec<(String, String, bool)> {
    let mut feeds = Vec::new();
    let Some(re) = GET_LIST_RE.as_ref() else {
        return feeds;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(cap) = re.captures(trimmed) {
            let commented = cap.get(1).is_some_and(|m| m.as_str() == "#");
            let url = cap.get(2).map_or("", |m| m.as_str()).trim().to_owned();
            let name = cap.get(3).map_or("", |m| m.as_str()).trim().to_owned();
            if !url.is_empty() && !name.is_empty() {
                feeds.push((name, url, !commented));
            }
        }
    }
    feeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_quoted_items_extracts_all_double_quoted_strings() {
        let input = r#"INTEROut=("eth0" "eth1" "wg0")"#;
        assert_eq!(extract_quoted_items(input), vec!["eth0", "eth1", "wg0"]);

        let empty = r"INTEROut=()";
        assert_eq!(extract_quoted_items(empty), [] as [String; 0]);
    }

    #[test]
    fn parse_get_list_feeds_parses_active_and_commented_feeds() {
        let sample = r#"
# Header comments
generate_list "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt" "emerging_threats"
# generate_list "https://feodotracker.abuse.ch/downloads/ipblocklist.txt" "feodo_tracker"
# other text that is not a generate_list line
"#;
        let feeds = parse_get_list_feeds(sample);
        assert_eq!(feeds.len(), 2);
        assert_eq!(
            feeds[0],
            (
                "emerging_threats".to_owned(),
                "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt".to_owned(),
                true
            )
        );
        assert_eq!(
            feeds[1],
            (
                "feodo_tracker".to_owned(),
                "https://feodotracker.abuse.ch/downloads/ipblocklist.txt".to_owned(),
                false
            )
        );
    }

    #[test]
    fn refactor_special_rules_script_replaces_docker_inspect_with_tools_helpers() {
        let raw = r#"
TRAEFIK_IP=$(${DOCKER} container inspect -f "{{ .NetworkSettings.Networks.ext.IPAddress }}" traefik)
PLEX_IP=$(${DOCKER} container inspect -f "{{ .NetworkSettings.Networks.ext.IPAddress }}" plexmediaserver)
PLEX_V6=$(${DOCKER} container inspect -f "{{ .NetworkSettings.Networks.ext.GlobalIPv6Address }}" plexmediaserver)
PIHOLE_IP=$(${DOCKER} container inspect -f "{{ .NetworkSettings.Networks.pihole.IPAddress }}" pihole)
"#;
        let refactored = refactor_special_rules_script(raw);
        assert!(refactored.contains(r#"$(get_container_ipv4_on_network "traefik" "ext")"#));
        assert!(refactored.contains(r#"$(get_container_ipv4_on_network "plexmediaserver" "ext")"#));
        assert!(refactored.contains(r#"$(get_container_ipv6_on_network "plexmediaserver" "ext")"#));
        assert!(refactored.contains(r#"$(get_container_ipv4_on_network "pihole" "pihole")"#));
        assert!(!refactored.contains("container inspect"));
    }

    #[test]
    fn parse_firewall_settings_extracts_interfaces_arrays_and_dhcp_map() {
        let content = r#"
mainInter="wan0"
INTEROut=("wan0" "wan1")
interfaceWithDHCP=( ["wan0"]=1 ["lan0"]=0 )
blockedCountry="CN,RU"
"#;
        let parsed = parse_firewall_settings(content);
        assert_eq!(parsed.main_inter, "wan0");
        assert_eq!(parsed.inter_out, vec!["wan0", "wan1"]);
        assert_eq!(parsed.interface_with_dhcp.get("wan0"), Some(&true));
        assert_eq!(parsed.interface_with_dhcp.get("lan0"), Some(&false));
        assert_eq!(parsed.blocked_country, "CN,RU");
    }

    #[test]
    fn parse_firewall_settings_extracts_zone_rules_correctly() {
        let content = r#"
openPortTCP=("80" "443" "8080")
WWopenPortUDP=("53" "123")
"#;
        let parsed = parse_firewall_settings(content);
        assert_eq!(parsed.zone_rules.len(), 5);
        assert!(parsed.zone_rules.contains(&(
            "open".to_owned(),
            "OpenPortsTCP".to_owned(),
            "80".to_owned()
        )));
        assert!(parsed.zone_rules.contains(&(
            "open".to_owned(),
            "OpenPortsTCP".to_owned(),
            "443".to_owned()
        )));
        assert!(parsed.zone_rules.contains(&(
            "open".to_owned(),
            "OpenPortsTCP".to_owned(),
            "8080".to_owned()
        )));
        assert!(parsed.zone_rules.contains(&(
            "ww".to_owned(),
            "OpenPortsUDP".to_owned(),
            "53".to_owned()
        )));
        assert!(parsed.zone_rules.contains(&(
            "ww".to_owned(),
            "OpenPortsUDP".to_owned(),
            "123".to_owned()
        )));
    }

    #[test]
    fn resolve_import_cipher_fails_closed_on_invalid_config() {
        let err = resolve_import_cipher(Err(crate::crypto::CryptoError::InvalidKey))
            .err()
            .expect("invalid encryption key must fail closed");
        assert!(err.to_string().contains("invalid encryption configuration"));
        assert!(matches!(
            resolve_import_cipher(Ok(crate::crypto::SecretCipher::Plaintext)),
            Ok(crate::crypto::SecretCipher::Plaintext)
        ));
    }
}
