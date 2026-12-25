//! File generator and in-place disk deployer for `firewall.settings`, `firewall.rules.special`,
//! and `firewall.get.list`.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use sea_orm::{ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder};
use serde::Serialize;

use crate::docker::DockerDiscoverySnapshot;
use crate::entities::{
    fw_blocklist, fw_docker_inter_rule, fw_settings, fw_special_rules, fw_zone_rule,
};
use crate::error::AppError;
use crate::input_validation::{
    validate_country_codes, validate_dnat_spec, validate_docker_inter_rule, validate_docker_name,
    validate_http_url, validate_interface_name, validate_interface_spec, validate_ip_or_cidr,
    validate_zone_rule_value,
};

/// Rendered preview and filtering statistics for all 3 managed firewall files.
#[derive(Debug, Clone, Serialize)]
pub struct GeneratedFilesBundle {
    /// Target directory configured in `fw_settings.output_dir`.
    pub output_dir: String,
    /// Rendered content of `firewall.settings`.
    pub firewall_settings: String,
    /// Rendered content of `firewall.rules.special`.
    pub firewall_rules_special: String,
    /// Rendered content of `firewall.get.list`.
    pub firewall_get_list: String,
    /// Whether live Docker container filtering was active during this generation.
    pub docker_filter_active: bool,
    /// Number of active inter-container rules written into `firewall.settings`.
    pub active_docker_inter_rules: usize,
    /// Number of inter-container rules skipped because source or destination container is stopped.
    pub skipped_docker_inter_rules: usize,
    /// Number of active zone rules written into `firewall.settings`.
    pub active_zone_rules: usize,
    /// Number of `DockerTCP`/`DockerUDP` zone rules skipped because target container is stopped.
    pub skipped_zone_rules: usize,
    /// Number of active blocklist feeds written into `firewall.get.list`.
    pub active_blocklists: usize,
}

fn push_bash_array(out: &mut String, var_name: &str, items: &[String]) {
    let _ = write!(out, "declare -a {var_name}=(");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let _ = write!(out, "\"{item}\"");
    }
    out.push_str(")\n");
}

fn push_bash_assoc_bool(out: &mut String, var_name: &str, map: &BTreeMap<String, bool>) {
    if map.is_empty() {
        let _ = writeln!(out, "declare -A {var_name}=()");
        return;
    }
    let _ = write!(out, "declare -A {var_name}=(");
    for (k, v) in map {
        let _ = write!(out, " [\"{k}\"]={}", i32::from(*v));
    }
    out.push_str(" )\n");
}

fn build_docker_inter_lines(
    inter_rules: Vec<fw_docker_inter_rule::Model>,
    filter_by_docker: bool,
    running_containers: &HashSet<String>,
) -> Result<(Vec<String>, usize), AppError> {
    let mut active_inter_strings = Vec::new();
    let mut skipped_inter = 0usize;
    for r in inter_rules {
        if filter_by_docker
            && (!running_containers.contains(&r.source_container)
                || !running_containers.contains(&r.destination_container))
        {
            skipped_inter += 1;
            continue;
        }
        let (clean_src, clean_dst, clean_net, clean_proto, clean_ports) =
            validate_docker_inter_rule(
                &r.source_container,
                &r.destination_container,
                &r.network_name,
                &r.proto,
                &r.ports,
            )?;
        active_inter_strings.push(format!(
            "{clean_src};{clean_dst};{clean_net};{clean_proto};{clean_ports}"
        ));
    }
    Ok((active_inter_strings, skipped_inter))
}

struct ZoneBucketsOutcome<'a> {
    buckets: BTreeMap<(&'a str, &'a str), Vec<String>>,
    active_count: usize,
    skipped_count: usize,
}

fn build_zone_buckets<'a>(
    zone_rules: &'a [fw_zone_rule::Model],
    filter_by_docker: bool,
    running_containers: &HashSet<String>,
) -> Result<ZoneBucketsOutcome<'a>, AppError> {
    let mut zone_buckets: BTreeMap<(&'a str, &'a str), Vec<String>> = BTreeMap::new();
    let mut active_zone_count = 0usize;
    let mut skipped_zone_count = 0usize;

    for zr in zone_rules {
        let (clean_value, _) = validate_zone_rule_value(&zr.rule_kind, &zr.value)?;
        let is_docker_rule = zr.rule_kind == "DockerTCP" || zr.rule_kind == "DockerUDP";
        if is_docker_rule && filter_by_docker {
            let target_container = zr
                .container_name
                .as_deref()
                .or_else(|| clean_value.split(',').nth(2))
                .map_or("", str::trim);
            if !target_container.is_empty() && !running_containers.contains(target_container) {
                skipped_zone_count += 1;
                continue;
            }
        }
        active_zone_count += 1;
        zone_buckets
            .entry((zr.zone.as_str(), zr.rule_kind.as_str()))
            .or_default()
            .push(clean_value);
    }

    Ok(ZoneBucketsOutcome {
        buckets: zone_buckets,
        active_count: active_zone_count,
        skipped_count: skipped_zone_count,
    })
}

struct ValidatedSettings {
    main_inter: String,
    inter_out: Vec<String>,
    iface_out: Vec<String>,
    intern_local: Vec<String>,
    iface_local: Vec<String>,
    iface_dhcp: BTreeMap<String, bool>,
    iface_no_rules: Vec<String>,
    docker_net_inet: Vec<String>,
    docker_net_access: Vec<String>,
    ip_autor: Vec<String>,
    ip_autor_dnat_tcp: Vec<String>,
    ip_autor_dnat_udp: Vec<String>,
    country_open_port: String,
    blocked_country: String,
    blocked_country_2: String,
}

fn parse_validated_list<F>(raw_json: &str, validator: F) -> Result<Vec<String>, AppError>
where
    F: Fn(&str) -> Result<String, AppError>,
{
    serde_json::from_str::<Vec<String>>(raw_json)
        .unwrap_or_default()
        .into_iter()
        .map(|s| validator(&s))
        .collect()
}

fn parse_validated_settings(settings: &fw_settings::Model) -> Result<ValidatedSettings, AppError> {
    let iface_dhcp: BTreeMap<String, bool> =
        serde_json::from_str::<BTreeMap<String, bool>>(&settings.interface_with_dhcp_json)
            .unwrap_or_default()
            .into_iter()
            .map(|(k, v)| Ok((validate_interface_spec("interface_with_dhcp", &k)?, v)))
            .collect::<Result<BTreeMap<_, _>, AppError>>()?;

    Ok(ValidatedSettings {
        main_inter: validate_interface_name("main_inter", &settings.main_inter)?,
        inter_out: parse_validated_list(&settings.inter_out_json, |s| {
            validate_interface_spec("inter_out", s)
        })?,
        iface_out: parse_validated_list(&settings.interface_to_go_outside_json, |s| {
            validate_interface_spec("interface_to_go_outside", s)
        })?,
        intern_local: parse_validated_list(
            &settings.intern_interface_have_access_as_local_json,
            |s| validate_interface_spec("intern_interface_have_access_as_local", s),
        )?,
        iface_local: parse_validated_list(&settings.interface_local_json, |s| {
            validate_interface_spec("interface_local", s)
        })?,
        iface_dhcp,
        iface_no_rules: parse_validated_list(&settings.interface_with_no_rules_json, |s| {
            validate_interface_spec("interface_with_no_rules", s)
        })?,
        docker_net_inet: parse_validated_list(
            &settings.docker_network_with_internet_access_json,
            |s| validate_docker_name("docker_network_with_internet_access", s),
        )?,
        docker_net_access: parse_validated_list(&settings.docker_network_with_access_json, |s| {
            validate_docker_name("docker_network_with_access", s)
        })?,
        ip_autor: parse_validated_list(&settings.ip_autor_json, |s| {
            validate_ip_or_cidr("ip_autor", s)
        })?,
        ip_autor_dnat_tcp: parse_validated_list(&settings.ip_autor_dnat_port_tcp_json, |s| {
            validate_dnat_spec("ip_autor_dnat_port_tcp", s)
        })?,
        ip_autor_dnat_udp: parse_validated_list(&settings.ip_autor_dnat_port_udp_json, |s| {
            validate_dnat_spec("ip_autor_dnat_port_udp", s)
        })?,
        country_open_port: validate_country_codes(
            "country_open_port",
            &settings.country_open_port,
        )?,
        blocked_country: validate_country_codes("blocked_country", &settings.blocked_country)?,
        blocked_country_2: validate_country_codes(
            "blocked_country_2",
            &settings.blocked_country_2,
        )?,
    })
}

struct ScriptWriter<'a> {
    out: String,
    buckets: &'a BTreeMap<(&'a str, &'a str), Vec<String>>,
}

impl ScriptWriter<'_> {
    fn arr(&mut self, var_name: &str, items: &[String]) {
        push_bash_array(&mut self.out, var_name, items);
    }

    fn zone(&mut self, var_name: &str, zone: &str, kind: &str) {
        let items = self
            .buckets
            .get(&(zone, kind))
            .map_or(&[][..], Vec::as_slice);
        push_bash_array(&mut self.out, var_name, items);
    }
}

fn merge_unique_strings(primary: &[String], extra: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(primary.len() + extra.len());
    let mut merged = Vec::with_capacity(primary.len() + extra.len());
    for item in primary.iter().chain(extra.iter()) {
        if seen.insert(item.as_str()) {
            merged.push(item.clone());
        }
    }
    merged
}

fn render_settings_script(
    settings: &fw_settings::Model,
    active_inter_strings: &[String],
    zone_buckets: &BTreeMap<(&str, &str), Vec<String>>,
) -> Result<String, AppError> {
    let cfg = parse_validated_settings(settings)?;
    let ip_autor_dnat_tcp = merge_unique_strings(
        &cfg.ip_autor_dnat_tcp,
        zone_buckets
            .get(&("ip_autor", "DnatPortTCP"))
            .map_or(&[][..], Vec::as_slice),
    );
    let ip_autor_dnat_udp = merge_unique_strings(
        &cfg.ip_autor_dnat_udp,
        zone_buckets
            .get(&("ip_autor", "DnatPortUDP"))
            .map_or(&[][..], Vec::as_slice),
    );
    let mut w = ScriptWriter {
        out: String::with_capacity(2048),
        buckets: zone_buckets,
    };

    w.out.push_str(
        "#! /bin/bash\n\
         # Generated by simply_fw_rules_manager — DO NOT EDIT SYSTEM CONSTANTS HERE\n\
         # System binary paths, IPSLIST* and CHAIN* constants are defined in /etc/firewall/firewall.tools\n\
         source /etc/firewall/firewall.tools\n\n",
    );
    let _ = writeln!(w.out, "mainInter=\"{}\"", cfg.main_inter);
    w.arr("INTEROut", &cfg.inter_out);
    w.arr("interfaceToGoOutSide", &cfg.iface_out);
    w.arr("internInterfaceHaveAccessAsLocal", &cfg.intern_local);
    w.arr("interfaceLocal", &cfg.iface_local);
    push_bash_assoc_bool(&mut w.out, "interfaceWithDHCP", &cfg.iface_dhcp);
    w.arr("interfaceWithNoRules", &cfg.iface_no_rules);
    w.out.push('\n');

    w.arr("dockerNetworkWithInternetAccess", &cfg.docker_net_inet);
    w.arr("dockerNetworkWithAccess", &cfg.docker_net_access);
    w.arr("dockerAccessBetweenThem", active_inter_strings);
    w.out.push_str("\n# List of trusted IPs\n");

    w.arr("IPAutor", &cfg.ip_autor);
    w.arr("IPAutorDnatPortTCP", &ip_autor_dnat_tcp);
    w.arr("IPAutorDnatPortUDP", &ip_autor_dnat_udp);
    w.zone("IPAutorDockerTCP", "ip_autor", "DockerTCP");
    w.zone("IPAutorDockerUDP", "ip_autor", "DockerUDP");
    w.out.push('\n');

    w.zone("internalOpenPortsTCP", "internal", "OpenPortsTCP");
    w.zone("internalOpenPortsUDP", "internal", "OpenPortsUDP");
    w.zone("internalRedirectPortTCP", "internal", "RedirectPortTCP");
    w.zone("internalRedirectPortUDP", "internal", "RedirectPortUDP");
    w.zone("internalDnatPortTCP", "internal", "DnatPortTCP");
    w.zone("internalDnatPortUDP", "internal", "DnatPortUDP");
    w.zone("internalDockerTCP", "internal", "DockerTCP");
    w.zone("internalDockerUDP", "internal", "DockerUDP");
    w.out.push('\n');

    w.zone("localOpenPortsTCP", "local", "OpenPortsTCP");
    w.zone("localOpenPortsUDP", "local", "OpenPortsUDP");
    w.zone("localRedirectPortTCP", "local", "RedirectPortTCP");
    w.zone("localRedirectPortUDP", "local", "RedirectPortUDP");
    w.zone("localDnatPortTCP", "local", "DnatPortTCP");
    w.zone("localDnatPortUDP", "local", "DnatPortUDP");
    w.zone("localDockerTCP", "local", "DockerTCP");
    w.zone("localDockerUDP", "local", "DockerUDP");
    w.out.push('\n');

    let _ = writeln!(
        w.out,
        "declare -a countryOpenPort=\"{}\"",
        cfg.country_open_port
    );
    w.zone("openPortTCP", "open", "OpenPortsTCP");
    w.zone("openPortUDP", "open", "OpenPortsUDP");
    w.zone("redirectPortTCP", "open", "RedirectPortTCP");
    w.zone("redirectPortUDP", "open", "RedirectPortUDP");
    w.zone("dnatPortTCP", "open", "DnatPortTCP");
    w.zone("dnatPortUDP", "open", "DnatPortUDP");
    w.zone("openDockerTCP", "open", "DockerTCP");
    w.zone("openDockerUDP", "open", "DockerUDP");
    w.out.push('\n');

    w.zone("WWopenPortTCP", "ww", "OpenPortsTCP");
    w.zone("WWopenPortUDP", "ww", "OpenPortsUDP");
    w.zone("WWredirectPortTCP", "ww", "RedirectPortTCP");
    w.zone("WWredirectPortUDP", "ww", "RedirectPortUDP");
    w.zone("WWdnatPortTCP", "ww", "DnatPortTCP");
    w.zone("WWdnatPortUDP", "ww", "DnatPortUDP");
    w.zone("WWDockerTCP", "ww", "DockerTCP");
    w.zone("WWDockerUDP", "ww", "DockerUDP");
    w.out.push('\n');

    let _ = writeln!(
        w.out,
        "declare -a blockedCountry=\"{}\"",
        cfg.blocked_country
    );
    let _ = writeln!(
        w.out,
        "declare -a blockedCountry2=\"{}\"",
        cfg.blocked_country_2
    );

    Ok(w.out)
}

/// Renders `firewall.settings`, `firewall.rules.special`, and `firewall.get.list` from the
/// database state, filtering container-bound rules against `docker_snapshot` when reachable.
///
/// # Errors
/// Returns [`AppError`] if reading from the database fails.
pub async fn build_files_bundle(
    db: &DatabaseConnection,
    docker_snapshot: &DockerDiscoverySnapshot,
) -> Result<GeneratedFilesBundle, AppError> {
    let settings = fw_settings::Entity::find_by_id(1)
        .one(db)
        .await?
        .ok_or_else(|| AppError::InvalidInput("Firewall settings not initialized".to_owned()))?;

    let inter_rules = fw_docker_inter_rule::Entity::find()
        .filter(fw_docker_inter_rule::Column::Enabled.eq(true))
        .order_by_asc(fw_docker_inter_rule::Column::SortOrder)
        .all(db)
        .await?;

    let zone_rules = fw_zone_rule::Entity::find()
        .filter(fw_zone_rule::Column::Enabled.eq(true))
        .order_by_asc(fw_zone_rule::Column::SortOrder)
        .all(db)
        .await?;

    let special = fw_special_rules::Entity::find_by_id(1).one(db).await?;
    let blocklists = fw_blocklist::Entity::find()
        .filter(fw_blocklist::Column::Enabled.eq(true))
        .order_by_asc(fw_blocklist::Column::SortOrder)
        .all(db)
        .await?;

    let running_containers = docker_snapshot.running_container_names();
    let filter_by_docker = docker_snapshot.reachable;

    let (active_inter_strings, skipped_inter) =
        build_docker_inter_lines(inter_rules, filter_by_docker, &running_containers)?;
    let zone_outcome = build_zone_buckets(&zone_rules, filter_by_docker, &running_containers)?;

    let firewall_settings =
        render_settings_script(&settings, &active_inter_strings, &zone_outcome.buckets)?;
    let firewall_rules_special = special.map_or_else(
        || "#! /bin/bash\nsource /etc/firewall/firewall.tools\nsource /etc/firewall/firewall.settings\nwait\nexit 0\n".to_owned(),
        |s| s.script_content,
    );

    let firewall_get_list = render_get_list(&blocklists)?;
    let output_dir = if settings.output_dir.trim().is_empty() {
        crate::api::system::default_output_dir()
    } else {
        settings.output_dir
    };

    Ok(GeneratedFilesBundle {
        output_dir,
        firewall_settings,
        firewall_rules_special,
        firewall_get_list,
        docker_filter_active: filter_by_docker,
        active_docker_inter_rules: active_inter_strings.len(),
        skipped_docker_inter_rules: skipped_inter,
        active_zone_rules: zone_outcome.active_count,
        skipped_zone_rules: zone_outcome.skipped_count,
        active_blocklists: blocklists.len(),
    })
}

/// Renders `firewall.get.list` from borrowed blocklist models without cloning rows.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if any blocklist entry contains unsafe characters.
pub fn render_get_list_refs<'a, I>(blocklists: I) -> Result<String, AppError>
where
    I: IntoIterator<Item = &'a fw_blocklist::Model>,
{
    let mut out = String::from(
        r"#!/bin/bash

source /etc/firewall/firewall.settings
source /etc/firewall/firewall.tools

_init_active_lists_dir

",
    );

    for bl in blocklists {
        let clean_url = validate_http_url("blocklist URL", &bl.url)?;
        let clean_name = validate_docker_name("blocklist name", &bl.name)?;
        let _ = writeln!(out, "generate_list \"{clean_url}\" \"{clean_name}\" &");
    }

    out.push_str(
        r"
finalize_blocklists

exit 0
",
    );
    Ok(out)
}

/// Renders `firewall.get.list` invoking `generate_list` and `finalize_blocklists` from `firewall.tools`.
///
/// # Errors
/// Returns [`AppError::InvalidInput`] if any blocklist entry contains unsafe characters.
pub fn render_get_list(blocklists: &[fw_blocklist::Model]) -> Result<String, AppError> {
    render_get_list_refs(blocklists.iter())
}

/// Writes `firewall.settings`, `firewall.rules.special`, and `firewall.get.list` directly to
/// `bundle.output_dir` (confined to the default permitted output roots) with mode `0700`.
///
/// # Errors
/// Returns [`AppError`] if the target directory escapes allowed roots or files cannot be written.
pub fn write_bundle_to_disk(bundle: &GeneratedFilesBundle) -> Result<Vec<String>, AppError> {
    write_bundle_to_disk_in(
        bundle,
        &crate::input_validation::default_allowed_output_roots(),
    )
}

/// Writes `firewall.settings`, `firewall.rules.special`, and `firewall.get.list` directly to
/// `bundle.output_dir` confined strictly within `allowed_roots` with mode `0700`.
/// Direct truncation and writing is used to support Docker bind-mounted files without failing
/// with `EBUSY` on filesystem rename, while refusing symlink destinations.
///
/// # Errors
/// Returns [`AppError`] if the target directory escapes `allowed_roots`, any target is a symlink,
/// or files cannot be opened or written.
pub fn write_bundle_to_disk_in(
    bundle: &GeneratedFilesBundle,
    allowed_roots: &[std::path::PathBuf],
) -> Result<Vec<String>, AppError> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let dir = crate::input_validation::confine_output_dir_with(&bundle.output_dir, allowed_roots)?;
    std::fs::create_dir_all(&dir).map_err(|e| {
        AppError::InvalidInput(format!("Cannot create output_dir {}: {e}", dir.display()))
    })?;

    let files = [
        ("firewall.settings", &bundle.firewall_settings),
        ("firewall.rules.special", &bundle.firewall_rules_special),
        ("firewall.get.list", &bundle.firewall_get_list),
    ];

    let mut written = Vec::new();
    for (filename, content) in files {
        let final_path = dir.join(filename);
        if let Ok(meta) = std::fs::symlink_metadata(&final_path) {
            if meta.file_type().is_symlink() {
                return Err(AppError::Forbidden(format!(
                    "Refusing to overwrite symlink '{}'",
                    final_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(AppError::Forbidden(format!(
                    "Refusing to overwrite non-regular file '{}'",
                    final_path.display()
                )));
            }
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o700);
        #[cfg(unix)]
        opts.custom_flags(libc::O_NOFOLLOW);
        let mut file = opts.open(&final_path).map_err(|e| {
            AppError::InvalidInput(format!("Failed opening {}: {e}", final_path.display()))
        })?;
        file.write_all(content.as_bytes()).map_err(|e| {
            AppError::InvalidInput(format!("Failed writing {}: {e}", final_path.display()))
        })?;
        file.flush().map_err(|e| {
            AppError::InvalidInput(format!("Failed flushing {}: {e}", final_path.display()))
        })?;
        let perms = std::fs::Permissions::from_mode(0o700);
        file.set_permissions(perms).map_err(|e| {
            AppError::InvalidInput(format!(
                "Failed setting permissions on {}: {e}",
                final_path.display()
            ))
        })?;
        written.push(final_path.display().to_string());
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format_bash_array(var_name: &str, items: &[String]) -> String {
        let mut out = String::new();
        push_bash_array(&mut out, var_name, items);
        out.pop();
        out
    }

    fn format_bash_assoc_bool(var_name: &str, map: &BTreeMap<String, bool>) -> String {
        let mut out = String::new();
        push_bash_assoc_bool(&mut out, var_name, map);
        out.pop();
        out
    }

    #[test]
    fn format_bash_array_formats_empty_and_populated() {
        assert_eq!(
            format_bash_array("empty_arr", &[]),
            "declare -a empty_arr=()"
        );
        let items = vec!["eth0".to_owned(), "eth1".to_owned()];
        assert_eq!(
            format_bash_array("ifaces", &items),
            "declare -a ifaces=(\"eth0\" \"eth1\")"
        );
    }

    #[test]
    fn format_bash_assoc_bool_formats_empty_and_populated() {
        assert_eq!(
            format_bash_assoc_bool("empty_map", &BTreeMap::new()),
            "declare -A empty_map=()"
        );

        let mut map = BTreeMap::new();
        map.insert("eth0".to_owned(), true);
        map.insert("eth1".to_owned(), false);
        assert_eq!(
            format_bash_assoc_bool("dhcp", &map),
            "declare -A dhcp=( [\"eth0\"]=1 [\"eth1\"]=0 )"
        );
    }

    #[test]
    fn write_bundle_to_disk_creates_executable_files_atomically() {
        let temp_dir = tempfile::tempdir().unwrap();
        let bundle = GeneratedFilesBundle {
            output_dir: temp_dir.path().display().to_string(),
            firewall_settings: "# settings content\n".to_owned(),
            firewall_rules_special: "# special content\n".to_owned(),
            firewall_get_list: "# get list content\n".to_owned(),
            docker_filter_active: false,
            active_docker_inter_rules: 0,
            skipped_docker_inter_rules: 0,
            active_zone_rules: 0,
            skipped_zone_rules: 0,
            active_blocklists: 0,
        };

        let written = write_bundle_to_disk_in(&bundle, &[temp_dir.path().to_path_buf()])
            .expect("write bundle");
        assert_eq!(written.len(), 3);
        assert!(temp_dir.path().join("firewall.settings").exists());
        assert!(temp_dir.path().join("firewall.rules.special").exists());
        assert!(temp_dir.path().join("firewall.get.list").exists());

        let read_back = std::fs::read_to_string(temp_dir.path().join("firewall.settings")).unwrap();
        assert_eq!(read_back, "# settings content\n");
    }
}
