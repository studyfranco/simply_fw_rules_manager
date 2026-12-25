//! Endpoints for global `firewall.settings` parameters, zone rules (`fw_zone_rules`),
//! and Docker inter-container rules (`fw_docker_inter_rules`).

use std::collections::BTreeMap;

use axum::Extension;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use sea_orm::{ActiveModelTrait, EntityTrait, QueryOrder, Set};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::audit::record_audit;
use crate::crypto::SecretCipher;
use crate::docker::{DockerDiscoverySnapshot, discover_docker_with};
use crate::entities::{api_key, fw_docker_inter_rule, fw_settings, fw_zone_rule};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath};
use crate::input_validation::{
    confine_output_dir_with, confine_tools_script_path, validate_country_codes, validate_dnat_spec,
    validate_docker_endpoint_with, validate_docker_inter_rule, validate_docker_name,
    validate_hook_name, validate_http_url, validate_interface_name, validate_interface_spec,
    validate_ip_or_cidr, validate_zone_rule_value,
};
use crate::middleware::ClientIp;
use crate::state::AppState;

const VALID_ZONES: &[&str] = &["ip_autor", "internal", "local", "open", "ww"];
const VALID_RULE_KINDS: &[&str] = &[
    "OpenPortsTCP",
    "OpenPortsUDP",
    "RedirectPortTCP",
    "RedirectPortUDP",
    "DnatPortTCP",
    "DnatPortUDP",
    "DockerTCP",
    "DockerUDP",
];

fn ensure_can_manage_settings(caller: &api_key::Model) -> Result<(), AppError> {
    if caller.is_master || caller.can_manage_settings.is_granted() {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "Missing can_manage_settings permission".to_owned(),
        ))
    }
}

fn json_or_default<T: serde::de::DeserializeOwned + Default>(raw: &str) -> T {
    serde_json::from_str(raw).unwrap_or_default()
}

fn trim_nonempty(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    })
}

async fn discover_docker_from_settings(
    state: &AppState,
) -> Result<DockerDiscoverySnapshot, AppError> {
    let settings = fw_settings::Entity::find_by_id(1).one(&state.db).await?;
    let default_ep = crate::docker::default_docker_endpoint();
    let endpoint = settings
        .as_ref()
        .map_or(default_ep.as_str(), |s| s.docker_endpoint.as_str());
    Ok(discover_docker_with(&state.http, endpoint, state.allow_private_docker).await)
}

/// Serialized representation of global `firewall.settings` configuration.
#[derive(Debug, Serialize)]
pub struct FwSettingsResponse {
    /// Primary outbound network interface (`mainInter`).
    pub main_inter: String,
    /// Outbound NAT interfaces (`INTEROut`).
    pub inter_out: Vec<String>,
    /// Outbound-routed interfaces (`interfaceToGoOutSide`).
    pub interface_to_go_outside: Vec<String>,
    /// Internal interfaces with local access (`internInterfaceHaveAccessAsLocal`).
    pub intern_interface_have_access_as_local: Vec<String>,
    /// Local host interfaces (`interfaceLocal`).
    pub interface_local: Vec<String>,
    /// DHCP flag per interface (`interfaceWithDHCP`).
    pub interface_with_dhcp: BTreeMap<String, bool>,
    /// Unfiltered interfaces (`interfaceWithNoRules`).
    pub interface_with_no_rules: Vec<String>,
    /// Docker networks with Internet egress (`dockerNetworkWithInternetAccess`).
    pub docker_network_with_internet_access: Vec<String>,
    /// Docker networks with host access (`dockerNetworkWithAccess`).
    pub docker_network_with_access: Vec<String>,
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
    /// Docker daemon discovery endpoint.
    pub docker_endpoint: String,
    /// Target directory where generated scripts are written.
    pub output_dir: String,
    /// Host path to `firewall.tools`.
    pub tools_script_path: String,
    /// Base URL of `simply_hook_executor`.
    pub hook_executor_url: Option<String>,
    /// Whether an encrypted `simply_hook_executor` API key is stored.
    pub has_hook_api_key: bool,
    /// Whether an encrypted `simply_hook_executor` signing secret is stored.
    pub has_hook_signing_secret: bool,
    /// Hook name triggered for firewall reload.
    pub hook_reload_name: String,
    /// Hook name triggered for Docker container sync.
    pub hook_update_containers_name: String,
    /// UTC timestamp of the last update.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<fw_settings::Model> for FwSettingsResponse {
    fn from(m: fw_settings::Model) -> Self {
        Self {
            main_inter: m.main_inter,
            inter_out: json_or_default(&m.inter_out_json),
            interface_to_go_outside: json_or_default(&m.interface_to_go_outside_json),
            intern_interface_have_access_as_local: json_or_default(
                &m.intern_interface_have_access_as_local_json,
            ),
            interface_local: json_or_default(&m.interface_local_json),
            interface_with_dhcp: json_or_default(&m.interface_with_dhcp_json),
            interface_with_no_rules: json_or_default(&m.interface_with_no_rules_json),
            docker_network_with_internet_access: json_or_default(
                &m.docker_network_with_internet_access_json,
            ),
            docker_network_with_access: json_or_default(&m.docker_network_with_access_json),
            ip_autor: json_or_default(&m.ip_autor_json),
            ip_autor_dnat_port_tcp: json_or_default(&m.ip_autor_dnat_port_tcp_json),
            ip_autor_dnat_port_udp: json_or_default(&m.ip_autor_dnat_port_udp_json),
            country_open_port: m.country_open_port,
            blocked_country: m.blocked_country,
            blocked_country_2: m.blocked_country_2,
            docker_endpoint: m.docker_endpoint,
            output_dir: if m.output_dir.trim().is_empty() {
                crate::api::system::default_output_dir()
            } else {
                m.output_dir
            },
            tools_script_path: m.tools_script_path,
            hook_executor_url: m
                .hook_executor_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(crate::api::system::redact_url_credentials),
            has_hook_api_key: m
                .hook_executor_api_key
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            has_hook_signing_secret: m
                .hook_executor_signing_secret
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            hook_reload_name: m.hook_reload_name,
            hook_update_containers_name: m.hook_update_containers_name,
            updated_at: m.updated_at,
        }
    }
}

/// Request payload for `PUT /api/firewall/settings`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateFwSettingsRequest {
    /// Updated `mainInter`.
    pub main_inter: Option<String>,
    /// Updated `INTEROut` list.
    pub inter_out: Option<Vec<String>>,
    /// Updated `interfaceToGoOutSide` list.
    pub interface_to_go_outside: Option<Vec<String>>,
    /// Updated `internInterfaceHaveAccessAsLocal` list.
    pub intern_interface_have_access_as_local: Option<Vec<String>>,
    /// Updated `interfaceLocal` list.
    pub interface_local: Option<Vec<String>>,
    /// Updated `interfaceWithDHCP` flags.
    pub interface_with_dhcp: Option<BTreeMap<String, bool>>,
    /// Updated `interfaceWithNoRules` list.
    pub interface_with_no_rules: Option<Vec<String>>,
    /// Updated `dockerNetworkWithInternetAccess` list.
    pub docker_network_with_internet_access: Option<Vec<String>>,
    /// Updated `dockerNetworkWithAccess` list.
    pub docker_network_with_access: Option<Vec<String>>,
    /// Updated `IPAutor` allowlist.
    pub ip_autor: Option<Vec<String>>,
    /// Updated `IPAutorDnatPortTCP` list.
    pub ip_autor_dnat_port_tcp: Option<Vec<String>>,
    /// Updated `IPAutorDnatPortUDP` list.
    pub ip_autor_dnat_port_udp: Option<Vec<String>>,
    /// Updated `countryOpenPort` codes.
    pub country_open_port: Option<String>,
    /// Updated `blockedCountry` codes.
    pub blocked_country: Option<String>,
    /// Updated `blockedCountry2` codes.
    pub blocked_country_2: Option<String>,
    /// Updated Docker daemon endpoint.
    pub docker_endpoint: Option<String>,
    /// Updated generated output directory.
    pub output_dir: Option<String>,
    /// Updated `firewall.tools` script path.
    pub tools_script_path: Option<String>,
    /// Updated `simply_hook_executor` URL.
    pub hook_executor_url: Option<String>,
    /// New `simply_hook_executor` API key (empty string preserves existing).
    pub hook_executor_api_key: Option<String>,
    /// New `simply_hook_executor` signing secret (empty string preserves existing).
    pub hook_executor_signing_secret: Option<String>,
    /// Updated firewall reload hook name.
    pub hook_reload_name: Option<String>,
    /// Updated container sync hook name.
    pub hook_update_containers_name: Option<String>,
}

fn set_json_list<F>(
    slot: &mut sea_orm::ActiveValue<String>,
    input: Option<Vec<String>>,
    validator: F,
) -> Result<(), AppError>
where
    F: Fn(&str) -> Result<String, AppError>,
{
    if let Some(items) = input {
        let valid: Vec<String> = items
            .into_iter()
            .filter_map(|raw| {
                let t = raw.trim();
                (!t.is_empty()).then(|| validator(t))
            })
            .collect::<Result<_, _>>()?;
        *slot = Set(serde_json::to_string(&valid).unwrap_or_else(|_| "[]".to_owned()));
    }
    Ok(())
}

fn set_if_nonempty<F>(
    slot: &mut sea_orm::ActiveValue<String>,
    input: Option<String>,
    validator: F,
) -> Result<(), AppError>
where
    F: Fn(&str) -> Result<String, AppError>,
{
    if let Some(trimmed) = trim_nonempty(input) {
        *slot = Set(validator(&trimmed)?);
    }
    Ok(())
}

fn seal_if_nonempty(
    slot: &mut sea_orm::ActiveValue<Option<String>>,
    input: Option<String>,
    cipher: &SecretCipher,
) -> Result<(), AppError> {
    if let Some(trimmed) = trim_nonempty(input) {
        *slot = Set(Some(cipher.seal(&trimmed)?));
    }
    Ok(())
}

/// `GET /api/firewall/settings` — Retrieve global firewall settings.
///
/// # Errors
/// Returns [`AppError`] if the caller lacks permissions or the database lookup fails.
pub async fn get_settings(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<Json<FwSettingsResponse>, AppError> {
    ensure_can_manage_settings(&caller)?;
    let model = fw_settings::Entity::find_by_id(1)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;
    Ok(Json(FwSettingsResponse::from(model)))
}

fn apply_list_settings(
    active: &mut fw_settings::ActiveModel,
    payload: &mut UpdateFwSettingsRequest,
) -> Result<(), AppError> {
    if let Some(main_inter) = payload.main_inter.take() {
        active.main_inter = Set(validate_interface_name("main_inter", &main_inter)?);
    }
    for (slot, field, val) in [
        (
            &mut active.inter_out_json,
            "inter_out",
            payload.inter_out.take(),
        ),
        (
            &mut active.interface_to_go_outside_json,
            "interface_to_go_outside",
            payload.interface_to_go_outside.take(),
        ),
        (
            &mut active.intern_interface_have_access_as_local_json,
            "intern_interface_have_access_as_local",
            payload.intern_interface_have_access_as_local.take(),
        ),
        (
            &mut active.interface_local_json,
            "interface_local",
            payload.interface_local.take(),
        ),
        (
            &mut active.interface_with_no_rules_json,
            "interface_with_no_rules",
            payload.interface_with_no_rules.take(),
        ),
    ] {
        set_json_list(slot, val, |s| validate_interface_spec(field, s))?;
    }
    if let Some(v) = payload.interface_with_dhcp.take() {
        let clean_map = v
            .into_iter()
            .map(|(iface, enabled)| {
                Ok((
                    validate_interface_spec("interface_with_dhcp", &iface)?,
                    enabled,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, AppError>>()?;
        active.interface_with_dhcp_json =
            Set(serde_json::to_string(&clean_map).unwrap_or_else(|_| "{}".to_owned()));
    }
    for (slot, field, val) in [
        (
            &mut active.docker_network_with_internet_access_json,
            "docker_network_with_internet_access",
            payload.docker_network_with_internet_access.take(),
        ),
        (
            &mut active.docker_network_with_access_json,
            "docker_network_with_access",
            payload.docker_network_with_access.take(),
        ),
    ] {
        set_json_list(slot, val, |s| validate_docker_name(field, s))?;
    }
    set_json_list(&mut active.ip_autor_json, payload.ip_autor.take(), |s| {
        validate_ip_or_cidr("ip_autor", s)
    })?;
    for (slot, field, val) in [
        (
            &mut active.ip_autor_dnat_port_tcp_json,
            "ip_autor_dnat_port_tcp",
            payload.ip_autor_dnat_port_tcp.take(),
        ),
        (
            &mut active.ip_autor_dnat_port_udp_json,
            "ip_autor_dnat_port_udp",
            payload.ip_autor_dnat_port_udp.take(),
        ),
    ] {
        set_json_list(slot, val, |s| validate_dnat_spec(field, s))?;
    }
    Ok(())
}

fn apply_infra_settings(
    state: &AppState,
    active: &mut fw_settings::ActiveModel,
    payload: UpdateFwSettingsRequest,
) -> Result<(), AppError> {
    for (slot, field, val) in [
        (
            &mut active.country_open_port,
            "country_open_port",
            payload.country_open_port,
        ),
        (
            &mut active.blocked_country,
            "blocked_country",
            payload.blocked_country,
        ),
        (
            &mut active.blocked_country_2,
            "blocked_country_2",
            payload.blocked_country_2,
        ),
    ] {
        if let Some(v) = val {
            *slot = Set(validate_country_codes(field, &v)?);
        }
    }
    let env_docker_endpoint = std::env::var("DOCKER_ENDPOINT").ok();
    set_if_nonempty(&mut active.docker_endpoint, payload.docker_endpoint, |s| {
        validate_docker_endpoint_with(
            s,
            env_docker_endpoint.as_deref(),
            state.allow_private_docker,
        )
    })?;
    if let Some(v) = payload.output_dir {
        active.output_dir = Set(match trim_nonempty(Some(v)) {
            Some(trimmed) => {
                let confined = confine_output_dir_with(&trimmed, &state.allowed_output_roots)?;
                confined
                    .to_str()
                    .ok_or_else(|| {
                        AppError::InvalidInput("output_dir must be valid UTF-8".to_owned())
                    })?
                    .to_owned()
            }
            None => crate::api::system::default_output_dir(),
        });
    }
    set_if_nonempty(
        &mut active.tools_script_path,
        payload.tools_script_path,
        |s| {
            let confined = confine_tools_script_path(s)?;
            confined
                .to_str()
                .ok_or_else(|| {
                    AppError::InvalidInput("tools_script_path must be valid UTF-8".to_owned())
                })
                .map(str::to_owned)
        },
    )?;
    if let Some(v) = payload.hook_executor_url {
        active.hook_executor_url = Set(match trim_nonempty(Some(v)) {
            Some(trimmed) => Some(validate_http_url("hook_executor_url", &trimmed)?),
            None => None,
        });
    }
    seal_if_nonempty(
        &mut active.hook_executor_api_key,
        payload.hook_executor_api_key,
        &state.cipher,
    )?;
    seal_if_nonempty(
        &mut active.hook_executor_signing_secret,
        payload.hook_executor_signing_secret,
        &state.cipher,
    )?;
    set_if_nonempty(
        &mut active.hook_reload_name,
        payload.hook_reload_name,
        |s| validate_hook_name("hook_reload_name", s),
    )?;
    set_if_nonempty(
        &mut active.hook_update_containers_name,
        payload.hook_update_containers_name,
        |s| validate_hook_name("hook_update_containers_name", s),
    )
}

/// `PUT /api/firewall/settings` — Update global firewall settings.
///
/// # Errors
/// Returns [`AppError`] if the caller lacks permissions or inputs are invalid.
pub async fn update_settings(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(mut payload): StrictJson<UpdateFwSettingsRequest>,
) -> Result<Json<FwSettingsResponse>, AppError> {
    ensure_can_manage_settings(&caller)?;

    let existing = fw_settings::Entity::find_by_id(1)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    let mut active: fw_settings::ActiveModel = existing.into();
    apply_list_settings(&mut active, &mut payload)?;
    apply_infra_settings(&state, &mut active, payload)?;
    active.updated_at = Set(OffsetDateTime::now_utc());
    let updated = active.update(&state.db).await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "UPDATE_SETTINGS",
        Some("fw_settings:1".to_owned()),
        Some("Updated global firewall.settings parameters".to_owned()),
    )
    .await?;

    Ok(Json(FwSettingsResponse::from(updated)))
}

/// Serialized zone rule with live Docker status.
#[derive(Debug, Serialize)]
pub struct ZoneRuleResponse {
    /// Zone rule UUID.
    pub id: Uuid,
    /// Target firewall zone (`ip_autor`, `internal`, `local`, `open`, `ww`).
    pub zone: String,
    /// Rule kind (`OpenPortsTCP`, `DockerTCP`, etc.).
    pub rule_kind: String,
    /// Rule parameter string.
    pub value: String,
    /// Target container name for Docker rules.
    pub container_name: Option<String>,
    /// Live container state reported by Docker discovery.
    pub container_status: Option<String>,
    /// Whether the rule is active.
    pub enabled: bool,
    /// Optional operator comment.
    pub comment: Option<String>,
    /// Sort index within the zone.
    pub sort_order: i32,
    /// UTC creation timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// UTC modification timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Request payload for creating/updating a zone rule.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertZoneRuleRequest {
    /// Target firewall zone.
    pub zone: String,
    /// Rule kind.
    pub rule_kind: String,
    /// Rule specification value.
    pub value: String,
    /// Whether the rule is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional operator comment.
    pub comment: Option<String>,
    /// Ordering priority.
    #[serde(default)]
    pub sort_order: i32,
}

const fn default_true() -> bool {
    true
}

fn zone_rule_response(
    r: fw_zone_rule::Model,
    container_status: Option<String>,
) -> ZoneRuleResponse {
    ZoneRuleResponse {
        id: r.id,
        zone: r.zone,
        rule_kind: r.rule_kind,
        value: r.value,
        container_name: r.container_name,
        container_status,
        enabled: r.enabled,
        comment: r.comment,
        sort_order: r.sort_order,
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}

fn apply_zone_rule_payload(
    active: &mut fw_zone_rule::ActiveModel,
    payload: UpsertZoneRuleRequest,
) -> Result<(), AppError> {
    let zone = payload.zone.trim().to_owned();
    if !VALID_ZONES.contains(&zone.as_str()) {
        return Err(AppError::InvalidInput(format!(
            "Invalid zone '{zone}'; expected one of {VALID_ZONES:?}"
        )));
    }
    let rule_kind = payload.rule_kind.trim().to_owned();
    if !VALID_RULE_KINDS.contains(&rule_kind.as_str()) {
        return Err(AppError::InvalidInput(format!(
            "Invalid rule_kind '{rule_kind}'; expected one of {VALID_RULE_KINDS:?}"
        )));
    }
    if zone == "ip_autor"
        && !matches!(
            rule_kind.as_str(),
            "DockerTCP" | "DockerUDP" | "DnatPortTCP" | "DnatPortUDP"
        )
    {
        return Err(AppError::InvalidInput(
            "Zone 'ip_autor' only supports DnatPortTCP, DnatPortUDP, DockerTCP, and DockerUDP rules (scripts_etc/firewall has no IPAutorOpenPorts*/IPAutorRedirectPort* arrays)"
                .to_owned(),
        ));
    }
    let (value, container_name) = validate_zone_rule_value(&rule_kind, &payload.value)?;
    active.zone = Set(zone);
    active.rule_kind = Set(rule_kind);
    active.value = Set(value);
    active.container_name = Set(container_name);
    active.enabled = Set(payload.enabled);
    active.comment = Set(trim_nonempty(payload.comment));
    active.sort_order = Set(payload.sort_order);
    Ok(())
}

/// `GET /api/firewall/zones` — List all zone rules enriched with live Docker container state.
///
/// # Errors
/// Returns [`AppError`] if the caller lacks permissions or the database lookup fails.
pub async fn list_zone_rules(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<Json<Vec<ZoneRuleResponse>>, AppError> {
    ensure_can_manage_settings(&caller)?;
    let docker = discover_docker_from_settings(&state).await?;
    let rules = fw_zone_rule::Entity::find()
        .order_by_asc(fw_zone_rule::Column::SortOrder)
        .all(&state.db)
        .await?;

    let out = rules
        .into_iter()
        .map(|r| {
            let status = r
                .container_name
                .as_deref()
                .map(|c| docker.container_status(c).to_owned());
            zone_rule_response(r, status)
        })
        .collect();
    Ok(Json(out))
}

/// `POST /api/firewall/zones` — Create a zone rule.
///
/// # Errors
/// Returns [`AppError`] if the caller lacks permissions or inputs are invalid.
pub async fn create_zone_rule(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<UpsertZoneRuleRequest>,
) -> Result<(StatusCode, Json<ZoneRuleResponse>), AppError> {
    ensure_can_manage_settings(&caller)?;

    let now = OffsetDateTime::now_utc();
    let id = Uuid::new_v4();
    let mut active = fw_zone_rule::ActiveModel {
        id: Set(id),
        created_at: Set(now),
        updated_at: Set(now),
        ..Default::default()
    };
    apply_zone_rule_payload(&mut active, payload)?;
    let inserted = active.insert(&state.db).await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "CREATE_ZONE_RULE",
        Some(id.to_string()),
        Some(format!(
            "Created zone rule {}:{}={}",
            inserted.zone, inserted.rule_kind, inserted.value
        )),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(zone_rule_response(inserted, None)),
    ))
}

/// `PUT /api/firewall/zones/{id}` — Update an existing zone rule.
///
/// # Errors
/// Returns [`AppError`] if the rule is not found or inputs are invalid.
pub async fn update_zone_rule(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<UpsertZoneRuleRequest>,
) -> Result<Json<ZoneRuleResponse>, AppError> {
    ensure_can_manage_settings(&caller)?;

    let existing = fw_zone_rule::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    let mut active: fw_zone_rule::ActiveModel = existing.into();
    apply_zone_rule_payload(&mut active, payload)?;
    active.updated_at = Set(OffsetDateTime::now_utc());

    let updated = active.update(&state.db).await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "UPDATE_ZONE_RULE",
        Some(id.to_string()),
        Some(format!(
            "Updated zone rule {}:{}={} (enabled={})",
            updated.zone, updated.rule_kind, updated.value, updated.enabled
        )),
    )
    .await?;

    Ok(Json(zone_rule_response(updated, None)))
}

/// `DELETE /api/firewall/zones/{id}` — Delete a zone rule.
///
/// # Errors
/// Returns [`AppError`] if the rule does not exist.
pub async fn delete_zone_rule(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<StatusCode, AppError> {
    ensure_can_manage_settings(&caller)?;

    let existing = fw_zone_rule::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    fw_zone_rule::Entity::delete_by_id(id)
        .exec(&state.db)
        .await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "DELETE_ZONE_RULE",
        Some(id.to_string()),
        Some(format!(
            "Deleted zone rule {}:{}={}",
            existing.zone, existing.rule_kind, existing.value
        )),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Serialized inter-container flow rule (`dockerAccessBetweenThem`).
#[derive(Debug, Serialize)]
pub struct DockerInterRuleResponse {
    /// Inter-container rule UUID.
    pub id: Uuid,
    /// Source container name.
    pub source_container: String,
    /// Live Docker status of the source container.
    pub source_status: String,
    /// Destination container name.
    pub destination_container: String,
    /// Live Docker status of the destination container.
    pub destination_status: String,
    /// Shared Docker bridge network name.
    pub network_name: String,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: String,
    /// Semicolon-delimited destination ports or ranges.
    pub ports: String,
    /// Whether the rule is active.
    pub enabled: bool,
    /// Optional operator comment.
    pub comment: Option<String>,
    /// Ordering priority.
    pub sort_order: i32,
    /// UTC creation timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// UTC modification timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

/// Request payload for creating/updating a Docker inter-container rule.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertDockerInterRuleRequest {
    /// Source container name.
    pub source_container: String,
    /// Destination container name.
    pub destination_container: String,
    /// Shared Docker network name.
    pub network_name: String,
    /// Transport protocol (`tcp` or `udp`).
    pub proto: String,
    /// Semicolon-separated destination ports or ranges.
    pub ports: String,
    /// Whether the rule is enabled.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional operator comment.
    pub comment: Option<String>,
    /// Ordering priority.
    #[serde(default)]
    pub sort_order: i32,
}

fn docker_inter_response(
    r: fw_docker_inter_rule::Model,
    source_status: String,
    destination_status: String,
) -> DockerInterRuleResponse {
    DockerInterRuleResponse {
        id: r.id,
        source_container: r.source_container,
        source_status,
        destination_container: r.destination_container,
        destination_status,
        network_name: r.network_name,
        proto: r.proto,
        ports: r.ports,
        enabled: r.enabled,
        comment: r.comment,
        sort_order: r.sort_order,
        created_at: r.created_at,
        updated_at: r.updated_at,
    }
}

/// `GET /api/firewall/docker-rules` — List all inter-container rules with live container statuses.
///
/// # Errors
/// Returns [`AppError`] if the caller lacks permissions or the database lookup fails.
pub async fn list_docker_inter_rules(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<Json<Vec<DockerInterRuleResponse>>, AppError> {
    ensure_can_manage_settings(&caller)?;
    let docker = discover_docker_from_settings(&state).await?;
    let rules = fw_docker_inter_rule::Entity::find()
        .order_by_asc(fw_docker_inter_rule::Column::SortOrder)
        .all(&state.db)
        .await?;

    let out = rules
        .into_iter()
        .map(|r| {
            let src_status = docker.container_status(&r.source_container).to_owned();
            let dst_status = docker.container_status(&r.destination_container).to_owned();
            docker_inter_response(r, src_status, dst_status)
        })
        .collect();
    Ok(Json(out))
}

/// `POST /api/firewall/docker-rules` — Create an inter-container rule.
///
/// # Errors
/// Returns [`AppError`] if inputs are invalid.
pub async fn create_docker_inter_rule(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<UpsertDockerInterRuleRequest>,
) -> Result<(StatusCode, Json<DockerInterRuleResponse>), AppError> {
    ensure_can_manage_settings(&caller)?;

    let (src, dst, net, proto, ports) = validate_docker_inter_rule(
        &payload.source_container,
        &payload.destination_container,
        &payload.network_name,
        &payload.proto,
        &payload.ports,
    )?;

    let now = OffsetDateTime::now_utc();
    let id = Uuid::new_v4();
    let inserted = fw_docker_inter_rule::ActiveModel {
        id: Set(id),
        source_container: Set(src),
        destination_container: Set(dst),
        network_name: Set(net),
        proto: Set(proto),
        ports: Set(ports),
        enabled: Set(payload.enabled),
        comment: Set(trim_nonempty(payload.comment)),
        sort_order: Set(payload.sort_order),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&state.db)
    .await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "CREATE_DOCKER_RULE",
        Some(id.to_string()),
        Some(format!(
            "Created Docker rule {};{};{};{};{}",
            inserted.source_container,
            inserted.destination_container,
            inserted.network_name,
            inserted.proto,
            inserted.ports
        )),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(docker_inter_response(
            inserted,
            "unknown".to_owned(),
            "unknown".to_owned(),
        )),
    ))
}

/// `PUT /api/firewall/docker-rules/{id}` — Update an inter-container rule.
///
/// # Errors
/// Returns [`AppError`] if the rule is not found or inputs are invalid.
pub async fn update_docker_inter_rule(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<UpsertDockerInterRuleRequest>,
) -> Result<Json<DockerInterRuleResponse>, AppError> {
    ensure_can_manage_settings(&caller)?;

    let existing = fw_docker_inter_rule::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    let (src, dst, net, proto, ports) = validate_docker_inter_rule(
        &payload.source_container,
        &payload.destination_container,
        &payload.network_name,
        &payload.proto,
        &payload.ports,
    )?;

    let mut active: fw_docker_inter_rule::ActiveModel = existing.into();
    active.source_container = Set(src);
    active.destination_container = Set(dst);
    active.network_name = Set(net);
    active.proto = Set(proto);
    active.ports = Set(ports);
    active.enabled = Set(payload.enabled);
    active.comment = Set(trim_nonempty(payload.comment));
    active.sort_order = Set(payload.sort_order);
    active.updated_at = Set(OffsetDateTime::now_utc());

    let updated = active.update(&state.db).await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "UPDATE_DOCKER_RULE",
        Some(id.to_string()),
        Some(format!(
            "Updated Docker rule {};{};{};{};{} (enabled={})",
            updated.source_container,
            updated.destination_container,
            updated.network_name,
            updated.proto,
            updated.ports,
            updated.enabled
        )),
    )
    .await?;

    Ok(Json(docker_inter_response(
        updated,
        "unknown".to_owned(),
        "unknown".to_owned(),
    )))
}

/// `DELETE /api/firewall/docker-rules/{id}` — Delete an inter-container rule.
///
/// # Errors
/// Returns [`AppError`] if the rule does not exist.
pub async fn delete_docker_inter_rule(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<StatusCode, AppError> {
    ensure_can_manage_settings(&caller)?;

    let existing = fw_docker_inter_rule::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    fw_docker_inter_rule::Entity::delete_by_id(id)
        .exec(&state.db)
        .await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "DELETE_DOCKER_RULE",
        Some(id.to_string()),
        Some(format!(
            "Deleted Docker rule {};{};{};{};{}",
            existing.source_container,
            existing.destination_container,
            existing.network_name,
            existing.proto,
            existing.ports
        )),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}
