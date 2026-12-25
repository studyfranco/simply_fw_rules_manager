//! System settings & introspection endpoint (`GET /api/system/settings`).
//! Master-only: reports daemon configuration, trusted proxies, and entity counts.

use axum::Extension;
use axum::Json;
use axum::extract::State;
use axum::response::IntoResponse;
use sea_orm::{DatabaseBackend, EntityTrait, PaginatorTrait};
use serde::Serialize;

use crate::config::get_secret_or_env;
use crate::entities::api_key;
use crate::entities::prelude::{
    ApiKey, AuditLog, FwBlocklist, FwDockerInterRule, FwSettings, FwSpecialRules, FwZoneRule,
};
use crate::error::AppError;
use crate::state::AppState;

/// System settings and counters visible to Master keys only.
#[derive(Debug, Serialize)]
pub struct SystemSettingsResponse {
    /// Active SQL database backend (`"sqlite"`, `"postgres"`, or `"mysql"`).
    pub database_backend: &'static str,
    /// Peers whose forwarding headers are trusted.
    pub trusted_proxies: Vec<String>,
    /// Whether secrets-at-rest encryption is active.
    pub encryption_enabled: bool,
    /// Effective destination directory for generated firewall files.
    pub output_dir: String,
    /// Credential-redacted URL of `simply_hook_executor`, if configured.
    pub hook_executor_url: Option<String>,
    /// Total zone rules configured.
    pub zone_rules_count: u64,
    /// Total Docker inter-container rules configured.
    pub docker_rules_count: u64,
    /// Total blocklists defined.
    pub blocklists_count: u64,
    /// Total special rules defined.
    pub special_rules_count: u64,
    /// Total active API keys.
    pub api_key_count: u64,
    /// Total audit log entries retained.
    pub audit_log_count: u64,
}

const fn database_backend_name(backend: DatabaseBackend) -> &'static str {
    match backend {
        DatabaseBackend::Sqlite => "sqlite",
        DatabaseBackend::Postgres => "postgres",
        DatabaseBackend::MySql => "mysql",
        _ => "unknown",
    }
}

/// Resolves the fallback firewall output directory using a custom environment lookup closure.
#[must_use]
pub fn default_output_dir_from<F>(lookup_env: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    lookup_env("FW_OUTPUT_DIR")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/etc/firewall".to_owned())
}

/// Resolves the fallback firewall output directory from `FW_OUTPUT_DIR` or `"/etc/firewall"`.
#[must_use]
pub fn default_output_dir() -> String {
    default_output_dir_from(|key| std::env::var(key).ok())
}

fn resolve_effective_output_dir<F>(
    persisted: Option<&crate::entities::fw_settings::Model>,
    lookup_env: F,
) -> String
where
    F: Fn(&str) -> Option<String>,
{
    persisted
        .map(|s| s.output_dir.trim())
        .filter(|s| !s.is_empty())
        .map_or_else(|| default_output_dir_from(lookup_env), str::to_owned)
}

fn resolve_effective_hook_url<F>(
    persisted: Option<&crate::entities::fw_settings::Model>,
    lookup_secret_env: F,
) -> Result<Option<String>, crate::config::SecretLoadError>
where
    F: Fn(&str) -> Result<Option<String>, crate::config::SecretLoadError>,
{
    let raw = match persisted
        .and_then(|s| s.hook_executor_url.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
    {
        Some(val) => Some(val),
        None => lookup_secret_env("HOOK_EXECUTOR_URL")?,
    };
    Ok(raw.map(|value| redact_url_credentials(&value)))
}

/// Redacts embedded username/password userinfo from a URL before API serialization.
#[must_use]
pub fn redact_url_credentials(raw: &str) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(raw) {
        if parsed.username().is_empty() && parsed.password().is_none() {
            return raw.to_owned();
        }
        let _ = parsed.set_username("***");
        let _ = parsed.set_password(None);
        return parsed.into();
    }

    if let Some((scheme, rest)) = raw.split_once("://") {
        let (authority, suffix) = rest
            .split_once('/')
            .map_or((rest, ""), |(auth, path)| (auth, path));
        if let Some((_, host_part)) = authority.rsplit_once('@') {
            if suffix.is_empty() {
                return format!("{scheme}://***@{host_part}");
            }
            return format!("{scheme}://***@{host_part}/{suffix}");
        }
    }

    raw.to_owned()
}

/// Handles `GET /api/system/settings`. Master-only.
///
/// # Errors
///
/// Returns `AppError::Forbidden` if caller is not master, or `AppError::Database` on DB query failure.
pub async fn get_system_settings(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<impl IntoResponse, AppError> {
    if !caller.is_master {
        return Err(AppError::Forbidden(
            "System settings are visible to the Master key only".to_owned(),
        ));
    }

    let persisted = FwSettings::find_by_id(1).one(&state.db).await?;
    let output_dir = resolve_effective_output_dir(persisted.as_ref(), |k| std::env::var(k).ok());
    let hook_executor_url = resolve_effective_hook_url(persisted.as_ref(), get_secret_or_env)
        .map_err(|err| {
            tracing::error!("failed to load HOOK_EXECUTOR_URL: {err}");
            AppError::Internal
        })?;

    let zone_rules_count = FwZoneRule::find().count(&state.db).await?;
    let docker_rules_count = FwDockerInterRule::find().count(&state.db).await?;
    let blocklists_count = FwBlocklist::find().count(&state.db).await?;
    let special_rules_count = FwSpecialRules::find().count(&state.db).await?;
    let api_key_count = ApiKey::find().count(&state.db).await?;
    let audit_log_count = AuditLog::find().count(&state.db).await?;

    Ok(Json(SystemSettingsResponse {
        database_backend: database_backend_name(state.db.get_database_backend()),
        trusted_proxies: state.trusted_proxies.matchers_display(),
        encryption_enabled: state.cipher.is_encrypting(),
        output_dir,
        hook_executor_url,
        zone_rules_count,
        docker_rules_count,
        blocklists_count,
        special_rules_count,
        api_key_count,
        audit_log_count,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entities::fw_settings;
    use time::OffsetDateTime;

    fn sample_settings(output_dir: &str, hook_url: Option<&str>) -> fw_settings::Model {
        fw_settings::Model {
            id: 1,
            main_inter: "out".to_owned(),
            inter_out_json: "[]".to_owned(),
            interface_to_go_outside_json: "[]".to_owned(),
            intern_interface_have_access_as_local_json: "[]".to_owned(),
            interface_local_json: "[]".to_owned(),
            interface_with_dhcp_json: "{}".to_owned(),
            interface_with_no_rules_json: "[]".to_owned(),
            docker_network_with_internet_access_json: "[]".to_owned(),
            docker_network_with_access_json: "[]".to_owned(),
            ip_autor_json: "[]".to_owned(),
            ip_autor_dnat_port_tcp_json: "[]".to_owned(),
            ip_autor_dnat_port_udp_json: "[]".to_owned(),
            country_open_port: String::new(),
            blocked_country: String::new(),
            blocked_country_2: String::new(),
            docker_endpoint: "unix:///var/run/docker.sock".to_owned(),
            output_dir: output_dir.to_owned(),
            tools_script_path: "/etc/firewall/firewall.tools".to_owned(),
            hook_executor_url: hook_url.map(str::to_owned),
            hook_executor_api_key: None,
            hook_executor_signing_secret: None,
            hook_reload_name: "firewall-reload".to_owned(),
            hook_update_containers_name: "docker-update-containers".to_owned(),
            updated_at: OffsetDateTime::now_utc(),
        }
    }

    #[test]
    fn redact_url_credentials_masks_userinfo_and_preserves_plain_urls() {
        assert_eq!(
            redact_url_credentials("https://hook.example.test/hooks"),
            "https://hook.example.test/hooks"
        );
        assert_eq!(
            redact_url_credentials("https://hookuser:s3cr3tpass@hook.example.test/hooks"),
            "https://***@hook.example.test/hooks"
        );
        assert_eq!(
            redact_url_credentials("http://onlyuser@hook.example.test:8080/api"),
            "http://***@hook.example.test:8080/api"
        );
        assert_eq!(
            redact_url_credentials("https://user:pass@bad host/hooks"),
            "https://***@bad host/hooks"
        );
    }

    #[test]
    fn database_backend_name_maps_supported_engines() {
        assert_eq!(database_backend_name(DatabaseBackend::Sqlite), "sqlite");
        assert_eq!(database_backend_name(DatabaseBackend::Postgres), "postgres");
        assert_eq!(database_backend_name(DatabaseBackend::MySql), "mysql");
    }

    #[test]
    fn effective_settings_fall_back_to_env_and_defaults_when_blank() {
        let blank_model = sample_settings("   ", Some("  "));
        assert_eq!(
            resolve_effective_output_dir(Some(&blank_model), |_| Some(
                "/var/lib/fw-env".to_owned()
            )),
            "/var/lib/fw-env"
        );
        assert_eq!(
            resolve_effective_output_dir(Some(&blank_model), |_| None),
            "/etc/firewall"
        );
        assert_eq!(
            resolve_effective_hook_url(Some(&blank_model), |_| {
                Ok(Some(
                    "https://hookuser:s3cr3t@hook.example.test/hooks".to_owned(),
                ))
            })
            .unwrap(),
            Some("https://***@hook.example.test/hooks".to_owned())
        );

        let custom_model = sample_settings(
            " /opt/custom-fw ",
            Some("https://persisted:secret@hook.example.test/api"),
        );
        assert_eq!(
            resolve_effective_output_dir(Some(&custom_model), |_| Some(
                "/var/lib/fw-env".to_owned()
            )),
            "/opt/custom-fw"
        );
        assert_eq!(
            resolve_effective_hook_url(Some(&custom_model), |_| {
                Ok(Some("https://env:other@hook.example.test/env".to_owned()))
            })
            .unwrap(),
            Some("https://***@hook.example.test/api".to_owned())
        );
    }
}
