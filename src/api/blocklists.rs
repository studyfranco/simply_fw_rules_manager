//! Blocklist feeds (`firewall.get.list`) CRUD and live HTTP feed tester (`/api/firewall/blocklists`).

use std::net::IpAddr;
use std::time::Duration;

use axum::Extension;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use ipnet::IpNet;
use reqwest::Client;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, QueryOrder, Set};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::api::audit::record_audit;
use crate::entities::{api_key, fw_blocklist};
use crate::error::AppError;
use crate::extract::{StrictJson, StrictPath};
use crate::generator::render_get_list_refs;
use crate::input_validation::{
    resolve_safe_blocklist_addrs, validate_blocklist_host_ssrf, validate_docker_name,
    validate_http_url,
};
use crate::middleware::ClientIp;
use crate::state::AppState;

fn ensure_can_manage_blocklists(caller: &api_key::Model) -> Result<(), AppError> {
    if caller.is_master || caller.can_manage_blocklists.is_granted() {
        Ok(())
    } else {
        Err(AppError::Forbidden(
            "Missing can_manage_blocklists permission".to_owned(),
        ))
    }
}

/// Serialized blocklist entry.
#[derive(Debug, Serialize)]
pub struct BlocklistResponse {
    /// Blocklist row UUID.
    pub id: Uuid,
    /// Blocklist identifier (`[a-zA-Z0-9._-]+`).
    pub name: String,
    /// HTTP/HTTPS URL serving plaintext IP/CIDR entries.
    pub url: String,
    /// Whether this blocklist is emitted in `firewall.get.list`.
    pub enabled: bool,
    /// Optional operator description.
    pub description: Option<String>,
    /// Outcome of the most recent live feed test.
    pub last_test_ok: Option<bool>,
    /// Number of valid entries parsed in the last test.
    pub last_test_entries: Option<i32>,
    /// UTC timestamp of the last test.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_test_at: Option<OffsetDateTime>,
    /// Relative ordering when generating `firewall.get.list`.
    pub sort_order: i32,
    /// UTC creation timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// UTC modification timestamp.
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl From<fw_blocklist::Model> for BlocklistResponse {
    fn from(m: fw_blocklist::Model) -> Self {
        Self {
            id: m.id,
            name: m.name,
            url: m.url,
            enabled: m.enabled,
            description: m.description,
            last_test_ok: m.last_test_ok,
            last_test_entries: m.last_test_entries,
            last_test_at: m.last_test_at,
            sort_order: m.sort_order,
            created_at: m.created_at,
            updated_at: m.updated_at,
        }
    }
}

/// Full list response including the rendered `firewall.get.list` preview.
#[derive(Debug, Serialize)]
pub struct BlocklistsOverviewResponse {
    /// All configured blocklists.
    pub items: Vec<BlocklistResponse>,
    /// Rendered `firewall.get.list` Bash script preview for enabled entries.
    pub script_preview: String,
}

/// Request payload for creating/updating a blocklist entry.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpsertBlocklistRequest {
    /// Blocklist identifier (`[a-zA-Z0-9._-]+`).
    pub name: String,
    /// HTTP/HTTPS blocklist feed URL.
    pub url: String,
    /// Whether the blocklist is active.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional human description.
    pub description: Option<String>,
    /// Sort index for script generation.
    #[serde(default)]
    pub sort_order: i32,
}

const fn default_true() -> bool {
    true
}

fn validate_blocklist_inputs(
    name: &str,
    url: &str,
    allow_private_urls: bool,
) -> Result<(String, String), AppError> {
    let trimmed_name = validate_docker_name("blocklist name", name)?;
    let trimmed_url = validate_http_url("blocklist URL", url)?;
    validate_blocklist_host_ssrf(&trimmed_url, allow_private_urls)?;
    Ok((trimmed_name, trimmed_url))
}

fn trim_nonempty(opt: Option<String>) -> Option<String> {
    opt.and_then(|s| {
        let t = s.trim();
        (!t.is_empty()).then(|| t.to_owned())
    })
}

async fn ensure_unique_blocklist_name(
    db: &sea_orm::DatabaseConnection,
    name: &str,
) -> Result<(), AppError> {
    if fw_blocklist::Entity::find()
        .filter(fw_blocklist::Column::Name.eq(name))
        .one(db)
        .await?
        .is_some()
    {
        return Err(AppError::Conflict(format!(
            "A blocklist named '{name}' already exists"
        )));
    }
    Ok(())
}

/// `GET /api/firewall/blocklists` — List all blocklists and preview `firewall.get.list`.
///
/// # Errors
/// Returns [`AppError`] if the caller lacks permissions or querying the database fails.
pub async fn list_blocklists(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
) -> Result<Json<BlocklistsOverviewResponse>, AppError> {
    ensure_can_manage_blocklists(&caller)?;

    let models = fw_blocklist::Entity::find()
        .order_by_asc(fw_blocklist::Column::SortOrder)
        .all(&state.db)
        .await?;

    let script_preview = render_get_list_refs(models.iter().filter(|m| m.enabled))?;
    let items = models.into_iter().map(BlocklistResponse::from).collect();

    Ok(Json(BlocklistsOverviewResponse {
        items,
        script_preview,
    }))
}

/// `POST /api/firewall/blocklists` — Create a new blocklist feed entry.
///
/// # Errors
/// Returns [`AppError`] if inputs are invalid or the name already exists.
pub async fn create_blocklist(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictJson(payload): StrictJson<UpsertBlocklistRequest>,
) -> Result<(StatusCode, Json<BlocklistResponse>), AppError> {
    ensure_can_manage_blocklists(&caller)?;
    let (name, url) =
        validate_blocklist_inputs(&payload.name, &payload.url, state.allow_private_urls)?;
    ensure_unique_blocklist_name(&state.db, &name).await?;

    let now = OffsetDateTime::now_utc();
    let id = Uuid::new_v4();
    let inserted = fw_blocklist::ActiveModel {
        id: Set(id),
        name: Set(name),
        url: Set(url),
        enabled: Set(payload.enabled),
        description: Set(trim_nonempty(payload.description)),
        last_test_ok: Set(None),
        last_test_entries: Set(None),
        last_test_at: Set(None),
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
        "CREATE_BLOCKLIST",
        Some(id.to_string()),
        Some(format!(
            "Added blocklist '{}' ({})",
            inserted.name, inserted.url
        )),
    )
    .await?;

    Ok((StatusCode::CREATED, Json(BlocklistResponse::from(inserted))))
}

/// `PUT /api/firewall/blocklists/{id}` — Update an existing blocklist feed entry.
///
/// # Errors
/// Returns [`AppError`] if the entry does not exist or inputs are invalid.
pub async fn update_blocklist(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
    StrictJson(payload): StrictJson<UpsertBlocklistRequest>,
) -> Result<Json<BlocklistResponse>, AppError> {
    ensure_can_manage_blocklists(&caller)?;
    let (name, url) =
        validate_blocklist_inputs(&payload.name, &payload.url, state.allow_private_urls)?;

    let existing = fw_blocklist::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    if existing.name != name {
        ensure_unique_blocklist_name(&state.db, &name).await?;
    }

    let mut active: fw_blocklist::ActiveModel = existing.into();
    active.name = Set(name);
    active.url = Set(url);
    active.enabled = Set(payload.enabled);
    active.description = Set(trim_nonempty(payload.description));
    active.sort_order = Set(payload.sort_order);
    active.updated_at = Set(OffsetDateTime::now_utc());

    let updated = active.update(&state.db).await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "UPDATE_BLOCKLIST",
        Some(id.to_string()),
        Some(format!(
            "Updated blocklist '{}' ({}, enabled={})",
            updated.name, updated.url, updated.enabled
        )),
    )
    .await?;

    Ok(Json(BlocklistResponse::from(updated)))
}

/// `DELETE /api/firewall/blocklists/{id}` — Delete a blocklist feed entry.
///
/// # Errors
/// Returns [`AppError`] if the entry does not exist.
pub async fn delete_blocklist(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<StatusCode, AppError> {
    ensure_can_manage_blocklists(&caller)?;

    let existing = fw_blocklist::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    fw_blocklist::Entity::delete_by_id(id)
        .exec(&state.db)
        .await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "DELETE_BLOCKLIST",
        Some(id.to_string()),
        Some(format!(
            "Deleted blocklist '{}' ({})",
            existing.name, existing.url
        )),
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Result of a live HTTP test against a blocklist feed URL.
#[derive(Debug, Serialize)]
pub struct BlocklistTestResponse {
    /// Blocklist UUID.
    pub id: Uuid,
    /// Blocklist name.
    pub name: String,
    /// Blocklist URL tested.
    pub url: String,
    /// Whether the feed returned 2xx and at least one valid entry with zero parse errors.
    pub valid: bool,
    /// HTTP status code received from the upstream feed.
    pub status_code: u16,
    /// Valid IPv4 addresses/CIDRs counted.
    pub valid_ipv4_count: usize,
    /// Valid IPv6 addresses/CIDRs counted.
    pub valid_ipv6_count: usize,
    /// Unparseable non-comment lines encountered.
    pub invalid_line_count: usize,
    /// Sample normalized entries (up to 5).
    pub sample_entries: Vec<String>,
    /// Human-readable summary message.
    pub message: String,
}

/// Maximum upstream blocklist feed response body size accepted during live testing (8 MiB).
pub const MAX_BLOCKLIST_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_BLOCKLIST_BODY_BYTES_U64: u64 = 8 * 1024 * 1024;

fn parse_ip_or_cidr_token(line: &str) -> Option<IpNet> {
    // Strip trailing comments (`; ...` or `# ...`) used by Spamhaus DROP/EDROP and similar feeds
    let before_comment = line.split([';', '#']).next().map_or("", str::trim);
    if before_comment.is_empty() {
        return None;
    }
    before_comment
        .parse::<IpNet>()
        .ok()
        .or_else(|| before_comment.parse::<IpAddr>().ok().map(IpNet::from))
}

async fn read_bounded_body(mut response: reqwest::Response) -> Result<String, AppError> {
    let initial_cap = if let Some(content_length) = response.content_length() {
        if content_length > MAX_BLOCKLIST_BODY_BYTES_U64 {
            return Err(AppError::Upstream(format!(
                "Upstream blocklist feed Content-Length ({content_length} bytes) exceeds maximum allowed {MAX_BLOCKLIST_BODY_BYTES} bytes"
            )));
        }
        usize::try_from(content_length).unwrap_or(0)
    } else {
        0
    };

    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| AppError::Upstream(format!("Failed reading body: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_BLOCKLIST_BODY_BYTES {
            return Err(AppError::Upstream(format!(
                "Upstream blocklist feed body exceeds maximum allowed {MAX_BLOCKLIST_BODY_BYTES} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(String::from_utf8(buf)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// `POST /api/firewall/blocklists/{id}/test` — Fetch the blocklist URL and verify that it returns
/// a valid plaintext list of IPv4/IPv6/CIDR addresses.
///
/// # Errors
/// Returns [`AppError`] if the blocklist does not exist or the HTTP request fails.
pub async fn test_blocklist(
    State(state): State<AppState>,
    Extension(caller): Extension<api_key::Model>,
    Extension(client_ip): Extension<ClientIp>,
    StrictPath(id): StrictPath<Uuid>,
) -> Result<Json<BlocklistTestResponse>, AppError> {
    ensure_can_manage_blocklists(&caller)?;

    let existing = fw_blocklist::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or(AppError::NotFound)?;

    let clean_url = validate_http_url("blocklist URL", &existing.url)?;
    let client = match resolve_safe_blocklist_addrs(&clean_url, state.allow_private_urls).await? {
        Some((host, addrs)) => Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .resolve_to_addrs(&host, &addrs)
            .build()
            .map_err(|_| AppError::Internal)?,
        None => state.http.clone(),
    };

    let response = client
        .get(&clean_url)
        .send()
        .await
        .map_err(|e| AppError::Upstream(format!("Failed fetching {}: {e}", existing.url)))?;

    let status_code = response.status().as_u16();
    let body = read_bounded_body(response).await?;

    let mut valid_ipv4_count = 0usize;
    let mut valid_ipv6_count = 0usize;
    let mut invalid_line_count = 0usize;
    let mut sample_entries = Vec::new();

    for raw_line in body.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(net) = parse_ip_or_cidr_token(trimmed) {
            match net {
                IpNet::V4(_) => valid_ipv4_count += 1,
                IpNet::V6(_) => valid_ipv6_count += 1,
            }
            if sample_entries.len() < 5 {
                sample_entries.push(net.to_string());
            }
        } else {
            invalid_line_count += 1;
        }
    }

    let total_valid = valid_ipv4_count + valid_ipv6_count;
    let valid = (200..300).contains(&status_code) && total_valid > 0 && invalid_line_count == 0;
    let message = if valid {
        format!(
            "HTTP {status_code}: {total_valid} valid IP/CIDR entries ({valid_ipv4_count} IPv4, {valid_ipv6_count} IPv6)"
        )
    } else {
        format!(
            "HTTP {status_code}: {total_valid} valid entries, {invalid_line_count} unparseable lines"
        )
    };

    let now = OffsetDateTime::now_utc();
    let mut active: fw_blocklist::ActiveModel = existing.into();
    active.last_test_ok = Set(Some(valid));
    active.last_test_entries = Set(Some(i32::try_from(total_valid).unwrap_or(i32::MAX)));
    active.last_test_at = Set(Some(now));
    active.updated_at = Set(now);
    let updated = active.update(&state.db).await?;

    record_audit(
        &state.db,
        &caller,
        client_ip,
        "TEST_BLOCKLIST",
        Some(id.to_string()),
        Some(format!("{}: {message}", updated.name)),
    )
    .await?;

    Ok(Json(BlocklistTestResponse {
        id: updated.id,
        name: updated.name,
        url: updated.url,
        valid,
        status_code,
        valid_ipv4_count,
        valid_ipv6_count,
        invalid_line_count,
        sample_entries,
        message,
    }))
}
