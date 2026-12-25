//! Master API key identity pinning and bootstrap seeding.

use std::io::Write as IoWrite;
use std::sync::OnceLock;

use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QuerySelect, Set,
};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::crypto::SecretCipher;
use crate::entities::api_key;
use crate::entities::prelude::ApiKey;

const MASTER_MARKER_INDEX: &str = "idx_api_keys_master_marker";
const API_KEYS_TABLE: &str = "api_keys";

fn validate_hex_64(env_name: &str, raw: &str) -> Result<String, sea_orm::DbErr> {
    let trimmed = raw.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(trimmed.to_owned())
    } else {
        Err(sea_orm::DbErr::Custom(format!(
            "{env_name} must be exactly 64 hexadecimal characters"
        )))
    }
}

/// Write-once pin to the UUID of the single Master API key.
pub struct MasterPin {
    cell: OnceLock<Uuid>,
}

impl MasterPin {
    /// Creates an unpinned handle.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cell: OnceLock::new(),
        }
    }

    /// Creates a handle pre-pinned to `id` (used in tests).
    #[must_use]
    pub fn pinned_to(id: Uuid) -> Self {
        let cell = OnceLock::new();
        let _ = cell.set(id);
        Self { cell }
    }

    /// Returns the pinned Master UUID if set.
    #[must_use]
    pub fn get(&self) -> Option<Uuid> {
        self.cell.get().copied()
    }

    /// Pins the Master identity from the database at startup, refusing multiple Masters or a
    /// missing uniqueness index (`idx_api_keys_master_marker`).
    ///
    /// # Errors
    /// Returns [`sea_orm::DbErr`] if querying fails, 0 or >1 Master rows exist, or the uniqueness
    /// index is absent.
    pub async fn pin_at_boot(&self, db: &DatabaseConnection) -> Result<Uuid, sea_orm::DbErr> {
        if let Some(pinned) = self.cell.get() {
            return Ok(*pinned);
        }
        let masters: Vec<Uuid> = ApiKey::find()
            .filter(api_key::Column::IsMaster.eq(true))
            .select_only()
            .column(api_key::Column::Id)
            .into_tuple()
            .all(db)
            .await?;
        let first_id = match masters.as_slice() {
            [] => return Err(sea_orm::DbErr::Custom("no Master key exists".to_owned())),
            [sole] => *sole,
            many => {
                let ids: Vec<String> = many.iter().map(ToString::to_string).collect();
                return Err(sea_orm::DbErr::Custom(format!(
                    "multiple Master keys exist ({}); refusing to boot",
                    ids.join(", ")
                )));
            }
        };
        if !crate::db::has_index(db, API_KEYS_TABLE, MASTER_MARKER_INDEX).await? {
            return Err(sea_orm::DbErr::Custom(format!(
                "unique index '{MASTER_MARKER_INDEX}' is missing from '{API_KEYS_TABLE}'; re-run migrations"
            )));
        }
        let _ = self.cell.set(first_id);
        Ok(first_id)
    }

    /// Verifies that a key claiming `is_master = true` matches the pinned Master identity.
    pub fn authenticate(&self, key: &mut api_key::Model) {
        if !key.is_master {
            return;
        }
        if self.cell.get().copied() != Some(key.id) {
            tracing::error!(
                key_id = %key.id,
                "TAMPER: key claims is_master=true but does not match pinned Master identity; demoting"
            );
            key.is_master = false;
        }
    }
}

impl Default for MasterPin {
    fn default() -> Self {
        Self::new()
    }
}

fn resolve_master_credential(
    initial_env: &str,
    legacy_env: &str,
) -> Result<String, sea_orm::DbErr> {
    if let Some(val) = crate::config::get_secret_or_env(initial_env)
        .map_err(|e| sea_orm::DbErr::Custom(e.to_string()))?
    {
        return validate_hex_64(initial_env, &val);
    }
    if let Some(val) = crate::config::get_secret_or_env(legacy_env)
        .map_err(|e| sea_orm::DbErr::Custom(e.to_string()))?
    {
        return validate_hex_64(legacy_env, &val);
    }
    Err(sea_orm::DbErr::Custom(format!(
        "no Master key exists in database and neither {initial_env} nor {legacy_env} is configured (refusing to generate unrecoverable credentials)"
    )))
}

/// Ensures a Master API key exists in `api_keys` (creating one from `INITIAL_MASTER_KEY` /
/// `INITIAL_MASTER_SIGNING_SECRET` or `MASTER_API_KEY` / `MASTER_SIGNING_SECRET` at first boot).
///
/// # Errors
/// Returns [`sea_orm::DbErr`] if bootstrap environment secrets are missing/malformed or
/// persistence fails.
pub async fn ensure_master_key(
    db: &DatabaseConnection,
    cipher: &SecretCipher,
) -> Result<Uuid, sea_orm::DbErr> {
    if let Some(existing_id) = ApiKey::find()
        .filter(api_key::Column::IsMaster.eq(true))
        .select_only()
        .column(api_key::Column::Id)
        .into_tuple::<Uuid>()
        .one(db)
        .await?
    {
        return Ok(existing_id);
    }

    let raw_key =
        resolve_master_credential(crate::config::INITIAL_MASTER_KEY_ENV, "MASTER_API_KEY")?;
    let raw_secret = resolve_master_credential(
        crate::config::INITIAL_MASTER_SIGNING_SECRET_ENV,
        "MASTER_SIGNING_SECRET",
    )?;

    let mut hasher = Sha256::new();
    hasher.update(raw_key.as_bytes());
    let key_hash = hex::encode(hasher.finalize());
    let prefix: String = raw_key.chars().take(8).collect();
    let sealed_secret = cipher
        .seal(&raw_secret)
        .map_err(|e| sea_orm::DbErr::Custom(format!("failed to seal master secret: {e}")))?;

    let id = Uuid::new_v4();
    let now = OffsetDateTime::now_utc();
    let model = api_key::ActiveModel {
        id: Set(id),
        name: Set("Master Key".to_owned()),
        key_hash: Set(key_hash),
        signing_secret: Set(Some(sealed_secret)),
        prefix: Set(prefix.clone()),
        is_master: Set(true),
        can_manage_keys: Set(api_key::ScopeAccess::Granted),
        can_manage_settings: Set(api_key::ScopeAccess::Granted),
        can_manage_special_rules: Set(api_key::ScopeAccess::Granted),
        can_manage_blocklists: Set(api_key::ScopeAccess::Granted),
        can_deploy_and_reload: Set(api_key::ScopeAccess::Granted),
        parent_key_id: Set(None),
        bound_ips: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    };
    model.insert(db).await?;

    tracing::info!(
        key_id = %id,
        prefix = %prefix,
        "BOOTSTRAP: Master API Key seeded from operator-supplied credentials"
    );

    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();

    Ok(id)
}

/// Verifies at boot that the configured encryption key can decrypt existing sealed secrets,
/// using the Master key's `signing_secret` as a canary.
///
/// # Errors
/// Returns an error message if decryption fails due to an encryption-key mismatch or database error.
pub async fn verify_encryption_key(
    db: &DatabaseConnection,
    cipher: &SecretCipher,
) -> Result<(), String> {
    let Some(master) = ApiKey::find()
        .filter(api_key::Column::IsMaster.eq(true))
        .one(db)
        .await
        .map_err(|e| format!("failed querying Master key canary: {e}"))?
    else {
        return Ok(());
    };
    let Some(stored) = master.signing_secret.as_deref() else {
        return Ok(());
    };
    cipher.open(stored).map_err(|e| {
        format!(
            "FW_ENCRYPTION_KEY does not match the key used to seal stored secrets ({e}); refusing to start"
        )
    })?;
    Ok(())
}
