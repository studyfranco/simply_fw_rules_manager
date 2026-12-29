//! Idempotent SQLite-only migration normalizing legacy UTC text timestamps (e.g. `+00:00`,
//! trailing fractional zeros, or space separators written by the retired patched driver) to the
//! upstream `sea-orm 2.0.4` / `sqlx-sqlite 0.9.1` `time::OffsetDateTime` encoding (`RFC 3339` with
//! `Z` suffix).
//!
//! `PostgreSQL` and `MySQL` keep their native `TIMESTAMPTZ` columns untouched.

use sea_orm::{
    DbErr, QueryResult,
    sea_query::{Alias, Expr, ExprTrait, Query},
};
use time::{
    OffsetDateTime, PrimitiveDateTime, UtcOffset,
    format_description::well_known::{Iso8601, Rfc3339},
};

use super::runner::SchemaManager;
use sea_orm::DatabaseBackend;

const TIMESTAMP_COLUMNS: [(&str, &str, bool); 12] = [
    ("api_keys", "created_at", false),
    ("api_keys", "updated_at", false),
    ("audit_logs", "timestamp", false),
    ("fw_blocklists", "last_test_at", true),
    ("fw_blocklists", "created_at", false),
    ("fw_blocklists", "updated_at", false),
    ("fw_docker_inter_rules", "created_at", false),
    ("fw_docker_inter_rules", "updated_at", false),
    ("fw_settings", "updated_at", false),
    ("fw_special_rules", "updated_at", false),
    ("fw_zone_rules", "created_at", false),
    ("fw_zone_rules", "updated_at", false),
];

pub(super) async fn up(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    if manager.get_database_backend() != DatabaseBackend::Sqlite {
        return Ok(());
    }

    for (table, column, nullable) in TIMESTAMP_COLUMNS {
        normalize_sqlite_column(manager, table, column, nullable).await?;
    }
    Ok(())
}

pub(super) fn down(_manager: &SchemaManager<'_>) -> std::future::Ready<Result<(), DbErr>> {
    // Intentional no-op: upstream sea-orm 2.0.4 (`with-time`) writes RFC 3339 `Z` strings in
    // SQLite, so reverting would break lexicographical index comparisons against new rows.
    std::future::ready(Ok(()))
}

async fn normalize_sqlite_column(
    manager: &SchemaManager<'_>,
    table: &str,
    column: &str,
    nullable: bool,
) -> Result<(), DbErr> {
    let rowid_col = Alias::new("rowid");
    let rowid_alias = Alias::new("_rowid_");
    let ts_col = Alias::new(column);
    let table_alias = Alias::new(table);

    let rows: Vec<QueryResult> = manager
        .query_all(
            Query::select()
                .expr_as(Expr::col(rowid_col.clone()), rowid_alias.clone())
                .column(ts_col.clone())
                .from(table_alias.clone())
                .to_owned(),
        )
        .await?;

    for row in rows {
        let raw = if nullable {
            match row.try_get::<Option<String>>("", column)? {
                Some(value) => value,
                None => continue,
            }
        } else {
            row.try_get::<String>("", column)?
        };
        let Some(normalized) = normalize_to_rfc3339_z(&raw)? else {
            continue;
        };
        let rowid: i64 = row.try_get("", "_rowid_")?;
        manager
            .execute(
                Query::update()
                    .table(table_alias.clone())
                    .value(ts_col.clone(), normalized)
                    .and_where(Expr::col(rowid_col.clone()).eq(rowid))
                    .to_owned(),
            )
            .await?;
    }
    Ok(())
}

fn normalize_to_rfc3339_z(raw: &str) -> Result<Option<String>, DbErr> {
    let candidate = raw.trim().replace(' ', "T");
    let dt = match OffsetDateTime::parse(&candidate, &Rfc3339) {
        Ok(parsed) => parsed.to_offset(UtcOffset::UTC),
        Err(rfc_err) => PrimitiveDateTime::parse(&candidate, &Iso8601::DEFAULT)
            .map(PrimitiveDateTime::assume_utc)
            .map_err(|_| {
                DbErr::Type(format!(
                    "Invalid stored SQLite timestamp '{raw}': {rfc_err}"
                ))
            })?,
    };
    let formatted = dt
        .format(&Rfc3339)
        .map_err(|err| DbErr::Type(format!("Failed to format SQLite timestamp '{raw}': {err}")))?;
    Ok((formatted != raw).then_some(formatted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::connect;
    use crate::entities::{audit_log, fw_blocklist, fw_settings, fw_special_rules};
    use crate::migration::Migrator;
    use sea_orm::{ActiveModelTrait, ConnectionTrait, Set};
    use time::macros::datetime;
    use uuid::Uuid;

    #[test]
    fn normalize_to_rfc3339_z_handles_offsets_spaces_and_trailing_zeros() {
        assert_eq!(
            normalize_to_rfc3339_z("2026-01-01T00:00:10Z").expect("whole Z"),
            None
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-01-01T00:00:10.12Z").expect("frac Z"),
            None
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-01-01T00:00:10+00:00")
                .expect("whole +00:00")
                .as_deref(),
            Some("2026-01-01T00:00:10Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-01-01T00:00:10.120+00:00")
                .expect("frac +00:00")
                .as_deref(),
            Some("2026-01-01T00:00:10.12Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-01-01 01:00:10+01:00")
                .expect("space +01:00")
                .as_deref(),
            Some("2026-01-01T00:00:10Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-01-01 00:00:00")
                .expect("naive space")
                .as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            normalize_to_rfc3339_z("2026-01-01T00:00:10.500")
                .expect("naive frac")
                .as_deref(),
            Some("2026-01-01T00:00:10.5Z")
        );
        assert!(normalize_to_rfc3339_z("not-a-timestamp").is_err());
    }

    async fn fetch_audit_ts(db: &sea_orm::DatabaseConnection, id: Uuid) -> String {
        db.query_one(
            Query::select()
                .column(audit_log::Column::Timestamp)
                .from(audit_log::Entity)
                .and_where(Expr::col(audit_log::Column::Id).eq(id)),
        )
        .await
        .expect("query audit ts")
        .expect("audit row")
        .try_get::<String>("", "timestamp")
        .expect("timestamp string")
    }

    async fn seed_sea_orm_audit_probes(db: &sea_orm::DatabaseConnection) -> (Uuid, Uuid) {
        let whole_id = Uuid::new_v4();
        let frac_id = Uuid::new_v4();
        for (id, action, ts) in [
            (whole_id, "WHOLE", datetime!(2026-01-01 00:00:10 UTC)),
            (frac_id, "FRAC", datetime!(2026-01-01 00:00:10.120 UTC)),
        ] {
            audit_log::ActiveModel {
                id: Set(id),
                api_key_id: Set(None),
                api_key_name: Set("Probe".to_owned()),
                api_key_prefix: Set("prb".to_owned()),
                action: Set(action.to_owned()),
                target_resource: Set(None),
                details: Set(None),
                client_ip: Set("192.0.2.1".to_owned()),
                timestamp: Set(ts),
            }
            .insert(db)
            .await
            .expect("insert audit probe");
        }
        (whole_id, frac_id)
    }

    async fn seed_legacy_rows(db: &sea_orm::DatabaseConnection) -> (Uuid, Uuid, Uuid) {
        let legacy_audit_id = Uuid::new_v4();
        db.execute(
            Query::insert()
                .into_table(audit_log::Entity)
                .columns([
                    audit_log::Column::Id,
                    audit_log::Column::ApiKeyName,
                    audit_log::Column::ApiKeyPrefix,
                    audit_log::Column::Action,
                    audit_log::Column::ClientIp,
                    audit_log::Column::Timestamp,
                ])
                .values_panic([
                    Expr::val(legacy_audit_id),
                    Expr::val("Legacy"),
                    Expr::val("leg"),
                    Expr::val("LEGACY"),
                    Expr::val("192.0.2.2"),
                    Expr::val("2026-01-01 00:00:10.120+00:00"),
                ]),
        )
        .await
        .expect("seed legacy audit");

        let bl_null_id = Uuid::new_v4();
        let bl_set_id = Uuid::new_v4();
        for (id, name, last_test, created, updated) in [
            (
                bl_null_id,
                "bl-null",
                None,
                "2026-01-01T00:00:10+00:00",
                "2026-01-01T00:00:10Z",
            ),
            (
                bl_set_id,
                "bl-set",
                Some("2026-01-01T01:00:10.500+01:00"),
                "2026-01-01T00:00:10.000+00:00",
                "2026-01-01 00:00:10+00:00",
            ),
        ] {
            db.execute(
                Query::insert()
                    .into_table(fw_blocklist::Entity)
                    .columns([
                        fw_blocklist::Column::Id,
                        fw_blocklist::Column::Name,
                        fw_blocklist::Column::Url,
                        fw_blocklist::Column::Enabled,
                        fw_blocklist::Column::SortOrder,
                        fw_blocklist::Column::LastTestAt,
                        fw_blocklist::Column::CreatedAt,
                        fw_blocklist::Column::UpdatedAt,
                    ])
                    .values_panic([
                        Expr::val(id),
                        Expr::val(name),
                        Expr::val("https://example.invalid/list.txt"),
                        Expr::val(true),
                        Expr::val(0_i32),
                        Expr::val(last_test),
                        Expr::val(created),
                        Expr::val(updated),
                    ]),
            )
            .await
            .expect("seed blocklist");
        }

        seed_int_pk_tables(db).await;
        (legacy_audit_id, bl_null_id, bl_set_id)
    }

    async fn seed_int_pk_tables(db: &sea_orm::DatabaseConnection) {
        db.execute(
            Query::insert()
                .into_table(fw_settings::Entity)
                .columns([
                    fw_settings::Column::Id,
                    fw_settings::Column::MainInter,
                    fw_settings::Column::InterOutJson,
                    fw_settings::Column::InterfaceToGoOutsideJson,
                    fw_settings::Column::InternInterfaceHaveAccessAsLocalJson,
                    fw_settings::Column::InterfaceLocalJson,
                    fw_settings::Column::InterfaceWithDhcpJson,
                    fw_settings::Column::InterfaceWithNoRulesJson,
                    fw_settings::Column::DockerNetworkWithInternetAccessJson,
                    fw_settings::Column::DockerNetworkWithAccessJson,
                    fw_settings::Column::IpAutorJson,
                    fw_settings::Column::IpAutorDnatPortTcpJson,
                    fw_settings::Column::IpAutorDnatPortUdpJson,
                    fw_settings::Column::CountryOpenPort,
                    fw_settings::Column::BlockedCountry,
                    fw_settings::Column::BlockedCountry2,
                    fw_settings::Column::DockerEndpoint,
                    fw_settings::Column::OutputDir,
                    fw_settings::Column::ToolsScriptPath,
                    fw_settings::Column::HookReloadName,
                    fw_settings::Column::HookUpdateContainersName,
                    fw_settings::Column::UpdatedAt,
                ])
                .values_panic([
                    Expr::val(1_i32),
                    Expr::val("eth0"),
                    Expr::val("[]"),
                    Expr::val("[]"),
                    Expr::val("[]"),
                    Expr::val("[]"),
                    Expr::val("{}"),
                    Expr::val("[]"),
                    Expr::val("[]"),
                    Expr::val("[]"),
                    Expr::val("[]"),
                    Expr::val("[]"),
                    Expr::val("[]"),
                    Expr::val(""),
                    Expr::val(""),
                    Expr::val(""),
                    Expr::val("tcp://127.0.0.1:2375"),
                    Expr::val("/tmp"),
                    Expr::val("scripts_etc/firewall.tools"),
                    Expr::val("reload"),
                    Expr::val("update"),
                    Expr::val("2026-01-01T00:00:10+00:00"),
                ]),
        )
        .await
        .expect("seed settings");

        db.execute(
            Query::insert()
                .into_table(fw_special_rules::Entity)
                .columns([
                    fw_special_rules::Column::Id,
                    fw_special_rules::Column::ScriptContent,
                    fw_special_rules::Column::UpdatedAt,
                ])
                .values_panic([
                    Expr::val(1_i32),
                    Expr::val("# rules"),
                    Expr::val("2026-01-01 01:00:10.250+01:00"),
                ]),
        )
        .await
        .expect("seed special rules");
    }

    async fn fetch_blocklist_ts(
        db: &sea_orm::DatabaseConnection,
        id: Uuid,
    ) -> (Option<String>, String, String) {
        let row = db
            .query_one(
                Query::select()
                    .columns([
                        fw_blocklist::Column::LastTestAt,
                        fw_blocklist::Column::CreatedAt,
                        fw_blocklist::Column::UpdatedAt,
                    ])
                    .from(fw_blocklist::Entity)
                    .and_where(Expr::col(fw_blocklist::Column::Id).eq(id)),
            )
            .await
            .expect("query blocklist")
            .expect("blocklist row");
        (
            row.try_get::<Option<String>>("", "last_test_at")
                .expect("last_test_at"),
            row.try_get::<String>("", "created_at").expect("created_at"),
            row.try_get::<String>("", "updated_at").expect("updated_at"),
        )
    }

    #[tokio::test]
    async fn sqlite_migration_matches_sea_orm_encoding_is_idempotent_and_preserves_nulls() {
        let db = connect("sqlite::memory:").await.expect("sqlite db");
        Migrator::up(&db, None).await.expect("migrations up");

        let (whole_id, frac_id) = seed_sea_orm_audit_probes(&db).await;
        assert_eq!(fetch_audit_ts(&db, whole_id).await, "2026-01-01T00:00:10Z");
        assert_eq!(
            fetch_audit_ts(&db, frac_id).await,
            "2026-01-01T00:00:10.12Z"
        );

        let (legacy_audit_id, bl_null_id, bl_set_id) = seed_legacy_rows(&db).await;

        let manager = SchemaManager::new(&db);
        up(&manager).await.expect("first normalize");
        up(&manager).await.expect("second normalize");

        assert_eq!(
            fetch_audit_ts(&db, legacy_audit_id).await,
            "2026-01-01T00:00:10.12Z"
        );
        assert_eq!(fetch_audit_ts(&db, whole_id).await, "2026-01-01T00:00:10Z");
        assert_eq!(
            fetch_audit_ts(&db, frac_id).await,
            "2026-01-01T00:00:10.12Z"
        );
        assert_eq!(
            fetch_blocklist_ts(&db, bl_null_id).await,
            (
                None,
                "2026-01-01T00:00:10Z".to_owned(),
                "2026-01-01T00:00:10Z".to_owned()
            )
        );
        assert_eq!(
            fetch_blocklist_ts(&db, bl_set_id).await,
            (
                Some("2026-01-01T00:00:10.5Z".to_owned()),
                "2026-01-01T00:00:10Z".to_owned(),
                "2026-01-01T00:00:10Z".to_owned()
            )
        );

        let settings_ts = db
            .query_one(
                Query::select()
                    .column(fw_settings::Column::UpdatedAt)
                    .from(fw_settings::Entity)
                    .and_where(Expr::col(fw_settings::Column::Id).eq(1_i32)),
            )
            .await
            .expect("query settings")
            .expect("settings row")
            .try_get::<String>("", "updated_at")
            .expect("settings updated_at");
        assert_eq!(settings_ts, "2026-01-01T00:00:10Z");

        let special_ts = db
            .query_one(
                Query::select()
                    .column(fw_special_rules::Column::UpdatedAt)
                    .from(fw_special_rules::Entity)
                    .and_where(Expr::col(fw_special_rules::Column::Id).eq(1_i32)),
            )
            .await
            .expect("query special rules")
            .expect("special rules row")
            .try_get::<String>("", "updated_at")
            .expect("special rules updated_at");
        assert_eq!(special_ts, "2026-01-01T00:00:10.25Z");
    }
}
