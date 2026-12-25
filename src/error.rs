//! Centralized error type mapped to HTTP status codes and JSON envelopes.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Every failure an HTTP handler or domain engine in this crate can return.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// A database operation failed.
    #[error("database error")]
    DbError(#[from] sea_orm::DbErr),
    /// The caller supplied a malformed or invalid payload.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Validation failure carrying structured diagnostic details (e.g. 3-stage script check).
    #[error("validation failed: {message}")]
    ValidationFailed {
        /// Human-readable summary.
        message: String,
        /// Structured diagnostic report.
        report: serde_json::Value,
    },
    /// The caller did not authenticate successfully.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// The caller authenticated but may not perform the requested action.
    #[error("forbidden: {0}")]
    Forbidden(String),
    /// The requested resource does not exist.
    #[error("not found")]
    NotFound,
    /// The request conflicts with existing state.
    #[error("conflict: {0}")]
    Conflict(String),
    /// A request extractor rejected the body with its own status code.
    #[error("body rejected: {1}")]
    BodyRejected(StatusCode, String),
    /// Upstream service (Docker / `simply_hook_executor` / blocklist feed) returned an error.
    #[error("upstream error: {0}")]
    Upstream(String),
    /// An internal failure with no detail safe to disclose to the caller.
    #[error("internal error")]
    Internal,
}

fn is_transient_db_error(err: &sea_orm::DbErr) -> bool {
    use sea_orm::{
        DbErr, RuntimeErr, SqlxError, SqlxMySqlError, SqlxPostgresError, SqlxSqliteError,
    };

    if matches!(err, DbErr::ConnectionAcquire(_)) {
        return true;
    }
    let (DbErr::Conn(runtime) | DbErr::Exec(runtime) | DbErr::Query(runtime)) = err else {
        return false;
    };
    let RuntimeErr::SqlxError(err) = runtime else {
        return false;
    };
    match err.as_ref() {
        SqlxError::PoolTimedOut | SqlxError::PoolClosed => true,
        SqlxError::Database(database) => {
            if let Some(mysql) = database.try_downcast_ref::<SqlxMySqlError>() {
                return is_mysql_contention(mysql.number());
            }
            if let Some(postgres) = database.try_downcast_ref::<SqlxPostgresError>() {
                return matches!(postgres.code(), "55P03" | "40001" | "40P01");
            }
            database.try_downcast_ref::<SqlxSqliteError>().is_some()
                && database.code().is_some_and(|code| {
                    code.parse::<u32>().is_ok_and(|n| matches!(n & 0xff, 5 | 6))
                })
        }
        _ => false,
    }
}

fn is_mysql_contention(number: u16) -> bool {
    matches!(number, 1205 | 1213 | 3572) // Lock wait timeout, deadlock, NOWAIT conflict.
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            Self::DbError(err) => {
                if is_transient_db_error(&err) {
                    tracing::warn!("transient database contention: {err}");
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({ "error": "Database temporarily busy; retry shortly" }),
                    )
                } else {
                    tracing::error!("database error: {err}");
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        json!({ "error": "Internal server error" }),
                    )
                }
            }
            Self::InvalidInput(msg) => (StatusCode::BAD_REQUEST, json!({ "error": msg })),
            Self::ValidationFailed { message, report } => (
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({ "error": message, "validation": report }),
            ),
            Self::Unauthorized(msg) => (StatusCode::UNAUTHORIZED, json!({ "error": msg })),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, json!({ "error": msg })),
            Self::NotFound => (
                StatusCode::NOT_FOUND,
                json!({ "error": "Resource not found" }),
            ),
            Self::Conflict(msg) => (StatusCode::CONFLICT, json!({ "error": msg })),
            Self::BodyRejected(status, msg) => (status, json!({ "error": msg })),
            Self::Upstream(msg) => (StatusCode::BAD_GATEWAY, json!({ "error": msg })),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "Internal server error" }),
            ),
        };
        (status, Json(body)).into_response()
    }
}

impl From<crate::crypto::CryptoError> for AppError {
    fn from(err: crate::crypto::CryptoError) -> Self {
        tracing::error!("crypto error: {err}");
        Self::Internal
    }
}

#[cfg(test)]
mod tests {
    use super::{AppError, is_mysql_contention};
    use axum::{http::StatusCode, response::IntoResponse};
    use sea_orm::{ConnAcquireErr, DbErr, RuntimeErr, SqlxError};
    use std::sync::Arc;

    #[test]
    fn only_typed_contention_errors_return_service_unavailable() {
        for err in [
            DbErr::ConnectionAcquire(ConnAcquireErr::Timeout),
            DbErr::Query(RuntimeErr::SqlxError(Arc::new(SqlxError::PoolTimedOut))),
            DbErr::Exec(RuntimeErr::SqlxError(Arc::new(SqlxError::PoolClosed))),
        ] {
            assert_eq!(
                AppError::DbError(err).into_response().status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let unrelated = DbErr::Custom("database is locked".to_owned());
        assert_eq!(
            AppError::DbError(unrelated).into_response().status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn mysql_uses_native_contention_numbers() {
        for code in [1205, 1213, 3572] {
            assert!(is_mysql_contention(code));
        }
        for code in [5, 261, 1062, 1452] {
            assert!(!is_mysql_contention(code));
        }
    }
}
