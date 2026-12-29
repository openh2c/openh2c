//! Error types and HTTP responses for `h2c-homed`.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use h2c_core::H2cError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Convenience result alias for `h2c-homed`.
pub type Result<T> = std::result::Result<T, HomeError>;

/// JSON error payload returned by `h2c-homed` APIs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HomeErrorBody {
    pub code: String,
    pub message: String,
}

/// Errors produced by `h2c-homed`.
#[derive(Debug, Error)]
pub enum HomeError {
    #[error("protocol or cryptographic error: {0}")]
    Protocol(#[from] H2cError),

    #[error("authentication required: {0}")]
    Unauthorized(String),

    #[error("access denied (family isolation / capability violation): {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("SQLite database error: {0}")]
    Database(String),

    #[error("storage I/O error: {0}")]
    Io(String),
}

impl From<std::io::Error> for HomeError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value.to_string())
    }
}

impl From<rusqlite::Error> for HomeError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Database(value.to_string())
    }
}

impl IntoResponse for HomeError {
    fn into_response(self) -> Response {
        let (status, code) = match &self {
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::Forbidden(_) | Self::Protocol(H2cError::CapabilityDenied(_)) => {
                (StatusCode::FORBIDDEN, "forbidden")
            }
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            Self::BadRequest(_) | Self::Protocol(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            Self::Database(_) => (StatusCode::BAD_REQUEST, "database_error"),
            Self::Io(_) => (StatusCode::INTERNAL_SERVER_ERROR, "storage_io_error"),
        };

        let body = HomeErrorBody {
            code: code.to_string(),
            message: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}
