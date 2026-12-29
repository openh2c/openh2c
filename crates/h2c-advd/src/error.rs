//! Typed errors and HTTP status mapping for `h2c-advd`.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use h2c_core::H2cError;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Result alias for `h2c-advd` operations.
pub type Result<T> = std::result::Result<T, AdvdError>;

/// Wire error body returned by `h2c-advd` HTTP endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiErrorBody {
    pub code: String,
    pub message: String,
}

/// Errors produced by `h2c-advd` Cloud VLAN registration, route validation, storage, and federation.
#[derive(Debug, Error)]
pub enum AdvdError {
    #[error("protocol verification error: {0}")]
    Protocol(#[from] H2cError),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("domain `{domain}` is already pinned to VlanId {owner_vlan_id}")]
    DomainHijackRejected {
        domain: String,
        owner_vlan_id: String,
    },

    #[error("unauthorized provider control-plane request: {0}")]
    Unauthorized(String),

    #[error("route TTL exceeds server maximum ({ttl_secs}s > {max_ttl_secs}s)")]
    TtlTooLong { ttl_secs: u64, max_ttl_secs: u64 },

    #[error("federation AS_PATH loop detected for provider `{0}`")]
    FederationLoop(String),

    #[error("federation hop limit exhausted")]
    HopLimitExhausted,

    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("HTTP transport error: {0}")]
    Transport(String),
}

impl AdvdError {
    /// Map this error to an appropriate HTTP status code and machine-readable code slug.
    #[must_use]
    pub fn status_and_code(&self) -> (StatusCode, &'static str) {
        match self {
            Self::Protocol(e) => match e {
                H2cError::StaleRouteSequence { .. } => (StatusCode::CONFLICT, "stale_sequence"),
                H2cError::SignatureVerificationFailed(_)
                | H2cError::RevokedEpoch { .. }
                | H2cError::VlanIdMismatch
                | H2cError::KeyBindingMismatch(_) => (StatusCode::FORBIDDEN, "crypto_rejected"),
                H2cError::Expired { .. } | H2cError::NotYetValid { .. } => {
                    (StatusCode::BAD_REQUEST, "invalid_validity_time")
                }
                _ => (StatusCode::BAD_REQUEST, "protocol_error"),
            },
            Self::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Self::DomainHijackRejected { .. } => (StatusCode::FORBIDDEN, "domain_pinned"),
            Self::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            Self::TtlTooLong { .. } => (StatusCode::BAD_REQUEST, "ttl_too_long"),
            Self::FederationLoop(_) => (StatusCode::UNPROCESSABLE_ENTITY, "federation_loop"),
            Self::HopLimitExhausted => (StatusCode::UNPROCESSABLE_ENTITY, "hop_limit_exhausted"),
            Self::BadRequest(_) => (StatusCode::BAD_REQUEST, "bad_request"),
            Self::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, "storage_error"),
            Self::Transport(_) => (StatusCode::BAD_GATEWAY, "upstream_transport_error"),
        }
    }
}

impl IntoResponse for AdvdError {
    fn into_response(self) -> Response {
        let (status, code) = self.status_and_code();
        let body = ApiErrorBody {
            code: code.to_string(),
            message: self.to_string(),
        };
        (status, Json(body)).into_response()
    }
}
