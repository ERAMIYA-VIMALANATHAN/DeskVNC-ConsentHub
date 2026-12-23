//! Typed error surface for DeskVNC Lane 3.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Lane3Error {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("authentication required")]
    Unauthenticated,

    #[error("invalid email or password")]
    InvalidCredentials,

    #[error("session expired or revoked")]
    SessionExpired,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("consent required: {0}")]
    ConsentRequired(String),

    #[error("recording paused: {0}")]
    Paused(String),

    #[error("control service unavailable: {0}")]
    ControlUnavailable(String),

    #[error("invalid or expired QR token: {0}")]
    InvalidQrToken(String),

    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("internal error: {0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, Lane3Error>;
