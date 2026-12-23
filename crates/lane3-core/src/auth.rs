//! Authentication, Argon2id password hashing, CSPRNG session tokens, and RBAC.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::Rng;
use sha2::{Digest, Sha256};

use crate::error::{Lane3Error, Result};
use crate::models::{Role, WorkerProfile};

/// Minimum password length enforced at registration.
pub const MIN_PASSWORD_LEN: usize = 8;

/// Default session lifetime: 12 hours.
pub const DEFAULT_SESSION_TTL_SECS: i64 = 12 * 60 * 60;

/// Default QR signing token lifetime: 15 minutes.
pub const DEFAULT_QR_TTL_SECS: i64 = 15 * 60;

/// Hash a password with Argon2id and a CSPRNG salt.
pub fn hash_password(password: &str) -> Result<String> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(Lane3Error::Validation(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        )));
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|ph| ph.to_string())
        .map_err(|e| Lane3Error::Internal(format!("password hashing failed: {e}")))
}

/// Verify a password against an Argon2id PHC string.
pub fn verify_password(password: &str, password_hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(password_hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Mint a 256-bit CSPRNG URL-safe opaque token.
pub fn mint_opaque_token() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 hex digest of a session or QR token (raw tokens are never stored).
pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Validate email format conservatively without rejecting valid workplace addresses.
pub fn validate_email(email: &str) -> Result<String> {
    let normalized = email.trim().to_ascii_lowercase();
    if normalized.len() < 5 || normalized.len() > 254 {
        return Err(Lane3Error::Validation("enter a valid email address".into()));
    }
    let Some((local, domain)) = normalized.split_once('@') else {
        return Err(Lane3Error::Validation("enter a valid email address".into()));
    };
    if local.is_empty() || domain.is_empty() || !domain.contains('.') || domain.contains('@') {
        return Err(Lane3Error::Validation("enter a valid email address".into()));
    }
    if normalized.chars().any(char::is_whitespace) {
        return Err(Lane3Error::Validation(
            "email must not contain spaces".into(),
        ));
    }
    Ok(normalized)
}

/// Validate display name / typed signature.
pub fn validate_non_empty(value: &str, field: &str, max_len: usize) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(Lane3Error::Validation(format!("{field} is required")));
    }
    if trimmed.chars().count() > max_len {
        return Err(Lane3Error::Validation(format!(
            "{field} must be at most {max_len} characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Ensure the acting worker is authorized to read/act on `target_worker_id`'s data.
pub fn authorize_worker_scope(actor: &WorkerProfile, target_worker_id: &str) -> Result<()> {
    if !actor.active {
        return Err(Lane3Error::Forbidden("account is disabled".into()));
    }
    if actor.id == target_worker_id || actor.role.can_view_other_workers() {
        return Ok(());
    }
    Err(Lane3Error::Forbidden(
        "workers can only access their own records".into(),
    ))
}

/// Ensure the acting worker may create/delete their OWN data (workers cannot delete others' data).
pub fn authorize_self_only(actor: &WorkerProfile, target_worker_id: &str) -> Result<()> {
    if !actor.active {
        return Err(Lane3Error::Forbidden("account is disabled".into()));
    }
    if actor.id == target_worker_id {
        return Ok(());
    }
    Err(Lane3Error::Forbidden(
        "deletion requests may only be submitted for your own data".into(),
    ))
}

/// Ensure the acting worker has one of the required privileged roles.
pub fn authorize_role(
    actor: &WorkerProfile,
    predicate: impl FnOnce(Role) -> bool,
    msg: &str,
) -> Result<()> {
    if !actor.active {
        return Err(Lane3Error::Forbidden("account is disabled".into()));
    }
    if predicate(actor.role) {
        return Ok(());
    }
    Err(Lane3Error::Forbidden(msg.to_string()))
}
