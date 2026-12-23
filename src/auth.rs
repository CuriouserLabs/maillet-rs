use std::{collections::HashMap, sync::Mutex, time::Instant};

use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::{
    extract::FromRequestParts,
    http::{StatusCode, header, request::Parts},
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use sqlx::Row;
use tokio::sync::Semaphore;

use crate::{AppState, error::ApiError, util};

pub const PERMISSIONS: [&str; 3] = ["send", "read", "delete"];

#[derive(Debug, Clone)]
pub struct Key {
    pub id: i64,
    pub domains: Vec<String>,
    pub addresses: Vec<String>,
    pub permissions: Vec<String>,
    pub rate_per_minute: i64,
    pub daily_quota: i64,
}

impl Key {
    pub fn allows(&self, email: &str) -> bool {
        self.addresses.iter().any(|a| a == email) || self.domains.iter().any(|d| d == util::domain_of(email))
    }
    pub fn require(&self, permission: &str) -> Result<(), ApiError> {
        if self.permissions.iter().any(|p| p == permission) {
            Ok(())
        } else {
            Err(ApiError::forbidden(format!(
                "this key lacks the '{permission}' permission"
            )))
        }
    }
}

pub fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub fn hash_admin_key(token: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(token.as_bytes(), &salt)
        .expect("argon2 default parameters are valid")
        .to_string()
}

pub struct Auth {
    admin_hash: String,
    /// SHA-256 of the admin key once Argon2 has accepted it.
    verified_admin: Mutex<Option<[u8; 32]>>,
    /// One Argon2 computation at a time bounds memory and guessing speed.
    argon_slot: Semaphore,
    buckets: Mutex<HashMap<i64, (f64, Instant)>>,
}

impl Auth {
    pub fn new(admin_hash: String) -> Self {
        Self {
            admin_hash,
            verified_admin: Mutex::new(None),
            argon_slot: Semaphore::new(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    async fn check_admin(&self, token: &str) -> Result<(), ApiError> {
        let hash = digest(token);
        if *self.verified_admin.lock().unwrap() == Some(hash) {
            return Ok(());
        }
        let _slot = self
            .argon_slot
            .try_acquire()
            .map_err(|_| ApiError::new(StatusCode::TOO_MANY_REQUESTS, "try again shortly"))?;
        let (stored, candidate) = (self.admin_hash.clone(), token.to_owned());
        let ok = tokio::task::spawn_blocking(move || {
            PasswordHash::new(&stored)
                .is_ok_and(|h| Argon2::default().verify_password(candidate.as_bytes(), &h).is_ok())
        })
        .await
        .unwrap_or(false);
        if ok {
            *self.verified_admin.lock().unwrap() = Some(hash);
            Ok(())
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            Err(unauthorized())
        }
    }

    /// Token bucket holding one minute of requests.
    fn take_token(&self, key: &Key) -> Result<(), ApiError> {
        let capacity = key.rate_per_minute as f64;
        let now = Instant::now();
        let mut buckets = self.buckets.lock().unwrap();
        let (tokens, last) = buckets.entry(key.id).or_insert((capacity, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * capacity / 60.0).min(capacity);
        *last = now;
        if *tokens < 1.0 {
            return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded"));
        }
        *tokens -= 1.0;
        Ok(())
    }
}

fn unauthorized() -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, "missing or invalid API key")
}

fn bearer(parts: &Parts) -> Result<&str, ApiError> {
    parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|t| !t.is_empty() && t.len() <= 256)
        .ok_or_else(unauthorized)
}

async fn project_key(state: &AppState, token: &str) -> Result<Option<Key>, ApiError> {
    let row = sqlx::query(
        "SELECT id, domains, addresses, permissions, rate_per_minute, daily_quota \
         FROM api_keys WHERE hash = ? AND revoked_at IS NULL",
    )
    .bind(digest(token).to_vec())
    .fetch_optional(&state.db)
    .await?;
    let list = |s: String| serde_json::from_str::<Vec<String>>(&s).unwrap_or_default();
    Ok(row.map(|r| Key {
        id: r.get("id"),
        domains: list(r.get("domains")),
        addresses: list(r.get("addresses")),
        permissions: list(r.get("permissions")),
        rate_per_minute: r.get("rate_per_minute"),
        daily_quota: r.get("daily_quota"),
    }))
}

/// The operator. Manages domains, addresses and keys.
pub struct Admin;

/// A project API key. Sending and reading mail always goes through one.
pub struct Project(pub Key);

impl FromRequestParts<AppState> for Admin {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = bearer(parts)?;
        if token.starts_with("ml_") {
            return Err(ApiError::forbidden("this endpoint needs the admin key"));
        }
        state.auth.check_admin(token).await?;
        Ok(Admin)
    }
}

impl FromRequestParts<AppState> for Project {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let token = bearer(parts)?;
        if !token.starts_with("ml_") {
            return Err(unauthorized());
        }
        let key = project_key(state, token).await?.ok_or_else(unauthorized)?;
        state.auth.take_token(&key)?;
        Ok(Project(key))
    }
}
