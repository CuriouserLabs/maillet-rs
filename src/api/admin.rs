use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rand::rngs::OsRng;
use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey, pkcs8::EncodePublicKey};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    auth::{Admin, PERMISSIONS, digest},
    dns,
    error::{ApiError, ApiResult, Body},
    util,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewDomain {
    name: String,
}

fn generate_dkim() -> Result<(String, String), ()> {
    let key = RsaPrivateKey::new(&mut OsRng, 2048).map_err(drop)?;
    let private = key.to_pkcs1_pem(Default::default()).map_err(drop)?;
    let public = key.to_public_key().to_public_key_der().map_err(drop)?;
    Ok((private.to_string(), STANDARD.encode(public.as_bytes())))
}

pub async fn create_domain(
    _: Admin,
    State(state): State<AppState>,
    Body(body): Body<NewDomain>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let name = body.name.trim_end_matches('.').to_ascii_lowercase();
    if !util::valid_domain(&name) {
        return Err(ApiError::invalid("name must be a domain such as example.com"));
    }
    let (private, public) = tokio::task::spawn_blocking(generate_dkim)
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| ApiError::internal("DKIM key generation"))?;
    let id = sqlx::query(
        "INSERT INTO domains (name, dkim_selector, dkim_private_pem, dkim_public_b64, created_at) VALUES (?, 'maillet', ?, ?, ?)",
    )
    .bind(&name)
    .bind(private)
    .bind(&public)
    .bind(util::now())
    .execute(&state.db)
    .await?
    .last_insert_rowid();
    let records = dns::instructions(&state.config, &name, "maillet", &public);
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "name": name, "dns": records })),
    ))
}

pub async fn list_domains(_: Admin, State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let rows = sqlx::query("SELECT id, name, catch_all_address_id FROM domains ORDER BY name")
        .fetch_all(&state.db)
        .await?;
    let domains: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({ "id": r.get::<i64, _>("id"), "name": r.get::<String, _>("name"),
                    "catch_all_address_id": r.get::<Option<i64>, _>("catch_all_address_id") })
        })
        .collect();
    Ok(Json(json!({ "domains": domains })))
}

pub async fn domain_dns(_: Admin, State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<Json<Value>> {
    let row = sqlx::query("SELECT name, dkim_selector, dkim_public_b64 FROM domains WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(dns::instructions(
        &state.config,
        row.get("name"),
        row.get("dkim_selector"),
        row.get("dkim_public_b64"),
    )))
}

pub async fn delete_domain(_: Admin, State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    // Mail goes with its mailbox, so a re-created address never sees old messages.
    sqlx::query("DELETE FROM inbound WHERE mailbox IN (SELECT email FROM addresses WHERE domain_id = ?)")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let done = sqlx::query("DELETE FROM domains WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAddress {
    email: String,
    /// Deliver to this existing address instead of having an inbox.
    alias_of: Option<i64>,
    /// Receive mail for any unknown address on the domain.
    #[serde(default)]
    catch_all: bool,
}

pub async fn create_address(
    _: Admin,
    State(state): State<AppState>,
    Body(body): Body<NewAddress>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let email = util::normalize_email(&body.email).ok_or_else(|| ApiError::invalid("invalid email address"))?;
    let mut tx = state.db.begin().await?;
    // Take the write lock first so the checks below cannot go stale.
    sqlx::query("UPDATE domains SET name = name WHERE name = ?")
        .bind(util::domain_of(&email))
        .execute(&mut *tx)
        .await?;
    let domain_id: i64 = sqlx::query("SELECT id FROM domains WHERE name = ?")
        .bind(util::domain_of(&email))
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| ApiError::invalid("register the domain first"))?
        .get("id");
    if let Some(target) = body.alias_of {
        let ok = sqlx::query("SELECT 1 FROM addresses WHERE id = ? AND alias_of IS NULL")
            .bind(target)
            .fetch_optional(&mut *tx)
            .await?
            .is_some();
        if !ok {
            return Err(ApiError::invalid(
                "alias_of must be an existing address that is not itself an alias",
            ));
        }
    }
    let id = sqlx::query("INSERT INTO addresses (domain_id, email, alias_of, created_at) VALUES (?, ?, ?, ?)")
        .bind(domain_id)
        .bind(&email)
        .bind(body.alias_of)
        .bind(util::now())
        .execute(&mut *tx)
        .await?
        .last_insert_rowid();
    if body.catch_all {
        sqlx::query("UPDATE domains SET catch_all_address_id = ? WHERE id = ?")
            .bind(id)
            .bind(domain_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "email": email, "alias_of": body.alias_of, "catch_all": body.catch_all })),
    ))
}

pub async fn list_addresses(_: Admin, State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let rows = sqlx::query(
        "SELECT a.id, a.email, a.alias_of, d.catch_all_address_id IS a.id AS catch_all \
         FROM addresses a JOIN domains d ON d.id = a.domain_id ORDER BY a.email",
    )
    .fetch_all(&state.db)
    .await?;
    let addresses: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({ "id": r.get::<i64, _>("id"), "email": r.get::<String, _>("email"),
                    "alias_of": r.get::<Option<i64>, _>("alias_of"), "catch_all": r.get::<bool, _>("catch_all") })
        })
        .collect();
    Ok(Json(json!({ "addresses": addresses })))
}

pub async fn delete_address(_: Admin, State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let mut tx = state.db.begin().await?;
    sqlx::query("DELETE FROM inbound WHERE mailbox IN (SELECT email FROM addresses WHERE id = ?1 OR alias_of = ?1)")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    let done = sqlx::query("DELETE FROM addresses WHERE id = ?")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn default_permissions() -> Vec<String> {
    PERMISSIONS.map(String::from).to_vec()
}
fn default_rate() -> i64 {
    60
}
fn default_quota() -> i64 {
    1000
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewKey {
    name: String,
    #[serde(default)]
    domains: Vec<String>,
    #[serde(default)]
    addresses: Vec<String>,
    #[serde(default = "default_permissions")]
    permissions: Vec<String>,
    #[serde(default = "default_rate")]
    rate_per_minute: i64,
    #[serde(default = "default_quota")]
    daily_quota: i64,
}

pub async fn create_key(
    _: Admin,
    State(state): State<AppState>,
    Body(body): Body<NewKey>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if body.name.trim().is_empty() || body.name.len() > 100 {
        return Err(ApiError::invalid("name must be 1 to 100 characters"));
    }
    if body.domains.is_empty() && body.addresses.is_empty() {
        return Err(ApiError::invalid("assign at least one domain or address"));
    }
    if !(1..=100_000).contains(&body.rate_per_minute) || body.daily_quota < 0 {
        return Err(ApiError::invalid(
            "rate_per_minute must be 1-100000 and daily_quota 0 or more",
        ));
    }
    if body.permissions.iter().any(|p| !PERMISSIONS.contains(&p.as_str())) {
        return Err(ApiError::invalid("permissions must be from: send, read, delete"));
    }
    let mut domains = Vec::new();
    for domain in &body.domains {
        let domain = domain.to_ascii_lowercase();
        if sqlx::query("SELECT 1 FROM domains WHERE name = ?")
            .bind(&domain)
            .fetch_optional(&state.db)
            .await?
            .is_none()
        {
            return Err(ApiError::invalid(format!("unknown domain {domain}")));
        }
        domains.push(domain);
    }
    let mut addresses = Vec::new();
    for address in &body.addresses {
        let address = address.to_ascii_lowercase();
        if sqlx::query("SELECT 1 FROM addresses WHERE email = ?")
            .bind(&address)
            .fetch_optional(&state.db)
            .await?
            .is_none()
        {
            return Err(ApiError::invalid(format!("unknown address {address}")));
        }
        addresses.push(address);
    }
    let token = format!("ml_{}", util::random_token(32));
    let prefix = token[..9].to_owned();
    let id = sqlx::query(
        "INSERT INTO api_keys (name, hash, prefix, domains, addresses, permissions, rate_per_minute, daily_quota, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(body.name.trim())
    .bind(digest(&token).to_vec())
    .bind(&prefix)
    .bind(json!(domains).to_string())
    .bind(json!(addresses).to_string())
    .bind(json!(body.permissions).to_string())
    .bind(body.rate_per_minute)
    .bind(body.daily_quota)
    .bind(util::now())
    .execute(&state.db)
    .await?
    .last_insert_rowid();
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "key": token, "note": "Store this key now. It cannot be shown again." })),
    ))
}

pub async fn list_keys(_: Admin, State(state): State<AppState>) -> ApiResult<Json<Value>> {
    let rows = sqlx::query("SELECT * FROM api_keys ORDER BY id")
        .fetch_all(&state.db)
        .await?;
    let list = |s: String| serde_json::from_str::<Value>(&s).unwrap_or(Value::Null);
    let keys: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({ "id": r.get::<i64, _>("id"), "name": r.get::<String, _>("name"),
                    "prefix": r.get::<String, _>("prefix"), "domains": list(r.get("domains")),
                    "addresses": list(r.get("addresses")), "permissions": list(r.get("permissions")),
                    "rate_per_minute": r.get::<i64, _>("rate_per_minute"),
                    "daily_quota": r.get::<i64, _>("daily_quota"),
                    "revoked": r.get::<Option<i64>, _>("revoked_at").is_some() })
        })
        .collect();
    Ok(Json(json!({ "keys": keys })))
}

pub async fn revoke_key(_: Admin, State(state): State<AppState>, Path(id): Path<i64>) -> ApiResult<StatusCode> {
    let done = sqlx::query("UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
        .bind(util::now())
        .bind(id)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}
