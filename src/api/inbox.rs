use axum::{
    Json,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::IntoResponse,
};
use mail_parser::{MessageParser, MimeHeaders};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Row, sqlite::SqliteRow};

use crate::{
    AppState,
    auth::{Key, Project},
    error::{ApiError, ApiResult},
};

#[derive(Deserialize)]
pub struct Page {
    #[serde(default = "default_limit")]
    limit: u32,
    #[serde(default)]
    offset: u32,
}
fn default_limit() -> u32 {
    50
}

fn summary(r: &SqliteRow) -> Value {
    json!({
        "id": r.get::<String, _>("id"),
        "mailbox": r.get::<String, _>("mailbox"),
        "rcpt_to": r.get::<String, _>("rcpt_to"),
        "mail_from": r.get::<String, _>("mail_from"),
        "from": r.get::<Option<String>, _>("header_from"),
        "subject": r.get::<Option<String>, _>("subject"),
        "size": r.get::<i64, _>("size"),
        "received_at": r.get::<i64, _>("received_at"),
    })
}

pub async fn list(
    Project(key): Project,
    State(state): State<AppState>,
    Path(address): Path<String>,
    Query(page): Query<Page>,
) -> ApiResult<Json<Value>> {
    key.require("read")?;
    let address = address.to_ascii_lowercase();
    if !key.allows(&address) {
        return Err(ApiError::forbidden("this key may not read that inbox"));
    }
    let rows = sqlx::query(
        "SELECT id, mailbox, rcpt_to, mail_from, header_from, subject, size, received_at FROM inbound \
         WHERE mailbox = ? ORDER BY received_at DESC, rowid DESC LIMIT ? OFFSET ?",
    )
    .bind(address)
    .bind(page.limit.min(200))
    .bind(page.offset)
    .fetch_all(&state.db)
    .await?;
    Ok(Json(
        json!({ "messages": rows.iter().map(summary).collect::<Vec<_>>() }),
    ))
}

/// Out-of-scope messages look exactly like missing ones.
async fn load(state: &AppState, key: &Key, id: &str) -> ApiResult<SqliteRow> {
    sqlx::query("SELECT * FROM inbound WHERE id = ?")
        .bind(id)
        .fetch_optional(&state.db)
        .await?
        .filter(|r| key.allows(&r.get::<String, _>("mailbox")))
        .ok_or_else(ApiError::not_found)
}

pub async fn detail(
    Project(key): Project,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    key.require("read")?;
    let row = load(&state, &key, &id).await?;
    let raw: Vec<u8> = row.get("raw");
    let mut out = summary(&row);
    if let Some(message) = MessageParser::default().parse(&raw) {
        out["text"] = json!(message.body_text(0));
        out["html"] = json!(message.body_html(0));
        out["attachments"] = message
            .attachments()
            .map(|a| {
                json!({ "name": a.attachment_name(), "size": a.len(),
                        "content_type": a.content_type().map(|c| match c.subtype() {
                            Some(sub) => format!("{}/{sub}", c.ctype()),
                            None => c.ctype().to_owned(),
                        }) })
            })
            .collect();
    }
    Ok(Json(out))
}

pub async fn raw(
    Project(key): Project,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<impl IntoResponse> {
    key.require("read")?;
    let row = load(&state, &key, &id).await?;
    Ok((
        [
            (header::CONTENT_TYPE, "message/rfc822"),
            (header::CONTENT_DISPOSITION, "attachment; filename=\"message.eml\""),
        ],
        row.get::<Vec<u8>, _>("raw"),
    ))
}

pub async fn remove(
    Project(key): Project,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    key.require("delete")?;
    load(&state, &key, &id).await?;
    sqlx::query("DELETE FROM inbound WHERE id = ?")
        .bind(id)
        .execute(&state.db)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
