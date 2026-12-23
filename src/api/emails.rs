use std::collections::HashMap;

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::Row;

use crate::{
    AppState,
    auth::Project,
    error::{ApiError, ApiResult, Body},
    util,
};

const MAX_SUBJECT: usize = 900;
const MAX_BODY: usize = 500 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    name: String,
    subject: String,
    text: Option<String>,
    html: Option<String>,
    /// Purge rendered content as soon as delivery finishes (use for OTPs).
    #[serde(default)]
    sensitive: bool,
    retention_seconds: Option<u32>,
}

/// Creates or replaces one of this key's templates.
pub async fn put_template(
    Project(key): Project,
    State(state): State<AppState>,
    Body(t): Body<Template>,
) -> ApiResult<StatusCode> {
    key.require("send")?;
    let name_ok = !t.name.is_empty()
        && t.name.len() <= 64
        && t.name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !name_ok {
        return Err(ApiError::invalid("name must be 1-64 letters, digits, - or _"));
    }
    if t.text.is_none() && t.html.is_none() {
        return Err(ApiError::invalid("text or html is required"));
    }
    sqlx::query(
        "INSERT INTO templates (key_id, name, subject, text_body, html_body, sensitive, retention_seconds) \
         VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (key_id, name) DO UPDATE SET subject = excluded.subject, \
         text_body = excluded.text_body, html_body = excluded.html_body, sensitive = excluded.sensitive, \
         retention_seconds = excluded.retention_seconds",
    )
    .bind(key.id)
    .bind(t.name)
    .bind(t.subject)
    .bind(t.text)
    .bind(t.html)
    .bind(t.sensitive)
    .bind(t.retention_seconds)
    .execute(&state.db)
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_templates(Project(key): Project, State(state): State<AppState>) -> ApiResult<Json<Value>> {
    key.require("send")?;
    let rows = sqlx::query("SELECT name, subject, sensitive FROM templates WHERE key_id = ? ORDER BY name")
        .bind(key.id)
        .fetch_all(&state.db)
        .await?;
    let templates: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({ "name": r.get::<String, _>("name"), "subject": r.get::<String, _>("subject"),
                    "sensitive": r.get::<bool, _>("sensitive") })
        })
        .collect();
    Ok(Json(json!({ "templates": templates })))
}

pub async fn delete_template(
    Project(key): Project,
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    key.require("send")?;
    let done = sqlx::query("DELETE FROM templates WHERE key_id = ? AND name = ?")
        .bind(key.id)
        .bind(name)
        .execute(&state.db)
        .await?;
    if done.rows_affected() == 0 {
        return Err(ApiError::not_found());
    }
    Ok(StatusCode::NO_CONTENT)
}

fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Replaces `{{name}}` placeholders in one pass, so values are never re-expanded.
fn render(template: &str, variables: &HashMap<String, String>, html: bool) -> ApiResult<String> {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let Some(length) = rest[start + 2..].find("}}") else {
            break;
        };
        let name = rest[start + 2..start + 2 + length].trim();
        let value = variables
            .get(name)
            .ok_or_else(|| ApiError::invalid(format!("missing template variable '{name}'")))?;
        out.push_str(&rest[..start]);
        if html {
            out.push_str(&escape_html(value))
        } else {
            out.push_str(value)
        }
        if out.len() > MAX_BODY {
            return Err(ApiError::invalid("rendered message is too large"));
        }
        rest = &rest[start + 2 + length + 2..];
    }
    out.push_str(rest);
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendRequest {
    from: String,
    from_name: Option<String>,
    to: String,
    reply_to: Option<String>,
    subject: Option<String>,
    text: Option<String>,
    html: Option<String>,
    template: Option<String>,
    #[serde(default)]
    variables: HashMap<String, String>,
    sensitive: Option<bool>,
    /// Give up if not sent within this time (set it for OTPs).
    expires_in_seconds: Option<u32>,
    retention_seconds: Option<u32>,
}

pub async fn send(
    Project(key): Project,
    State(state): State<AppState>,
    Body(request): Body<SendRequest>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    key.require("send")?;
    let from = util::normalize_email(&request.from).ok_or_else(|| ApiError::invalid("invalid 'from' address"))?;
    let to = util::normalize_email(&request.to).ok_or_else(|| ApiError::invalid("invalid 'to' address"))?;
    let reply_to = match &request.reply_to {
        Some(a) => Some(util::normalize_email(a).ok_or_else(|| ApiError::invalid("invalid 'reply_to' address"))?),
        None => None,
    };
    if !key.allows(&from) {
        return Err(ApiError::forbidden("this key may not send from that address"));
    }
    if sqlx::query("SELECT 1 FROM addresses WHERE email = ?")
        .bind(&from)
        .fetch_optional(&state.db)
        .await?
        .is_none()
    {
        return Err(ApiError::forbidden("'from' is not a registered address"));
    }

    let (subject, text, html, sensitive, retention) = match &request.template {
        Some(name) => {
            if request.subject.is_some() || request.text.is_some() || request.html.is_some() {
                return Err(ApiError::invalid("use either a template or subject/text/html"));
            }
            let row = sqlx::query("SELECT * FROM templates WHERE key_id = ? AND name = ?")
                .bind(key.id)
                .bind(name)
                .fetch_optional(&state.db)
                .await?
                .ok_or_else(|| ApiError::invalid("unknown template"))?;
            let part = |column: &str, is_html: bool| -> ApiResult<Option<String>> {
                row.get::<Option<String>, _>(column)
                    .map(|t| render(&t, &request.variables, is_html))
                    .transpose()
            };
            (
                render(&row.get::<String, _>("subject"), &request.variables, false)?,
                part("text_body", false)?,
                part("html_body", true)?,
                // A request can make a template stricter, never looser.
                row.get::<bool, _>("sensitive") || request.sensitive == Some(true),
                request
                    .retention_seconds
                    .or(row.get::<Option<u32>, _>("retention_seconds")),
            )
        }
        None => (
            request
                .subject
                .ok_or_else(|| ApiError::invalid("subject is required"))?,
            request.text,
            request.html,
            request.sensitive.unwrap_or(false),
            request.retention_seconds,
        ),
    };

    let has_control = |s: &str| s.chars().any(char::is_control);
    if subject.len() > MAX_SUBJECT || has_control(&subject) {
        return Err(ApiError::invalid("subject is too long or contains control characters"));
    }
    if request
        .from_name
        .as_deref()
        .is_some_and(|n| n.len() > 200 || has_control(n))
    {
        return Err(ApiError::invalid("invalid from_name"));
    }
    if text.is_none() && html.is_none() {
        return Err(ApiError::invalid("text or html is required"));
    }
    if text.iter().chain(html.iter()).any(|b| b.len() > MAX_BODY) {
        return Err(ApiError::invalid("message body is too large"));
    }

    let now = util::now();
    let configured = state.config.delivery.expire_seconds;
    let expires_in = request
        .expires_in_seconds
        .map_or(configured, |s| u64::from(s).min(configured));
    let retention = retention.map_or(state.config.retention.outbound_body_seconds, u64::from);
    let id = util::random_token(16);
    let message_id = format!("<{id}@{}>", state.config.server.hostname);

    // Quota and enqueue commit together.
    let mut tx = state.db.begin().await?;
    let counted = sqlx::query(
        "INSERT INTO usage (key_id, day, sent) SELECT ?1, ?2, 1 WHERE ?3 > 0 \
         ON CONFLICT (key_id, day) DO UPDATE SET sent = sent + 1 WHERE sent < ?3",
    )
    .bind(key.id)
    .bind(now / 86_400)
    .bind(key.daily_quota)
    .execute(&mut *tx)
    .await?;
    if counted.rows_affected() == 0 {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "daily sending quota reached",
        ));
    }
    sqlx::query(
        "INSERT INTO outbound (id, key_id, from_addr, from_name, to_addr, reply_to, subject, text_body, html_body, \
         message_id, sensitive, status, next_attempt_at, expires_at, retention_seconds, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(key.id)
    .bind(from)
    .bind(request.from_name)
    .bind(to)
    .bind(reply_to)
    .bind(subject)
    .bind(text)
    .bind(html)
    .bind(message_id)
    .bind(sensitive)
    .bind(now)
    .bind(now + expires_in as i64)
    .bind(retention as i64)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    state.queue_notify.notify_one();
    Ok((StatusCode::ACCEPTED, Json(json!({ "id": id, "status": "queued" }))))
}

pub async fn status(
    Project(key): Project,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    key.require("send")?;
    let row = sqlx::query(
        "SELECT id, status, attempts, next_attempt_at, last_code, last_error, created_at, updated_at \
         FROM outbound WHERE id = ? AND key_id = ?",
    )
    .bind(id)
    .bind(key.id)
    .fetch_optional(&state.db)
    .await?
    .ok_or_else(ApiError::not_found)?;
    let status: String = row.get("status");
    Ok(Json(json!({
        "id": row.get::<String, _>("id"),
        // "sending" is internal: to a caller the message is still queued.
        "status": if status == "sending" { "queued" } else { &status },
        "delivery_confirmed": false,
        "attempts": row.get::<i64, _>("attempts"),
        "next_attempt_at": (status == "deferred").then(|| row.get::<i64, _>("next_attempt_at")),
        "smtp_code": row.get::<Option<i64>, _>("last_code"),
        "error": row.get::<Option<String>, _>("last_error"),
        "created_at": row.get::<i64, _>("created_at"),
        "updated_at": row.get::<i64, _>("updated_at"),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_escapes_html_and_does_not_recurse() {
        let vars = HashMap::from([("a".to_owned(), "<{{b}}>".to_owned())]);
        assert_eq!(render("x {{ a }} y", &vars, false).unwrap(), "x <{{b}}> y");
        assert_eq!(render("{{a}}", &vars, true).unwrap(), "&lt;{{b}}&gt;");
        assert!(render("{{missing}}", &vars, false).is_err());
        assert_eq!(render("open {{ only", &vars, false).unwrap(), "open {{ only");
    }
}
