pub mod transport;

use std::{sync::Arc, time::Duration};

use lettre::{
    Address, Message,
    address::Envelope,
    message::{
        Mailbox, MultiPart, SinglePart,
        dkim::{
            DkimCanonicalization, DkimCanonicalizationType, DkimConfig, DkimSigningAlgorithm, DkimSigningKey, dkim_sign,
        },
        header::HeaderName,
    },
};
use sqlx::{Row, sqlite::SqliteRow};
use tokio::{sync::watch, task::JoinSet};

use crate::{AppState, util};
use transport::{Failure, Transport};

/// Delay before the next attempt: base × 2^(attempts-1), capped.
pub fn backoff(base: u64, max: u64, attempts: u32) -> u64 {
    base.saturating_mul(1u64 << attempts.saturating_sub(1).min(32)).min(max)
}

async fn claim(state: &AppState, limit: usize) -> sqlx::Result<Vec<SqliteRow>> {
    let now = util::now();
    sqlx::query(
        "UPDATE outbound SET status = 'sending', attempts = attempts + 1, updated_at = ?1 \
         WHERE id IN (SELECT id FROM outbound WHERE status IN ('queued','deferred') \
         AND next_attempt_at <= ?1 ORDER BY next_attempt_at LIMIT ?2) RETURNING *",
    )
    .bind(now)
    .bind(limit as i64)
    .fetch_all(&state.db)
    .await
}

// relaxed/relaxed: header refolding, by us or in transit, must not break the signature.
fn signing_config(selector: String, domain: String, key: DkimSigningKey) -> DkimConfig {
    // Content-Type is left out: lettre keeps it with the body part, so it cannot be signed here.
    let headers = ["From", "To", "Subject", "Date", "Message-ID", "Reply-To"];
    DkimConfig::new(
        selector,
        domain,
        key,
        headers.map(HeaderName::new_from_ascii_str).to_vec(),
        DkimCanonicalization {
            header: DkimCanonicalizationType::Relaxed,
            body: DkimCanonicalizationType::Relaxed,
        },
    )
}

fn build(row: &SqliteRow) -> Option<(Message, Address)> {
    let from: Address = row.get::<String, _>("from_addr").parse().ok()?;
    let to: Address = row.get::<String, _>("to_addr").parse().ok()?;
    let mut builder = Message::builder()
        .from(Mailbox::new(row.get("from_name"), from))
        .to(Mailbox::new(None, to.clone()))
        .subject(row.get::<Option<String>, _>("subject")?)
        .message_id(Some(row.get("message_id")))
        .date(std::time::UNIX_EPOCH + Duration::from_secs(row.get::<i64, _>("created_at") as u64));
    if let Some(reply_to) = row.get::<Option<String>, _>("reply_to") {
        builder = builder.reply_to(reply_to.parse().ok()?);
    }
    let message = match (
        row.get::<Option<String>, _>("text_body"),
        row.get::<Option<String>, _>("html_body"),
    ) {
        (Some(text), Some(html)) => builder.multipart(MultiPart::alternative_plain_html(text, html)),
        (Some(text), None) => builder.singlepart(SinglePart::plain(text)),
        (None, Some(html)) => builder.singlepart(SinglePart::html(html)),
        (None, None) => return None,
    };
    Some((message.ok()?, to))
}

async fn attempt(state: &AppState, transport: &Transport, row: &SqliteRow) -> Result<(), Failure> {
    let from_addr: String = row.get("from_addr");
    // The key may have been revoked, or the sender removed, while the message waited.
    let sender = sqlx::query(
        "SELECT d.name, d.dkim_selector, d.dkim_private_pem FROM addresses a \
         JOIN domains d ON d.id = a.domain_id JOIN api_keys k ON k.id = ? AND k.revoked_at IS NULL \
         WHERE a.email = ?",
    )
    .bind(row.get::<i64, _>("key_id"))
    .bind(&from_addr)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| Failure::temporary("database error"))?
    .ok_or(Failure::permanent("sender address or API key was removed"))?;

    let (mut message, to) = build(row).ok_or(Failure::permanent("message could not be built"))?;
    let key = DkimSigningKey::new(&sender.get::<String, _>("dkim_private_pem"), DkimSigningAlgorithm::Rsa)
        .map_err(|_| Failure::permanent("DKIM key is unusable"))?;
    let signing = signing_config(sender.get("dkim_selector"), sender.get("name"), key);
    dkim_sign(&mut message, &signing);
    let from: Address = from_addr.parse().map_err(|_| Failure::permanent("invalid sender"))?;
    let envelope = Envelope::new(Some(from), vec![to.clone()]).map_err(|_| Failure::permanent("invalid envelope"))?;
    let limit = Duration::from_secs(state.config.delivery.timeout_seconds * 3);
    tokio::time::timeout(limit, transport.send(&envelope, &message.formatted(), &to))
        .await
        .unwrap_or(Err(Failure::temporary("delivery attempt timed out")))
}

async fn deliver(state: AppState, transport: Arc<Transport>, row: SqliteRow) {
    let id: String = row.get("id");
    let attempts = row.get::<i64, _>("attempts") as u32;
    let expires_at: i64 = row.get("expires_at");
    let delivery = &state.config.delivery;

    let result = if util::now() >= expires_at {
        Err(Failure::permanent("message expired before it could be sent"))
    } else {
        attempt(&state, &transport, &row).await
    };

    let now = util::now();
    let (status, next, code, error) = match result {
        Ok(()) => ("sent", now, None, None),
        Err(f) => {
            let next = now + backoff(delivery.retry_base_seconds, delivery.retry_max_seconds, attempts) as i64;
            if f.permanent || attempts >= delivery.max_attempts {
                ("failed", now, f.code, Some(f.message))
            } else if next >= expires_at {
                (
                    "failed",
                    now,
                    f.code,
                    Some("message would expire before the next retry"),
                )
            } else {
                ("deferred", next, f.code, Some(f.message))
            }
        }
    };
    let done = status != "deferred";
    let purge = done && row.get::<i64, _>("sensitive") != 0;
    let saved = sqlx::query(
        "UPDATE outbound SET status = ?1, next_attempt_at = ?2, last_code = ?3, last_error = ?4, \
         updated_at = ?5, completed_at = CASE WHEN ?6 THEN ?5 END, \
         subject = CASE WHEN ?7 THEN NULL ELSE subject END, \
         text_body = CASE WHEN ?7 THEN NULL ELSE text_body END, \
         html_body = CASE WHEN ?7 THEN NULL ELSE html_body END, \
         from_name = CASE WHEN ?7 THEN NULL ELSE from_name END WHERE id = ?8",
    )
    .bind(status)
    .bind(next)
    .bind(code)
    .bind(error)
    .bind(now)
    .bind(done)
    .bind(purge)
    .bind(&id)
    .execute(&state.db)
    .await;
    match saved {
        Ok(_) => tracing::info!(email_id = %id, status, attempts, code, error, "delivery attempt finished"),
        Err(e) => tracing::error!(email_id = %id, error = %e, "cannot save delivery result"),
    }
}

pub async fn run(state: AppState, transport: Transport, mut shutdown: watch::Receiver<bool>) {
    let transport = Arc::new(transport);
    let limit = state.config.delivery.concurrency;
    let mut tasks = JoinSet::new();
    while !*shutdown.borrow() {
        if tasks.len() < limit {
            match claim(&state, limit - tasks.len()).await {
                Ok(rows) => {
                    for row in rows {
                        tasks.spawn(deliver(state.clone(), transport.clone(), row));
                    }
                }
                Err(e) => tracing::error!(error = %e, "cannot read queue"),
            }
        }
        tokio::select! {
            _ = state.queue_notify.notified() => {}
            Some(_) = tasks.join_next() => {}
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            _ = util::stopped(&mut shutdown) => {}
        }
    }
    // Let in-flight sends finish; anything cut off is recovered at the next start.
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(Duration::from_secs(20), drain).await.is_err() {
        tracing::warn!("stopping with sends in flight; they will be retried");
    }
}

#[cfg(test)]
mod tests {
    use super::backoff;

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(backoff(60, 3600, 1), 60);
        assert_eq!(backoff(60, 3600, 2), 120);
        assert_eq!(backoff(60, 3600, 4), 480);
        assert_eq!(backoff(60, 3600, 20), 3600);
        assert_eq!(backoff(60, 3600, u32::MAX), 3600);
    }
}
