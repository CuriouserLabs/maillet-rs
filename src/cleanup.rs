use std::time::Duration;

use sqlx::SqlitePool;
use tokio::sync::watch;

use crate::{config::Retention, util};

pub async fn run_once(db: &SqlitePool, retention: &Retention) -> sqlx::Result<()> {
    let now = util::now();
    let day = 86_400;
    sqlx::query("DELETE FROM inbound WHERE received_at < ?")
        .bind(now - retention.inbound_days as i64 * day)
        .execute(db)
        .await?;
    sqlx::query(
        "DELETE FROM inbound WHERE id IN (SELECT id FROM (SELECT id, ROW_NUMBER() OVER \
         (PARTITION BY mailbox ORDER BY received_at DESC, rowid DESC) AS n FROM inbound) WHERE n > ?)",
    )
    .bind(retention.max_messages_per_mailbox as i64)
    .execute(db)
    .await?;
    sqlx::query(
        "UPDATE outbound SET subject = NULL, text_body = NULL, html_body = NULL, from_name = NULL \
         WHERE completed_at IS NOT NULL AND completed_at + retention_seconds <= ? \
         AND (subject IS NOT NULL OR text_body IS NOT NULL OR html_body IS NOT NULL)",
    )
    .bind(now)
    .execute(db)
    .await?;
    sqlx::query("DELETE FROM outbound WHERE completed_at < ?")
        .bind(now - retention.outbound_log_days as i64 * day)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM usage WHERE day < ?")
        .bind(now / day - 7)
        .execute(db)
        .await?;
    // Purged values would otherwise linger in the write-ahead log.
    sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)").execute(db).await?;
    Ok(())
}

pub async fn run(db: SqlitePool, retention: Retention, mut shutdown: watch::Receiver<bool>) {
    let mut tick = tokio::time::interval(Duration::from_secs(retention.cleanup_interval_seconds.max(1)));
    loop {
        tokio::select! {
            _ = tick.tick() => {
                if let Err(e) = run_once(&db, &retention).await {
                    tracing::warn!(error = %e, "cleanup failed");
                }
            }
            _ = util::stopped(&mut shutdown) => break,
        }
    }
}
