mod common;
use common::*;
use serde_json::json;
use sqlx::Row;

async fn setup(replies: &[&'static str]) -> (tempfile::TempDir, Relay, App, String) {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::start(replies).await;
    let app = App::start(config(dir.path(), relay.addr)).await;
    let key = app.project("a.example", json!({})).await;
    (dir, relay, app, key)
}

#[tokio::test]
async fn temporary_failures_are_retried() {
    let (_dir, relay, app, key) = setup(&["451 busy", "451 busy"]).await;
    let (status, sent) = app.send(&key, mail("a.example")).await;
    assert_eq!(status, 202);
    let done = app.wait_status(&key, sent["id"].as_str().unwrap(), "sent").await;
    assert_eq!(done["attempts"], 3);
    assert_eq!(done["delivery_confirmed"], false);
    let received = relay.received.lock().unwrap().clone();
    assert_eq!(received.len(), 3);
    assert!(received[0].contains("DKIM-Signature:"));
    app.server.shutdown().await;
}

#[tokio::test]
async fn permanent_failures_and_exhausted_retries_fail() {
    let (_dir, relay, app, key) = setup(&["550 no", "451 a", "451 b", "451 c"]).await;
    let (_, first) = app.send(&key, mail("a.example")).await;
    let failed = app.wait_status(&key, first["id"].as_str().unwrap(), "failed").await;
    assert_eq!(
        (failed["attempts"].as_i64(), failed["smtp_code"].as_i64()),
        (Some(1), Some(550))
    );

    let (_, second) = app.send(&key, mail("a.example")).await;
    let failed = app.wait_status(&key, second["id"].as_str().unwrap(), "failed").await;
    assert_eq!(failed["attempts"], 3);
    assert_eq!(relay.received.lock().unwrap().len(), 4);
    app.server.shutdown().await;
}

#[tokio::test]
async fn queue_survives_restart_and_recovers_interrupted_sends() {
    let dir = tempfile::tempdir().unwrap();
    // A relay that is down: the port is bound and then released.
    let down = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let mut first = config(dir.path(), down);
    first.delivery.max_attempts = 50;
    let app = App::start(first).await;
    let key = app.project("a.example", json!({})).await;
    let (_, sent) = app.send(&key, mail("a.example")).await;
    let id = sent["id"].as_str().unwrap().to_owned();
    app.wait_status(&key, &id, "deferred").await;
    app.server.shutdown().await;

    // Pretend the process died in the middle of a send.
    let db = maillet::db::open(&dir.path().join("maillet.db")).await.unwrap();
    sqlx::query("UPDATE outbound SET status = 'sending'")
        .execute(&db)
        .await
        .unwrap();
    db.close().await;

    let relay = Relay::start(&[]).await;
    let app = App::start(config(dir.path(), relay.addr)).await;
    // max_attempts is 3 again, but attempts made so far still count.
    let path = format!("/api/v1/emails/{id}/status");
    for _ in 0..200 {
        if app.call("GET", &path, &key, None).await.1["status"] == "sent" {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert_eq!(app.call("GET", &path, &key, None).await.1["status"], "sent");
    assert_eq!(relay.received.lock().unwrap().len(), 1);
    app.server.shutdown().await;
}

#[tokio::test]
async fn otp_values_do_not_stay_in_the_database() {
    let (dir, relay, app, key) = setup(&[]).await;
    let template = json!({ "name": "otp", "subject": "Code {{code}}", "text": "Your code is {{code}}",
                           "html": "<b>{{code}}</b>", "sensitive": true });
    assert_eq!(app.call("POST", "/api/v1/templates", &key, Some(template)).await.0, 204);
    let (status, sent) = app
        .send(
            &key,
            json!({ "from": "hello@a.example", "to": "u@c.example", "template": "otp",
                            "variables": { "code": "ZQX481516" }, "expires_in_seconds": 300 }),
        )
        .await;
    assert_eq!(status, 202);
    app.wait_status(&key, sent["id"].as_str().unwrap(), "sent").await;
    assert!(relay.received.lock().unwrap()[0].contains("ZQX481516"));

    let row = sqlx::query("SELECT subject, text_body, html_body FROM outbound")
        .fetch_one(&app.server.db)
        .await
        .unwrap();
    for column in ["subject", "text_body", "html_body"] {
        assert!(row.get::<Option<String>, _>(column).is_none());
    }
    app.server.shutdown().await;
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(entry.unwrap().path()).unwrap();
        assert!(!bytes.windows(9).any(|w| w == b"ZQX481516"), "code still on disk");
    }
}

#[tokio::test]
async fn expired_messages_are_not_sent() {
    let (_dir, relay, app, key) = setup(&[]).await;
    let mut body = mail("a.example");
    body["expires_in_seconds"] = json!(0);
    let (_, sent) = app.send(&key, body).await;
    app.wait_status(&key, sent["id"].as_str().unwrap(), "failed").await;
    assert!(relay.received.lock().unwrap().is_empty());
    app.server.shutdown().await;
}

#[tokio::test]
async fn retention_limits_are_applied() {
    let (_dir, _relay, app, key) = setup(&[]).await;
    let mut smtp = Smtp::connect(app.server.smtp_addr).await;
    smtp.command("EHLO r.example").await;
    for i in 0..3 {
        smtp.deliver("hello@a.example", &format!("Subject: {i}\r\n\r\nx")).await;
    }
    let retention = maillet::config::Retention {
        max_messages_per_mailbox: 2,
        ..Default::default()
    };
    maillet::cleanup::run_once(&app.server.db, &retention).await.unwrap();
    let (_, list) = app
        .call("GET", "/api/v1/inboxes/hello@a.example/messages", &key, None)
        .await;
    let subjects: Vec<_> = list["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["subject"].clone())
        .collect();
    assert_eq!(subjects, [json!("2"), json!("1")]);
    app.server.shutdown().await;
}
