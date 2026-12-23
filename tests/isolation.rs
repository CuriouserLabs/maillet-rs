mod common;
use common::*;
use serde_json::json;

#[tokio::test]
async fn one_project_cannot_touch_another() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::start(&[]).await;
    let app = App::start(config(dir.path(), relay.addr)).await;
    let a = app.project("a.example", json!({})).await;
    let b = app.project("b.example", json!({})).await;

    // Sending as the other project's address.
    assert_eq!(app.send(&a, mail("b.example")).await.0, 403);
    // An in-scope domain but unregistered sender.
    let mut unregistered = mail("a.example");
    unregistered["from"] = json!("ghost@a.example");
    assert_eq!(app.send(&a, unregistered).await.0, 403);

    let (_, sent) = app.send(&b, mail("b.example")).await;
    let email_id = sent["id"].as_str().unwrap();
    assert_eq!(
        app.call("GET", &format!("/api/v1/emails/{email_id}/status"), &a, None)
            .await
            .0,
        404
    );

    let mut smtp = Smtp::connect(app.server.smtp_addr).await;
    smtp.command("EHLO remote.example").await;
    assert!(
        smtp.deliver("hello@b.example", "Subject: secret\r\n\r\ncode")
            .await
            .starts_with("250")
    );

    assert_eq!(
        app.call("GET", "/api/v1/inboxes/hello@b.example/messages", &a, None)
            .await
            .0,
        403
    );
    let (status, list) = app
        .call("GET", "/api/v1/inboxes/hello@b.example/messages", &b, None)
        .await;
    assert_eq!(status, 200);
    let message = format!("/api/v1/messages/{}", list["messages"][0]["id"].as_str().unwrap());
    for method in ["GET", "DELETE"] {
        assert_eq!(app.call(method, &message, &a, None).await.0, 404);
    }
    assert_eq!(app.call("GET", &format!("{message}/raw"), &a, None).await.0, 404);
    let (status, detail) = app.call("GET", &message, &b, None).await;
    assert_eq!((status, detail["subject"].as_str()), (200, Some("secret")));
    assert_eq!(app.call("DELETE", &message, &b, None).await.0, 204);

    // Templates are private to their key.
    let template = json!({ "name": "t", "subject": "s", "text": "x" });
    assert_eq!(app.call("POST", "/api/v1/templates", &b, Some(template)).await.0, 204);
    let using = json!({ "from": "hello@a.example", "to": "u@c.example", "template": "t" });
    assert_eq!(app.send(&a, using).await.0, 422);

    app.server.shutdown().await;
}

#[tokio::test]
async fn authentication_permissions_and_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::start(&[]).await;
    let app = App::start(config(dir.path(), relay.addr)).await;
    let reader = app.project("a.example", json!({ "permissions": ["read"] })).await;

    assert_eq!(app.send("", mail("a.example")).await.0, 401);
    assert_eq!(app.send("ml_wrong", mail("a.example")).await.0, 401);
    assert_eq!(app.send(&reader, mail("a.example")).await.0, 403);
    assert_eq!(app.call("GET", "/api/v1/keys", &reader, None).await.0, 403);
    assert_eq!(app.call("GET", "/api/v1/keys", "mla_wrong", None).await.0, 401);
    // The admin key does not send mail.
    assert_eq!(app.send(ADMIN, mail("a.example")).await.0, 401);

    let (_, keys) = app.call("GET", "/api/v1/keys", ADMIN, None).await;
    assert!(!keys.to_string().contains(&reader), "full keys are never listed");
    let id = keys["keys"][0]["id"].as_i64().unwrap();
    assert_eq!(
        app.call("DELETE", &format!("/api/v1/keys/{id}"), ADMIN, None).await.0,
        204
    );
    assert_eq!(
        app.call("GET", "/api/v1/inboxes/hello@a.example/messages", &reader, None)
            .await
            .0,
        401
    );
    app.server.shutdown().await;
}

#[tokio::test]
async fn quota_and_rate_limit() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::start(&[]).await;
    let app = App::start(config(dir.path(), relay.addr)).await;
    let quota = app.project("a.example", json!({ "daily_quota": 2 })).await;
    let rate = app.project("b.example", json!({ "rate_per_minute": 3 })).await;

    assert_eq!(app.send(&quota, mail("a.example")).await.0, 202);
    assert_eq!(app.send(&quota, mail("a.example")).await.0, 202);
    let (status, body) = app.send(&quota, mail("a.example")).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (429, Some("daily sending quota reached"))
    );

    for _ in 0..3 {
        assert_eq!(app.send(&rate, mail("b.example")).await.0, 202);
    }
    assert_eq!(app.send(&rate, mail("b.example")).await.0, 429);
    app.server.shutdown().await;
}

#[tokio::test]
async fn deleting_an_address_removes_its_mail() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::start(&[]).await;
    let app = App::start(config(dir.path(), relay.addr)).await;
    let key = app.project("a.example", json!({})).await;
    let id = app.address("temp@a.example", json!({})).await;
    let mut smtp = Smtp::connect(app.server.smtp_addr).await;
    smtp.command("EHLO r.example").await;
    smtp.deliver("temp@a.example", "Subject: x\r\n\r\ny").await;
    assert_eq!(
        app.call("DELETE", &format!("/api/v1/addresses/{id}"), ADMIN, None)
            .await
            .0,
        204
    );
    app.address("temp@a.example", json!({})).await;
    let (_, list) = app
        .call("GET", "/api/v1/inboxes/temp@a.example/messages", &key, None)
        .await;
    assert_eq!(list["messages"].as_array().unwrap().len(), 0);
    app.server.shutdown().await;
}
