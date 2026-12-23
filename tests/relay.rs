mod common;
use common::*;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn receiver_refuses_to_relay() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::start(&[]).await;
    let app = App::start(config(dir.path(), relay.addr)).await;
    let key = app.project("a.example", json!({})).await;

    let mut smtp = Smtp::connect(app.server.smtp_addr).await;
    let ehlo = smtp.command("EHLO remote.example").await;
    assert!(!ehlo.contains("AUTH"));
    assert!(smtp.command("AUTH PLAIN AGEAYg==").await.starts_with("502"));
    assert!(smtp.deliver("victim@elsewhere.example", "x").await.starts_with("550"));
    assert!(smtp.deliver("nobody@a.example", "x").await.starts_with("550"));
    // Percent and source-route tricks do not reach another host either.
    assert!(
        smtp.deliver("victim%elsewhere.example@a.example", "x")
            .await
            .starts_with("550")
    );
    assert!(smtp.command("DATA").await.starts_with("503"));
    let (_, list) = app
        .call("GET", "/api/v1/inboxes/hello@a.example/messages", &key, None)
        .await;
    assert!(list["messages"].as_array().unwrap().is_empty());
    assert!(relay.received.lock().unwrap().is_empty());
    app.server.shutdown().await;
}

#[tokio::test]
async fn aliases_catch_all_and_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let relay = Relay::start(&[]).await;
    let app = App::start(config(dir.path(), relay.addr)).await;
    let key = app.project("a.example", json!({})).await;
    let box_id = app.address("box@a.example", json!({ "catch_all": true })).await;
    app.address("sales@a.example", json!({ "alias_of": box_id })).await;

    let mut smtp = Smtp::connect(app.server.smtp_addr).await;
    smtp.command("EHLO remote.example").await;
    assert!(
        smtp.deliver("SALES@A.example", "Subject: 1\r\n\r\nx")
            .await
            .starts_with("250")
    );
    assert!(
        smtp.deliver("anything@a.example", "Subject: 2\r\n\r\nx")
            .await
            .starts_with("250")
    );
    assert!(
        smtp.deliver("hello@a.example", &"long line\r\n".repeat(300))
            .await
            .starts_with("552")
    );
    assert!(
        smtp.command("MAIL FROM:<s@r.example> SIZE=999999")
            .await
            .starts_with("552")
    );

    let (_, list) = app
        .call("GET", "/api/v1/inboxes/box@a.example/messages", &key, None)
        .await;
    assert_eq!(list["messages"].as_array().unwrap().len(), 2);
    app.server.shutdown().await;
}

#[tokio::test]
async fn tls_works_and_injected_commands_are_discarded() {
    let dir = tempfile::tempdir().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert_path, key_path) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let relay = Relay::start(&[]).await;
    let mut c = config(dir.path(), relay.addr);
    c.api.tls_cert = Some(cert_path.clone());
    c.api.tls_key = Some(key_path.clone());
    c.smtp.tls_cert = Some(cert_path.clone());
    c.smtp.tls_key = Some(key_path);
    let app = App::start(c).await;

    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let tls = tokio_rustls::rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        #[allow(deprecated)]
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls));
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost").unwrap();

    // HTTPS health check.
    let tcp = tokio::net::TcpStream::connect(app.server.api_addr).await.unwrap();
    let mut https = connector.connect(name.clone(), tcp).await.unwrap();
    https
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = String::new();
    let _ = https.read_to_string(&mut response).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    // STARTTLS upgrade.
    let mut plain = tokio::net::TcpStream::connect(app.server.smtp_addr).await.unwrap();
    let mut buffer = [0u8; 512];
    assert!(plain.read(&mut buffer).await.unwrap() > 0);
    plain.write_all(b"EHLO r.example\r\n").await.unwrap();
    let n = plain.read(&mut buffer).await.unwrap();
    assert!(String::from_utf8_lossy(&buffer[..n]).contains("STARTTLS"));
    plain.write_all(b"STARTTLS\r\n").await.unwrap();
    let n = plain.read(&mut buffer).await.unwrap();
    assert!(buffer[..n].starts_with(b"220"));
    let mut secure = connector.connect(name, plain).await.unwrap();
    secure.write_all(b"EHLO r.example\r\n").await.unwrap();
    let n = secure.read(&mut buffer).await.unwrap();
    assert!(buffer[..n].starts_with(b"250"));

    // A command smuggled in with STARTTLS closes the connection.
    let mut plain = tokio::net::TcpStream::connect(app.server.smtp_addr).await.unwrap();
    assert!(plain.read(&mut buffer).await.unwrap() > 0);
    plain.write_all(b"STARTTLS\r\nEHLO evil\r\n").await.unwrap();
    let n = plain.read(&mut buffer).await.unwrap_or(0);
    assert_eq!(n, 0, "{}", String::from_utf8_lossy(&buffer[..n]));
    app.server.shutdown().await;
}
