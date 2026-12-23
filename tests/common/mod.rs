#![allow(dead_code)]
use std::{
    collections::VecDeque,
    net::SocketAddr,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use maillet::{Running, config::*};
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};

pub const ADMIN: &str = "mla_test-admin-key";

/// A scripted SMTP relay. Each message takes the next reply, then "250 ok".
#[derive(Clone)]
pub struct Relay {
    pub addr: SocketAddr,
    pub replies: Arc<Mutex<VecDeque<&'static str>>>,
    pub received: Arc<Mutex<Vec<String>>>,
}

impl Relay {
    pub async fn start(replies: &[&'static str]) -> Relay {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay = Relay {
            addr: listener.local_addr().unwrap(),
            replies: Arc::new(Mutex::new(replies.iter().copied().collect())),
            received: Arc::default(),
        };
        let shared = relay.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(shared.clone().session(stream));
            }
        });
        relay
    }

    async fn session(self, stream: TcpStream) {
        let mut s = BufReader::new(stream);
        let _ = s.write_all(b"220 relay\r\n").await;
        let mut line = String::new();
        let mut data: Option<String> = None;
        loop {
            line.clear();
            if s.read_line(&mut line).await.unwrap_or(0) == 0 {
                return;
            }
            let reply = if let Some(body) = data.as_mut() {
                if line != ".\r\n" {
                    body.push_str(&line);
                    continue;
                }
                self.received.lock().unwrap().push(data.take().unwrap());
                self.replies.lock().unwrap().pop_front().unwrap_or("250 ok")
            } else {
                match line.get(..4).unwrap_or("").to_ascii_uppercase().as_str() {
                    "DATA" => {
                        data = Some(String::new());
                        "354 go"
                    }
                    "QUIT" => "221 bye",
                    _ => "250 ok",
                }
            };
            if s.write_all(format!("{reply}\r\n").as_bytes()).await.is_err() {
                return;
            }
        }
    }
}

pub fn config(dir: &Path, relay: SocketAddr) -> Config {
    let mut c = Config::default();
    c.server.hostname = "mail.test.example".into();
    c.server.database = dir.join("maillet.db");
    c.admin.key_hash = maillet::auth::hash_admin_key(ADMIN);
    c.api.listen = "127.0.0.1:0".parse().unwrap();
    c.smtp.listen = "127.0.0.1:0".parse().unwrap();
    c.smtp.max_message_bytes = 2000;
    c.smtp.timeout_seconds = 5;
    c.delivery.mode = Mode::Relay;
    c.delivery.retry_base_seconds = 1;
    c.delivery.max_attempts = 3;
    c.delivery.timeout_seconds = 5;
    c.delivery.relay = Some(maillet::config::Relay {
        host: "127.0.0.1".into(),
        port: relay.port(),
        tls: RelayTls::None,
        username: None,
        password: None,
    });
    c
}

pub struct App {
    pub server: Running,
    pub http: reqwest::Client,
}

impl App {
    pub async fn start(config: Config) -> App {
        App {
            server: maillet::start(config).await.unwrap(),
            http: reqwest::Client::new(),
        }
    }

    pub async fn call(&self, method: &str, path: &str, key: &str, body: Option<Value>) -> (u16, Value) {
        let url = format!("http://{}{path}", self.server.api_addr);
        let mut request = self.http.request(method.parse().unwrap(), url);
        if !key.is_empty() {
            request = request.bearer_auth(key);
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (status, response.json().await.unwrap_or(Value::Null))
    }

    /// Registers `domain`, `hello@domain` and a key scoped to the domain.
    pub async fn project(&self, domain: &str, extra: Value) -> String {
        let (status, _) = self
            .call("POST", "/api/v1/domains", ADMIN, Some(json!({ "name": domain })))
            .await;
        assert_eq!(status, 201);
        self.address(&format!("hello@{domain}"), json!({})).await;
        let mut body = json!({ "name": domain, "domains": [domain] });
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let (status, key) = self.call("POST", "/api/v1/keys", ADMIN, Some(body)).await;
        assert_eq!(status, 201, "{key}");
        key["key"].as_str().unwrap().to_owned()
    }

    pub async fn address(&self, email: &str, extra: Value) -> i64 {
        let mut body = json!({ "email": email });
        body.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        let (status, value) = self.call("POST", "/api/v1/addresses", ADMIN, Some(body)).await;
        assert_eq!(status, 201, "{value}");
        value["id"].as_i64().unwrap()
    }

    pub async fn send(&self, key: &str, body: Value) -> (u16, Value) {
        self.call("POST", "/api/v1/emails/send", key, Some(body)).await
    }

    pub async fn wait_status(&self, key: &str, id: &str, wanted: &str) -> Value {
        let path = format!("/api/v1/emails/{id}/status");
        for _ in 0..200 {
            let (_, value) = self.call("GET", &path, key, None).await;
            if value["status"] == wanted {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("email {id} never became {wanted}");
    }
}

pub fn mail(domain: &str) -> Value {
    json!({ "from": format!("hello@{domain}"), "to": "user@elsewhere.example", "subject": "Hi", "text": "Body" })
}

/// Minimal SMTP client for poking the receiver.
pub struct Smtp(BufReader<TcpStream>);

impl Smtp {
    pub async fn connect(addr: SocketAddr) -> Smtp {
        let mut s = Smtp(BufReader::new(TcpStream::connect(addr).await.unwrap()));
        assert!(s.read().await.starts_with("220"));
        s
    }

    pub async fn read(&mut self) -> String {
        let mut all = String::new();
        loop {
            let mut line = String::new();
            if self.0.read_line(&mut line).await.unwrap_or(0) == 0 {
                return all;
            }
            all.push_str(&line);
            if line.as_bytes().get(3) != Some(&b'-') {
                return all;
            }
        }
    }

    pub async fn command(&mut self, text: &str) -> String {
        self.0.write_all(format!("{text}\r\n").as_bytes()).await.unwrap();
        self.read().await
    }

    pub async fn deliver(&mut self, to: &str, body: &str) -> String {
        self.command("MAIL FROM:<sender@remote.example>").await;
        let rcpt = self.command(&format!("RCPT TO:<{to}>")).await;
        if !rcpt.starts_with("250") {
            self.command("RSET").await;
            return rcpt;
        }
        assert!(self.command("DATA").await.starts_with("354"));
        self.command(&format!("{body}\r\n.")).await
    }
}
