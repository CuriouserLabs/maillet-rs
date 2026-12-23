use std::{net::SocketAddr, path::Path, path::PathBuf};

use serde::Deserialize;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: Server,
    pub api: Api,
    pub admin: Admin,
    pub smtp: Smtp,
    pub delivery: Delivery,
    pub retention: Retention,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Server {
    /// Public host name of this server. Used in HELO, Message-ID and DNS instructions.
    pub hostname: String,
    pub database: PathBuf,
    pub worker_threads: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Api {
    pub listen: SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    /// Allows plain HTTP on a non-loopback address (for example behind a proxy on a private network).
    pub allow_insecure_http: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Admin {
    /// Argon2id hash printed by `maillet admin-key`.
    pub key_hash: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Smtp {
    pub listen: SocketAddr,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub max_message_bytes: usize,
    pub max_connections: usize,
    pub max_recipients: usize,
    pub timeout_seconds: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Direct,
    Relay,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DirectTls {
    Opportunistic,
    Require,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RelayTls {
    Starttls,
    Implicit,
    None,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Delivery {
    pub mode: Mode,
    pub direct_tls: DirectTls,
    pub allow_private_destinations: bool,
    pub concurrency: usize,
    pub max_attempts: u32,
    pub retry_base_seconds: u64,
    pub retry_max_seconds: u64,
    pub expire_seconds: u64,
    pub timeout_seconds: u64,
    pub relay: Option<Relay>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Relay {
    pub host: String,
    pub port: u16,
    #[serde(default = "default_relay_tls")]
    pub tls: RelayTls,
    pub username: Option<String>,
    pub password: Option<String>,
}

fn default_relay_tls() -> RelayTls {
    RelayTls::Starttls
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Relay({}:{})", self.host, self.port)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Retention {
    pub inbound_days: u64,
    pub max_messages_per_mailbox: u64,
    /// How long bodies of completed outbound mail are kept (sensitive ones are purged at once).
    pub outbound_body_seconds: u64,
    pub outbound_log_days: u64,
    pub cleanup_interval_seconds: u64,
}

impl Default for Server {
    fn default() -> Self {
        Self {
            hostname: "localhost".into(),
            database: "data/maillet.db".into(),
            worker_threads: 2,
        }
    }
}
impl Default for Api {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 8080)),
            tls_cert: None,
            tls_key: None,
            allow_insecure_http: false,
        }
    }
}
impl Default for Smtp {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 2525)),
            tls_cert: None,
            tls_key: None,
            max_message_bytes: 5 * 1024 * 1024,
            max_connections: 32,
            max_recipients: 20,
            timeout_seconds: 60,
        }
    }
}
impl Default for Delivery {
    fn default() -> Self {
        Self {
            mode: Mode::Direct,
            direct_tls: DirectTls::Opportunistic,
            allow_private_destinations: false,
            concurrency: 4,
            max_attempts: 8,
            retry_base_seconds: 60,
            retry_max_seconds: 6 * 3600,
            expire_seconds: 48 * 3600,
            timeout_seconds: 60,
            relay: None,
        }
    }
}
impl Default for Retention {
    fn default() -> Self {
        Self {
            inbound_days: 30,
            max_messages_per_mailbox: 1000,
            outbound_body_seconds: 24 * 3600,
            outbound_log_days: 30,
            cleanup_interval_seconds: 60,
        }
    }
}

impl Config {
    /// Reads the TOML file (if given), applies environment overrides and validates.
    pub fn load(path: Option<&Path>) -> Result<Self, String> {
        let mut config: Config = match path {
            Some(path) => {
                let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
                // `message()` omits the source line, which could contain a password.
                toml::from_str(&text).map_err(|e| format!("invalid config: {}", e.message()))?
            }
            None => Config::default(),
        };
        config.apply_env(|name| std::env::var(name).ok())?;
        config.validate()?;
        Ok(config)
    }

    fn apply_env(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<(), String> {
        if let Some(v) = get("MAILLET_HOSTNAME") {
            self.server.hostname = v;
        }
        if let Some(v) = get("MAILLET_DATABASE") {
            self.server.database = v.into();
        }
        if let Some(v) = get("MAILLET_API_LISTEN") {
            self.api.listen = v.parse().map_err(|_| "MAILLET_API_LISTEN is not ip:port")?;
        }
        if let Some(v) = get("MAILLET_SMTP_LISTEN") {
            self.smtp.listen = v.parse().map_err(|_| "MAILLET_SMTP_LISTEN is not ip:port")?;
        }
        if let Some(v) = get("MAILLET_ADMIN_KEY_HASH") {
            self.admin.key_hash = v;
        }
        if let Some(relay) = self.delivery.relay.as_mut() {
            if let Some(v) = get("MAILLET_RELAY_USERNAME") {
                relay.username = Some(v);
            }
            if let Some(v) = get("MAILLET_RELAY_PASSWORD") {
                relay.password = Some(v);
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if !crate::util::valid_domain(&self.server.hostname) && self.server.hostname != "localhost" {
            return Err("server.hostname must be a host name".into());
        }
        if self.admin.key_hash.is_empty() {
            return Err("admin.key_hash is required; generate one with `maillet admin-key`".into());
        }
        argon2::PasswordHash::new(&self.admin.key_hash).map_err(|_| "admin.key_hash is not an Argon2 hash")?;
        if self.api.tls_cert.is_some() != self.api.tls_key.is_some()
            || self.smtp.tls_cert.is_some() != self.smtp.tls_key.is_some()
        {
            return Err("tls_cert and tls_key must be set together".into());
        }
        if self.api.tls_cert.is_none() && !self.api.listen.ip().is_loopback() && !self.api.allow_insecure_http {
            return Err("refusing plain HTTP on a public address: set api.tls_cert/tls_key, \
                        listen on 127.0.0.1, or set api.allow_insecure_http = true"
                .into());
        }
        if self.delivery.mode == Mode::Relay {
            let relay = self
                .delivery
                .relay
                .as_ref()
                .ok_or("delivery.mode = relay needs [delivery.relay]")?;
            let local = matches!(relay.host.as_str(), "localhost" | "127.0.0.1" | "::1");
            if relay.tls == RelayTls::None && !local {
                return Err("relay.tls = none is only allowed for a relay on localhost".into());
            }
        }
        if self.delivery.concurrency == 0 || self.delivery.max_attempts == 0 || self.smtp.max_connections == 0 {
            return Err("concurrency, max_attempts and max_connections must be above 0".into());
        }
        Ok(())
    }
}
