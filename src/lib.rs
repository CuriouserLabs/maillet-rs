pub mod api;
pub mod auth;
pub mod cleanup;
pub mod config;
pub mod db;
pub mod delivery;
pub mod dns;
pub mod error;
pub mod smtp;
pub mod tls;
pub mod util;

use std::{net::SocketAddr, sync::Arc};

use sqlx::SqlitePool;
use tokio::{
    net::TcpListener,
    sync::{Notify, watch},
    task::JoinHandle,
};

use config::Config;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone)]
pub struct AppState {
    pub db: SqlitePool,
    pub config: Arc<Config>,
    pub auth: Arc<auth::Auth>,
    pub queue_notify: Arc<Notify>,
    /// Each background task holds a receiver; a dead task drops it.
    alive: Arc<watch::Sender<()>>,
}

impl AppState {
    fn workers_alive(&self) -> bool {
        // Delivery, cleanup and SMTP receiver.
        self.alive.receiver_count() >= 3
    }
}

pub struct Running {
    pub api_addr: SocketAddr,
    pub smtp_addr: SocketAddr,
    pub db: SqlitePool,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl Running {
    /// Stops accepting work, drains what is in flight and closes the database.
    pub async fn shutdown(self) {
        let _ = self.stop.send(true);
        for task in self.tasks {
            let _ = task.await;
        }
        self.db.close().await;
    }
}

pub async fn start(config: Config) -> Result<Running, BoxError> {
    config.validate()?;
    let config = Arc::new(config);
    let db = db::open(&config.server.database).await?;
    let recovered = db::recover_queue(&db).await?;
    if recovered > 0 {
        tracing::warn!(
            recovered,
            "requeued messages that were mid-send; a duplicate is possible"
        );
    }

    let load_tls = |cert: &Option<std::path::PathBuf>, key: &Option<std::path::PathBuf>| match (cert, key) {
        (Some(c), Some(k)) => tls::acceptor(c, k).map(Some),
        _ => Ok(None),
    };
    let api_tls = load_tls(&config.api.tls_cert, &config.api.tls_key)?;
    let smtp_tls = load_tls(&config.smtp.tls_cert, &config.smtp.tls_key)?;
    let transport = delivery::transport::Transport::new(config.clone())?;

    let api_listener = TcpListener::bind(config.api.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.api.listen))?;
    let smtp_listener = TcpListener::bind(config.smtp.listen)
        .await
        .map_err(|e| format!("cannot listen on {}: {e}", config.smtp.listen))?;
    let api_addr = api_listener.local_addr()?;
    let smtp_addr = smtp_listener.local_addr()?;

    let (alive, _) = watch::channel(());
    let state = AppState {
        db: db.clone(),
        auth: Arc::new(auth::Auth::new(config.admin.key_hash.clone())),
        queue_notify: Arc::new(Notify::new()),
        alive: Arc::new(alive),
        config: config.clone(),
    };
    let (stop, stopped) = watch::channel(false);
    let mut tasks = Vec::new();

    let (token, s, rx) = (state.alive.subscribe(), state.clone(), stopped.clone());
    tasks.push(tokio::spawn(async move {
        let _token = token;
        delivery::run(s, transport, rx).await;
    }));
    let (token, pool, retention, rx) = (
        state.alive.subscribe(),
        db.clone(),
        config.retention.clone(),
        stopped.clone(),
    );
    tasks.push(tokio::spawn(async move {
        let _token = token;
        cleanup::run(pool, retention, rx).await;
    }));
    let (token, s, rx) = (state.alive.subscribe(), state.clone(), stopped.clone());
    tasks.push(tokio::spawn(async move {
        let _token = token;
        smtp::run(s, smtp_listener, smtp_tls, rx).await;
    }));

    let router = api::router(state);
    let mut rx = stopped;
    let signal = async move {
        let _ = rx.wait_for(|stop| *stop).await;
    };
    tasks.push(match api_tls {
        Some(acceptor) => {
            let listener = tls::TlsListener::new(api_listener, acceptor)?;
            tokio::spawn(serve(listener, router, signal))
        }
        None => tokio::spawn(serve(api_listener, router, signal)),
    });

    tracing::info!(%api_addr, %smtp_addr, version = env!("CARGO_PKG_VERSION"), "maillet started");
    Ok(Running {
        api_addr,
        smtp_addr,
        db,
        stop,
        tasks,
    })
}

async fn serve<L>(listener: L, router: axum::Router, signal: impl Future<Output = ()> + Send + 'static)
where
    L: axum::serve::Listener,
    L::Addr: std::fmt::Debug,
{
    let server = axum::serve(listener, router).with_graceful_shutdown(signal);
    if let Err(e) = server.await {
        tracing::error!(error = %e, "API server stopped");
    }
}
