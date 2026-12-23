//! Inbound SMTP. There is no AUTH and no relaying: only local recipients are accepted.
pub mod session;

use std::{sync::Arc, time::Duration};

use tokio::{io::AsyncWriteExt, net::TcpListener, sync::Semaphore, sync::watch, task::JoinSet};
use tokio_rustls::TlsAcceptor;

use crate::AppState;

pub async fn run(
    state: AppState,
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
    mut shutdown: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(state.config.smtp.max_connections));
    let mut sessions = JoinSet::new();
    loop {
        tokio::select! {
            _ = crate::util::stopped(&mut shutdown) => break,
            Some(_) = sessions.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((mut stream, peer)) => {
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        let _ = stream.try_write(b"421 4.3.2 too many connections\r\n");
                        let _ = stream.shutdown().await;
                        continue;
                    };
                    let (state, tls, shutdown) = (state.clone(), tls.clone(), shutdown.clone());
                    sessions.spawn(async move {
                        if let Err(e) = session::handle(state, stream, peer.ip(), tls, shutdown).await {
                            tracing::debug!(%peer, error = %e, "smtp session ended with an error");
                        }
                        drop(slot);
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "smtp accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
    let drain = async { while sessions.join_next().await.is_some() {} };
    let _ = tokio::time::timeout(Duration::from_secs(10), drain).await;
}
