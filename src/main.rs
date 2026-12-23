use std::{path::PathBuf, process::ExitCode};

use maillet::{auth, config::Config, util};

const HELP: &str = "maillet - self-hosted email API

USAGE:
  maillet [--config <file>]         run the server
  maillet check [--config <file>]   validate the configuration
  maillet admin-key                 generate an admin key and its hash
  maillet --version

The config file may also be given as MAILLET_CONFIG.
Log level: MAILLET_LOG=error|warn|info|debug (default info).";

fn init_logging() {
    let level = std::env::var("MAILLET_LOG").unwrap_or_default();
    let level = match level.as_str() {
        "error" | "warn" | "debug" => level.as_str(),
        _ => "info",
    };
    // Dependencies stay at warn: their debug output can contain SMTP traffic.
    let filter = tracing_subscriber::EnvFilter::new(format!("warn,maillet={level}"));
    tracing_subscriber::fmt().json().with_env_filter(filter).init();
}

async fn run(config: Config) -> Result<(), maillet::BoxError> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let server = maillet::start(config).await?;
    tokio::select! {
        _ = terminate.recv() => {}
        _ = interrupt.recv() => {}
    }
    tracing::info!("shutting down");
    server.shutdown().await;
    Ok(())
}

fn main() -> ExitCode {
    let mut command = None;
    let mut path = std::env::var_os("MAILLET_CONFIG").map(PathBuf::from);
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{HELP}");
                return ExitCode::SUCCESS;
            }
            "-V" | "--version" => {
                println!("maillet {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "-c" | "--config" => path = args.next().map(PathBuf::from),
            "check" | "admin-key" if command.is_none() => command = Some(arg),
            _ => {
                eprintln!("unknown argument: {arg}\n\n{HELP}");
                return ExitCode::from(2);
            }
        }
    }
    if command.as_deref() == Some("admin-key") {
        let key = util::random_token(32);
        // Keys starting "ml_" are reserved for projects.
        let key = format!("mla_{key}");
        println!("Admin key (keep secret, shown once):\n  {key}\n");
        println!(
            "Put this in your config file:\n  [admin]\n  key_hash = \"{}\"",
            auth::hash_admin_key(&key)
        );
        return ExitCode::SUCCESS;
    }

    let config = match Config::load(path.as_deref()) {
        Ok(config) => config,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    if command.as_deref() == Some("check") {
        println!("configuration ok");
        return ExitCode::SUCCESS;
    }
    init_logging();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(config.server.worker_threads.max(1))
        .max_blocking_threads(8)
        .enable_all()
        .build();
    match runtime.map_err(Into::into).and_then(|rt| rt.block_on(run(config))) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "fatal");
            ExitCode::FAILURE
        }
    }
}
