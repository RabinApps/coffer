use anyhow::{Context, Result};
use clap::Parser;
use coffer::{config, server};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

/// Coffer is a small credential broker. Agents authenticate to it with their
/// own token, ask it to perform a pre-approved action, and get the result back
/// without ever receiving the secret itself.
#[derive(Debug, Parser)]
#[command(name = "coffer", version, about)]
struct Args {
    /// Path to the JSON configuration file.
    #[arg(
        short,
        long,
        env = "COFFER_CONFIG",
        default_value = "~/.openbao/broker/config.json"
    )]
    config: PathBuf,

    /// Override the listen address from the config (for example 0.0.0.0:8300).
    #[arg(long, env = "COFFER_LISTEN")]
    listen: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    let config_path = PathBuf::from(shellexpand::tilde(&args.config.to_string_lossy()).to_string());
    let store = Arc::new(config::ConfigStore::new(config_path));

    // Validate at startup so a broken config never serves traffic.
    let config = store.get().context("load configuration")?;
    let bind = args
        .listen
        .unwrap_or_else(|| format!("{}:{}", config.listen, config.port));
    let addr: SocketAddr = bind
        .parse()
        .with_context(|| format!("invalid listen address: {bind}"))?;

    let state = server::AppState::new(store)?;

    // Best-effort: renew on startup, then every 12 hours.
    if let Err(error) = state.openbao.renew_self().await {
        tracing::warn!(%error, "initial OpenBao token renewal failed");
    }
    tokio::spawn(server::renewal_loop(
        state.clone(),
        Duration::from_secs(12 * 60 * 60),
    ));

    server::serve(addr, state).await
}
