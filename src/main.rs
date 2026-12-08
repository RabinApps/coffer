use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use coffer::config::Config;
use coffer::openbao::TokenSource;
use coffer::{config, server, update};
use std::io::Read;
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

    /// Read Coffer's OpenBao token from stdin at startup and keep it only in
    /// memory. This is the way to run on an untrusted host, where the token
    /// file is refused. Example: `coffer --openbao-token-stdin < token.txt`.
    #[arg(long)]
    openbao_token_stdin: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check for and install newer releases. Runs only when asked.
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
}

#[derive(Debug, Subcommand)]
enum UpdateAction {
    /// Report the installed and latest versions. Makes no changes.
    Check,
    /// Download, verify, and install a release over the current binaries.
    Install {
        /// Install this version instead of the latest (for example 0.2.1).
        #[arg(long)]
        version: Option<String>,
        /// Allow installing a version older than the one running.
        #[arg(long)]
        allow_downgrade: bool,
    },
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
    if let Some(Command::Update { action }) = args.command {
        return match action {
            UpdateAction::Check => update::check().await,
            UpdateAction::Install {
                version,
                allow_downgrade,
            } => update::install(version.as_deref(), allow_downgrade).await,
        };
    }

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
    // Applies to --listen and COFFER_LISTEN too, not only the config file.
    config::check_listen_allowed(&addr, config.allow_remote)?;

    let token = resolve_token(&config, args.openbao_token_stdin)?;
    log_posture(&config, &token);

    let state = server::AppState::new(store, token)?;

    // Best-effort cleanup of processes left by a previous broker instance.
    if let Err(error) = state.processes.cleanup_orphans().await {
        tracing::warn!(%error, "orphan process cleanup failed");
    }

    // Best-effort: renew on startup, then every 12 hours. The config is read
    // again here, so a reload that turned trust off cannot reach a token file.
    match state.config.get() {
        Ok(config) if state.openbao_allowed(&config) => {
            if let Err(error) = state.openbao.renew_self().await {
                tracing::warn!(%error, "initial OpenBao token renewal failed");
            }
        }
        Ok(_) => tracing::error!(
            "token file in use but trusted_host is now false; skipping startup renewal"
        ),
        Err(error) => {
            tracing::error!(error = ?error, "config unreadable; skipping startup renewal")
        }
    }
    tokio::spawn(server::renewal_loop(
        state.clone(),
        Duration::from_secs(12 * 60 * 60),
    ));

    let state_for_shutdown = state.clone();
    #[cfg(unix)]
    let terminate_future = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate_future = std::future::pending::<()>();
    tokio::select! {
        result = server::serve(addr, state) => result,
        _ = tokio::signal::ctrl_c() => {
            if let Err(error) = state_for_shutdown.processes.stop_all().await {
                tracing::warn!(%error, "process shutdown failed");
            }
            Ok(())
        }
        _ = terminate_future => {
            if let Err(error) = state_for_shutdown.processes.stop_all().await {
                tracing::warn!(%error, "process shutdown failed");
            }
            Ok(())
        }
    }
}

/// Chooses where the OpenBao token comes from. A token file is only honoured
/// on a trusted host; otherwise the token must come from stdin at startup.
fn resolve_token(config: &Config, from_stdin: bool) -> Result<TokenSource> {
    match (&config.token_file, from_stdin) {
        (Some(_), true) => {
            anyhow::bail!("set either token_file or --openbao-token-stdin, not both")
        }
        (Some(path), false) if config.trusted_host => Ok(TokenSource::File(path.clone())),
        (Some(_), false) => {
            anyhow::bail!("token_file is refused on an untrusted host; use --openbao-token-stdin")
        }
        (None, true) => {
            let mut raw = zeroize::Zeroizing::new(String::new());
            std::io::stdin()
                .read_to_string(&mut raw)
                .context("read OpenBao token from stdin")?;
            TokenSource::memory(&raw).context("OpenBao token from stdin")
        }
        (None, false) => anyhow::bail!(
            "no OpenBao token source: pass --openbao-token-stdin (or, with trusted_host \
             set to true, set token_file)"
        ),
    }
}

/// Logs the trust posture once at startup, so the operator can see what the
/// configuration allows. Never logs a token or a path.
fn log_posture(config: &Config, token: &TokenSource) {
    let exec_actions: usize = config
        .agents
        .values()
        .flat_map(|agent| agent.secrets.values())
        .flat_map(|secret| secret.actions.values())
        .filter(|action| matches!(action, config::ActionSpec::Exec { .. }))
        .count();
    tracing::info!(
        trusted_host = config.trusted_host,
        openbao_token_source = token.label(),
        exec_actions,
        "host trust posture"
    );
    if !config.trusted_host {
        tracing::warn!(
            "trusted_host is false: the host is treated as untrusted; exec actions need a per-action opt-in"
        );
    }
}
