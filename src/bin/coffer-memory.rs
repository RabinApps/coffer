use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use coffer::memory::{
    self, config::is_loopback, crypto::Cipher, mcp::McpServer, server::MemoryState,
};
use serde_json::json;
use std::io::Read;
use std::net::SocketAddr;
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

/// Coffer Memory stores non-secret references and context for AI agents.
///
/// Values are encrypted at rest with AES-256-GCM, scoped per agent, and every
/// change is hash-chained into an audit log. Passwords and tokens belong in
/// Coffer/OpenBao; memory stores the reference.
#[derive(Debug, Parser)]
#[command(name = "coffer-memory", version, about)]
struct Args {
    /// Path to the JSON configuration file.
    #[arg(
        short,
        long,
        global = true,
        env = "COFFER_MEMORY_CONFIG",
        default_value = "~/.coffer/memory-config.json"
    )]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTP service (default when no subcommand is given).
    Serve {
        /// Override the listen address (for example 127.0.0.1:8301).
        #[arg(long, env = "COFFER_MEMORY_LISTEN")]
        listen: Option<String>,
    },
    /// Speak MCP over stdin/stdout for one agent.
    Mcp {
        #[arg(long, env = "COFFER_MEMORY_AGENT")]
        agent: String,
        /// Prefer the COFFER_MEMORY_TOKEN environment variable over argv.
        #[arg(long, env = "COFFER_MEMORY_TOKEN", hide_env_values = true)]
        token: String,
    },
    /// Generate a 256-bit AES-256-GCM key file.
    Keygen {
        #[arg(long, default_value = "~/.coffer/memory.key")]
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Print the SHA-512/256 digest of a token read from stdin.
    HashToken,
    /// Validate the configuration, key, and database, then exit.
    Check,
    /// Inspect or seal the audit log.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
}

#[derive(Debug, Subcommand)]
enum AuditAction {
    /// Verify the hash chain and the anchor. Exits non-zero on any mismatch.
    Verify,
    /// Write the anchor from a log that verifies. Use once after upgrading.
    Seal,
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
    let config_path = expand(&args.config);

    match args.command.unwrap_or(Command::Serve { listen: None }) {
        Command::Keygen { out, force } => {
            let out = expand(&out);
            Cipher::generate_key_file(&out, force)?;
            println!("wrote {}", out.display());
            Ok(())
        }
        Command::HashToken => {
            let mut token = String::new();
            std::io::stdin().read_to_string(&mut token)?;
            println!(
                "{}",
                memory::auth::hash_token(token.trim_end_matches(['\r', '\n']))
            );
            Ok(())
        }
        Command::Check => {
            let build = memory::build(&config_path)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "service": "coffer-memory",
                    "version": env!("CARGO_PKG_VERSION"),
                    "crypto": {
                        "at_rest": memory::crypto::SUITE,
                        "post_quantum": true,
                        "token_hash": "sha-512/256",
                        "audit_chain": "sha-512"
                    },
                    "db_path": build.config.db_path,
                    "key_file": build.config.key_file,
                    "audit_log": build.config.audit_log,
                    "agents": build.config.agents.keys().collect::<Vec<_>>(),
                    "listen": format!("{}:{}", build.config.listen, build.config.port),
                }))?
            );
            Ok(())
        }
        Command::Audit { action } => {
            // Config only: `build` would refuse a log whose anchor is out of step,
            // and sealing is the way to bring such a log back.
            let config = memory::load_config(&config_path)?;
            let path = &config.audit_log;
            let verified = match action {
                AuditAction::Verify => memory::audit::verify(path)?,
                AuditAction::Seal => memory::audit::seal(path)?,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "audit_log": path,
                    "entries": verified.entries,
                    "head": verified.head,
                }))?
            );
            Ok(())
        }
        Command::Serve { listen } => {
            let build = memory::build(&config_path)?;
            let bind =
                listen.unwrap_or_else(|| format!("{}:{}", build.config.listen, build.config.port));
            let addr: SocketAddr = bind
                .parse()
                .with_context(|| format!("invalid listen address: {bind}"))?;

            if !addr.ip().is_loopback() {
                tracing::warn!(
                    %addr,
                    "coffer-memory is bound to a non-loopback address; terminate TLS at a \
                     post-quantum-capable proxy and keep the network private"
                );
            } else if !is_loopback(&build.config.listen) {
                tracing::warn!(%addr, "configured listen host is not loopback");
            }

            let state = MemoryState::new(build.config_store, build.store, build.audit);
            memory::server::serve(addr, state).await
        }
        Command::Mcp { agent, token } => {
            let build = memory::build(&config_path)?;
            let agent_config = memory::auth::authenticate_named(&build.config, &agent, &token)
                .ok_or_else(|| anyhow::anyhow!("invalid agent name or token"))?;
            let server = McpServer::new(
                agent,
                agent_config.clone(),
                build.store,
                build.audit,
                build.config.limits.clone(),
            );
            server.run().await
        }
    }
}

fn expand(path: &std::path::Path) -> PathBuf {
    PathBuf::from(shellexpand::tilde(&path.to_string_lossy()).to_string())
}
