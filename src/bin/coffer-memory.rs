use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use coffer::memory::{
    self, config::is_loopback, crypto::Cipher, mcp::McpServer, server::MemoryState,
};
use coffer::openbao::{OpenBaoClient, TokenSource};
use serde_json::json;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

/// Printed once on stdout when `serve` binds port 0, followed by the bound
/// address (for example `COFFER_MEMORY_LISTENING 127.0.0.1:54321`).
const LISTENING_LINE: &str = "COFFER_MEMORY_LISTENING";

/// Resolves on Ctrl-C or SIGTERM, matching the shutdown of `server::serve`.
async fn ctrl_c_or_terminate() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
}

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

    /// Read the memory passphrase from stdin, the key source on a host that
    /// keeps no key file. Use `read -rs` so it never reaches argv or history:
    /// `read -rs P && printf '%s\n' "$P" | coffer-memory --passphrase-stdin serve`.
    /// Not supported by `mcp`, whose protocol uses stdin.
    #[arg(long, global = true)]
    passphrase_stdin: bool,

    /// Read an OpenBao token from stdin and use it once, at startup, to fetch
    /// the passphrase named by `passphrase_openbao` in the config. The token
    /// stays in memory and is never written to disk. Applies to serve, check,
    /// migrate, export and import. Not supported with --passphrase-stdin.
    #[arg(long, global = true)]
    openbao_token_stdin: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the HTTP service (default when no subcommand is given).
    ///
    /// Binding a non-loopback address requires `allow_remote` in the config.
    Serve {
        /// Override the listen address (for example 127.0.0.1:8301). Refused
        /// when it is non-loopback and `allow_remote` is false.
        #[arg(long, env = "COFFER_MEMORY_LISTEN")]
        listen: Option<String>,
    },
    /// Speak MCP over stdin/stdout for one agent.
    ///
    /// The agent token is read from, in order: --token-file, --token
    /// (deprecated), then the COFFER_MEMORY_TOKEN environment variable.
    /// Prefer --token-file or the environment variable: argv values are
    /// visible to other users in process listings (ps).
    Mcp {
        #[arg(long, env = "COFFER_MEMORY_AGENT")]
        agent: String,
        /// Read the agent token from a file (trailing newline trimmed). The
        /// file must not be readable by group or others (chmod 600).
        #[arg(long, value_name = "PATH", conflicts_with = "token")]
        token_file: Option<PathBuf>,
        /// DEPRECATED: pass the agent token on argv. Argv tokens are visible
        /// in process listings. Use --token-file or COFFER_MEMORY_TOKEN.
        #[arg(long, value_name = "TOKEN", hide_env_values = true)]
        token: Option<String>,
        /// Forward tool calls to a running `serve` at this base URL, instead of
        /// opening the store here. Use this on an untrusted host, where the
        /// key lives only in `serve`. Must be https, or http to loopback. Put
        /// the URL of a Cloudflare tunnel here for a remote agent.
        #[arg(long, value_name = "URL", env = "COFFER_MEMORY_UPSTREAM")]
        upstream: Option<String>,
    },
    /// Generate a 256-bit AES-256-GCM key file. For trusted hosts only: a key
    /// file on the same machine as the database exposes every value to anyone
    /// with host access. Untrusted hosts use --passphrase-stdin instead.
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
    /// Re-seal memories written by 0.1.0 under the current AAD. Safe to re-run.
    Migrate,
    /// Move a key-file database to passphrase protection. Needs the current
    /// key_file in the config, so run it once on the trusted host with
    /// trusted_host set to true and --passphrase-stdin. Afterwards, remove
    /// key_file from the config and keep the old key off-host for as long as a
    /// database backup taken before the rekey exists: this command reseals only
    /// the configured database, not its backups.
    Rekey {
        /// Required. Confirms the passphrase is the new key source.
        #[arg(long)]
        to_passphrase: bool,
    },
    /// Generate a recipient key pair (X25519 + ML-KEM-768) and a sender
    /// signing key pair (ML-DSA-65).
    ///
    /// Secret files are mode 0600. Share only the public files: the recipient
    /// public key goes to exporters, the sender public key goes to importers.
    ExportKeygen {
        /// Recipient secret key (decrypts exports). Keep private.
        #[arg(long, value_name = "PATH")]
        secret_out: PathBuf,
        /// Recipient public key (given to the exporting machine).
        #[arg(long, value_name = "PATH")]
        public_out: PathBuf,
        /// Sender signing secret key (signs exports). Keep private.
        #[arg(long, value_name = "PATH")]
        sign_secret_out: PathBuf,
        /// Sender signing public key (given to the importing machine).
        #[arg(long, value_name = "PATH")]
        sign_public_out: PathBuf,
        /// Overwrite existing files. Without it, existing files are refused.
        #[arg(long)]
        force: bool,
    },
    /// Export one agent's memories, sealed to a recipient public key and
    /// signed with the sender's signing secret key.
    Export {
        #[arg(long)]
        agent: String,
        /// Recipient public key from `export-keygen --public-out`.
        #[arg(long, value_name = "PATH")]
        recipient: PathBuf,
        /// Sender signing secret key from `export-keygen --sign-secret-out`.
        #[arg(long, value_name = "PATH")]
        sign_key: PathBuf,
        #[arg(long, value_name = "PATH")]
        out: PathBuf,
        /// Replace an existing file at --out. Refused by default.
        #[arg(long)]
        force: bool,
    },
    /// Import a sealed export into one agent's scope. Refused unless the
    /// signature verifies under --sender; nothing is written before that.
    Import {
        #[arg(long)]
        agent: String,
        /// Recipient secret key from `export-keygen --secret-out`.
        #[arg(long, value_name = "PATH")]
        key: PathBuf,
        /// Sender signing public key from `export-keygen --sign-public-out`.
        #[arg(long, value_name = "PATH")]
        sender: PathBuf,
        #[arg(long, value_name = "PATH")]
        from: PathBuf,
    },
    /// Inspect or seal the audit log.
    Audit {
        #[command(subcommand)]
        action: AuditAction,
    },
}

#[derive(Debug, Subcommand)]
enum AuditAction {
    /// Verify the hash chain and the anchor. Exits non-zero on any mismatch.
    ///
    /// The anchor is a file on this host, so an attacker who can write the log
    /// can usually rewrite the anchor too. Pass `--expect-head` with a head
    /// hash you copied off the host, to check the log against that instead.
    Verify {
        /// Head hash recorded off-host (the `head` field from an earlier run).
        #[arg(long, value_name = "HEX")]
        expect_head: Option<String>,
    },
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
    if args.passphrase_stdin && matches!(args.command, Some(Command::HashToken)) {
        anyhow::bail!(
            "hash-token reads the token from stdin, so it cannot also read --passphrase-stdin"
        );
    }
    if args.passphrase_stdin && matches!(args.command, Some(Command::Mcp { .. })) {
        anyhow::bail!(
            "mcp cannot read a passphrase from stdin, because stdin carries the MCP protocol; \
             on an untrusted host, use --upstream to forward calls to a running serve"
        );
    }
    let needs_store = match args.command.as_ref() {
        None => true,
        Some(command) => opens_store(command),
    };
    if args.openbao_token_stdin && !needs_store {
        anyhow::bail!(
            "--openbao-token-stdin only applies to serve, check, migrate, export and import"
        );
    }
    if args.openbao_token_stdin && args.passphrase_stdin {
        anyhow::bail!(
            "--openbao-token-stdin and --passphrase-stdin both read stdin; use one passphrase source"
        );
    }
    let passphrase = if args.passphrase_stdin {
        Some(read_passphrase()?)
    } else if needs_store {
        fetch_startup_passphrase(&config_path, args.openbao_token_stdin).await?
    } else {
        None
    };
    let passphrase_ref: Option<&str> = passphrase.as_ref().map(|value| value.as_str());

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
            let build = memory::build_with_passphrase(&config_path, passphrase_ref)?;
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
                    "legacy_memories": build.store.legacy_count()?,
                    "agents": build.config.agents.keys().collect::<Vec<_>>(),
                    "listen": format!("{}:{}", build.config.listen, build.config.port),
                }))?
            );
            Ok(())
        }
        Command::Rekey { to_passphrase } => {
            if !to_passphrase {
                anyhow::bail!("pass --to-passphrase to confirm the move to passphrase protection");
            }
            let passphrase = passphrase
                .as_ref()
                .context("rekey needs --passphrase-stdin for the new passphrase")?;
            let config = memory::load_config(&config_path)?;
            let audit =
                memory::audit::AuditLog::open(&config.audit_log).context("open audit log")?;
            // The attempt is recorded before anything changes. If that record
            // cannot be written, the database is left as it was.
            audit
                .append(json!({ "event": "memory_rekey", "status": "started" }))
                .await?;
            let resealed = match memory::rekey_to_passphrase(&config_path, passphrase) {
                Ok(resealed) => resealed,
                Err(error) => {
                    let _ = audit
                        .append(json!({ "event": "memory_rekey", "status": "failed" }))
                        .await;
                    return Err(error);
                }
            };
            audit
                .append(json!({
                    "event": "memory_rekey",
                    "resealed": resealed,
                    "status": "ok",
                    "next": "keep this key file, mode 600, off-host: it is required to read any pre-rekey database backup, including backups created by a separate migration procedure, which this rekey does not re-seal. Do not delete every copy of the old key while such a backup exists",
                }))
                .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "resealed": resealed,
                    "next": "remove key_file from the config and keep the old key file, mode 600, off-host for as long as a pre-rekey database backup exists; this rekey does not re-seal backups",
                }))?
            );
            Ok(())
        }
        Command::Migrate => {
            let build = memory::build_with_passphrase(&config_path, passphrase_ref)?;
            let before = build.store.legacy_count()?;
            let rewritten = build.store.migrate_legacy()?;
            build
                .audit
                .append(json!({
                    "event": "memory_migrate",
                    "rewritten": rewritten,
                    "status": "ok",
                }))
                .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "legacy_before": before,
                    "rewritten": rewritten,
                    "legacy_after": build.store.legacy_count()?,
                }))?
            );
            Ok(())
        }
        Command::ExportKeygen {
            secret_out,
            public_out,
            sign_secret_out,
            sign_public_out,
            force,
        } => {
            memory::export::generate_recipient_keys(
                &secret_out,
                &public_out,
                &sign_secret_out,
                &sign_public_out,
                force,
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "secret_key": secret_out,
                    "public_key": public_out,
                    "sign_secret_key": sign_secret_out,
                    "sign_public_key": sign_public_out,
                }))?
            );
            Ok(())
        }
        Command::Export {
            agent,
            recipient,
            sign_key,
            out,
            force,
        } => {
            let build = memory::build_with_passphrase(&config_path, passphrase_ref)?;
            let envelope =
                memory::export::export_agent(&build.store, &agent, &recipient, &sign_key)?;
            // The export must never replace an input it depends on.
            let mut protected: Vec<&Path> = vec![
                recipient.as_path(),
                sign_key.as_path(),
                config_path.as_path(),
                build.config.db_path.as_path(),
                build.config.audit_log.as_path(),
            ];
            if let Some(key_file) = &build.config.key_file {
                protected.push(key_file.as_path());
            }
            memory::export::write_export(&out, &envelope, force, &protected)?;
            build
                .audit
                .append(json!({
                    "event": "memory_export",
                    "agent": agent,
                    "status": "ok",
                }))
                .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "ok": true, "agent": agent, "out": out }))?
            );
            Ok(())
        }
        Command::Import {
            agent,
            key,
            sender,
            from,
        } => {
            let build = memory::build_with_passphrase(&config_path, passphrase_ref)?;
            // The attempt is recorded durably before any row is committed. If
            // that record cannot be written, nothing is imported.
            build
                .audit
                .append(json!({
                    "event": "memory_import",
                    "agent": agent,
                    "status": "started",
                }))
                .await?;
            let written =
                match memory::export::import_agent(&build.store, &agent, &key, &from, &sender) {
                    Ok(written) => written,
                    Err(error) => {
                        // The started entry stands alone; no success is recorded.
                        let _ = build
                            .audit
                            .append(json!({
                                "event": "memory_import",
                                "agent": agent,
                                "status": "failed",
                            }))
                            .await;
                        return Err(error);
                    }
                };
            build
                .audit
                .append(json!({
                    "event": "memory_import",
                    "agent": agent,
                    "written": written,
                    "status": "ok",
                }))
                .await?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &json!({ "ok": true, "agent": agent, "written": written })
                )?
            );
            Ok(())
        }
        Command::Audit { action } => {
            // Config only: `build` would refuse a log whose anchor is out of step,
            // and sealing is the way to bring such a log back.
            let config = memory::load_config(&config_path)?;
            let path = &config.audit_log;
            let (verified, expected) = match action {
                AuditAction::Verify { expect_head } => {
                    let verified = memory::audit::verify(path)?;
                    if let Some(expected) = &expect_head {
                        if !expected.eq_ignore_ascii_case(&verified.head) {
                            anyhow::bail!(
                                "audit head {} does not match the expected head {expected}",
                                verified.head
                            );
                        }
                    }
                    (verified, expect_head.is_some())
                }
                AuditAction::Seal => (memory::audit::seal(path)?, false),
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "ok": true,
                    "audit_log": path,
                    "entries": verified.entries,
                    "head": verified.head,
                    "checked_against_off_host_head": expected,
                    "note": if expected {
                        serde_json::Value::Null
                    } else {
                        json!("anchor is a file on this host; record \"head\" off-host and re-run with --expect-head")
                    },
                }))?
            );
            Ok(())
        }
        Command::Serve { listen } => {
            let build = memory::build_with_passphrase(&config_path, passphrase_ref)?;
            let legacy = build.store.legacy_count()?;
            if legacy > 0 {
                tracing::warn!(
                    legacy,
                    "memories sealed under the 0.1.0 AAD are still readable; run `coffer-memory migrate`"
                );
            }
            let bind =
                listen.unwrap_or_else(|| format!("{}:{}", build.config.listen, build.config.port));
            let addr: SocketAddr = bind
                .parse()
                .with_context(|| format!("invalid listen address: {bind}"))?;

            if !addr.ip().is_loopback() {
                if !build.config.allow_remote {
                    anyhow::bail!(
                        "refusing to listen on non-loopback address {addr}: set \"allow_remote\": \
                         true in the memory config to opt in"
                    );
                }
                if build.config.tls.is_none() {
                    tracing::warn!(
                        %addr,
                        "coffer-memory is bound to a non-loopback address without \"tls\"; \
                         terminate TLS at a post-quantum-capable proxy and keep the network private"
                    );
                }
            } else if !is_loopback(&build.config.listen) {
                tracing::warn!(%addr, "configured listen host is not loopback");
            }

            // Built before binding so a bad certificate or key fails startup.
            let tls = build
                .config
                .tls
                .as_ref()
                .map(memory::tls::server_config)
                .transpose()
                .context("build tls listener")?;
            let state = MemoryState::new(build.config_store, build.store, build.audit);
            if addr.port() != 0 {
                return memory::server::serve(addr, state, tls).await;
            }
            // Port 0 asks the OS for a free port. Bind here and report the
            // address actually bound, so callers never guess a port.
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .with_context(|| format!("bind {addr}"))?;
            println!("{LISTENING_LINE} {}", listener.local_addr()?);
            std::io::stdout().flush()?;
            memory::server::serve_listener(listener, state, tls, ctrl_c_or_terminate()).await
        }
        Command::Mcp {
            agent,
            token_file,
            token,
            upstream,
        } => {
            let token = resolve_token(token_file.as_deref().map(expand).as_deref(), token)?;
            if let Some(url) = upstream {
                let access = match (
                    std::env::var("COFFER_MEMORY_ACCESS_CLIENT_ID").ok(),
                    std::env::var("COFFER_MEMORY_ACCESS_CLIENT_SECRET").ok(),
                ) {
                    (None, None) => None,
                    (Some(id), Some(secret)) => {
                        Some(memory::upstream::AccessToken::new(&id, &secret)?)
                    }
                    _ => anyhow::bail!(
                        "set both COFFER_MEMORY_ACCESS_CLIENT_ID and COFFER_MEMORY_ACCESS_CLIENT_SECRET, or neither"
                    ),
                };
                let upstream = memory::upstream::Upstream::with_access(&url, &token, access)?;
                // Use the upstream request path (which carries Access service-token
                // headers) for the startup health check too, so a policy that
                // protects every route cannot block the proxy from starting.
                upstream.health().await?;
                // The service picks the acting agent from the token, so `--agent`
                // must name the token's owner or every call would run as that owner.
                // UpstreamError::Unauthorized displays as "agent token refused by the memory service".
                let token_agent = upstream.whoami().await?;
                if token_agent != agent {
                    anyhow::bail!("token belongs to agent {token_agent}, not --agent {agent}");
                }
                return McpServer::proxy(agent, &token, upstream).run().await;
            }
            let build = memory::build_with_passphrase(&config_path, passphrase_ref)?;
            memory::auth::authenticate_named(&build.config, &agent, &token)
                .ok_or_else(|| anyhow::anyhow!("invalid agent name or token"))?;
            let server =
                McpServer::new(agent, &token, build.config_store, build.store, build.audit);
            server.run().await
        }
    }
}

/// Resolve the MCP agent token: --token-file, then the deprecated --token
/// argv value, then COFFER_MEMORY_TOKEN.
fn resolve_token(token_file: Option<&std::path::Path>, token: Option<String>) -> Result<String> {
    if let Some(path) = token_file {
        return read_token_file(path);
    }
    if let Some(token) = token {
        eprintln!(
            "warning: --token is deprecated. Argv tokens are visible to other users in process \
             listings (ps). Use --token-file or COFFER_MEMORY_TOKEN instead."
        );
        return Ok(token);
    }
    match std::env::var("COFFER_MEMORY_TOKEN") {
        Ok(token) if !token.is_empty() => Ok(token),
        _ => anyhow::bail!(
            "no agent token: pass --token-file <path>, set COFFER_MEMORY_TOKEN, or use the \
             deprecated --token"
        ),
    }
}

/// Read a token from a file. On unix the file is refused if group or other
/// users can read it.
fn read_token_file(path: &std::path::Path) -> Result<String> {
    let mut file = std::fs::File::open(path)
        .with_context(|| format!("open token file: {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata()?.permissions().mode();
        if mode & 0o077 != 0 {
            anyhow::bail!(
                "token file {} is readable by group or others (mode {:o}); run chmod 600",
                path.display(),
                mode & 0o777
            );
        }
    }
    // Refuse oversized files before reading any content. The bounded read
    // below also stops a file whose reported size is wrong.
    const MAX_TOKEN_FILE_BYTES: u64 = 4096;
    let len = file.metadata()?.len();
    if len > MAX_TOKEN_FILE_BYTES {
        anyhow::bail!(
            "token file {} is {len} bytes; a token file may be at most {MAX_TOKEN_FILE_BYTES} bytes",
            path.display()
        );
    }
    let mut raw = String::new();
    (&mut file)
        .take(MAX_TOKEN_FILE_BYTES + 1)
        .read_to_string(&mut raw)
        .with_context(|| format!("read token file: {}", path.display()))?;
    if raw.len() as u64 > MAX_TOKEN_FILE_BYTES {
        anyhow::bail!(
            "token file {} is larger than {MAX_TOKEN_FILE_BYTES} bytes",
            path.display()
        );
    }
    let token = raw.trim_end_matches(['\r', '\n']).to_string();
    if token.is_empty() {
        anyhow::bail!("token file {} is empty", path.display());
    }
    Ok(token)
}

/// Commands that open the memory store, and so need the passphrase.
fn opens_store(command: &Command) -> bool {
    matches!(
        command,
        Command::Serve { .. }
            | Command::Check
            | Command::Migrate
            | Command::Export { .. }
            | Command::Import { .. }
    )
}

/// Reads the passphrase from stdin, without its line ending. It is held in a
/// zeroizing buffer and checked for length before any key is derived.
fn read_passphrase() -> Result<Zeroizing<String>> {
    read_stdin_secret("passphrase")
}

/// Reads one secret from stdin, without its line ending, into a zeroizing buffer.
fn read_stdin_secret(what: &str) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut raw)
        .with_context(|| format!("read {what} from stdin"))?;
    let secret = Zeroizing::new(raw.trim_end_matches(['\r', '\n']).to_string());
    if secret.is_empty() {
        anyhow::bail!("no {what} on stdin");
    }
    Ok(secret)
}

/// Fetches the memory passphrase from OpenBao, if the config names a source.
/// The OpenBao token comes from stdin and is used for this one read. Nothing
/// here logs the token or the passphrase.
///
/// Returns `None` when the config has no source and no token was given, so the
/// store reports its usual "no encryption key" refusal.
async fn fetch_startup_passphrase(
    config_path: &Path,
    token_from_stdin: bool,
) -> Result<Option<Zeroizing<String>>> {
    let config = memory::load_config(config_path)?;
    let Some(source) = config.passphrase_openbao.as_ref() else {
        if token_from_stdin {
            anyhow::bail!(
                "--openbao-token-stdin was given, but the config has no passphrase_openbao section"
            );
        }
        return Ok(None);
    };
    if !token_from_stdin {
        anyhow::bail!(
            "the config fetches the passphrase from OpenBao: pass --openbao-token-stdin, \
             with the OpenBao token on stdin"
        );
    }
    let token = read_stdin_secret("OpenBao token")?;
    let client = OpenBaoClient::new(&source.addr, TokenSource::memory(&token)?)?;
    drop(token);
    let secret = client
        .read_secret(&source.path)
        .await
        .context("read the memory passphrase from OpenBao")?;
    let value = secret
        .get(&source.field)
        .and_then(|value| value.as_str())
        .with_context(|| {
            format!(
                "OpenBao secret at {} has no string field {:?}",
                source.path, source.field
            )
        })?;
    if value.is_empty() {
        anyhow::bail!("the passphrase in OpenBao is empty");
    }
    tracing::info!("memory passphrase fetched from OpenBao");
    Ok(Some(Zeroizing::new(value.to_string())))
}

fn expand(path: &std::path::Path) -> PathBuf {
    PathBuf::from(shellexpand::tilde(&path.to_string_lossy()).to_string())
}
