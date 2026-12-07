//! `coffer-memory`: encrypted, per-agent memory for non-secret references.
//!
//! Values are encrypted at rest with AES-256-GCM, scoped by agent with
//! associated data, and every change is written to a SHA-512 hash-chained
//! audit log. The service refuses obvious secrets so agents remember *which*
//! credential to use, not the credential itself.

pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod export;
pub mod guard;
pub mod hpke;
pub mod mcp;
pub mod server;
pub mod store;
pub mod tls;
pub mod upstream;

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::path::Path;
use std::sync::Arc;

pub struct Build {
    pub config_store: Arc<config::MemoryConfigStore>,
    pub config: Arc<config::MemoryConfig>,
    pub store: Arc<store::MemoryStore>,
    pub audit: audit::AuditLog,
}

/// Load and validate the configuration only.
pub fn load_config(config_path: &Path) -> Result<Arc<config::MemoryConfig>> {
    config::MemoryConfigStore::new(config_path.to_path_buf())
        .get()
        .context("load memory configuration")
}

/// Load the configuration, key, database, and audit log. Uses a key file
/// when the config names one (trusted hosts only); otherwise the key must come
/// from a passphrase, so this variant is for key-file installs.
pub fn build(config_path: &Path) -> Result<Build> {
    build_with_passphrase(config_path, None)
}

/// As [`build`], with the passphrase for a host that keeps no key file.
pub fn build_with_passphrase(config_path: &Path, passphrase: Option<&str>) -> Result<Build> {
    let config_store = Arc::new(config::MemoryConfigStore::new(config_path.to_path_buf()));
    let config = config_store.get().context("load memory configuration")?;
    // Open the audit log first. If another service already holds it, this
    // start must fail before any passphrase metadata is written.
    let audit = audit::AuditLog::open(&config.audit_log)
        .with_context(|| format!("open audit log: {}", config.audit_log.display()))?;
    let (cipher, epoch) = open_cipher(&config, passphrase)?;
    let store = Arc::new(
        store::MemoryStore::open_bound(&config.db_path, cipher, config.limits.clone(), epoch)
            .with_context(|| format!("open memory database: {}", config.db_path.display()))?,
    );

    Ok(Build {
        config_store,
        config,
        store,
        audit,
    })
}

const PASSPHRASE_CHECK_PLAIN: &[u8] = b"coffer-memory passphrase check";
const PASSPHRASE_CHECK_AAD: &[u8] = b"coffer-memory/passphrase-check";

/// Chooses the encryption key. A key file is used only if the config names
/// one. Otherwise the passphrase derives the key. The database stores a salt
/// and a check value, written together, and every open verifies the check.
fn open_cipher(
    config: &config::MemoryConfig,
    passphrase: Option<&str>,
) -> Result<(crypto::Cipher, store::KeyEpoch)> {
    if let Some(key_file) = &config.key_file {
        // An in-memory database is a new, empty database on every connection,
        // so the key-source claim written at startup would not exist in the
        // store's own connection and every write would be refused as a key
        // change. Refuse the combination before any claim is attempted.
        if config.db_path.as_os_str() == ":memory:" {
            bail!(
                "db_path \":memory:\" cannot keep key-source metadata; use a file path \
                 and point key_file at the key"
            );
        }
        if store::meta_get(&config.db_path, store::META_KDF_SALT)?.is_some() {
            bail!(
                "the database is passphrase-protected; remove key_file from the config and \
                 start with --passphrase-stdin"
            );
        }
        if passphrase.is_some() {
            bail!(
                "--passphrase-stdin was given, but the config names key_file: {}. \
                 The passphrase is ignored for a key-file database; remove the flag, \
                 or run `coffer-memory rekey --to-passphrase` first",
                key_file.display()
            );
        }
        let cipher = crypto::Cipher::load(key_file)
            .with_context(|| format!("load key file: {}", key_file.display()))?;
        // Bind the database to the key file. Refused if a passphrase already
        // owns it, even when a different audit log let this start proceed. The
        // epoch comes from the same transaction, so a rekey after this point
        // makes the store refuse writes.
        let epoch = store::meta_claim_key_source(&config.db_path, store::KeySource::KeyFile, &[])?;
        return Ok((cipher, epoch));
    }
    let passphrase = passphrase.context(
        "no encryption key: this host is untrusted, so the key comes from a passphrase; \
         start with --passphrase-stdin, or set passphrase_openbao and --openbao-token-stdin",
    )?;
    let db = &config.db_path;
    if db.as_os_str() == ":memory:" {
        bail!("db_path \":memory:\" cannot hold passphrase metadata; use a file path");
    }

    if store::meta_get(db, store::META_KDF_SALT)?.is_none() {
        // First start. Salt, check and key source go in one transaction, which
        // also refuses a database already bound to a key file. If another
        // process wins the race, its values are used below, not ours.
        if store::row_count(db)? > 0 {
            bail!(
                "the database has memories but no passphrase metadata: it is sealed with \
                 a key file. Run `coffer-memory rekey --to-passphrase` first"
            );
        }
        crypto::check_passphrase(passphrase)?;
        let salt = crypto::new_kdf_salt();
        let cipher = crypto::Cipher::from_passphrase(passphrase, &salt)?;
        let envelope = cipher.seal(PASSPHRASE_CHECK_PLAIN, PASSPHRASE_CHECK_AAD)?;
        store::meta_claim_key_source(
            db,
            store::KeySource::Passphrase,
            &[
                (store::META_KDF_SALT, STANDARD.encode(salt)),
                (store::META_PASSPHRASE_CHECK, envelope),
            ],
        )?;
    }

    // Read back what is stored, whoever wrote it, and derive from that salt.
    // The salt and the key source come from one snapshot.
    let epoch = store::read_key_epoch_at(db)?;
    let salt_encoded = epoch
        .salt()
        .context("KDF salt missing from database")?
        .to_string();
    let salt = STANDARD
        .decode(salt_encoded)
        .context("decode KDF salt in database")?;
    let cipher = crypto::Cipher::from_passphrase(passphrase, &salt)?;

    let envelope = match store::meta_get(db, store::META_PASSPHRASE_CHECK)? {
        Some(envelope) => envelope,
        None => {
            // A salt without a check can only come from an interrupted older
            // init. Add the check, but only for a passphrase that is long enough.
            if store::row_count(db)? > 0 {
                bail!("the database has memories but no passphrase check value; refusing to start");
            }
            crypto::check_passphrase(passphrase)?;
            let envelope = cipher.seal(PASSPHRASE_CHECK_PLAIN, PASSPHRASE_CHECK_AAD)?;
            store::meta_put_if_absent(db, store::META_PASSPHRASE_CHECK, &envelope)?;
            store::meta_get(db, store::META_PASSPHRASE_CHECK)?
                .context("passphrase check missing from database")?
        }
    };
    // AES-GCM cannot tell a wrong key from a damaged envelope, so both are
    // reported together. The check value is only written once, at init.
    let plaintext = cipher.open(&envelope, PASSPHRASE_CHECK_AAD).map_err(|_| {
        anyhow::anyhow!(
            "passphrase rejected: it does not match this database, or the stored passphrase check is damaged"
        )
    })?;
    if plaintext != PASSPHRASE_CHECK_PLAIN {
        bail!("passphrase check decrypted to unexpected content; the database metadata may be damaged");
    }
    // A passphrase database from before key_source existed has a salt but no
    // source row. Now that the check has verified, record it, so a key file
    // cannot later open this database.
    let epoch = store::meta_claim_key_source(db, store::KeySource::Passphrase, &[])?;
    Ok((cipher, epoch))
}

/// Moves a key-file database to passphrase protection. Every memory is
/// re-sealed under a key derived from `passphrase`, and the metadata is
/// written in the same transaction. The old key file is still needed for this
/// call; keep it afterwards, mode 600, off-host, while any pre-rekey database
/// backup exists, because the old key is still required to read that backup.
pub fn rekey_to_passphrase(config_path: &Path, passphrase: &str) -> Result<usize> {
    let config = config::MemoryConfigStore::new(config_path.to_path_buf())
        .get()
        .context("load memory configuration")?;
    let key_file = config
        .key_file
        .as_ref()
        .context("rekey needs the current key_file in the config (set trusted_host to true for this one run)")?;
    let db = &config.db_path;
    if store::meta_get(db, store::META_KDF_SALT)?.is_some() {
        bail!("the database is already passphrase-protected");
    }
    crypto::check_passphrase(passphrase)?;
    let old = crypto::Cipher::load(key_file)
        .with_context(|| format!("load key file: {}", key_file.display()))?;
    let salt = crypto::new_kdf_salt();
    let new = crypto::Cipher::from_passphrase(passphrase, &salt)?;
    let envelope = new.seal(PASSPHRASE_CHECK_PLAIN, PASSPHRASE_CHECK_AAD)?;
    let meta = [
        (store::META_KDF_SALT, STANDARD.encode(salt)),
        (store::META_PASSPHRASE_CHECK, envelope),
    ];
    store::reseal_database(db, &old, &new, &meta)
        .with_context(|| format!("re-seal memory database: {}", db.display()))
    // Keep this key file, mode 600, off-host: it is required to read any
    // pre-rekey database backup, including backups created by a separate
    // migration procedure, which this rekey does not re-seal. Do not delete
    // every copy of the old key while such a backup exists.
}
