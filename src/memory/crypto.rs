use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, Zeroizing};

pub const SUITE: &str = "aes-256-gcm";
const ENVELOPE_PREFIX: &str = "coffer:v1";
const KEY_PREFIX: &str = "coffer-key-v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
/// Salt length for passphrase key derivation. Stored in the database, not secret.
pub const KDF_SALT_LEN: usize = 16;
/// Shortest passphrase accepted. Argon2id slows guessing, but a short phrase is
/// still guessable offline if the database leaks.
pub const MIN_PASSPHRASE_CHARS: usize = 12;
/// Argon2id cost: 64 MiB, three passes, one lane.
const ARGON2_MEMORY_KIB: u32 = 64 * 1024;
const ARGON2_PASSES: u32 = 3;
const ARGON2_LANES: u32 = 1;

/// Encrypts memory values at rest with AES-256-GCM.
///
/// AES-256 is a post-quantum-safe symmetric cipher: Grover's algorithm only
/// halves the effective key strength, leaving 128 bits. A 96-bit random nonce
/// is generated per value, and the associated data binds the ciphertext to its
/// agent, namespace, and key so rows cannot be swapped between scopes.
pub struct Cipher {
    key: [u8; KEY_LEN],
}

/// Rejects passphrases too short to resist guessing. The caller strips the
/// line ending before calling.
pub fn check_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        bail!("passphrase must be at least {MIN_PASSPHRASE_CHARS} characters");
    }
    Ok(())
}

pub fn new_kdf_salt() -> [u8; KDF_SALT_LEN] {
    let mut salt = [0u8; KDF_SALT_LEN];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    salt
}

impl Cipher {
    /// Derives the encryption key from a passphrase with Argon2id. Nothing is
    /// written to disk; the key lives only in this process.
    pub fn from_passphrase(passphrase: &str, salt: &[u8]) -> Result<Self> {
        if salt.len() < KDF_SALT_LEN {
            bail!("KDF salt must be at least {KDF_SALT_LEN} bytes");
        }
        let params = argon2::Params::new(
            ARGON2_MEMORY_KIB,
            ARGON2_PASSES,
            ARGON2_LANES,
            Some(KEY_LEN),
        )
        .map_err(|error| anyhow::anyhow!("argon2 parameters: {error}"))?;
        let argon2 =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut key = [0u8; KEY_LEN];
        argon2
            .hash_password_into(passphrase.as_bytes(), salt, &mut key)
            .map_err(|error| anyhow::anyhow!("derive key from passphrase: {error}"))?;
        let cipher = Self { key };
        key.zeroize();
        Ok(cipher)
    }

    /// Writes a new key file with mode 0600.
    ///
    /// Without `force` an existing file is never touched. With `force` the old
    /// key is first copied to `<path>.bak-<UTC timestamp>` (mode 0600, fsynced)
    /// so that data sealed under it stays recoverable, then replaced atomically.
    pub fn generate_key_file(path: &Path, force: bool) -> Result<()> {
        let exists = path.exists();
        if exists && !force {
            bail!(
                "key file already exists: {} (pass --force to overwrite)",
                path.display()
            );
        }

        let mut key = [0u8; KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut key);
        // Zeroizing wipes the key text on every return path, not just success.
        let contents = Zeroizing::new(format!(
            "{KEY_PREFIX}:{SUITE}:{}\n",
            URL_SAFE_NO_PAD.encode(key)
        ));
        key.zeroize();

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                create_private_dir(parent)?;
            }
        }

        if exists {
            let backup = backup_path(path);
            let old = Zeroizing::new(
                std::fs::read(path)
                    .with_context(|| format!("read existing key file: {}", path.display()))?,
            );
            write_private_file(&backup, &old, true)
                .with_context(|| format!("write key backup: {}", backup.display()))?;
            tracing::info!(backup = %backup.display(), "backed up existing key file");

            // Write the replacement beside the target and rename it over the
            // old file, so the new key is always created with mode 0600 and the
            // swap is atomic.
            let tmp = path.with_file_name(format!(
                ".{}.tmp-{}",
                path.file_name().unwrap_or_default().to_string_lossy(),
                std::process::id()
            ));
            write_private_file(&tmp, contents.as_bytes(), true)?;
            std::fs::rename(&tmp, path)
                .with_context(|| format!("replace key file: {}", path.display()))?;
        } else {
            write_private_file(path, contents.as_bytes(), true)
                .with_context(|| format!("create key file: {}", path.display()))?;
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        check_permissions(path)?;

        let raw = Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("read key file: {}", path.display()))?,
        );
        let raw = raw.trim();

        let encoded = raw
            .strip_prefix(&format!("{KEY_PREFIX}:{SUITE}:"))
            .or_else(|| raw.strip_prefix(&format!("{KEY_PREFIX}:")))
            .unwrap_or(raw);

        let bytes = Zeroizing::new(
            URL_SAFE_NO_PAD
                .decode(encoded)
                .or_else(|_| STANDARD.decode(encoded))
                .context("decode key file (expected base64)")?,
        );
        if bytes.len() != KEY_LEN {
            bail!(
                "key file {} must contain exactly {KEY_LEN} bytes after decoding, found {}",
                path.display(),
                bytes.len()
            );
        }

        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&bytes);
        let cipher = Self { key };
        key.zeroize();
        Ok(cipher)
    }

    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).context("initialise AES-256-GCM")?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);

        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("encrypt memory value"))?;

        Ok(format!(
            "{ENVELOPE_PREFIX}:{SUITE}:{}:{}",
            URL_SAFE_NO_PAD.encode(nonce),
            URL_SAFE_NO_PAD.encode(ciphertext)
        ))
    }

    pub fn open(&self, envelope: &str, aad: &[u8]) -> Result<Vec<u8>> {
        let parts: Vec<&str> = envelope.split(':').collect();
        if parts.len() != 5 || parts[0] != "coffer" || parts[1] != "v1" {
            bail!("malformed memory envelope");
        }
        if parts[2] != SUITE {
            bail!("unsupported memory envelope suite: {}", parts[2]);
        }

        let nonce = URL_SAFE_NO_PAD
            .decode(parts[3])
            .context("decode envelope nonce")?;
        if nonce.len() != NONCE_LEN {
            bail!("invalid envelope nonce length");
        }
        let ciphertext = URL_SAFE_NO_PAD
            .decode(parts[4])
            .context("decode envelope ciphertext")?;

        let cipher = Aes256Gcm::new_from_slice(&self.key).context("initialise AES-256-GCM")?;
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("decrypt memory value (wrong key or changed scope)"))
    }
}

impl Drop for Cipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

/// Refuses a key file that any user other than the owner can read or write.
fn check_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .with_context(|| format!("stat key file: {}", path.display()))?
            .permissions()
            .mode()
            & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "key file {} has mode {mode:o} and is accessible to other users; run: chmod 600 {}",
                path.display(),
                path.display()
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn backup_path(path: &Path) -> PathBuf {
    let stamp = chrono::Utc::now().format("%Y%m%d%H%M%S");
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".bak-{stamp}"));
    path.with_file_name(name)
}

/// Creates `path` (which must not already exist) with mode 0600 and writes
/// `contents`, fsyncing before returning. `create_new` prevents clobbering.
fn write_private_file(path: &Path, contents: &[u8], create_new: bool) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(create_new);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(contents)?;
    file.sync_all()?;
    Ok(())
}

/// Creates a missing parent directory with mode 0700. Existing directories are
/// never modified.
fn create_private_dir(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .with_context(|| format!("create {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn cipher() -> (TempDir, Cipher) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.key");
        Cipher::generate_key_file(&path, false).unwrap();
        let cipher = Cipher::load(&path).unwrap();
        (dir, cipher)
    }

    #[test]
    fn round_trips() {
        let (_dir, cipher) = cipher();
        let sealed = cipher.seal(b"hello", b"agent|default|key").unwrap();
        assert!(sealed.starts_with("coffer:v1:aes-256-gcm:"));
        let opened = cipher.open(&sealed, b"agent|default|key").unwrap();
        assert_eq!(opened, b"hello");
    }

    #[test]
    fn rejects_wrong_associated_data() {
        let (_dir, cipher) = cipher();
        let sealed = cipher.seal(b"hello", b"agent|default|key").unwrap();
        assert!(cipher.open(&sealed, b"agent|default|other").is_err());
    }

    #[test]
    fn rejects_tampering() {
        let (_dir, cipher) = cipher();
        let sealed = cipher.seal(b"hello", b"aad").unwrap();
        let mut parts: Vec<String> = sealed.split(':').map(str::to_string).collect();
        parts[4].push('A');
        assert!(cipher.open(&parts.join(":"), b"aad").is_err());
    }

    #[test]
    fn rejects_unknown_suite() {
        let (_dir, cipher) = cipher();
        let sealed = cipher.seal(b"hello", b"aad").unwrap();
        let sealed = sealed.replacen(SUITE, "ml-kem-768", 1);
        assert!(cipher.open(&sealed, b"aad").is_err());
    }

    #[test]
    fn refuses_to_overwrite_without_force() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.key");
        Cipher::generate_key_file(&path, false).unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(Cipher::generate_key_file(&path, false).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn force_backs_up_old_key_with_mode_0600() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.key");
        Cipher::generate_key_file(&path, false).unwrap();
        let old = std::fs::read(&path).unwrap();

        Cipher::generate_key_file(&path, true).unwrap();
        assert_ne!(std::fs::read(&path).unwrap(), old);

        let backups: Vec<PathBuf> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("memory.key.bak-"))
            })
            .collect();
        assert_eq!(backups.len(), 1, "expected exactly one backup");
        let stamp = backups[0]
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .trim_start_matches("memory.key.bak-")
            .to_string();
        assert_eq!(stamp.len(), 14);
        assert!(stamp.bytes().all(|b| b.is_ascii_digit()));
        assert_eq!(std::fs::read(&backups[0]).unwrap(), old);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&backups[0]).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn creates_missing_parent_dir_private() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = TempDir::new().unwrap();
            let parent = dir.path().join("keys");
            let path = parent.join("memory.key");
            Cipher::generate_key_file(&path, false).unwrap();
            let mode = std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.key");
        Cipher::generate_key_file(&path, false).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn refuses_group_or_world_readable_key() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o640, 0o604, 0o666] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("memory.key");
            Cipher::generate_key_file(&path, false).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let error = Cipher::load(&path)
                .err()
                .expect("load must fail")
                .to_string();
            assert!(error.contains(&path.display().to_string()), "{error}");
            assert!(error.contains("chmod 600"), "{error}");
        }
    }

    #[test]
    fn refuses_wrong_length_key() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("memory.key");
        let short = format!(
            "{KEY_PREFIX}:{SUITE}:{}\n",
            URL_SAFE_NO_PAD.encode([7u8; 16])
        );
        write_private_file(&path, short.as_bytes(), true).unwrap();
        let error = Cipher::load(&path)
            .err()
            .expect("load must fail")
            .to_string();
        assert!(error.contains("exactly 32 bytes"), "{error}");
    }
}
