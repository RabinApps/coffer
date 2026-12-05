use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use rand::RngCore;
use std::path::Path;
use zeroize::Zeroize;

pub const SUITE: &str = "aes-256-gcm";
const ENVELOPE_PREFIX: &str = "coffer:v1";
const KEY_PREFIX: &str = "coffer-key-v1";
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Encrypts memory values at rest with AES-256-GCM.
///
/// AES-256 is a post-quantum-safe symmetric cipher: Grover's algorithm only
/// halves the effective key strength, leaving 128 bits. A 96-bit random nonce
/// is generated per value, and the associated data binds the ciphertext to its
/// agent, namespace, and key so rows cannot be swapped between scopes.
pub struct Cipher {
    key: [u8; KEY_LEN],
}

impl Cipher {
    pub fn generate_key_file(path: &Path, force: bool) -> Result<()> {
        if path.exists() && !force {
            bail!(
                "key file already exists: {} (pass --force to overwrite)",
                path.display()
            );
        }

        let mut key = [0u8; KEY_LEN];
        rand::rngs::OsRng.fill_bytes(&mut key);
        let contents = format!("{KEY_PREFIX}:{SUITE}:{}\n", URL_SAFE_NO_PAD.encode(key));
        key.zeroize();

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
                restrict_dir(parent);
            }
        }

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        use std::io::Write;
        let mut file = options
            .open(path)
            .with_context(|| format!("create key file: {}", path.display()))?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        restrict_file(path);
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("read key file: {}", path.display()))?;
        let raw = raw.trim();

        check_permissions(path)?;

        let encoded = raw
            .strip_prefix(&format!("{KEY_PREFIX}:{SUITE}:"))
            .or_else(|| raw.strip_prefix(&format!("{KEY_PREFIX}:")))
            .unwrap_or(raw);

        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .or_else(|_| STANDARD.decode(encoded))
            .context("decode key file (expected base64)")?;
        if bytes.len() != KEY_LEN {
            bail!(
                "key file must contain {KEY_LEN} bytes, found {}",
                bytes.len()
            );
        }

        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&bytes);
        let mut bytes = bytes;
        bytes.zeroize();
        Ok(Self { key })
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
            tracing::warn!(
                path = %path.display(),
                mode = format!("{mode:o}"),
                "key file is readable by other users; run: chmod 600 <key>"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn restrict_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not chmod 600 the key file; check its permissions"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn restrict_dir(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)) {
            tracing::warn!(
                path = %path.display(),
                %error,
                "could not chmod 700 the key directory; check its permissions"
            );
        }
    }
    #[cfg(not(unix))]
    let _ = path;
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
        assert!(Cipher::generate_key_file(&path, false).is_err());
        Cipher::generate_key_file(&path, true).unwrap();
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
}
