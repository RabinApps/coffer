//! Optional HTTPS listener with a hybrid post-quantum key exchange.
//!
//! The provider is aws-lc-rs, the only rustls provider in this build that
//! implements X25519MLKEM768 (ring has no post-quantum groups). Only TLS 1.3 is
//! offered. With `require_pq_group`, the sole key-exchange group is
//! X25519MLKEM768, so a client that cannot offer it cannot complete a handshake.

use super::config::TlsConfig;
use anyhow::{Context, Result};
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::sync::Arc;

/// Builds the server TLS configuration from the PEM files in `tls`.
pub fn server_config(tls: &TlsConfig) -> Result<Arc<rustls::ServerConfig>> {
    let certs = CertificateDer::pem_file_iter(&tls.cert_file)
        .with_context(|| format!("open tls.cert_file {}", tls.cert_file.display()))?
        .collect::<Result<Vec<_>, _>>()
        .with_context(|| format!("parse certificates in {}", tls.cert_file.display()))?;
    if certs.is_empty() {
        anyhow::bail!(
            "tls.cert_file {} has no certificates",
            tls.cert_file.display()
        );
    }
    let key = PrivateKeyDer::from_pem_file(&tls.key_file)
        .with_context(|| format!("parse tls.key_file {}", tls.key_file.display()))?;

    let provider = server_provider(tls.require_pq_group);
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("select TLS 1.3")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("install tls certificate and key")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// The aws-lc-rs provider restricted to the groups this listener allows.
pub fn server_provider(require_pq_group: bool) -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups(require_pq_group);
    provider
}

pub fn kx_groups(require_pq_group: bool) -> Vec<&'static dyn SupportedKxGroup> {
    if require_pq_group {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::audit::AuditLog;
    use crate::memory::config::{Limits, MemoryConfigStore};
    use crate::memory::crypto::Cipher;
    use crate::memory::server::{serve_listener, MemoryState};
    use crate::memory::store::MemoryStore;
    use rustls::pki_types::ServerName;
    use rustls::{ClientConfig, NamedGroup, RootCertStore};
    use std::path::Path;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    /// Writes a self-signed localhost certificate and a 0600 key into a temp dir.
    fn tls_fixture(require_pq_group: bool) -> (TempDir, CertificateDer<'static>, TlsConfig) {
        let dir = TempDir::new().unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let tls = TlsConfig {
            cert_file: cert_path,
            key_file: key_path,
            require_pq_group,
        };
        (dir, certified.cert.der().clone(), tls)
    }

    /// A real MemoryState over a temp database, key, and audit log.
    fn memory_state(dir: &Path) -> MemoryState {
        let key = dir.join("memory.key");
        Cipher::generate_key_file(&key, false).unwrap();
        let cipher = Cipher::load(&key).unwrap();
        let store = MemoryStore::open(&dir.join("memory.db"), cipher, Limits::default()).unwrap();
        let audit = AuditLog::open(&dir.join("audit.log")).unwrap();
        MemoryState::new(
            Arc::new(MemoryConfigStore::new(dir.join("config.json"))),
            Arc::new(store),
            audit,
        )
    }

    /// Client config on the aws-lc-rs provider offering `groups`, trusting `cert`.
    fn client_config(
        groups: Vec<&'static dyn SupportedKxGroup>,
        cert: &CertificateDer<'static>,
    ) -> Arc<ClientConfig> {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = groups;
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        Arc::new(
            ClientConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    struct Probe {
        group: Option<NamedGroup>,
        response: String,
    }

    /// Starts the server on an ephemeral port and returns its address.
    async fn start_server(
        dir: &TempDir,
        tls: Arc<rustls::ServerConfig>,
    ) -> (
        std::net::SocketAddr,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = memory_state(dir.path());
        let handle = tokio::spawn(serve_listener(
            listener,
            state,
            Some(tls),
            std::future::pending::<()>(),
        ));
        (addr, handle)
    }

    /// Handshakes, records the negotiated group, and fetches /v1/health.
    async fn probe(
        addr: std::net::SocketAddr,
        config: Arc<ClientConfig>,
    ) -> Result<Probe, std::io::Error> {
        let tcp = TcpStream::connect(addr).await?;
        let name = ServerName::try_from("localhost").unwrap();
        let mut stream = TlsConnector::from(config).connect(name, tcp).await?;
        let group = stream
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        stream
            .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut raw = Vec::new();
        // The server closes without close_notify after Connection: close; keep what arrived.
        let _ = stream.read_to_end(&mut raw).await;
        Ok(Probe {
            group,
            response: String::from_utf8_lossy(&raw).into_owned(),
        })
    }

    #[tokio::test]
    async fn https_health_negotiates_x25519mlkem768() {
        let (dir, cert, tls_cfg) = tls_fixture(true);
        let server = server_config(&tls_cfg).unwrap();
        let (addr, handle) = start_server(&dir, server).await;

        let client = client_config(kx_groups(false), &cert);
        let probe = probe(addr, client)
            .await
            .expect("hybrid handshake succeeds");

        assert_eq!(probe.group, Some(NamedGroup::X25519MLKEM768));
        assert!(
            probe.response.starts_with("HTTP/1.1 200"),
            "{}",
            probe.response
        );
        assert!(
            probe.response.contains("\"transport\":\"https-hybrid\""),
            "{}",
            probe.response
        );
        handle.abort();
    }

    #[tokio::test]
    async fn x25519_only_client_is_refused_when_pq_required() {
        let (dir, cert, tls_cfg) = tls_fixture(true);
        let server = server_config(&tls_cfg).unwrap();
        let (addr, handle) = start_server(&dir, server).await;

        let classical = client_config(vec![rustls::crypto::aws_lc_rs::kx_group::X25519], &cert);
        let error = probe(addr, classical)
            .await
            .err()
            .expect("X25519-only client must not complete a handshake");
        // The server answers with a fatal alert, not a transport or setup failure.
        let message = error.to_string();
        assert!(
            message.contains("alert"),
            "expected a TLS alert, got: {message}"
        );
        handle.abort();
    }

    #[tokio::test]
    async fn x25519_client_is_accepted_when_pq_not_required() {
        let (dir, cert, tls_cfg) = tls_fixture(false);
        let server = server_config(&tls_cfg).unwrap();
        let (addr, handle) = start_server(&dir, server).await;

        let classical = client_config(vec![rustls::crypto::aws_lc_rs::kx_group::X25519], &cert);
        let probe = probe(addr, classical)
            .await
            .expect("classical handshake succeeds");
        assert_eq!(probe.group, Some(NamedGroup::X25519));
        handle.abort();
    }

    #[test]
    fn pq_only_policy_offers_only_the_hybrid_group() {
        let names: Vec<NamedGroup> = kx_groups(true).iter().map(|g| g.name()).collect();
        assert_eq!(names, vec![NamedGroup::X25519MLKEM768]);
        let names: Vec<NamedGroup> = kx_groups(false).iter().map(|g| g.name()).collect();
        assert_eq!(names[0], NamedGroup::X25519MLKEM768);
        assert!(names.contains(&NamedGroup::X25519));
    }

    #[test]
    fn server_config_advertises_h2_and_http1() {
        let (_dir, _cert, tls_cfg) = tls_fixture(true);
        let server = server_config(&tls_cfg).unwrap();
        assert_eq!(
            server.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[tokio::test]
    async fn plain_http_health_reports_http_transport() {
        let dir = TempDir::new().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(serve_listener(
            listener,
            memory_state(dir.path()),
            None,
            std::future::pending::<()>(),
        ));

        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let response = String::from_utf8_lossy(&raw);
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(response.contains("\"transport\":\"http\""), "{response}");
        handle.abort();
    }
}
