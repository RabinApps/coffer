//! Black-box end-to-end tests for coffer-memory TLS negative paths.
//!
//! Each test spawns the real `coffer-memory` binary with a generated config
//! and talks to it over the network. Certificates are self-signed and created
//! with rcgen, like `tests/tls_e2e.rs`.

use coffer::memory::crypto::Cipher;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use serde_json::json;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

struct Server {
    child: Child,
    log: PathBuf,
}

impl Server {
    fn log(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct Fixture {
    dir: TempDir,
    cert: CertificateDer<'static>,
    cert_path: PathBuf,
    key_path: PathBuf,
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

fn write_cert(
    dir: &Path,
    params: rcgen::CertificateParams,
) -> (CertificateDer<'static>, PathBuf, PathBuf) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    set_mode(&key_path, 0o600);
    (cert.der().clone(), cert_path, key_path)
}

/// A valid self-signed certificate for `name`.
fn fixture(name: &str) -> Fixture {
    let dir = TempDir::new().unwrap();
    let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    let (cert, cert_path, key_path) = write_cert(dir.path(), params);
    Fixture {
        dir,
        cert,
        cert_path,
        key_path,
    }
}

/// A certificate that expired in 2021.
fn expired_fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let (cert, cert_path, key_path) = write_cert(dir.path(), params);
    Fixture {
        dir,
        cert,
        cert_path,
        key_path,
    }
}

fn tls_section(fixture: &Fixture) -> serde_json::Value {
    json!({
        "cert_file": fixture.cert_path,
        "key_file": fixture.key_path,
        "require_pq_group": true,
    })
}

fn write_config(dir: &Path, port: u16, tls: serde_json::Value) -> PathBuf {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": dir.join("memory.db"),
        "key_file": key_path,
        "trusted_host": true,
        "audit_log": dir.join("audit.log"),
        "crypto": { "algorithm": "aes-256-gcm" },
        "tls": tls,
    });
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

fn free_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[allow(clippy::zombie_processes)]
fn spawn_server(dir: &Path, config: &Path, port: u16) -> Server {
    let log = dir.join("server.log");
    let file = std::fs::File::create(&log).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
        .arg("--config")
        .arg(config)
        .arg("serve")
        .arg("--listen")
        .arg(format!("127.0.0.1:{port}"))
        .env("RUST_LOG", "info")
        .stdin(Stdio::null())
        .stdout(Stdio::from(file.try_clone().unwrap()))
        .stderr(Stdio::from(file))
        .spawn()
        .expect("spawn coffer-memory");
    Server { child, log }
}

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

fn hybrid_client(fixture: &Fixture) -> Arc<ClientConfig> {
    client_config(vec![kx_group::X25519MLKEM768], &fixture.cert)
}

async fn https_health(addr: SocketAddr, config: Arc<ClientConfig>) -> std::io::Result<String> {
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from("localhost").unwrap();
    let mut stream = TlsConnector::from(config).connect(name, tcp).await?;
    stream
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

async fn plain_health(addr: SocketAddr) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr).await?;
    stream
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// Waits until the TCP port accepts a connection, then returns.
async fn await_port(server: &mut Server, addr: SocketAddr) {
    for _ in 0..200 {
        if let Some(status) = server.child.try_wait().unwrap() {
            panic!("server exited early with {status}:\n{}", server.log());
        }
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("listener never bound:\n{}", server.log());
}

async fn await_https(server: &mut Server, addr: SocketAddr, config: Arc<ClientConfig>) {
    for _ in 0..200 {
        if let Some(status) = server.child.try_wait().unwrap() {
            panic!("server exited early with {status}:\n{}", server.log());
        }
        if let Ok(response) = https_health(addr, config.clone()).await {
            if response.starts_with("HTTP/1.1 200") {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("HTTPS listener never became healthy:\n{}", server.log());
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().unwrap().is_some() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expired_certificate_is_refused() {
    let fixture = expired_fixture();
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, tls_section(&fixture));
    let mut server = spawn_server(fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    await_port(&mut server, addr).await;

    let error = https_health(addr, hybrid_client(&fixture))
        .await
        .expect_err("expired certificate must be refused");
    let message = error.to_string().to_lowercase();
    assert!(
        message.contains("certificate expired"),
        "unexpected error: {message}"
    );
    assert!(
        !wait_for_exit(&mut server.child, Duration::from_millis(500)),
        "server must stay up after refusing a bad certificate:\n{}",
        server.log()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_host_name_is_refused() {
    let fixture = fixture("wrong.example");
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, tls_section(&fixture));
    let mut server = spawn_server(fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    await_port(&mut server, addr).await;

    let error = https_health(addr, hybrid_client(&fixture))
        .await
        .expect_err("certificate for another host must be refused");
    let message = error.to_string().to_lowercase();
    assert!(
        message.contains("not valid for name"),
        "unexpected error: {message}"
    );
    assert!(
        !wait_for_exit(&mut server.child, Duration::from_millis(500)),
        "server must stay up after refusing a bad host name:\n{}",
        server.log()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn untrusted_ca_is_refused() {
    let server_fixture = fixture("localhost");
    let rogue = fixture("localhost");
    let port = free_port();
    let config = write_config(
        server_fixture.dir.path(),
        port,
        tls_section(&server_fixture),
    );
    let mut server = spawn_server(server_fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    await_https(&mut server, addr, hybrid_client(&server_fixture)).await;

    let error = https_health(addr, hybrid_client(&rogue))
        .await
        .expect_err("client that trusts another CA must be refused");
    let message = error.to_string().to_lowercase();
    assert!(
        message.contains("badsignature") || message.contains("unknown issuer"),
        "unexpected error: {message}"
    );

    // The server is still healthy for a client that trusts the real CA.
    let response = https_health(addr, hybrid_client(&server_fixture))
        .await
        .expect("trusted client still works");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_http_to_tls_port_fails_safely() {
    let fixture = fixture("localhost");
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, tls_section(&fixture));
    let mut server = spawn_server(fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    await_https(&mut server, addr, hybrid_client(&fixture)).await;

    let plain_result = plain_health(addr).await;
    if let Ok(response) = &plain_result {
        assert!(
            !response.starts_with("HTTP/1.1 200"),
            "plain HTTP must not succeed on the TLS port: {response}"
        );
    } else {
        // A refused connection is also a safe outcome on a TLS-only port.
    }

    let response = https_health(addr, hybrid_client(&fixture))
        .await
        .expect("TLS listener still works after a plain HTTP probe");
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
}
