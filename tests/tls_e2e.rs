//! Black-box end-to-end tests for coffer-memory's optional hybrid TLS listener.
//!
//! Each test spawns the real `coffer-memory` binary with a generated config and
//! talks to it over the network. The server certificate is a self-signed
//! "localhost" certificate created with rcgen, and the client trusts only that
//! certificate.

use coffer::memory::crypto::Cipher;
use rand::RngCore;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use serde_json::json;
use std::io::Write;
use std::net::{Shutdown, SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Owns the spawned server and kills it on drop so a failed test cannot leak it.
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

/// Test certificate, key, and the temp directory that holds them.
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

/// Writes a self-signed "localhost" certificate and a 0600 key into a temp dir.
fn tls_fixture() -> Fixture {
    let dir = TempDir::new().unwrap();
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, certified.cert.pem()).unwrap();
    std::fs::write(&key_path, certified.signing_key.serialize_pem()).unwrap();
    set_mode(&key_path, 0o600);
    Fixture {
        cert: certified.cert.der().clone(),
        dir,
        cert_path,
        key_path,
    }
}

fn tls_section(fixture: &Fixture, require_pq_group: bool) -> serde_json::Value {
    json!({
        "cert_file": fixture.cert_path,
        "key_file": fixture.key_path,
        "require_pq_group": require_pq_group,
    })
}

/// Writes config.json and a fresh key/db/audit path under `dir`.
fn write_config(dir: &Path, port: u16, tls: Option<serde_json::Value>) -> PathBuf {
    let key_path = dir.join("memory.key");
    Cipher::generate_key_file(&key_path, false).unwrap();
    let mut config = json!({
        "listen": "127.0.0.1",
        "port": port,
        "db_path": dir.join("memory.db"),
        "key_file": key_path,
        "trusted_host": true,
        "audit_log": dir.join("audit.log"),
        "crypto": { "algorithm": "aes-256-gcm" },
    });
    if let Some(tls) = tls {
        config["tls"] = tls;
    }
    let path = dir.join("config.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    path
}

fn free_port() -> u16 {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Spawns `coffer-memory --config <config> serve --listen 127.0.0.1:<port>`.
/// Output goes to a log file in `dir` so failures can show what the server said.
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

/// Client config on the aws-lc-rs provider offering only `groups`, trusting `cert`.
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

fn classical_client(fixture: &Fixture) -> Arc<ClientConfig> {
    client_config(vec![kx_group::X25519], &fixture.cert)
}

struct Probe {
    group: Option<NamedGroup>,
    response: String,
}

/// Handshakes, records the negotiated group, and fetches /v1/health over TLS.
async fn https_health(addr: SocketAddr, config: Arc<ClientConfig>) -> std::io::Result<Probe> {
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
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
    Ok(Probe {
        group,
        response: String::from_utf8_lossy(&raw).into_owned(),
    })
}

/// Fetches /v1/health over plain HTTP.
async fn plain_health(addr: SocketAddr) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(addr).await?;
    stream
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await?;
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// Polls the HTTPS port until a hybrid handshake returns 200, or panics with the server log.
async fn await_https(server: &mut Server, addr: SocketAddr, config: Arc<ClientConfig>) {
    for _ in 0..200 {
        if let Some(status) = server.child.try_wait().unwrap() {
            panic!("server exited early with {status}:\n{}", server.log());
        }
        if let Ok(probe) = https_health(addr, config.clone()).await {
            if probe.response.starts_with("HTTP/1.1 200") {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("HTTPS listener never became healthy:\n{}", server.log());
}

/// Polls until the child exits or `timeout` passes.
fn wait_for_exit(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hybrid_client_negotiates_x25519mlkem768() {
    let fixture = tls_fixture();
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, Some(tls_section(&fixture, true)));
    let mut server = spawn_server(fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    await_https(&mut server, addr, hybrid_client(&fixture)).await;

    let probe = https_health(addr, hybrid_client(&fixture))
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
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classical_only_client_refused_when_pq_required() {
    let fixture = tls_fixture();
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, Some(tls_section(&fixture, true)));
    let mut server = spawn_server(fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    // Readiness uses the hybrid client, so the refusal below is not a dead server.
    await_https(&mut server, addr, hybrid_client(&fixture)).await;

    let result = https_health(addr, classical_client(&fixture)).await;
    match result {
        Err(error) => assert!(!error.to_string().is_empty()),
        Ok(probe) => panic!(
            "X25519-only client completed a handshake (group {:?}): {}",
            probe.group, probe.response
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classical_client_accepted_when_pq_not_required() {
    let fixture = tls_fixture();
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, Some(tls_section(&fixture, false)));
    let mut server = spawn_server(fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    await_https(&mut server, addr, hybrid_client(&fixture)).await;

    let probe = https_health(addr, classical_client(&fixture))
        .await
        .expect("classical handshake succeeds when pq is not required");
    assert_eq!(probe.group, Some(NamedGroup::X25519));
    assert!(
        probe.response.starts_with("HTTP/1.1 200"),
        "{}",
        probe.response
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_http_on_same_port_is_not_served() {
    let dir = TempDir::new().unwrap();
    let port = free_port();
    let config = write_config(dir.path(), port, None);
    let mut server = spawn_server(dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();

    let mut response = None;
    for _ in 0..200 {
        if let Some(status) = server.child.try_wait().unwrap() {
            panic!("server exited early with {status}:\n{}", server.log());
        }
        if let Ok(body) = plain_health(addr).await {
            if body.starts_with("HTTP/1.1 200") {
                response = Some(body);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let response =
        response.unwrap_or_else(|| panic!("plain HTTP never answered:\n{}", server.log()));
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("\"transport\":\"http\""), "{response}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_handshake_does_not_block_shutdown() {
    let fixture = tls_fixture();
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, Some(tls_section(&fixture, true)));
    let mut server = spawn_server(fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    await_https(&mut server, addr, hybrid_client(&fixture)).await;

    // Open a TCP connection and send nothing, so the TLS handshake stalls.
    let stalled = StdTcpStream::connect(addr).unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;

    let pid = server.child.id() as libc::pid_t;
    // SAFETY: kill(2) with a valid signal number on the child pid we spawned and still own.
    let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
    assert_eq!(rc, 0, "failed to send SIGTERM");

    let status = wait_for_exit(&mut server.child, Duration::from_secs(45)).unwrap_or_else(|| {
        panic!(
            "process did not exit within 45s of SIGTERM with a stalled handshake:\n{}",
            server.log()
        )
    });
    drop(stalled);
    assert!(status.success(), "unclean exit {status}:\n{}", server.log());
}

#[cfg(unix)]
#[test]
fn bad_key_permissions_refuse_startup() {
    let fixture = tls_fixture();
    set_mode(&fixture.key_path, 0o644);
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, Some(tls_section(&fixture, true)));
    let mut server = spawn_server(fixture.dir.path(), &config, port);

    let status = wait_for_exit(&mut server.child, Duration::from_secs(15))
        .unwrap_or_else(|| panic!("server with a 0644 key did not exit:\n{}", server.log()));
    assert!(!status.success(), "server started with a 0644 key");
    let log = server.log();
    assert!(log.contains("tls.key_file"), "{log}");
    assert!(
        StdTcpStream::connect(("127.0.0.1", port)).is_err(),
        "port {port} accepts connections although startup should have failed"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_server_survives_garbage() {
    let fixture = tls_fixture();
    let port = free_port();
    let config = write_config(fixture.dir.path(), port, Some(tls_section(&fixture, true)));
    let mut server = spawn_server(fixture.dir.path(), &config, port);
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    await_https(&mut server, addr, hybrid_client(&fixture)).await;

    let mut random = vec![0u8; 4096];
    rand::thread_rng().fill_bytes(&mut random);
    let payloads: Vec<Vec<u8>> = vec![
        random,
        b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
        // A handshake record header that announces more bytes than follow.
        vec![0x16, 0x03, 0x01, 0xff, 0xff, 0x01, 0x00],
    ];
    for payload in payloads {
        tokio::task::spawn_blocking(move || {
            let mut stream = StdTcpStream::connect(addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(15)))
                .unwrap();
            let _ = stream.write_all(&payload);
            let _ = stream.shutdown(Shutdown::Write);
            // Drain whatever the server sends back; the connection must end.
            let mut sink = Vec::new();
            let _ = std::io::Read::read_to_end(&mut stream, &mut sink);
        })
        .await
        .unwrap();
    }

    assert!(
        server.child.try_wait().unwrap().is_none(),
        "server exited after garbage input:\n{}",
        server.log()
    );
    let probe = https_health(addr, hybrid_client(&fixture))
        .await
        .expect("hybrid handshake still succeeds after garbage");
    assert_eq!(probe.group, Some(NamedGroup::X25519MLKEM768));
    assert!(
        probe.response.starts_with("HTTP/1.1 200"),
        "{}",
        probe.response
    );
}
