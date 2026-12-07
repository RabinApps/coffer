//! The MCP proxy sends Cloudflare Access service-token headers only when both
//! values are configured. A local server records the headers it receives.

use coffer::memory::upstream::{AccessToken, Upstream};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc;

/// Serves one request with a fixed JSON body, and returns the raw request head.
fn one_shot_server() -> (String, mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).unwrap() == 0 {
                break;
            }
            head.push(byte[0]);
        }
        sender
            .send(String::from_utf8_lossy(&head).to_string())
            .unwrap();
        let body = r#"{"agent":"alex"}"#;
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(response.as_bytes()).unwrap();
    });
    (base, receiver)
}

#[tokio::test]
async fn access_headers_are_sent_when_configured() {
    let (base, received) = one_shot_server();
    let access = AccessToken::new("client-id-123", "client-secret-456").unwrap();
    let upstream = Upstream::with_access(&base, "agent-token", Some(access)).unwrap();
    assert_eq!(upstream.whoami().await.unwrap(), "alex");

    let head = received.recv().unwrap().to_ascii_lowercase();
    assert!(
        head.contains("cf-access-client-id: client-id-123"),
        "{head}"
    );
    assert!(
        head.contains("cf-access-client-secret: client-secret-456"),
        "{head}"
    );
    assert!(head.contains("authorization: bearer agent-token"), "{head}");
}

#[tokio::test]
async fn access_headers_are_absent_without_a_service_token() {
    let (base, received) = one_shot_server();
    let upstream = Upstream::new(&base, "agent-token").unwrap();
    assert_eq!(upstream.whoami().await.unwrap(), "alex");

    let head = received.recv().unwrap().to_ascii_lowercase();
    assert!(!head.contains("cf-access-"), "{head}");
}

#[test]
fn a_single_access_value_is_refused() {
    assert!(AccessToken::new("client-id-123", "").is_err());
    assert!(AccessToken::new("  ", "client-secret-456").is_err());
}
