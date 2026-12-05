use axum::{
    extract::Path as AxumPath, extract::State, http::StatusCode, routing::get, Json, Router,
};
use coffer::update::{self, Outcome, Version};
use serde_json::json;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;
use tokio::net::TcpListener;

type Files = Arc<HashMap<String, Vec<u8>>>;

/// A `coffer-vX-target.tar.gz` with the two binaries, as the release workflow
/// builds it.
fn release_archive(version: &str, target: &str) -> Vec<u8> {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let folder = format!("coffer-v{version}-{target}");
    for name in ["coffer", "coffer-memory"] {
        let body = format!("fake {name} {version}").into_bytes();
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, format!("{folder}/{name}"), body.as_slice())
            .unwrap();
    }
    builder.into_inner().unwrap().finish().unwrap()
}

fn checksum_line(bytes: &[u8], archive: &str) -> String {
    format!("{}  {archive}\n", update::sha256_hex(bytes))
}

/// Serves a release's metadata and its files on 127.0.0.1.
async fn start_github(tag: &str, files: HashMap<String, Vec<u8>>) -> String {
    let names: Vec<String> = files.keys().cloned().collect();
    let base = Arc::new(std::sync::OnceLock::<String>::new());
    let files: Files = Arc::new(files);

    let release_base = base.clone();
    let release_tag = tag.to_string();
    let app = Router::new()
        .route(
            "/repos/RabinApps/coffer/releases/latest",
            get({
                let names = names.clone();
                let base = release_base.clone();
                let tag = release_tag.clone();
                move || release_json(base.clone(), tag.clone(), names.clone())
            }),
        )
        .route(
            "/repos/RabinApps/coffer/releases/tags/{tag}",
            get({
                let names = names.clone();
                let base = release_base.clone();
                let tag = release_tag.clone();
                move |AxumPath(_requested): AxumPath<String>| {
                    release_json(base.clone(), tag.clone(), names.clone())
                }
            }),
        )
        .route("/dl/{name}", get(download))
        .with_state(files);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("http://{address}");
    let _ = base.set(url.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    url
}

async fn release_json(
    base: Arc<std::sync::OnceLock<String>>,
    tag: String,
    names: Vec<String>,
) -> Json<serde_json::Value> {
    let base = base.get().cloned().unwrap_or_default();
    let assets: Vec<_> = names
        .iter()
        .map(|name| json!({ "name": name, "browser_download_url": format!("{base}/dl/{name}") }))
        .collect();
    Json(json!({ "tag_name": tag, "assets": assets }))
}

async fn download(
    State(files): State<Files>,
    AxumPath(name): AxumPath<String>,
) -> (StatusCode, Vec<u8>) {
    match files.get(&name) {
        Some(bytes) => (StatusCode::OK, bytes.clone()),
        None => (StatusCode::NOT_FOUND, Vec::new()),
    }
}

fn target() -> Option<&'static str> {
    update::target_triple().ok()
}

fn installed_binaries(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn up_to_date_makes_no_changes() {
    let Some(target) = target() else { return };
    let archive = release_archive("0.2.0", target);
    let name = update::archive_name(Version(0, 2, 0), target);
    let mut files = HashMap::new();
    files.insert(name.clone(), archive.clone());
    files.insert(
        format!("{name}.sha256"),
        checksum_line(&archive, &name).into_bytes(),
    );
    let api = start_github("v0.2.0", files).await;

    let dir = TempDir::new().unwrap();
    let outcome = update::install_from(&api, dir.path(), Version(0, 2, 0), None, false)
        .await
        .unwrap();
    assert_eq!(
        outcome,
        Outcome::UpToDate {
            version: Version(0, 2, 0)
        }
    );
    assert!(installed_binaries(dir.path()).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn checksum_mismatch_installs_nothing() {
    let Some(target) = target() else { return };
    let archive = release_archive("9.9.9", target);
    let name = update::archive_name(Version(9, 9, 9), target);
    let wrong = format!("{}  {name}\n", "0".repeat(64));
    let mut files = HashMap::new();
    files.insert(name.clone(), archive);
    files.insert(format!("{name}.sha256"), wrong.into_bytes());
    let api = start_github("v9.9.9", files).await;

    let dir = TempDir::new().unwrap();
    let error = update::install_from(&api, dir.path(), Version(0, 2, 0), None, false)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("checksum mismatch"), "{error}");
    assert!(installed_binaries(dir.path()).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_provenance_installs_nothing() {
    // The checksum matches, so the only thing standing between this archive
    // and the install directory is the provenance check. It must refuse.
    let Some(target) = target() else { return };
    let archive = release_archive("9.9.9", target);
    let name = update::archive_name(Version(9, 9, 9), target);
    let mut files = HashMap::new();
    files.insert(name.clone(), archive.clone());
    files.insert(
        format!("{name}.sha256"),
        checksum_line(&archive, &name).into_bytes(),
    );
    let api = start_github("v9.9.9", files).await;

    let dir = TempDir::new().unwrap();
    let error = update::install_from(&api, dir.path(), Version(0, 2, 0), None, false)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("provenance") || error.contains("gh CLI"),
        "{error}"
    );
    assert!(installed_binaries(dir.path()).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn downgrade_needs_an_explicit_flag() {
    let Some(target) = target() else { return };
    let archive = release_archive("0.1.0", target);
    let name = update::archive_name(Version(0, 1, 0), target);
    let mut files = HashMap::new();
    files.insert(name.clone(), archive.clone());
    files.insert(
        format!("{name}.sha256"),
        checksum_line(&archive, &name).into_bytes(),
    );
    let api = start_github("v0.1.0", files).await;

    let dir = TempDir::new().unwrap();
    let error = update::install_from(
        &api,
        dir.path(),
        Version(0, 2, 0),
        Some(Version(0, 1, 0)),
        false,
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("older"), "{error}");
    assert!(installed_binaries(dir.path()).is_empty());
}

#[test]
fn extraction_refuses_traversal_and_links() {
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    // The tar builder refuses `..` paths, so write the raw name into the
    // header, as a hostile archive would.
    let mut header = tar::Header::new_gnu();
    header.set_size(4);
    header.set_mode(0o755);
    let name = b"../coffer";
    header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name);
    header.set_cksum();
    builder.append(&header, &b"evil"[..]).unwrap();
    let archive = builder.into_inner().unwrap().finish().unwrap();

    let dir = TempDir::new().unwrap();
    let error = update::extract_binaries(&archive, dir.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("unsafe path"), "{error}");
}

#[test]
fn extraction_requires_both_binaries() {
    let target = target().unwrap_or("x86_64-unknown-linux-gnu");
    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    let mut builder = tar::Builder::new(encoder);
    let body = b"fake";
    let mut header = tar::Header::new_gnu();
    header.set_size(body.len() as u64);
    header.set_mode(0o755);
    header.set_cksum();
    builder
        .append_data(
            &mut header,
            format!("coffer-v0.2.0-{target}/coffer"),
            &body[..],
        )
        .unwrap();
    let archive = builder.into_inner().unwrap().finish().unwrap();

    let dir = TempDir::new().unwrap();
    let error = update::extract_binaries(&archive, dir.path())
        .unwrap_err()
        .to_string();
    assert!(error.contains("missing coffer-memory"), "{error}");
}

#[test]
fn install_keeps_previous_binaries() {
    let source = TempDir::new().unwrap();
    let install = TempDir::new().unwrap();
    let new_coffer = source.path().join("coffer");
    let new_memory = source.path().join("coffer-memory");
    std::fs::write(&new_coffer, b"new coffer").unwrap();
    std::fs::write(&new_memory, b"new memory").unwrap();
    std::fs::write(install.path().join("coffer"), b"old coffer").unwrap();

    update::install_binaries(&[new_coffer, new_memory], install.path()).unwrap();

    assert_eq!(
        std::fs::read(install.path().join("coffer")).unwrap(),
        b"new coffer"
    );
    assert_eq!(
        std::fs::read(install.path().join("coffer.previous")).unwrap(),
        b"old coffer"
    );
    assert_eq!(
        std::fs::read(install.path().join("coffer-memory")).unwrap(),
        b"new memory"
    );
}
