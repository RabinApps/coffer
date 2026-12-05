//! Checking for and installing newer Coffer releases.
//!
//! Nothing here runs on its own. `check` only reads release metadata.
//! `install` downloads the archive for this platform, checks it against the
//! published SHA-256, verifies its build provenance with `gh attestation
//! verify`, and only then replaces the installed binaries. A failure at any
//! step leaves the installed binaries untouched.

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// The repository whose releases are checked and installed.
pub const REPO: &str = "RabinApps/coffer";
/// GitHub's REST API root.
pub const GITHUB_API: &str = "https://api.github.com";

/// Largest download accepted, for the archive or its checksum file.
const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;
/// Largest single binary accepted after decompression.
const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;
/// Binaries an archive must contain to be installed.
const BINARIES: &[&str] = &["coffer", "coffer-memory"];
/// Hosts that redirects may reach. Anything else stops the download.
const TRUSTED_HOSTS: &[&str] = &[
    "github.com",
    "api.github.com",
    "objects.githubusercontent.com",
];

#[derive(Debug, Deserialize)]
struct ReleaseResponse {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Debug, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

/// A `major.minor.patch` release version. Pre-release tags are not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    pub fn parse(text: &str) -> Result<Self> {
        let trimmed = text.strip_prefix('v').unwrap_or(text);
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() != 3 {
            bail!("not a major.minor.patch version: {text}");
        }
        let number = |part: &str| {
            part.parse::<u64>()
                .map_err(|_| anyhow!("not a major.minor.patch version: {text}"))
        };
        Ok(Self(
            number(parts[0])?,
            number(parts[1])?,
            number(parts[2])?,
        ))
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// The result of an install attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The installed version already matches the one requested.
    UpToDate { version: Version },
    /// The binaries were replaced with `version`.
    Installed { version: Version },
}

/// The release archive target for this machine.
pub fn target_triple() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Ok("aarch64-apple-darwin"),
        ("macos", "x86_64") => Ok("x86_64-apple-darwin"),
        ("linux", "x86_64") => Ok("x86_64-unknown-linux-gnu"),
        (os, arch) => bail!("no release archive is published for {os}/{arch}"),
    }
}

/// The archive name the release workflow publishes, for example
/// `coffer-v0.2.0-aarch64-apple-darwin.tar.gz`.
pub fn archive_name(version: Version, target: &str) -> String {
    format!("coffer-v{version}-{target}.tar.gz")
}

/// True when a redirect target may be followed.
pub fn host_is_trusted(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url
            .host_str()
            .is_some_and(|host| TRUSTED_HOSTS.contains(&host))
}

fn client() -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("coffer/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(120))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 {
                attempt.error("too many redirects")
            } else if host_is_trusted(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("redirect to an untrusted host")
            }
        }))
        .build()
        .context("build HTTP client")
}

async fn get_bytes(client: &reqwest::Client, url: &str) -> Result<Vec<u8>> {
    let response = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("request {url}"))?;
    let status = response.status();
    if !status.is_success() {
        bail!("request {url} returned HTTP {status}");
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_DOWNLOAD_BYTES)
    {
        bail!("download from {url} is larger than {MAX_DOWNLOAD_BYTES} bytes");
    }
    let bytes = response
        .bytes()
        .await
        .with_context(|| format!("read {url}"))?;
    if bytes.len() as u64 > MAX_DOWNLOAD_BYTES {
        bail!("download from {url} is larger than {MAX_DOWNLOAD_BYTES} bytes");
    }
    Ok(bytes.to_vec())
}

async fn fetch_release(
    client: &reqwest::Client,
    api: &str,
    version: Option<Version>,
) -> Result<ReleaseResponse> {
    let path = match version {
        Some(version) => format!("releases/tags/v{version}"),
        None => "releases/latest".to_string(),
    };
    let url = format!("{api}/repos/{REPO}/{path}");
    let bytes = get_bytes(client, &url).await?;
    serde_json::from_slice(&bytes).context("parse release metadata")
}

/// Pick the SHA-256 for `archive` from a `shasum -a 256` style file.
pub fn parse_checksum(text: &str, archive: &str) -> Result<String> {
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let name = name.trim_start_matches('*');
        if name == archive && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Ok(hash.to_ascii_lowercase());
        }
    }
    bail!("checksum file does not list {archive}")
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn safe_relative_path(path: &Path) -> bool {
    !path.is_absolute()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_) | Component::CurDir))
}

/// Extract the `coffer` and `coffer-memory` binaries from a release archive
/// into `dest`. Refuses absolute paths, `..`, links, and archives that lack
/// either binary.
pub fn extract_binaries(archive: &[u8], dest: &Path) -> Result<Vec<PathBuf>> {
    let decoder = flate2::read::GzDecoder::new(archive);
    let mut tar = tar::Archive::new(decoder);
    let mut found: Vec<PathBuf> = Vec::new();

    for entry in tar.entries().context("read release archive")? {
        let mut entry = entry.context("read archive entry")?;
        let path = entry
            .path()
            .context("read archive entry path")?
            .into_owned();
        if !safe_relative_path(&path) {
            bail!("archive entry has an unsafe path: {}", path.display());
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            continue;
        }
        if !kind.is_file() {
            bail!("archive entry is not a regular file: {}", path.display());
        }
        let Some(name) = path.file_name().and_then(OsStr::to_str) else {
            continue;
        };
        if !BINARIES.contains(&name) {
            continue;
        }
        if found
            .iter()
            .any(|existing| existing.file_name() == Some(OsStr::new(name)))
        {
            bail!("archive contains {name} more than once");
        }

        let out = dest.join(name);
        let mut file =
            std::fs::File::create(&out).with_context(|| format!("create {}", out.display()))?;
        let copied = std::io::copy(&mut Read::take(&mut entry, MAX_BINARY_BYTES + 1), &mut file)
            .with_context(|| format!("extract {name}"))?;
        if copied > MAX_BINARY_BYTES {
            bail!("{name} is larger than {MAX_BINARY_BYTES} bytes");
        }
        found.push(out);
    }

    for name in BINARIES {
        if !found
            .iter()
            .any(|path| path.file_name() == Some(OsStr::new(name)))
        {
            bail!("release archive is missing {name}");
        }
    }
    Ok(found)
}

/// Check build provenance with the `gh` CLI. There is no way to skip this.
pub fn verify_attestation(archive: &Path) -> Result<()> {
    let output = Command::new("gh")
        .args(["attestation", "verify"])
        .arg(archive)
        .args(["--repo", REPO])
        .output()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                anyhow!("the gh CLI is required to verify the release; install it from https://cli.github.com")
            } else {
                anyhow!("run gh attestation verify: {error}")
            }
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "build provenance check failed; the archive was not installed: {}",
            stderr.trim()
        );
    }
    Ok(())
}

/// Replace the binaries in `install_dir`. Every binary is staged first, so a
/// failure to write one leaves all of them unchanged. The previous binaries
/// are kept as `<name>.previous`.
pub fn install_binaries(new: &[PathBuf], install_dir: &Path) -> Result<()> {
    let mut staged = Vec::new();
    for source in new {
        let name = source
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(|| anyhow!("invalid binary name"))?;
        let stage = install_dir.join(format!(".{name}.new"));
        std::fs::copy(source, &stage)
            .with_context(|| format!("stage {name} in {}", install_dir.display()))?;
        set_executable(&stage)?;
        staged.push((name.to_string(), stage));
    }

    for (name, stage) in staged {
        let target = install_dir.join(&name);
        if target.exists() {
            let previous = install_dir.join(format!("{name}.previous"));
            std::fs::copy(&target, &previous).with_context(|| format!("keep previous {name}"))?;
        }
        std::fs::rename(&stage, &target)
            .with_context(|| format!("replace {}", target.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .with_context(|| format!("make {} executable", path.display()))
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) -> Result<()> {
    Ok(())
}

/// Removes a temporary directory when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn create() -> Result<Self> {
        let path = std::env::temp_dir().join(format!("coffer-update-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&path).with_context(|| format!("create {}", path.display()))?;
        Ok(Self(path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Install a release. `api` is the GitHub API root (a parameter so tests can
/// point it at a local server). `requested` selects a version; without it the
/// latest release is used.
pub async fn install_from(
    api: &str,
    install_dir: &Path,
    current: Version,
    requested: Option<Version>,
    allow_downgrade: bool,
) -> Result<Outcome> {
    let target = target_triple()?;
    let client = client()?;
    let release = fetch_release(&client, api, requested).await?;
    let version = Version::parse(&release.tag_name)?;

    if version == current {
        return Ok(Outcome::UpToDate { version });
    }
    if requested.is_none() && version < current {
        return Ok(Outcome::UpToDate { version: current });
    }
    if version < current && !allow_downgrade {
        bail!(
            "{version} is older than the installed {current}; pass --allow-downgrade to install it"
        );
    }

    let archive = archive_name(version, target);
    let checksum = format!("{archive}.sha256");
    let asset_url = |wanted: &str| {
        release
            .assets
            .iter()
            .find(|asset| asset.name == wanted)
            .map(|asset| asset.browser_download_url.clone())
            .ok_or_else(|| anyhow!("release v{version} has no asset {wanted}"))
    };
    let archive_url = asset_url(&archive)?;
    let checksum_url = asset_url(&checksum)?;

    let archive_bytes = get_bytes(&client, &archive_url).await?;
    let checksum_text = get_bytes(&client, &checksum_url).await?;
    let checksum_text = String::from_utf8(checksum_text).context("checksum file is not text")?;

    let expected = parse_checksum(&checksum_text, &archive)?;
    if sha256_hex(&archive_bytes) != expected {
        bail!("checksum mismatch for {archive}; the archive was not installed");
    }

    let work = TempDir::create()?;
    let archive_path = work.0.join(&archive);
    std::fs::write(&archive_path, &archive_bytes).context("write archive")?;
    verify_attestation(&archive_path)?;

    let extract_dir = work.0.join("extract");
    std::fs::create_dir(&extract_dir).context("create extract directory")?;
    let binaries = extract_binaries(&archive_bytes, &extract_dir)?;
    install_binaries(&binaries, install_dir)?;

    Ok(Outcome::Installed { version })
}

/// True when a binary at `path` belongs to a Homebrew install: it sits in a
/// `Cellar` directory, or under the Homebrew prefix. Matches whole path
/// components, so a file named `MyCellar` does not count.
pub fn is_homebrew_path(path: &Path) -> bool {
    let in_cellar = path.components().any(
        |component| matches!(component, Component::Normal(name) if name == OsStr::new("Cellar")),
    );
    in_cellar || path.starts_with("/opt/homebrew") || path.starts_with("/usr/local/Homebrew")
}

/// True when the running `coffer` binary is Homebrew-managed. Checks the path
/// as launched (the `/opt/homebrew/bin` symlink) and the resolved path (the
/// Cellar file it points at).
fn running_binary_is_homebrew() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let resolved = exe.canonicalize().unwrap_or_else(|_| exe.clone());
    is_homebrew_path(&exe) || is_homebrew_path(&resolved)
}

const HOMEBREW_MESSAGE: &str =
    "this coffer was installed by Homebrew; run `brew upgrade coffer` instead";

/// Print the installed and latest versions. Makes no changes.
pub async fn check() -> Result<()> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    let client = client()?;
    let release = fetch_release(&client, GITHUB_API, None).await?;
    let latest = Version::parse(&release.tag_name)?;
    println!("installed: {current}");
    println!("latest:    {latest}");
    if latest > current {
        if running_binary_is_homebrew() {
            println!("a newer release is available; run `brew upgrade coffer` to install it");
        } else {
            println!("a newer release is available; run `coffer update install` to install it");
        }
    } else {
        println!("coffer is up to date");
    }
    Ok(())
}

/// Install the latest release, or the one named by `requested`, into the
/// directory that holds the running `coffer` binary.
pub async fn install(requested: Option<&str>, allow_downgrade: bool) -> Result<()> {
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    let requested = requested.map(Version::parse).transpose()?;
    if running_binary_is_homebrew() {
        // Homebrew owns these files; replacing them would leave its records
        // and `brew upgrade` out of step with what is on disk.
        bail!("{HOMEBREW_MESSAGE}");
    }
    let exe = std::env::current_exe().context("locate the running coffer binary")?;
    let install_dir = exe
        .parent()
        .ok_or_else(|| anyhow!("the coffer binary has no parent directory"))?;

    match install_from(GITHUB_API, install_dir, current, requested, allow_downgrade).await? {
        Outcome::UpToDate { version } => println!("coffer {version} is already installed"),
        Outcome::Installed { version } => {
            println!("installed coffer {version} into {}", install_dir.display());
            println!("restart coffer and coffer-memory to run the new version");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_orders_versions() {
        assert_eq!(Version::parse("v0.2.0").unwrap(), Version(0, 2, 0));
        assert_eq!(Version::parse("1.10.3").unwrap().to_string(), "1.10.3");
        assert!(Version::parse("0.2").is_err());
        assert!(Version::parse("0.2.0-rc1").is_err());
        assert!(Version::parse("0.10.0").unwrap() > Version::parse("0.9.9").unwrap());
    }

    #[test]
    fn recognises_homebrew_paths() {
        // Apple silicon and Intel prefixes, and Linuxbrew.
        assert!(is_homebrew_path(Path::new(
            "/opt/homebrew/Cellar/coffer/0.2.1/bin/coffer"
        )));
        assert!(is_homebrew_path(Path::new(
            "/usr/local/Cellar/coffer/0.2.1/bin/coffer"
        )));
        assert!(is_homebrew_path(Path::new(
            "/home/linuxbrew/.linuxbrew/Cellar/coffer/0.2.1/bin/coffer"
        )));
        // The symlink as launched from the prefix's bin directory.
        assert!(is_homebrew_path(Path::new("/opt/homebrew/bin/coffer")));
        assert!(is_homebrew_path(Path::new(
            "/usr/local/Homebrew/bin/coffer"
        )));
    }

    #[test]
    fn ordinary_install_paths_are_not_homebrew() {
        assert!(!is_homebrew_path(Path::new("/usr/local/bin/coffer")));
        assert!(!is_homebrew_path(Path::new("/home/alex/.local/bin/coffer")));
        assert!(!is_homebrew_path(Path::new("/Users/alex/bin/coffer")));
        // "Cellar" only as part of a name is not a Cellar directory.
        assert!(!is_homebrew_path(Path::new(
            "/Users/alex/bin/MyCellar/coffer"
        )));
        assert!(!is_homebrew_path(Path::new(
            "/Users/alex/Cellarhouse/coffer"
        )));
    }

    #[test]
    fn archive_name_matches_release_workflow() {
        assert_eq!(
            archive_name(Version(0, 2, 0), "aarch64-apple-darwin"),
            "coffer-v0.2.0-aarch64-apple-darwin.tar.gz"
        );
    }

    #[test]
    fn checksum_for_the_named_archive_only() {
        let hash = "a".repeat(64);
        let text = format!("{hash}  coffer-v0.2.0-x86_64-unknown-linux-gnu.tar.gz\n");
        assert_eq!(
            parse_checksum(&text, "coffer-v0.2.0-x86_64-unknown-linux-gnu.tar.gz").unwrap(),
            hash
        );
        assert!(parse_checksum(&text, "coffer-v0.2.0-aarch64-apple-darwin.tar.gz").is_err());
        assert!(parse_checksum("not-a-hash  coffer.tar.gz\n", "coffer.tar.gz").is_err());
    }

    #[test]
    fn sha256_matches_known_value() {
        assert_eq!(
            sha256_hex(b"hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn redirects_only_to_trusted_https_hosts() {
        let ok = reqwest::Url::parse("https://objects.githubusercontent.com/x").unwrap();
        let http = reqwest::Url::parse("http://github.com/x").unwrap();
        let other = reqwest::Url::parse("https://example.com/x").unwrap();
        assert!(host_is_trusted(&ok));
        assert!(!host_is_trusted(&http));
        assert!(!host_is_trusted(&other));
    }

    #[test]
    fn rejects_unsafe_archive_paths() {
        assert!(safe_relative_path(Path::new("coffer-v0.2.0-x/coffer")));
        assert!(safe_relative_path(Path::new("./coffer")));
        assert!(!safe_relative_path(Path::new("/etc/coffer")));
        assert!(!safe_relative_path(Path::new("dir/../../coffer")));
    }

    #[test]
    fn current_target_is_supported_or_reports_clearly() {
        match target_triple() {
            Ok(target) => assert!(target.contains("-")),
            Err(error) => assert!(error.to_string().contains("no release archive")),
        }
    }
}
