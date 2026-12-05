//! Sealed, sender-signed memory exports.
//!
//! An export carries one agent's memories as plaintext JSON, sealed with
//! HPKE (X25519 + ML-KEM-768 hybrid KEM, AES-256-GCM) to the recipient's
//! public key. The sealed envelope is then signed by the sender with an
//! ML-DSA-65 key, so anyone holding only the recipient public key cannot
//! produce an export that imports. The at-rest key never leaves the source
//! machine.
//!
//! Signature scheme: ML-DSA-65 (FIPS 204, deterministic variant) from the
//! `ml-dsa` crate 0.1.2 (MSRV 1.87). The ML-DSA context string is the label
//! `coffer-export-v2-sig`. The signed message is the agent name, the decoded
//! `enc`, and the decoded `ciphertext`, each preceded by its byte length as a
//! big-endian u64, so no field boundary can be moved without invalidating the
//! signature.
//!
//! File format (single line):
//! `coffer:v2:mlkem768-x25519+aes-256-gcm:<enc>:<ciphertext>:<signature>`
//! where every segment is unpadded base64url.
//!
//! The agent name is bound as HPKE associated data, in the signed message, and
//! in the payload, so an export for one agent cannot be imported under another.
//!
//! Import order: read the recipient secret (refused unless private), read the
//! sender public key, open the envelope, verify the signature, then parse the
//! payload. Nothing is written to the store until every check has passed.

use super::hpke;
use super::store::{ListFilter, MemoryRecord, MemoryStore, SaveInput};
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Seed, Signature,
    VerifyingKey,
};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const EXPORT_PREFIX: &str = "coffer:v2:mlkem768-x25519+aes-256-gcm:";
/// Largest export envelope that is written or read (64 MiB).
pub const MAX_EXPORT_BYTES: u64 = 64 * 1024 * 1024;
/// Rows requested per page when reading every memory for an agent.
const PAGE_SIZE: usize = 200;
const INFO: &[u8] = b"coffer-export-v2";
const SIG_LABEL: &[u8] = b"coffer-export-v2-sig";
const SK_PREFIX: &str = "coffer-hpke-sk-v1:";
const PK_PREFIX: &str = "coffer-hpke-pk-v1:";
const SIG_SK_PREFIX: &str = "coffer-sig-sk-v1:";
const SIG_PK_PREFIX: &str = "coffer-sig-pk-v1:";

#[derive(Serialize, Deserialize)]
struct Payload {
    format: String,
    version: u32,
    agent: String,
    records: Vec<Record>,
}

#[derive(Serialize, Deserialize)]
struct Record {
    namespace: String,
    kind: String,
    key: String,
    value: serde_json::Value,
    tags: Vec<String>,
    /// RFC 3339 deadline of the source memory. Absent in older exports, which
    /// import as non-expiring.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<String>,
}

/// A file written under a temporary name next to its final path.
struct Staged {
    target: PathBuf,
    temp: PathBuf,
}

/// Writes a new recipient key pair (HPKE) and a new sender signing key pair
/// (ML-DSA-65). Secret files are mode 0600; public files are safe to share.
/// All four outputs must name distinct files. Every file is first written
/// under a temporary name, and only then moved into place, so a failure while
/// staging leaves existing key files untouched. Without `force` no existing
/// file is replaced; with `force` replaced files are restored if a later
/// move fails.
pub fn generate_recipient_keys(
    secret_out: &Path,
    public_out: &Path,
    sign_secret_out: &Path,
    sign_public_out: &Path,
    force: bool,
) -> Result<()> {
    reject_same_file(&[secret_out, public_out, sign_secret_out, sign_public_out])?;
    let (sk, pk) = hpke::generate_key_pair()?;
    let sk = Zeroizing::new(sk);
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut seed[..]);
    let sign_pk = signing_public_key(&seed);
    let outputs: [(&Path, Zeroizing<String>, bool); 4] = [
        (
            secret_out,
            Zeroizing::new(format!("{SK_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(&sk[..]))),
            true,
        ),
        (
            public_out,
            Zeroizing::new(format!("{PK_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(&pk))),
            false,
        ),
        (
            sign_secret_out,
            Zeroizing::new(format!(
                "{SIG_SK_PREFIX}{}\n",
                URL_SAFE_NO_PAD.encode(&seed[..])
            )),
            true,
        ),
        (
            sign_public_out,
            Zeroizing::new(format!(
                "{SIG_PK_PREFIX}{}\n",
                URL_SAFE_NO_PAD.encode(&sign_pk)
            )),
            false,
        ),
    ];

    if !force {
        for (path, _, _) in &outputs {
            if path.symlink_metadata().is_ok() {
                bail!(
                    "key output already exists (pass --force to overwrite): {}",
                    path.display()
                );
            }
        }
    } else {
        for (path, _, _) in &outputs {
            check_replaceable(path)?;
        }
    }

    let mut staged: Vec<Staged> = Vec::with_capacity(outputs.len());
    for (path, contents, private) in &outputs {
        match stage_file(path, contents, *private) {
            Ok(temp) => staged.push(Staged {
                target: path.to_path_buf(),
                temp,
            }),
            Err(error) => {
                for item in &staged {
                    let _ = std::fs::remove_file(&item.temp);
                }
                return Err(error);
            }
        }
    }
    install(staged, force)
}

/// Refuses an existing path that `--force` must not replace (a directory or
/// other special file). Symbolic links are allowed: the link itself is
/// replaced, never its target.
fn check_replaceable(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(meta) if !meta.is_file() && !meta.file_type().is_symlink() => {
            bail!("output is not a regular file: {}", path.display())
        }
        _ => Ok(()),
    }
}

/// Derives the ML-DSA-65 verifying key bytes for a signing seed.
fn signing_public_key(seed: &[u8; 32]) -> Vec<u8> {
    ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from(*seed))
        .verifying_key()
        .encode()
        .to_vec()
}

fn read_public(path: &Path) -> Result<Vec<u8>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read recipient key: {}", path.display()))?;
    let body = raw
        .trim()
        .strip_prefix(PK_PREFIX)
        .context("recipient key is not a coffer public key")?;
    let pk = URL_SAFE_NO_PAD
        .decode(body)
        .context("decode recipient key")?;
    if pk.len() != hpke::KEM_PK_LEN {
        bail!("recipient key has wrong length");
    }
    Ok(pk)
}

/// Reads the sender's public signing key and checks that it parses.
fn read_sender_public(path: &Path) -> Result<VerifyingKey<MlDsa65>> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("read sender key: {}", path.display()))?;
    let body = raw
        .trim()
        .strip_prefix(SIG_PK_PREFIX)
        .context("sender key is not a coffer signing public key")?;
    let bytes = URL_SAFE_NO_PAD.decode(body).context("decode sender key")?;
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("sender key has wrong length"))?;
    Ok(VerifyingKey::<MlDsa65>::decode(&encoded))
}

/// Reads a 32-byte private key of the given prefix. The file is opened once
/// and checked and read through that handle (see `open_private`).
fn read_private_bytes<const N: usize>(
    path: &Path,
    prefix: &str,
    not_a_key: &'static str,
) -> Result<Zeroizing<[u8; N]>> {
    let raw = Zeroizing::new(read_private(path)?);
    let body = raw.trim().strip_prefix(prefix).context(not_a_key)?;
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(body).context("decode private key")?);
    let key: [u8; N] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("private key has wrong length"))?;
    Ok(Zeroizing::new(key))
}

fn read_secret(path: &Path) -> Result<Zeroizing<[u8; hpke::KEM_SK_LEN]>> {
    read_private_bytes(path, SK_PREFIX, "file is not a coffer private key")
}

fn read_sender_secret(path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    read_private_bytes(path, SIG_SK_PREFIX, "file is not a coffer signing key")
}

/// Exports every live memory for `agent`, sealed to the recipient public key
/// and signed with the sender's signing secret key. Fails rather than return
/// an incomplete export, and refuses an envelope the importer would reject.
pub fn export_agent(
    store: &MemoryStore,
    agent: &str,
    recipient_public: &Path,
    sender_secret: &Path,
) -> Result<String> {
    let pk = read_public(recipient_public)?;
    let sender_sk = read_sender_secret(sender_secret)?;
    let records = list_all_records(store, agent)?;
    let payload = Payload {
        format: "coffer-export".to_string(),
        version: 2,
        agent: agent.to_string(),
        records: records
            .into_iter()
            .map(|r| Record {
                namespace: r.namespace,
                kind: r.kind,
                key: r.key,
                value: r.value,
                tags: r.tags,
                expires_at: r.expires_at,
            })
            .collect(),
    };
    let envelope = seal_envelope(&pk, &sender_sk, agent, &payload)?;
    if envelope.len() as u64 > MAX_EXPORT_BYTES {
        bail!(
            "export is {} bytes, over the {MAX_EXPORT_BYTES} byte limit; export fewer memories",
            envelope.len()
        );
    }
    Ok(envelope)
}

fn seal_envelope(
    pk: &[u8],
    sender_sk: &[u8; 32],
    agent: &str,
    payload: &Payload,
) -> Result<String> {
    let plaintext = serde_json::to_vec(payload)?;
    let sealed = hpke::seal(pk, INFO, agent.as_bytes(), &plaintext)?;
    let signature = sign_envelope(sender_sk, agent, &sealed.enc, &sealed.ciphertext)?;
    Ok(format!(
        "{EXPORT_PREFIX}{}:{}:{}\n",
        URL_SAFE_NO_PAD.encode(&sealed.enc),
        URL_SAFE_NO_PAD.encode(&sealed.ciphertext),
        URL_SAFE_NO_PAD.encode(&signature)
    ))
}

/// The bytes that the signature covers: each of agent, enc, and ciphertext,
/// prefixed by its length as a big-endian u64.
fn signed_message(agent: &str, enc: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(24 + agent.len() + enc.len() + ciphertext.len());
    for part in [agent.as_bytes(), enc, ciphertext] {
        message.extend_from_slice(&(part.len() as u64).to_be_bytes());
        message.extend_from_slice(part);
    }
    message
}

fn sign_envelope(
    sender_sk: &[u8; 32],
    agent: &str,
    enc: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let key = ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from(*sender_sk));
    let signature = key
        .sign_deterministic(&signed_message(agent, enc, ciphertext), SIG_LABEL)
        .map_err(|_| anyhow::anyhow!("sign export failed"))?;
    Ok(signature.encode().to_vec())
}

fn verify_signature(
    sender: &VerifyingKey<MlDsa65>,
    agent: &str,
    enc: &[u8],
    ciphertext: &[u8],
    signature: &[u8],
) -> Result<()> {
    let encoded = EncodedSignature::<MlDsa65>::try_from(signature)
        .map_err(|_| anyhow::anyhow!("export signature has wrong length"))?;
    let signature = Signature::<MlDsa65>::decode(&encoded).context("malformed export signature")?;
    if sender.verify_with_context(
        &signed_message(agent, enc, ciphertext),
        SIG_LABEL,
        &signature,
    ) {
        Ok(())
    } else {
        bail!("export signature does not verify under the sender public key")
    }
}

/// Splits a `coffer:v2` envelope into its decoded enc, ciphertext, and
/// signature. Exactly three segments are accepted.
fn parse_envelope(raw: &str) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let body = raw
        .trim()
        .strip_prefix(EXPORT_PREFIX)
        .context("not a coffer v2 export")?;
    let mut parts = body.split(':');
    let (Some(enc_b64), Some(ct_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("malformed export envelope");
    };
    let enc = URL_SAFE_NO_PAD
        .decode(enc_b64)
        .context("decode export enc")?;
    let ct = URL_SAFE_NO_PAD
        .decode(ct_b64)
        .context("decode export ciphertext")?;
    let sig = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .context("decode export signature")?;
    Ok((enc, ct, sig))
}

/// Reads every live memory for `agent` in pages. The store has no snapshot
/// read, so the live count is taken before and after the pages. Any row the
/// store could not read, or any change in the count, fails the read instead
/// of returning an incomplete list; a change is retried a few times first.
fn list_all_records(store: &MemoryStore, agent: &str) -> Result<Vec<MemoryRecord>> {
    const ATTEMPTS: usize = 3;
    for _ in 0..ATTEMPTS {
        let before = store.count(agent)?;
        let mut records = Vec::new();
        let mut skipped = 0usize;
        let mut offset = 0usize;
        loop {
            let (batch, page_skipped) = store.list_with_skips(
                agent,
                &ListFilter {
                    limit: PAGE_SIZE,
                    offset,
                    ..Default::default()
                },
            )?;
            skipped += page_skipped;
            let done = batch.len() < PAGE_SIZE;
            records.extend(batch);
            if done {
                break;
            }
            offset += PAGE_SIZE;
        }
        let after = store.count(agent)?;
        if skipped > 0 {
            bail!(
                "{skipped} stored memor{} for agent {agent:?} could not be read; \
                 refusing an incomplete list",
                if skipped == 1 { "y" } else { "ies" }
            );
        }
        if before == after && before == records.len() as i64 {
            return Ok(records);
        }
    }
    bail!("memories for agent {agent:?} kept changing during the read; try again")
}

/// Reads an export file, refusing anything over `MAX_EXPORT_BYTES`. The read
/// itself is bounded, so a file that grows after the size check is still
/// capped.
fn read_export(path: &Path) -> Result<String> {
    let context = || format!("read export: {}", path.display());
    let size = std::fs::metadata(path).with_context(context)?.len();
    if size > MAX_EXPORT_BYTES {
        bail!("export file is {size} bytes, over the {MAX_EXPORT_BYTES} byte limit");
    }
    let mut raw = String::new();
    File::open(path)
        .and_then(|file| file.take(MAX_EXPORT_BYTES + 1).read_to_string(&mut raw))
        .with_context(context)?;
    if raw.len() as u64 > MAX_EXPORT_BYTES {
        bail!("export file is over the {MAX_EXPORT_BYTES} byte limit");
    }
    Ok(raw)
}

/// Imports an export into `agent`'s scope. The envelope must be sealed to the
/// recipient secret key and signed by the holder of the sender secret key
/// behind `sender_public_path`; both checks happen before any record is
/// written. Each record goes through the normal save path, so the secrets
/// guard and AAD v2 still apply. A record's remaining lifetime is restored;
/// one that expired in transit is skipped. Returns the number of records
/// written.
pub fn import_agent(
    store: &MemoryStore,
    agent: &str,
    secret_path: &Path,
    export_path: &Path,
    sender_public_path: &Path,
) -> Result<usize> {
    let sk = read_secret(secret_path)?;
    let sender = read_sender_public(sender_public_path)?;
    let raw = Zeroizing::new(read_export(export_path)?);
    let (enc, ct, signature) = parse_envelope(&raw)?;

    let plaintext = hpke::open(&sk, INFO, agent.as_bytes(), &enc, &ct)?;
    verify_signature(&sender, agent, &enc, &ct, &signature)?;
    let payload: Payload = serde_json::from_slice(&plaintext).context("parse export payload")?;
    if payload.format != "coffer-export" || payload.version != 2 {
        bail!("unsupported export payload");
    }
    if payload.agent != agent {
        bail!("export belongs to agent {:?}, not {agent:?}", payload.agent);
    }

    // Save is an upsert keyed by (namespace, key), so the agent's current
    // records are snapshotted first. A failed import then undoes exactly what
    // it wrote: new records are forgotten and overwritten ones are restored.
    let originals: HashMap<(String, String), MemoryRecord> = list_all_records(store, agent)?
        .into_iter()
        .map(|r| ((r.namespace.clone(), r.key.clone()), r))
        .collect();
    // (namespace, key, id) for each distinct key written so far.
    let mut written: Vec<(String, String, String)> = Vec::new();
    let now = Utc::now();
    let mut count = 0usize;

    for record in payload.records {
        let ttl_seconds = match &record.expires_at {
            Some(at) => {
                let at = DateTime::parse_from_rfc3339(at).context("parse record expiry")?;
                let remaining = (at.with_timezone(&Utc) - now).num_seconds();
                if remaining <= 0 {
                    continue;
                }
                Some(remaining)
            }
            None => None,
        };
        let input = SaveInput {
            namespace: record.namespace,
            kind: record.kind,
            key: record.key,
            value: record.value,
            tags: record.tags,
            ttl_seconds,
        };
        match store.save(agent, &input) {
            Ok(saved) => {
                count += 1;
                let seen = written
                    .iter()
                    .any(|(ns, key, _)| *ns == input.namespace && *key == input.key);
                if !seen {
                    written.push((input.namespace.clone(), input.key.clone(), saved.id));
                }
            }
            Err(error) => {
                let failures = roll_back(store, agent, &written, &originals);
                let error = error.context(format!("import record {:?}", input.key));
                if failures.is_empty() {
                    return Err(error.context(format!(
                        "import aborted; {} earlier record(s) rolled back",
                        written.len()
                    )));
                }
                bail!(
                    "{error:#}; rollback incomplete for {} key(s): {}",
                    failures.len(),
                    failures.join("; ")
                );
            }
        }
    }
    Ok(count)
}

/// Undoes the writes recorded in `written`, newest first. Keys that existed
/// before the import are restored from `originals`; keys it created are
/// forgotten. Returns a description of each undo step that failed.
fn roll_back(
    store: &MemoryStore,
    agent: &str,
    written: &[(String, String, String)],
    originals: &HashMap<(String, String), MemoryRecord>,
) -> Vec<String> {
    let mut failures = Vec::new();
    for (namespace, key, id) in written.iter().rev() {
        let undo = match originals.get(&(namespace.clone(), key.clone())) {
            Some(prior) => restore(store, agent, prior),
            None => store.forget(agent, id).map(|_| ()),
        };
        if let Err(error) = undo {
            failures.push(format!("{key:?}: {error:#}"));
        }
    }
    failures
}

/// Writes a record back exactly as it was, keeping its remaining lifetime.
fn restore(store: &MemoryStore, agent: &str, prior: &MemoryRecord) -> Result<()> {
    let ttl_seconds = match &prior.expires_at {
        Some(at) => {
            let at = DateTime::parse_from_rfc3339(at).context("parse record expiry")?;
            Some((at.with_timezone(&Utc) - Utc::now()).num_seconds().max(1))
        }
        None => None,
    };
    store.save(
        agent,
        &SaveInput {
            namespace: prior.namespace.clone(),
            kind: prior.kind.clone(),
            key: prior.key.clone(),
            value: prior.value.clone(),
            tags: prior.tags.clone(),
            ttl_seconds,
        },
    )?;
    Ok(())
}

/// Creates `path` exclusively and writes `contents` to it. Private files are
/// mode 0600 from creation and are restricted again before the write.
fn write_new_file(path: &Path, contents: &str, private: bool) -> Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    if private {
        set_private_mode(&mut options);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create file: {}", path.display()))?;
    if private {
        restrict_private(&file)
            .with_context(|| format!("restrict private key: {}", path.display()))?;
    }
    file.write_all(contents.as_bytes())
        .with_context(|| format!("write file: {}", path.display()))?;
    file.sync_all()
        .with_context(|| format!("sync file: {}", path.display()))?;
    Ok(())
}

/// A hidden, uniquely named file beside `target`. Renaming within one
/// directory keeps the move atomic.
fn sibling(target: &Path, tag: &str) -> Result<PathBuf> {
    let name = target
        .file_name()
        .with_context(|| format!("no file name in {}", target.display()))?;
    let mut temp_name = std::ffi::OsString::from(".");
    temp_name.push(name);
    temp_name.push(format!(".{tag}-{:016x}", OsRng.next_u64()));
    Ok(target.with_file_name(temp_name))
}

/// Writes `contents` to a temporary sibling of `target`. `target` itself is
/// never touched here.
fn stage_file(target: &Path, contents: &str, private: bool) -> Result<PathBuf> {
    let temp = sibling(target, "new")?;
    if let Err(error) = write_new_file(&temp, contents, private) {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    Ok(temp)
}

/// Moves one staged file to its final name. With `force` an existing target is
/// first moved aside to a backup; otherwise the link fails if it exists.
fn install_one(
    item: &Staged,
    force: bool,
    backups: &mut Vec<(PathBuf, PathBuf)>,
    installed: &mut Vec<PathBuf>,
) -> Result<()> {
    if force && item.target.symlink_metadata().is_ok() {
        let backup = sibling(&item.target, "old")?;
        std::fs::rename(&item.target, &backup)
            .with_context(|| format!("move aside {}", item.target.display()))?;
        backups.push((item.target.clone(), backup));
    }
    let placed = if force {
        std::fs::rename(&item.temp, &item.target)
    } else {
        std::fs::hard_link(&item.temp, &item.target)
    };
    placed.with_context(|| format!("install {}", item.target.display()))?;
    installed.push(item.target.clone());
    Ok(())
}

/// Moves every staged file into place. If any move fails, the moves made so
/// far are undone and files moved aside by `--force` are restored.
fn install(staged: Vec<Staged>, force: bool) -> Result<()> {
    let mut backups: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut installed: Vec<PathBuf> = Vec::new();
    let mut result = Ok(());
    for item in &staged {
        result = install_one(item, force, &mut backups, &mut installed);
        if result.is_err() {
            break;
        }
    }
    match result {
        Ok(()) => {
            for (_, backup) in &backups {
                let _ = std::fs::remove_file(backup);
            }
            for item in &staged {
                let _ = std::fs::remove_file(&item.temp);
            }
            Ok(())
        }
        Err(error) => {
            for target in installed.iter().rev() {
                let _ = std::fs::remove_file(target);
            }
            for (target, backup) in backups.iter().rev() {
                let _ = std::fs::rename(backup, target);
            }
            for item in &staged {
                let _ = std::fs::remove_file(&item.temp);
            }
            Err(error)
        }
    }
}

/// Fails if any two of `paths` name the same file. Links are followed, and
/// when both files exist their device and inode are compared, so hard links
/// are caught too.
pub fn reject_same_file(paths: &[&Path]) -> Result<()> {
    for (i, a) in paths.iter().enumerate() {
        for b in &paths[i + 1..] {
            if same_file(a, b)? {
                bail!("{} and {} refer to the same file", a.display(), b.display());
            }
        }
    }
    Ok(())
}

fn same_file(a: &Path, b: &Path) -> Result<bool> {
    if resolve(a)? == resolve(b)? {
        return Ok(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
            return Ok(ma.dev() == mb.dev() && ma.ino() == mb.ino());
        }
    }
    Ok(false)
}

/// The canonical location of `path`. A dangling symbolic link resolves to the
/// path it names, and a path that does not exist yet is resolved through its
/// parent directory.
fn resolve(path: &Path) -> Result<PathBuf> {
    resolve_depth(path, 0)
}

fn resolve_depth(path: &Path, depth: u8) -> Result<PathBuf> {
    if let Ok(full) = std::fs::canonicalize(path) {
        return Ok(full);
    }
    if depth < 40 {
        if let Ok(target) = std::fs::read_link(path) {
            let target = if target.is_absolute() {
                target
            } else {
                parent_dir(path).join(target)
            };
            return resolve_depth(&target, depth + 1);
        }
    }
    let name = path
        .file_name()
        .with_context(|| format!("no file name in {}", path.display()))?;
    let parent = parent_dir(path);
    let parent = std::fs::canonicalize(parent)
        .with_context(|| format!("resolve directory {}", parent.display()))?;
    Ok(parent.join(name))
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Writes a sealed export to `out`. Without `force` the file must not exist:
/// it is created exclusively. With `force` an existing file is replaced by a
/// rename from a temporary sibling, so a failed write never truncates it.
/// `protected` lists inputs (keys, config, database) that `out` must never
/// name, whatever the spelling or link.
pub fn write_export(out: &Path, envelope: &str, force: bool, protected: &[&Path]) -> Result<()> {
    for input in protected {
        reject_same_file(&[out, *input])?;
    }
    if force {
        check_replaceable(out)?;
    } else if out.symlink_metadata().is_ok() {
        bail!(
            "export output already exists (pass --force to overwrite): {}",
            out.display()
        );
    }
    let temp = sibling(out, "new")?;
    if let Err(error) = write_new_file(&temp, envelope, false) {
        let _ = std::fs::remove_file(&temp);
        return Err(error);
    }
    let placed = if force {
        std::fs::rename(&temp, out)
    } else {
        std::fs::hard_link(&temp, out)
    };
    let _ = std::fs::remove_file(&temp);
    placed.map_err(|error| {
        if error.kind() == ErrorKind::AlreadyExists {
            anyhow::anyhow!("export output already exists (pass --force to overwrite)")
        } else {
            anyhow::Error::new(error).context(format!("write export: {}", out.display()))
        }
    })
}

#[cfg(unix)]
fn set_private_mode(options: &mut OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn set_private_mode(_options: &mut OpenOptions) {}

#[cfg(unix)]
fn restrict_private(file: &File) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict_private(_file: &File) -> std::io::Result<()> {
    Ok(())
}

/// Opens a private key file and checks its mode on that same handle, so the
/// file whose mode was checked is the file that is read afterwards.
fn open_private(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .open(path)
        .with_context(|| format!("read private key: {}", path.display()))?;
    check_private(&file, path)?;
    Ok(file)
}

/// Reads a private key file through the handle that `open_private` checked.
fn read_private(path: &Path) -> Result<Zeroizing<String>> {
    let mut file = open_private(path)?;
    let mut raw = Zeroizing::new(String::new());
    file.read_to_string(&mut raw)
        .with_context(|| format!("read private key: {}", path.display()))?;
    Ok(raw)
}

#[cfg(unix)]
fn check_private(file: &File, path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = file
        .metadata()
        .with_context(|| format!("stat private key: {}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        bail!(
            "private key {} must not be accessible to group or others (chmod 600)",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_file: &File, _path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::config::Limits;
    use crate::memory::crypto::Cipher;
    use crate::memory::store::ListFilter;
    use serde_json::json;
    use std::path::PathBuf;
    use tempfile::TempDir;

    /// Paths of one recipient key pair and one sender signing key pair.
    struct Keys {
        rkey: PathBuf,
        rpub: PathBuf,
        ssk: PathBuf,
        spub: PathBuf,
    }

    fn keys(dir: &Path, name: &str) -> Keys {
        let k = Keys {
            rkey: dir.join(format!("{name}.key")),
            rpub: dir.join(format!("{name}.pub")),
            ssk: dir.join(format!("{name}.sign-sk")),
            spub: dir.join(format!("{name}.sign-pub")),
        };
        generate_recipient_keys(&k.rkey, &k.rpub, &k.ssk, &k.spub, false).unwrap();
        k
    }

    fn store_in(dir: &Path, name: &str) -> MemoryStore {
        let key = dir.join(format!("{name}.key"));
        Cipher::generate_key_file(&key, false).unwrap();
        MemoryStore::open(
            &dir.join(format!("{name}.db")),
            Cipher::load(&key).unwrap(),
            Limits::default(),
        )
        .unwrap()
    }

    fn save(store: &MemoryStore, agent: &str, key: &str, text: &str) {
        store
            .save(
                agent,
                &SaveInput {
                    namespace: "default".to_string(),
                    kind: "note".to_string(),
                    key: key.to_string(),
                    value: json!({ "text": text }),
                    tags: vec!["ops".to_string()],
                    ttl_seconds: None,
                },
            )
            .unwrap();
    }

    fn keys_of(store: &MemoryStore, agent: &str) -> Vec<(String, serde_json::Value)> {
        let mut rows: Vec<_> = store
            .list(
                agent,
                &ListFilter {
                    limit: 100,
                    ..Default::default()
                },
            )
            .unwrap()
            .into_iter()
            .map(|r| (r.key, r.value))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        rows
    }

    #[test]
    fn exports_and_imports_between_stores() {
        let dir = TempDir::new().unwrap();
        let source = store_in(dir.path(), "source");
        save(&source, "agent-a", "db-host", "staging database host");
        save(
            &source,
            "agent-a",
            "api-note",
            "rotate the API client monthly",
        );

        let k = keys(dir.path(), "recipient");
        let envelope = export_agent(&source, "agent-a", &k.rpub, &k.ssk).unwrap();
        assert!(envelope.starts_with(EXPORT_PREFIX));
        let export_file = dir.path().join("export.txt");
        std::fs::write(&export_file, &envelope).unwrap();

        let dest = store_in(dir.path(), "dest");
        let written = import_agent(&dest, "agent-a", &k.rkey, &export_file, &k.spub).unwrap();
        assert_eq!(written, 2);
        assert_eq!(keys_of(&dest, "agent-a"), keys_of(&source, "agent-a"));
    }

    #[test]
    fn import_into_another_agent_is_refused() {
        let dir = TempDir::new().unwrap();
        let source = store_in(dir.path(), "source");
        save(&source, "agent-a", "db-host", "staging database host");
        let k = keys(dir.path(), "recipient");
        let export_file = dir.path().join("export.txt");
        std::fs::write(
            &export_file,
            export_agent(&source, "agent-a", &k.rpub, &k.ssk).unwrap(),
        )
        .unwrap();

        let dest = store_in(dir.path(), "dest");
        assert!(import_agent(&dest, "agent-b", &k.rkey, &export_file, &k.spub).is_err());
        assert!(keys_of(&dest, "agent-b").is_empty());
    }

    #[test]
    fn wrong_recipient_key_is_refused() {
        let dir = TempDir::new().unwrap();
        let source = store_in(dir.path(), "source");
        save(&source, "agent-a", "db-host", "staging database host");
        let k = keys(dir.path(), "r1");
        let export_file = dir.path().join("export.txt");
        std::fs::write(
            &export_file,
            export_agent(&source, "agent-a", &k.rpub, &k.ssk).unwrap(),
        )
        .unwrap();

        let other = keys(dir.path(), "r2");
        let dest = store_in(dir.path(), "dest");
        assert!(import_agent(&dest, "agent-a", &other.rkey, &export_file, &k.spub).is_err());
        assert!(keys_of(&dest, "agent-a").is_empty());
    }

    #[test]
    fn export_signed_by_another_sender_is_refused() {
        let dir = TempDir::new().unwrap();
        let source = store_in(dir.path(), "source");
        save(&source, "agent-a", "db-host", "staging database host");
        let k = keys(dir.path(), "recipient");
        let mallory = keys(dir.path(), "mallory");
        let export_file = dir.path().join("export.txt");
        std::fs::write(
            &export_file,
            export_agent(&source, "agent-a", &k.rpub, &mallory.ssk).unwrap(),
        )
        .unwrap();

        let dest = store_in(dir.path(), "dest");
        let err = import_agent(&dest, "agent-a", &k.rkey, &export_file, &k.spub).unwrap_err();
        assert!(format!("{err:#}").contains("signature"), "{err:#}");
        assert!(keys_of(&dest, "agent-a").is_empty());
    }

    fn record(key: &str, value: serde_json::Value) -> Record {
        Record {
            namespace: "default".to_string(),
            kind: "note".to_string(),
            key: key.to_string(),
            value,
            tags: vec!["ops".to_string()],
            expires_at: None,
        }
    }

    /// Seals a hand-built payload with the sender's secret key, so a test can
    /// include a record that a source store would never have accepted.
    fn sealed_file(dir: &Path, k: &Keys, agent: &str, records: Vec<Record>) -> std::path::PathBuf {
        let pk = read_public(&k.rpub).unwrap();
        let sender_sk = read_sender_secret(&k.ssk).unwrap();
        let payload = Payload {
            format: "coffer-export".to_string(),
            version: 2,
            agent: agent.to_string(),
            records,
        };
        let path = dir.join("bad-export.txt");
        std::fs::write(
            &path,
            seal_envelope(&pk, &sender_sk, agent, &payload).unwrap(),
        )
        .unwrap();
        path
    }

    #[test]
    fn rejected_record_rolls_back_whole_import() {
        let dir = TempDir::new().unwrap();
        let k = keys(dir.path(), "recipient");
        let export_file = sealed_file(
            dir.path(),
            &k,
            "agent-a",
            vec![
                record("db-host", json!({ "text": "staging database host" })),
                // The secrets guard rejects this one.
                record("creds", json!({ "api_key": "abc123" })),
                record("api-note", json!({ "text": "rotate monthly" })),
            ],
        );

        let dest = store_in(dir.path(), "dest");
        assert!(import_agent(&dest, "agent-a", &k.rkey, &export_file, &k.spub).is_err());
        assert!(keys_of(&dest, "agent-a").is_empty());
    }

    #[test]
    fn rollback_restores_overwritten_record() {
        let dir = TempDir::new().unwrap();
        let k = keys(dir.path(), "recipient");
        let export_file = sealed_file(
            dir.path(),
            &k,
            "agent-a",
            vec![
                record("db-host", json!({ "text": "new value" })),
                record("creds", json!({ "password": "hunter2" })),
            ],
        );

        let dest = store_in(dir.path(), "dest");
        save(&dest, "agent-a", "db-host", "old value");
        assert!(import_agent(&dest, "agent-a", &k.rkey, &export_file, &k.spub).is_err());
        assert_eq!(
            keys_of(&dest, "agent-a"),
            vec![("db-host".to_string(), json!({ "text": "old value" }))]
        );
    }

    #[test]
    fn force_overwrites_and_refuses_existing_without_force() {
        let dir = TempDir::new().unwrap();
        let k = keys(dir.path(), "r");
        let before = std::fs::read_to_string(&k.rpub).unwrap();
        let before_sign = std::fs::read_to_string(&k.spub).unwrap();
        assert!(generate_recipient_keys(&k.rkey, &k.rpub, &k.ssk, &k.spub, false).is_err());
        assert_eq!(std::fs::read_to_string(&k.rpub).unwrap(), before);
        assert_eq!(std::fs::read_to_string(&k.spub).unwrap(), before_sign);
        generate_recipient_keys(&k.rkey, &k.rpub, &k.ssk, &k.spub, true).unwrap();
        assert_ne!(std::fs::read_to_string(&k.rpub).unwrap(), before);
        assert_ne!(std::fs::read_to_string(&k.spub).unwrap(), before_sign);
    }

    #[test]
    fn keygen_failure_leaves_no_unpaired_secret() {
        let dir = TempDir::new().unwrap();
        // The sender public path already exists, so the last write fails.
        let blocker = dir.path().join("sign-pub");
        std::fs::write(&blocker, "occupied").unwrap();
        let k = Keys {
            rkey: dir.path().join("r.key"),
            rpub: dir.path().join("r.pub"),
            ssk: dir.path().join("r.sign-sk"),
            spub: blocker,
        };
        assert!(generate_recipient_keys(&k.rkey, &k.rpub, &k.ssk, &k.spub, false).is_err());
        assert!(!k.rkey.exists(), "recipient secret left behind");
        assert!(!k.rpub.exists(), "recipient public left behind");
        assert!(!k.ssk.exists(), "sender secret left behind");
    }

    #[test]
    fn secret_key_file_must_be_private() {
        let dir = TempDir::new().unwrap();
        let k = keys(dir.path(), "r");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&k.rkey, std::fs::Permissions::from_mode(0o644)).unwrap();
            let store = store_in(dir.path(), "dest");
            let export_file = dir.path().join("e.txt");
            std::fs::write(
                &export_file,
                "coffer:v2:mlkem768-x25519+aes-256-gcm:AA:AA:AA\n",
            )
            .unwrap();
            let err = import_agent(&store, "a", &k.rkey, &export_file, &k.spub).unwrap_err();
            assert!(
                format!("{err:#}").contains("must not be accessible"),
                "{err:#}"
            );
        }
    }

    #[test]
    #[cfg(unix)]
    fn private_check_applies_to_the_opened_handle() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("k");
        std::fs::write(&path, "contents").unwrap();

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = match open_private(&path) {
            Ok(_) => panic!("0644 file opened as private"),
            Err(error) => error,
        };
        assert!(
            format!("{err:#}").contains("must not be accessible"),
            "{err:#}"
        );

        // The same handle that passed the check is the one read from.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut file = open_private(&path).unwrap();
        let mut raw = String::new();
        file.read_to_string(&mut raw).unwrap();
        assert_eq!(raw, "contents");
    }

    #[test]
    #[cfg(unix)]
    fn keygen_refuses_aliased_outputs_before_writing() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        // A dangling link to a file that does not exist yet still aliases it.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let other = dir.path().join("other");
        let err = generate_recipient_keys(&target, &link, &other, &dir.path().join("x"), true)
            .unwrap_err();
        assert!(format!("{err:#}").contains("same file"), "{err:#}");
        assert!(
            !target.exists() && !other.exists(),
            "nothing may be written"
        );
    }

    #[test]
    fn import_keeps_remaining_lifetime_and_skips_expired() {
        let dir = TempDir::new().unwrap();
        let k = keys(dir.path(), "recipient");
        let mut timed = record("timed", json!({ "text": "still valid" }));
        timed.expires_at = Some((Utc::now() + chrono::Duration::hours(1)).to_rfc3339());
        let mut stale = record("stale", json!({ "text": "expired in transit" }));
        stale.expires_at = Some((Utc::now() - chrono::Duration::hours(1)).to_rfc3339());
        let export_file = sealed_file(
            dir.path(),
            &k,
            "agent-a",
            vec![
                timed,
                stale,
                record("plain", json!({ "text": "no deadline" })),
            ],
        );

        let dest = store_in(dir.path(), "dest");
        assert_eq!(
            import_agent(&dest, "agent-a", &k.rkey, &export_file, &k.spub).unwrap(),
            2
        );
        let rows = dest
            .list(
                "agent-a",
                &ListFilter {
                    limit: 100,
                    ..Default::default()
                },
            )
            .unwrap();
        let expiry = |key: &str| {
            rows.iter()
                .find(|r| r.key == key)
                .map(|r| r.expires_at.clone())
        };
        assert!(expiry("timed").flatten().is_some(), "deadline lost");
        assert_eq!(expiry("plain"), Some(None));
        assert_eq!(expiry("stale"), None, "expired record was imported");
    }
}
