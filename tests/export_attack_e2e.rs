//! Adversarial tests for the memory export/import format, the hybrid HPKE
//! code, and the ML-DSA-65 sender signature. Everything runs locally against
//! temporary files and databases.
//!
//! Each test states the input class it attacks. Every export carries a
//! signature by the sender's key, and import must refuse anything that is not
//! signed by the sender key it was given.
#![cfg(unix)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use coffer::memory::{
    auth::hash_token,
    config::Limits,
    crypto::Cipher,
    export, hpke,
    store::{ListFilter, MemoryStore, SaveInput},
};
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tempfile::TempDir;

const AGENT_A: &str = "agent-a";
const AGENT_B: &str = "agent-b";
const PREFIX: &str = "coffer:v2:mlkem768-x25519+aes-256-gcm:";
const INFO: &[u8] = b"coffer-export-v2";
const SK_PREFIX: &str = "coffer-hpke-sk-v1:";
const PK_PREFIX: &str = "coffer-hpke-pk-v1:";
const SIG_SK_PREFIX: &str = "coffer-sig-sk-v1:";
/// ML-DSA-65 signature length in bytes (FIPS 204).
const SIG_LEN: usize = 3309;
const GENERIC_OPEN_ERROR: &str = "HPKE open failed: wrong key or tampered export";
const B64URL: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Iteration counts for the fuzz test. Reduce only if the run exceeds the
/// time budget, and report the change.
const RANDOM_CASES: usize = 2000;
const MUTATION_CASES: usize = 2000;

/// (id, namespace, kind, key, value, tags) for each record of an agent.
type Row = (String, String, String, String, Value, Vec<String>);

struct Keys {
    /// Recipient secret key (HPKE).
    sk: PathBuf,
    /// Recipient public key (HPKE).
    pk: PathBuf,
    /// Sender signing secret key (ML-DSA-65).
    ssk: PathBuf,
    /// Sender signing public key (ML-DSA-65).
    spk: PathBuf,
}

// ---------------------------------------------------------------- helpers

fn set_mode(path: &Path, bits: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(bits)).unwrap();
}

fn write_mode(path: &Path, contents: &str, bits: u32) -> PathBuf {
    std::fs::write(path, contents).unwrap();
    set_mode(path, bits);
    path.to_path_buf()
}

fn write_text(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

fn open_store(dir: &Path, name: &str) -> MemoryStore {
    let key = dir.join(format!("{name}.key"));
    Cipher::generate_key_file(&key, false).unwrap();
    MemoryStore::open(
        &dir.join(format!("{name}.db")),
        Cipher::load(&key).unwrap(),
        Limits::default(),
    )
    .unwrap()
}

fn keypair(dir: &Path, name: &str) -> Keys {
    let keys = Keys {
        sk: dir.join(format!("{name}.sk")),
        pk: dir.join(format!("{name}.pk")),
        ssk: dir.join(format!("{name}.ssk")),
        spk: dir.join(format!("{name}.spk")),
    };
    export::generate_recipient_keys(&keys.sk, &keys.pk, &keys.ssk, &keys.spk, false).unwrap();
    keys
}

fn save(store: &MemoryStore, agent: &str, namespace: &str, key: &str, value: Value) {
    store
        .save(
            agent,
            &SaveInput {
                namespace: namespace.to_string(),
                kind: "note".to_string(),
                key: key.to_string(),
                value,
                tags: vec!["ops".to_string()],
                ttl_seconds: None,
            },
        )
        .unwrap();
}

fn seed_two(store: &MemoryStore, agent: &str) {
    save(
        store,
        agent,
        "default",
        "db-host",
        json!({ "text": "staging database host" }),
    );
    save(
        store,
        agent,
        "default",
        "api-note",
        json!({ "text": "rotate the API client monthly" }),
    );
}

fn summary(store: &MemoryStore, agent: &str) -> Vec<Row> {
    let mut rows: Vec<Row> = store
        .list(
            agent,
            &ListFilter {
                limit: 100_000,
                ..Default::default()
            },
        )
        .unwrap()
        .into_iter()
        .map(|r| (r.id, r.namespace, r.kind, r.key, r.value, r.tags))
        .collect();
    rows.sort_by(|a, b| (&a.1, &a.3).cmp(&(&b.1, &b.3)));
    rows
}

fn pk_bytes(path: &Path) -> Vec<u8> {
    let raw = std::fs::read_to_string(path).unwrap();
    URL_SAFE_NO_PAD
        .decode(raw.trim().strip_prefix(PK_PREFIX).unwrap())
        .unwrap()
}

fn sk_body(path: &Path) -> String {
    let raw = std::fs::read_to_string(path).unwrap();
    raw.trim().strip_prefix(SK_PREFIX).unwrap().to_string()
}

fn sk_array(path: &Path) -> [u8; 32] {
    URL_SAFE_NO_PAD
        .decode(sk_body(path))
        .unwrap()
        .try_into()
        .unwrap()
}

/// Builds a `coffer:v2` envelope from raw parts. The signature is supplied by
/// the caller, so a test can reuse a valid one on tampered parts.
fn envelope(enc: &[u8], ct: &[u8], sig: &[u8]) -> String {
    format!(
        "{PREFIX}{}:{}:{}\n",
        URL_SAFE_NO_PAD.encode(enc),
        URL_SAFE_NO_PAD.encode(ct),
        URL_SAFE_NO_PAD.encode(sig)
    )
}

/// Splits a valid envelope into its raw base64 `enc`, `ciphertext`, and
/// `signature` parts.
fn split_b64(text: &str) -> (String, String, String) {
    let body = text.trim().strip_prefix(PREFIX).unwrap();
    let mut parts = body.split(':');
    let enc = parts.next().unwrap().to_string();
    let ct = parts.next().unwrap().to_string();
    let sig = parts.next().unwrap().to_string();
    assert!(parts.next().is_none(), "valid export has three segments");
    (enc, ct, sig)
}

fn decode_parts(text: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (enc, ct, sig) = split_b64(text);
    (
        URL_SAFE_NO_PAD.decode(enc).unwrap(),
        URL_SAFE_NO_PAD.decode(ct).unwrap(),
        URL_SAFE_NO_PAD.decode(sig).unwrap(),
    )
}

/// Seals arbitrary plaintext bytes to `pk` with the export info and AAD, and
/// signs the envelope with `sender`, so a test can build payloads that a real
/// source store would never produce. Pass the legitimate sender key to get a
/// payload that passes the signature check; pass another key to forge one.
fn seal_bytes(pk: &Path, sender: &Path, agent: &str, plaintext: &[u8]) -> String {
    let sealed = hpke::seal(&pk_bytes(pk), INFO, agent.as_bytes(), plaintext).unwrap();
    let signature = sign_parts(
        &sender_secret(sender),
        agent,
        &sealed.enc,
        &sealed.ciphertext,
    );
    envelope(&sealed.enc, &sealed.ciphertext, &signature)
}

/// The 32-byte signing seed inside a sender secret key file.
fn sender_secret(path: &Path) -> [u8; 32] {
    let raw = std::fs::read_to_string(path).unwrap();
    let body = raw.trim().strip_prefix(SIG_SK_PREFIX).unwrap();
    URL_SAFE_NO_PAD.decode(body).unwrap().try_into().unwrap()
}

/// Signs with the library's ML-DSA-65 parameters and the same message layout,
/// so a forged signature is well formed and fails only on the key it is
/// checked under.
fn sign_parts(seed: &[u8; 32], agent: &str, enc: &[u8], ct: &[u8]) -> Vec<u8> {
    use ml_dsa::{ExpandedSigningKey, MlDsa65, Seed};
    let mut message = Vec::new();
    for part in [agent.as_bytes(), enc, ct] {
        message.extend_from_slice(&(part.len() as u64).to_be_bytes());
        message.extend_from_slice(part);
    }
    ExpandedSigningKey::<MlDsa65>::from_seed(&Seed::from(*seed))
        .sign_deterministic(&message, b"coffer-export-v2-sig")
        .unwrap()
        .encode()
        .to_vec()
}

fn payload(agent: &str, records: Vec<Value>) -> Value {
    json!({ "format": "coffer-export", "version": 2, "agent": agent, "records": records })
}

fn record(namespace: &str, key: &str, value: Value) -> Value {
    json!({
        "namespace": namespace,
        "kind": "note",
        "key": key,
        "value": value,
        "tags": ["ops"],
    })
}

fn export_file(store: &MemoryStore, agent: &str, keys: &Keys, dir: &Path, name: &str) -> PathBuf {
    let text = export::export_agent(store, agent, &keys.pk, &keys.ssk).unwrap();
    write_text(dir, name, &text)
}

fn import(
    store: &MemoryStore,
    agent: &str,
    sk: &Path,
    file: &Path,
    sender: &Path,
) -> Result<usize, String> {
    export::import_agent(store, agent, sk, file, sender).map_err(|e| format!("{e:#}"))
}

/// Runs an import and turns a panic into a test failure that names the input.
fn import_checked(
    label: &str,
    store: &MemoryStore,
    agent: &str,
    sk: &Path,
    file: &Path,
    sender: &Path,
) -> Result<usize, String> {
    match catch_unwind(AssertUnwindSafe(|| import(store, agent, sk, file, sender))) {
        Ok(result) => result,
        Err(_) => panic!("import panicked on {label}"),
    }
}

fn random_bytes(rng: &mut StdRng, n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    rng.fill_bytes(&mut out);
    out
}

/// Three input classes: raw random bytes, prefixed base64-looking noise, and
/// envelopes with the correct `enc` length and random content.
fn random_input(rng: &mut StdRng, i: usize) -> Vec<u8> {
    match i % 3 {
        0 => {
            let n = rng.gen_range(0..4096);
            random_bytes(rng, n)
        }
        1 => {
            let mut out = PREFIX.as_bytes().to_vec();
            let n = rng.gen_range(0..2048);
            for _ in 0..n {
                let byte = if rng.gen_range(0..40) == 0 {
                    b':'
                } else {
                    B64URL[rng.gen_range(0..B64URL.len())]
                };
                out.push(byte);
            }
            out
        }
        _ => {
            let enc = random_bytes(rng, hpke::KEM_CT_LEN);
            let ct_len = rng.gen_range(0..300);
            let ct = random_bytes(rng, ct_len);
            let sig = random_bytes(rng, SIG_LEN);
            envelope(&enc, &ct, &sig).into_bytes()
        }
    }
}

/// Applies one random mutation to a valid export. Returns the mutation name
/// and the mutated bytes.
fn mutate(rng: &mut StdRng, base: &[u8]) -> (&'static str, Vec<u8>) {
    let mut out = base.to_vec();
    match rng.gen_range(0..9) {
        0 => {
            for _ in 0..rng.gen_range(1..=8) {
                let i = rng.gen_range(0..out.len());
                out[i] ^= 1 << rng.gen_range(0..8);
            }
            ("flip bits", out)
        }
        1 => {
            let at = rng.gen_range(0..=out.len());
            let n = rng.gen_range(1..=64);
            let inserted: Vec<u8> = (0..n).map(|_| rng.gen()).collect();
            out.splice(at..at, inserted);
            ("insert random bytes", out)
        }
        2 => {
            let at = rng.gen_range(0..out.len());
            let n = rng.gen_range(1..=64).min(out.len() - at);
            out.drain(at..at + n);
            ("delete range", out)
        }
        3 => {
            let len = rng.gen_range(1..=256).min(out.len());
            let from = rng.gen_range(0..=out.len() - len);
            let chunk = out[from..from + len].to_vec();
            let at = rng.gen_range(0..=out.len());
            out.splice(at..at, chunk);
            ("duplicate chunk", out)
        }
        4 => {
            let body = PREFIX.len();
            let colon = body + base[body..].iter().position(|&b| b == b':').unwrap();
            let mut swapped = PREFIX.as_bytes().to_vec();
            swapped.extend_from_slice(&base[colon + 1..]);
            swapped.push(b':');
            swapped.extend_from_slice(&base[body..colon]);
            ("swap enc and ciphertext", swapped)
        }
        5 => {
            let from = rng.gen_range(0..out.len());
            let to = (from + rng.gen_range(1..=2000)).min(out.len());
            let n = rng.gen_range(1..=100_000);
            out.splice(from..to, std::iter::repeat_n(b'A', n));
            ("replace segment with huge run", out)
        }
        6 => {
            let body = PREFIX.len();
            let colon = body + base[body..].iter().position(|&b| b == b':').unwrap();
            out.drain(body..colon);
            ("empty enc", out)
        }
        7 => {
            let n = rng.gen_range(0..2048);
            let mut replaced = PREFIX.as_bytes().to_vec();
            replaced.extend(
                random_bytes(rng, n)
                    .iter()
                    .map(|b| B64URL[(*b as usize) % 64]),
            );
            ("replace body with base64 noise", replaced)
        }
        _ => {
            let n = rng.gen_range(0..out.len());
            out.truncate(n);
            ("truncate", out)
        }
    }
}

// ----------------------------------------------------------------- tests

/// Attack class: panic-freedom and acceptance of malformed or mutated input.
/// 2000 random inputs and 2000 mutations of a valid export, seeded so the
/// mutation choices are repeatable. Mutations that leave the trimmed text
/// unchanged are equivalent to the original and are skipped (and counted).
#[test]
fn fuzz_import_never_panics_and_rejects_everything() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let store = open_store(dir.path(), "dst");
    seed_two(&store, AGENT_A);
    let valid = export::export_agent(&store, AGENT_A, &keys.pk, &keys.ssk).unwrap();
    let valid = valid.trim_ascii().as_bytes().to_vec();
    let before = summary(&store, AGENT_A);
    let file = dir.path().join("fuzz.txt");
    let mut rng = StdRng::seed_from_u64(0x5EED_0001);

    for i in 0..RANDOM_CASES {
        let bytes = random_input(&mut rng, i);
        std::fs::write(&file, &bytes).unwrap();
        let label = format!("random case {i} ({} bytes)", bytes.len());
        let result = import_checked(&label, &store, AGENT_A, &keys.sk, &file, &keys.spk);
        assert!(result.is_err(), "{label} was accepted");
    }

    let mut skipped = 0usize;
    let mut by_kind: std::collections::BTreeMap<&str, usize> = Default::default();
    for i in 0..MUTATION_CASES {
        let (kind, bytes) = mutate(&mut rng, &valid);
        if bytes.trim_ascii() == valid.trim_ascii() {
            skipped += 1;
            continue;
        }
        *by_kind.entry(kind).or_default() += 1;
        std::fs::write(&file, &bytes).unwrap();
        let label = format!("mutation {i} ({kind}, {} bytes)", bytes.len());
        let result = import_checked(&label, &store, AGENT_A, &keys.sk, &file, &keys.spk);
        assert!(result.is_err(), "{label} was accepted");
    }

    assert_eq!(
        summary(&store, AGENT_A),
        before,
        "store changed during fuzzing"
    );
    eprintln!(
        "fuzz: {RANDOM_CASES} random, {MUTATION_CASES} mutations ({skipped} equivalent, skipped); \
         mutation mix: {by_kind:?}"
    );
}

/// Attack class: envelope length boundaries and encoding variants.
#[test]
fn length_and_encoding_boundaries_are_rejected() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let store = open_store(dir.path(), "dst");
    let source = open_store(dir.path(), "src");
    seed_two(&source, AGENT_A);
    let valid = export::export_agent(&source, AGENT_A, &keys.pk, &keys.ssk).unwrap();
    let (enc, ct, sig) = decode_parts(&valid);
    let (enc_b64, ct_b64, sig_b64) = split_b64(&valid);
    let mut rng = StdRng::seed_from_u64(0xB0B0_0002);

    let mut cases: Vec<(String, String)> = Vec::new();
    // Wrong-length enc with a correct-length ciphertext.
    for n in [0usize, 1, 1119, 1120, 1121] {
        let enc = random_bytes(&mut rng, n);
        cases.push((format!("enc of {n} bytes"), envelope(&enc, &ct, &sig)));
    }
    // Canonical enc length, wrong ciphertext shape.
    cases.push((
        "enc 1120, empty ciphertext".into(),
        envelope(&enc, &[], &sig),
    ));
    cases.push((
        "enc 1120, ciphertext is the 16-byte tag only".into(),
        envelope(&enc, &[0u8; 16], &sig),
    ));
    cases.push((
        "enc 1120, 15-byte ciphertext".into(),
        envelope(&enc, &[0u8; 15], &sig),
    ));
    cases.push((
        "enc 1120, 17-byte ciphertext".into(),
        envelope(&enc, &[0u8; 17], &sig),
    ));
    // Encoding variants of the valid envelope.
    cases.push((
        "padding on enc".into(),
        format!("{PREFIX}{enc_b64}=:{ct_b64}:{sig_b64}\n"),
    ));
    cases.push((
        "padding on ciphertext".into(),
        format!("{PREFIX}{enc_b64}:{ct_b64}==:{sig_b64}\n"),
    ));
    let standard = |s: &str| s.replace('-', "+").replace('_', "/");
    assert_ne!(
        standard(&enc_b64),
        enc_b64,
        "enc has no url-safe characters"
    );
    cases.push((
        "standard alphabet (+ and /) in enc".into(),
        format!("{PREFIX}{}:{ct_b64}:{sig_b64}\n", standard(&enc_b64)),
    ));
    if standard(&ct_b64) != ct_b64 {
        cases.push((
            "standard alphabet (+ and /) in ciphertext".into(),
            format!("{PREFIX}{enc_b64}:{}:{sig_b64}\n", standard(&ct_b64)),
        ));
    }
    cases.push((
        "space inside enc".into(),
        format!(
            "{PREFIX}{} {}:{ct_b64}:{sig_b64}\n",
            &enc_b64[..700],
            &enc_b64[700..]
        ),
    ));
    cases.push((
        "tab inside enc".into(),
        format!(
            "{PREFIX}{}\t{}:{ct_b64}:{sig_b64}\n",
            &enc_b64[..700],
            &enc_b64[700..]
        ),
    ));
    let half = ct_b64.len() / 2;
    cases.push((
        "newline inside ciphertext".into(),
        format!(
            "{PREFIX}{enc_b64}:{}\n{}:{sig_b64}\n",
            &ct_b64[..half],
            &ct_b64[half..]
        ),
    ));
    cases.push((
        "separator missing".into(),
        format!("{PREFIX}{enc_b64}{ct_b64}:{sig_b64}\n"),
    ));
    cases.push((
        "extra trailing separator".into(),
        format!("{PREFIX}{enc_b64}:{ct_b64}:{sig_b64}:\n"),
    ));
    cases.push(("prefix only".into(), format!("{PREFIX}\n")));

    for (label, text) in &cases {
        let file = write_text(dir.path(), "case.txt", text);
        let result = import_checked(label, &store, AGENT_A, &keys.sk, &file, &keys.spk);
        assert!(result.is_err(), "{label} was accepted: {result:?}");
    }
    assert!(summary(&store, AGENT_A).is_empty());
}

/// Surrounding ASCII whitespace is trimmed by design, so the same valid
/// envelope with padding around it must still import. Inside whitespace is
/// covered above.
#[test]
fn surrounding_whitespace_is_trimmed_by_design() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let source = open_store(dir.path(), "src");
    seed_two(&source, AGENT_A);
    let valid = export::export_agent(&source, AGENT_A, &keys.pk, &keys.ssk).unwrap();
    let dst = open_store(dir.path(), "dst");
    let file = write_text(dir.path(), "ws.txt", &format!("  \r\n{valid}\n\n"));
    assert_eq!(import(&dst, AGENT_A, &keys.sk, &file, &keys.spk), Ok(2));
}

/// Attack class: key confusion between the public and secret key files, and
/// degenerate 32-byte secrets.
#[test]
fn key_confusion_and_degenerate_secret_keys_are_rejected() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let source = open_store(dir.path(), "src");
    seed_two(&source, AGENT_A);
    let file = export_file(&source, AGENT_A, &keys, dir.path(), "valid.txt");
    let dst = open_store(dir.path(), "dst");

    // Secret file passed where a public key is expected.
    let err = export::export_agent(&source, AGENT_A, &keys.sk, &keys.ssk).unwrap_err();
    assert!(
        format!("{err:#}").contains("not a coffer public key"),
        "{err:#}"
    );

    // Public file passed where a secret key is expected. Mode 0600 so the
    // permission check passes and the prefix check is what rejects it.
    let pk_as_secret = write_mode(
        &dir.path().join("pk600"),
        &std::fs::read_to_string(&keys.pk).unwrap(),
        0o600,
    );
    let err = import(&dst, AGENT_A, &pk_as_secret, &file, &keys.spk).unwrap_err();
    assert!(err.contains("not a coffer private key"), "{err}");

    // Same file at its default mode is refused on permissions first.
    let pk_default = write_mode(
        &dir.path().join("pk644"),
        &std::fs::read_to_string(&keys.pk).unwrap(),
        0o644,
    );
    let err = import(&dst, AGENT_A, &pk_default, &file, &keys.spk).unwrap_err();
    assert!(err.contains("must not be accessible"), "{err}");

    // Degenerate and malformed 32-byte secrets. The all-zero and all-0xff
    // keys are structurally valid and get no special handling: they reach
    // decapsulation and fail there with the generic open error.
    let cases: [(&str, Vec<u8>); 4] = [
        ("all-zero 32-byte key", vec![0u8; 32]),
        ("all-0xff 32-byte key", vec![0xffu8; 32]),
        ("31-byte key", vec![1u8; 31]),
        ("33-byte key", vec![1u8; 33]),
    ];
    for (label, bytes) in cases {
        let body = URL_SAFE_NO_PAD.encode(&bytes);
        let sk = write_mode(
            &dir.path().join("degenerate.sk"),
            &format!("{SK_PREFIX}{body}\n"),
            0o600,
        );
        let err = import_checked(label, &dst, AGENT_A, &sk, &file, &keys.spk).unwrap_err();
        if bytes.len() == 32 {
            assert_eq!(err, GENERIC_OPEN_ERROR, "{label}");
        } else {
            assert!(err.contains("wrong length"), "{label}: {err}");
        }
    }
    assert!(summary(&dst, AGENT_A).is_empty());
}

/// Attack class: public keys of the wrong length, and an ML-KEM part that is
/// not a valid encoding. Every case must return Err.
#[test]
fn wrong_length_public_keys_error_instead_of_panicking() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let store = open_store(dir.path(), "src");
    seed_two(&store, AGENT_A);
    let real = pk_bytes(&keys.pk);
    assert_eq!(real.len(), hpke::KEM_PK_LEN);

    for n in [0usize, 1215, 1217, 1184] {
        let pk = vec![7u8; n];
        assert!(
            hpke::seal(&pk, INFO, b"aad", b"x").is_err(),
            "seal accepted {n}-byte pk"
        );
        assert!(
            hpke::encapsulate(&pk).is_err(),
            "encapsulate accepted {n}-byte pk"
        );
        let pk_file = write_mode(
            &dir.path().join(format!("pk-{n}")),
            &format!("{PK_PREFIX}{}\n", URL_SAFE_NO_PAD.encode(&pk)),
            0o644,
        );
        let result = catch_unwind(AssertUnwindSafe(|| {
            export::export_agent(&store, AGENT_A, &pk_file, &keys.ssk)
        }))
        .unwrap_or_else(|_| panic!("export panicked on {n}-byte pk"));
        assert!(result.is_err(), "export accepted {n}-byte pk");
    }

    // Full length, but the ML-KEM half is not a canonical encoding (every
    // 12-bit coefficient is 0xfff, which is above q).
    let bad_mlkem = vec![0xffu8; hpke::KEM_PK_LEN];
    assert!(
        hpke::encapsulate(&bad_mlkem).is_err(),
        "accepted non-canonical ML-KEM public key"
    );

    // X25519 half set to the all-zero (low-order) point. Not rejected by the
    // code; the ML-KEM half still feeds the combiner. Recorded, not asserted.
    let mut zero_x = real.clone();
    zero_x[hpke::KEM_PK_LEN - 32..].fill(0);
    let outcome = catch_unwind(AssertUnwindSafe(|| hpke::encapsulate(&zero_x)));
    let outcome = outcome.expect("encapsulate panicked on zero X25519 point");
    eprintln!(
        "zero X25519 public key: {}",
        if outcome.is_ok() {
            "accepted (no contributory check)"
        } else {
            "rejected"
        }
    );
}

/// Attack class: replay of an export into another agent's scope, and repeated
/// import of the same export.
#[test]
fn replay_across_agents_and_double_import() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let source = open_store(dir.path(), "src");
    seed_two(&source, AGENT_A);
    let file = export_file(&source, AGENT_A, &keys, dir.path(), "a.txt");

    // Export for A imported under B.
    let other = open_store(dir.path(), "other");
    assert!(import(&other, AGENT_B, &keys.sk, &file, &keys.spk).is_err());
    assert!(summary(&other, AGENT_B).is_empty());

    // A payload that names agent B, sealed with AAD for A, imported as A.
    let relabeled = write_text(
        dir.path(),
        "relabeled.txt",
        &seal_bytes(
            &keys.pk,
            &keys.ssk,
            AGENT_A,
            &serde_json::to_vec(&payload(
                AGENT_B,
                vec![record("default", "x", json!({ "text": "y" }))],
            ))
            .unwrap(),
        ),
    );
    let fresh = open_store(dir.path(), "fresh");
    let err = import(&fresh, AGENT_A, &keys.sk, &relabeled, &keys.spk).unwrap_err();
    assert!(err.contains("belongs to agent"), "{err}");
    assert!(summary(&fresh, AGENT_A).is_empty());

    // Double import: upsert keeps the same rows, ids and values.
    let dst = open_store(dir.path(), "dst");
    assert_eq!(import(&dst, AGENT_A, &keys.sk, &file, &keys.spk), Ok(2));
    let first = summary(&dst, AGENT_A);
    assert_eq!(import(&dst, AGENT_A, &keys.sk, &file, &keys.spk), Ok(2));
    assert_eq!(summary(&dst, AGENT_A), first);
    assert_eq!(first.len(), 2);
}

/// Attack class: a poisoned record deep in a batch. Record 50 is either in an
/// invalid namespace or secret-shaped. Checks all-or-nothing with an empty
/// store and with pre-existing rows for the same keys.
#[test]
fn rollback_is_all_or_nothing_for_record_fifty() {
    fn records(bad_namespace: bool) -> Vec<Value> {
        (0..100)
            .map(|i| {
                let key = format!("k-{i:03}");
                if i != 49 {
                    record("default", &key, json!({ "text": format!("new {i}") }))
                } else if bad_namespace {
                    record("bad namespace!", &key, json!({ "text": "x" }))
                } else {
                    record("default", &key, json!({ "api_key": "abc123" }))
                }
            })
            .collect()
    }

    for bad_namespace in [true, false] {
        let label = if bad_namespace {
            "invalid namespace"
        } else {
            "secret-shaped value"
        };
        let dir = TempDir::new().unwrap();
        let keys = keypair(dir.path(), "r");
        let file = write_text(
            dir.path(),
            "poison.txt",
            &seal_bytes(
                &keys.pk,
                &keys.ssk,
                AGENT_A,
                &serde_json::to_vec(&payload(AGENT_A, records(bad_namespace))).unwrap(),
            ),
        );

        let empty = open_store(dir.path(), "empty");
        let err = import(&empty, AGENT_A, &keys.sk, &file, &keys.spk).unwrap_err();
        assert!(err.contains("rolled back"), "{label}: {err}");
        assert!(
            summary(&empty, AGENT_A).is_empty(),
            "{label}: rows left after rollback"
        );

        let pre = open_store(dir.path(), "pre");
        for i in 0..60 {
            save(
                &pre,
                AGENT_A,
                "default",
                &format!("k-{i:03}"),
                json!({ "text": format!("old {i}") }),
            );
        }
        let before = summary(&pre, AGENT_A);
        let updated_before: Vec<String> = pre
            .list(
                AGENT_A,
                &ListFilter {
                    limit: 100_000,
                    ..Default::default()
                },
            )
            .unwrap()
            .into_iter()
            .map(|r| r.updated_at)
            .collect();
        assert!(import(&pre, AGENT_A, &keys.sk, &file, &keys.spk).is_err());
        assert_eq!(
            summary(&pre, AGENT_A),
            before,
            "{label}: pre-existing rows were not restored intact (ids, values, tags)"
        );
        let updated_after: Vec<String> = pre
            .list(
                AGENT_A,
                &ListFilter {
                    limit: 100_000,
                    ..Default::default()
                },
            )
            .unwrap()
            .into_iter()
            .map(|r| r.updated_at)
            .collect();
        eprintln!(
            "rollback ({label}): values, tags and ids restored; updated_at bumped on {} of {} restored rows",
            updated_before
                .iter()
                .zip(&updated_after)
                .filter(|(a, b)| a != b)
                .count(),
            updated_before.len()
        );
    }
}

/// Attack class: decryption oracle. The import error text must not depend on
/// whether the failure was the wrong recipient key, a tampered ciphertext, a
/// tampered enc, or the wrong agent name (AAD mismatch).
#[test]
fn decrypt_errors_do_not_distinguish_failure_causes() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let other_keys = keypair(dir.path(), "other");
    let source = open_store(dir.path(), "src");
    seed_two(&source, AGENT_A);
    let text = export::export_agent(&source, AGENT_A, &keys.pk, &keys.ssk).unwrap();
    let (enc, ct, sig) = decode_parts(&text);
    let mut ct_flip = ct.clone();
    let mid = ct_flip.len() / 2;
    ct_flip[mid] ^= 1;
    let mut enc_mlkem = enc.clone();
    enc_mlkem[10] ^= 1;
    let mut enc_x25519 = enc.clone();
    enc_x25519[1100] ^= 1;

    let valid = write_text(dir.path(), "valid.txt", &text);
    let ct_file = write_text(dir.path(), "ct.txt", &envelope(&enc, &ct_flip, &sig));
    let mlkem_file = write_text(dir.path(), "mlkem.txt", &envelope(&enc_mlkem, &ct, &sig));
    let x_file = write_text(dir.path(), "x.txt", &envelope(&enc_x25519, &ct, &sig));

    let store = open_store(dir.path(), "dst");
    let errors = vec![
        (
            "wrong recipient key",
            import(&store, AGENT_A, &other_keys.sk, &valid, &keys.spk).unwrap_err(),
        ),
        (
            "tampered ciphertext",
            import(&store, AGENT_A, &keys.sk, &ct_file, &keys.spk).unwrap_err(),
        ),
        (
            "tampered ML-KEM part of enc",
            import(&store, AGENT_A, &keys.sk, &mlkem_file, &keys.spk).unwrap_err(),
        ),
        (
            "tampered X25519 part of enc",
            import(&store, AGENT_A, &keys.sk, &x_file, &keys.spk).unwrap_err(),
        ),
        (
            "wrong agent name (AAD)",
            import(&store, AGENT_B, &keys.sk, &valid, &keys.spk).unwrap_err(),
        ),
    ];
    for (label, err) in &errors {
        assert_eq!(err, GENERIC_OPEN_ERROR, "{label} gave a distinct error");
    }

    // Structural failures are distinguishable without any key. They reveal the
    // envelope shape, not the plaintext or key state. Recorded, not asserted
    // equal to the open error.
    let short_enc = write_text(dir.path(), "short.txt", &envelope(&enc[..1119], &ct, &sig));
    let err = import(&store, AGENT_A, &keys.sk, &short_enc, &keys.spk).unwrap_err();
    eprintln!("finding (low): wrong enc length reports {err:?}");
}

/// Attack class: forged export. The attacker holds the recipient public key
/// (it is public) and seals a payload to it, but does not hold the sender's
/// signing key, so they sign with their own key. Import must refuse it and
/// write nothing. This was previously recorded as an accepted gap.
#[test]
fn export_forged_by_public_key_holder_is_refused() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let attacker = keypair(dir.path(), "attacker");
    let store = open_store(dir.path(), "dst");
    let file = write_text(
        dir.path(),
        "forged.txt",
        &seal_bytes(
            &keys.pk,
            &attacker.ssk,
            AGENT_A,
            &serde_json::to_vec(&payload(
                AGENT_A,
                vec![record(
                    "default",
                    "forged",
                    json!({ "text": "forged by a holder of the public key" }),
                )],
            ))
            .unwrap(),
        ),
    );
    let err = import(&store, AGENT_A, &keys.sk, &file, &keys.spk).unwrap_err();
    assert!(err.contains("signature"), "{err}");
    assert!(
        summary(&store, AGENT_A).is_empty(),
        "forged records were written"
    );
}

/// Attack class: the secret key file is only checked for mode, not for
/// ownership. Symlinks are followed by the metadata call; hard links share the
/// inode and therefore the mode.
#[test]
fn key_file_permission_edge_cases() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let source = open_store(dir.path(), "src");
    seed_two(&source, AGENT_A);
    let file = export_file(&source, AGENT_A, &keys, dir.path(), "perm.txt");
    let store = open_store(dir.path(), "dst");
    let text = std::fs::read_to_string(&keys.sk).unwrap();
    let make = |name: &str, bits: u32| write_mode(&dir.path().join(name), &text, bits);

    let k600 = make("k600", 0o600);
    assert_eq!(
        import(&store, AGENT_A, &k600, &file, &keys.spk),
        Ok(2),
        "0600 regular"
    );

    let k640 = make("k640", 0o640);
    let err = import(&store, AGENT_A, &k640, &file, &keys.spk).unwrap_err();
    assert!(err.contains("must not be accessible"), "0640: {err}");

    let k604 = make("k604", 0o604);
    let err = import(&store, AGENT_A, &k604, &file, &keys.spk).unwrap_err();
    assert!(err.contains("must not be accessible"), "0604: {err}");

    let k400 = make("k400", 0o400);
    assert_eq!(
        import(&store, AGENT_A, &k400, &file, &keys.spk),
        Ok(2),
        "0400 owner-read-only is accepted"
    );

    // A runner that bypasses file permissions can open a 0000 file, and the
    // group/other check then accepts it. Assert the refusal only when this
    // process really cannot read the file.
    let k000 = make("k000", 0o000);
    if std::fs::File::open(&k000).is_err() {
        assert!(
            import(&store, AGENT_A, &k000, &file, &keys.spk).is_err(),
            "0000 unreadable"
        );
    }

    let link600 = dir.path().join("link600");
    std::os::unix::fs::symlink(&k600, &link600).unwrap();
    assert_eq!(
        import(&store, AGENT_A, &link600, &file, &keys.spk),
        Ok(2),
        "symlink to a 0600 file is followed and accepted"
    );

    let k644 = make("k644", 0o644);
    let link644 = dir.path().join("link644");
    std::os::unix::fs::symlink(&k644, &link644).unwrap();
    let err = import(&store, AGENT_A, &link644, &file, &keys.spk).unwrap_err();
    assert!(
        err.contains("must not be accessible"),
        "symlink to 0644 must be refused: {err}"
    );

    let hard644 = dir.path().join("hard644");
    std::fs::hard_link(&k644, &hard644).unwrap();
    let err = import(&store, AGENT_A, &hard644, &file, &keys.spk).unwrap_err();
    assert!(
        err.contains("must not be accessible"),
        "hard link to 0644: {err}"
    );
    // The hard link shares the inode, so tightening the original fixes both.
    set_mode(&k644, 0o600);
    assert_eq!(
        import(&store, AGENT_A, &hard644, &file, &keys.spk),
        Ok(2),
        "hard link follows the inode's mode"
    );

    let hard600 = dir.path().join("hard600");
    std::fs::hard_link(&k600, &hard600).unwrap();
    assert_eq!(import(&store, AGENT_A, &hard600, &file, &keys.spk), Ok(2));
}

/// Attack class: time-of-check/time-of-use on the secret key file. The mode is
/// checked on the open handle and the key is read from that same handle, so
/// the file that passed the check is the file that is read. Regression check:
/// the file is swapped between 0600 and 0644 (same key bytes, distinct inodes)
/// while imports run. From outside the process the swap cannot be pinned to a
/// particular read, so this asserts only what is observable: every import
/// either succeeds with the right record count or is refused for mode.
#[test]
fn secret_key_swapped_to_world_readable_during_import_best_effort() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let source = open_store(dir.path(), "src");
    seed_two(&source, AGENT_A);
    let file = export_file(&source, AGENT_A, &keys, dir.path(), "toctou.txt");
    let dst = open_store(dir.path(), "dst");
    let text = std::fs::read_to_string(&keys.sk).unwrap();
    let alt600 = write_mode(&dir.path().join("alt600"), &text, 0o600);
    let alt644 = write_mode(&dir.path().join("alt644"), &text, 0o644);

    let stop = AtomicBool::new(false);
    let swaps = AtomicU64::new(0);
    let mut ok = 0u32;
    let mut mode_refused = 0u32;
    let mut other: Vec<String> = Vec::new();
    let tmp = dir.path().join("swap.tmp");

    std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut world_readable = false;
            while !stop.load(Ordering::Relaxed) {
                world_readable = !world_readable;
                let src = if world_readable { &alt644 } else { &alt600 };
                let _ = std::fs::remove_file(&tmp);
                std::fs::hard_link(src, &tmp).unwrap();
                // Atomic replace of the path, so the reader never sees a
                // missing file, only one inode or the other.
                std::fs::rename(&tmp, &keys.sk).unwrap();
                swaps.fetch_add(1, Ordering::Relaxed);
            }
        });
        for _ in 0..200 {
            match import(&dst, AGENT_A, &keys.sk, &file, &keys.spk) {
                // Checked after the swap worker stops: a panic here would
                // leave the worker running and the scope would never return.
                Ok(2) => ok += 1,
                Ok(n) => other.push(format!("imported {n} records, expected 2")),
                Err(e) if e.contains("must not be accessible") => mode_refused += 1,
                Err(e) => other.push(e),
            }
        }
        stop.store(true, Ordering::Relaxed);
    });

    eprintln!(
        "toctou (best effort): {} swaps, {ok} imports ok, {mode_refused} refused for mode",
        swaps.load(Ordering::Relaxed)
    );
    assert!(other.is_empty(), "unexpected import errors: {other:?}");
    assert_eq!(ok + mode_refused, 200);
}

/// Attack class: secret leakage through the CLI. A 1 MB payload with a unique
/// sentinel is exported and imported with RUST_LOG=trace. Output, the audit
/// logs, and the export file must not contain the plaintext, the secret key
/// body, or the memory key body.
#[test]
fn cli_output_and_logs_do_not_leak_plaintext_or_keys() {
    struct Install {
        config: PathBuf,
        db: PathBuf,
        key: PathBuf,
        audit: PathBuf,
    }

    fn install(root: &Path) -> Install {
        std::fs::create_dir_all(root).unwrap();
        let key = root.join("memory.key");
        Cipher::generate_key_file(&key, false).unwrap();
        let db = root.join("memory.db");
        let audit = root.join("audit.log");
        let config = json!({
            "listen": "127.0.0.1",
            "port": 8301,
            "db_path": db,
            "trusted_host": true,
            "key_file": key,
            "audit_log": audit,
            "crypto": { "algorithm": "aes-256-gcm" },
            "limits": { "max_value_bytes": 65536, "max_memories_per_agent": 10000, "scan_limit": 5000 },
            "agents": {
                AGENT_A: { "token_hash": hash_token("token-a"), "namespaces": [] },
                AGENT_B: { "token_hash": hash_token("token-b"), "namespaces": [] }
            }
        });
        let config_path = root.join("config.json");
        std::fs::write(&config_path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
        Install {
            config: config_path,
            db,
            key,
            audit,
        }
    }

    fn cli(config: &Path, args: &[&str]) -> (bool, String) {
        let out = Command::new(env!("CARGO_BIN_EXE_coffer-memory"))
            .arg("--config")
            .arg(config)
            .args(args)
            .env("RUST_LOG", "trace")
            .output()
            .expect("run coffer-memory");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.success(), text)
    }

    let dir = TempDir::new().unwrap();
    let src = install(&dir.path().join("src"));
    let dst = install(&dir.path().join("dst"));
    let keys_dir = dir.path().join("keys");
    std::fs::create_dir_all(&keys_dir).unwrap();
    let sk = keys_dir.join("recipient.sk");
    let pk = keys_dir.join("recipient.pk");
    let sign_sk = keys_dir.join("recipient.sign-sk");
    let sign_pk = keys_dir.join("recipient.sign-pk");
    let export_path = dir.path().join("export.txt");

    // 20 records of roughly 50 KB each: about 1 MB of plaintext.
    let filler = "lorem ipsum dolor sit amet ".repeat(2000);
    {
        let store =
            MemoryStore::open(&src.db, Cipher::load(&src.key).unwrap(), Limits::default()).unwrap();
        for i in 0..20 {
            save(
                &store,
                AGENT_A,
                "default",
                &format!("bulk-{i:02}"),
                json!({ "text": format!("SENTINEL-PLAINTEXT-{i:02} {filler}") }),
            );
        }
    }

    let (ok, out) = cli(
        &src.config,
        &[
            "export-keygen",
            "--secret-out",
            sk.to_str().unwrap(),
            "--public-out",
            pk.to_str().unwrap(),
            "--sign-secret-out",
            sign_sk.to_str().unwrap(),
            "--sign-public-out",
            sign_pk.to_str().unwrap(),
        ],
    );
    assert!(ok, "export-keygen failed: {out}");
    let mut captured = vec![out];

    let (ok, out) = cli(
        &src.config,
        &[
            "export",
            "--agent",
            AGENT_A,
            "--recipient",
            pk.to_str().unwrap(),
            "--sign-key",
            sign_sk.to_str().unwrap(),
            "--out",
            export_path.to_str().unwrap(),
        ],
    );
    assert!(ok, "export failed: {out}");
    captured.push(out);

    let (ok, out) = cli(
        &dst.config,
        &[
            "import",
            "--agent",
            AGENT_A,
            "--key",
            sk.to_str().unwrap(),
            "--sender",
            sign_pk.to_str().unwrap(),
            "--from",
            export_path.to_str().unwrap(),
        ],
    );
    assert!(ok, "import failed: {out}");
    assert!(out.contains("\"written\": 20"), "{out}");
    captured.push(out);

    // Wrong agent: refused, and the error must not echo plaintext or keys.
    let (ok, out) = cli(
        &dst.config,
        &[
            "import",
            "--agent",
            AGENT_B,
            "--key",
            sk.to_str().unwrap(),
            "--sender",
            sign_pk.to_str().unwrap(),
            "--from",
            export_path.to_str().unwrap(),
        ],
    );
    assert!(!ok, "import under the wrong agent succeeded");
    captured.push(out);

    // Log and file surfaces.
    for path in [&src.audit, &dst.audit, &export_path] {
        let bytes =
            std::fs::read(path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        captured.push(String::from_utf8_lossy(&bytes).into_owned());
    }

    let sk_body = sk_body(&sk);
    let memory_key = std::fs::read_to_string(&src.key).unwrap();
    let memory_key_body = memory_key.trim().rsplit(':').next().unwrap().to_string();
    let sk_hex: String = sk_array(&sk).iter().map(|b| format!("{b:02x}")).collect();
    let sign_seed_hex: String = sender_secret(&sign_sk)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let sign_seed_body = std::fs::read_to_string(&sign_sk)
        .unwrap()
        .trim()
        .strip_prefix(SIG_SK_PREFIX)
        .unwrap()
        .to_string();

    for (i, text) in captured.iter().enumerate() {
        assert!(
            !text.contains("SENTINEL-PLAINTEXT"),
            "plaintext in output {i}"
        );
        assert!(!text.contains(&sk_body), "secret key body in output {i}");
        assert!(!text.contains(&sk_hex), "secret key hex in output {i}");
        assert!(
            !text.contains(&sign_seed_body),
            "signing key body in output {i}"
        );
        assert!(
            !text.contains(&sign_seed_hex),
            "signing key hex in output {i}"
        );
        assert!(
            !text.contains(&memory_key_body),
            "memory key body in output {i}"
        );
    }

    // The data did arrive intact.
    let dst_store =
        MemoryStore::open(&dst.db, Cipher::load(&dst.key).unwrap(), Limits::default()).unwrap();
    assert_eq!(summary(&dst_store, AGENT_A).len(), 20);
    let total: usize = captured.iter().map(String::len).sum();
    eprintln!("cli leakage: scanned {total} bytes of output, logs and files");
}

/// Attack class: the export file itself is attacker-controlled. Reads are
/// bounded by the file size, so a very large file must error rather than
/// exhaust memory or panic. The file is a complete three-part envelope whose
/// ciphertext alone is over the limit, so only the size check can refuse it.
/// A valid export of the same shape under the limit is the control.
#[test]
fn oversized_export_file_is_rejected_without_panic() {
    let dir = TempDir::new().unwrap();
    let keys = keypair(dir.path(), "r");
    let store = open_store(dir.path(), "dst");
    let limit = export::MAX_EXPORT_BYTES as usize;
    let body = "A".repeat(limit);
    let file = write_text(
        dir.path(),
        "big.txt",
        &format!("{PREFIX}AAAA:{body}:AAAA\n"),
    );
    let err = import_checked(
        "over-limit export",
        &store,
        AGENT_A,
        &keys.sk,
        &file,
        &keys.spk,
    )
    .unwrap_err();
    assert!(
        err.contains("byte limit"),
        "expected the size error, got: {err}"
    );
    assert!(summary(&store, AGENT_A).is_empty());

    // Control: a real export under the limit is not refused for size.
    let source = open_store(dir.path(), "src");
    seed_two(&source, AGENT_A);
    let ok_file = export_file(&source, AGENT_A, &keys, dir.path(), "small.txt");
    assert_eq!(
        import_checked(
            "valid export",
            &store,
            AGENT_A,
            &keys.sk,
            &ok_file,
            &keys.spk
        ),
        Ok(2)
    );
}
