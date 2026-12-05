use anyhow::{bail, Result};
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

pub const KINDS: &[&str] = &["credential_ref", "preference", "fact", "task", "note"];

/// Field names that almost always introduce secret material. Matched on whole
/// words, so `max_tokens` is not a secret but `api_token` is. `credential` is
/// absent on purpose: a `credential` field is allowed only in a
/// `credential_ref` (see `scan`).
static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(^|[_.\-])(password|passwd|pwd|passphrase|pass|secret|token|api[_.\-]?key|private[_.\-]?key|access[_.\-]?key|cookie|session|sessionid|session[_.\-]?id|totp|otp|pin|auth|authorization|recovery[_.\-]?code|seed|bearer|credential[_.\-]?value)($|[_.\-])",
    )
    .unwrap()
});

static SECRET_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|sk-[a-z0-9]|sk_live_|rk_live_|xox[abprs]-|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    )
    .unwrap()
});

/// Checks a memory before it is stored.
///
/// `key` and `tags` are scanned like `value`. The key ends up in plaintext
/// columns and in the audit log, so a credential there would leak in the
/// clear.
pub fn validate(
    kind: &str,
    key: &str,
    value: &Value,
    tags: &[String],
    max_bytes: usize,
) -> Result<()> {
    if !KINDS.contains(&kind) {
        bail!("kind must be one of: {}", KINDS.join(", "));
    }
    validate_text("key", key, 200)?;
    if tags.len() > 32 {
        bail!("at most 32 tags are allowed");
    }
    for tag in tags {
        validate_text("tag", tag, 64)?;
    }
    if value.is_null() {
        bail!("value cannot be null");
    }

    let serialized = serde_json::to_string(value)?;
    if serialized.len() > max_bytes {
        bail!("value is larger than {max_bytes} bytes");
    }

    if kind == "credential_ref" {
        let object = value
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("credential_ref must be an object"))?;
        let credential = object
            .get("credential")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("credential_ref requires a string 'credential'"))?;
        validate_text("credential", credential, 200)?;
    }

    scan_text("key", key)?;
    for tag in tags {
        scan_text("tag", tag)?;
    }
    scan(kind, value, "$")?;

    // A secret split across array items or fields ("gh", "p_...") is only
    // visible once the pieces are joined.
    let mut joined = String::new();
    collect_strings(value, &mut joined);
    scan_text("$ (joined strings)", &joined)?;
    Ok(())
}

fn validate_text(label: &str, text: &str, max: usize) -> Result<()> {
    if text.is_empty() {
        bail!("{label} cannot be empty");
    }
    if text.len() > max {
        bail!("{label} is longer than {max} bytes");
    }
    if text.trim() != text {
        bail!("{label} cannot start or end with whitespace");
    }
    if text.chars().any(|c| c.is_control()) {
        bail!("{label} cannot contain control characters");
    }
    Ok(())
}

fn scan(kind: &str, value: &Value, path: &str) -> Result<()> {
    match value {
        Value::String(text) => scan_text(path, text),
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                scan(kind, item, &format!("{path}[{index}]"))?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (key, item) in map {
                // Only a credential_ref may name a credential. Anywhere else a
                // `credential` field is a secret placed where it would be kept.
                if key == "credential" && kind != "credential_ref" {
                    bail!("a credential field is allowed only in a credential_ref memory, at {path}.{key}");
                }
                if SECRET_KEY.is_match(key) {
                    let empty = match item {
                        Value::Null => true,
                        Value::String(text) => text.is_empty(),
                        Value::Array(items) => items.is_empty(),
                        Value::Object(object) => object.is_empty(),
                        _ => false,
                    };
                    if !empty {
                        bail!(
                            "refusing to store secret-looking field {path}.{key}; store it in Coffer/OpenBao and keep only a credential reference here"
                        );
                    }
                }
                scan(kind, item, &format!("{path}.{key}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Appends every string in the value, in order, to `out`.
fn collect_strings(value: &Value, out: &mut String) {
    match value {
        Value::String(text) => out.push_str(text),
        Value::Array(items) => items.iter().for_each(|item| collect_strings(item, out)),
        Value::Object(map) => map.values().for_each(|item| collect_strings(item, out)),
        _ => {}
    }
}

/// Maps the look-alike characters a token can be disguised with back to the
/// plain forms the patterns expect: zero-width characters are removed, and
/// fullwidth ASCII is mapped to ASCII. This is a small, dependency-free subset
/// of Unicode NFKC, and it covers the cases an agent is likely to produce.
pub fn normalise(text: &str) -> String {
    text.chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{FEFF}' | '\u{00AD}'
            )
        })
        .map(|c| match c {
            '\u{FF01}'..='\u{FF5E}' => char::from_u32(c as u32 - 0xFEE0).unwrap_or(c),
            other => other,
        })
        .collect()
}

fn scan_text(path: &str, text: &str) -> Result<()> {
    let normalised = normalise(text);
    for candidate in [text, normalised.as_str()] {
        scan_candidate(path, candidate)?;
    }
    Ok(())
}

fn scan_candidate(path: &str, text: &str) -> Result<()> {
    if SECRET_PREFIX.is_match(text) {
        bail!("refusing to store a value that looks like a credential at {path}");
    }
    if looks_like_pem(text) {
        bail!("refusing to store a private key at {path}");
    }
    if looks_like_jwt(text) {
        bail!("refusing to store a JWT at {path}");
    }
    if looks_like_high_entropy_token(text) {
        bail!("refusing to store a high-entropy token-like value at {path}");
    }
    Ok(())
}

fn looks_like_pem(text: &str) -> bool {
    text.contains("-----BEGIN") && text.contains("PRIVATE KEY-----")
}

fn looks_like_jwt(text: &str) -> bool {
    text.len() > 30 && text.starts_with("eyJ") && text.matches('.').count() == 2
}

/// Conservative heuristic for opaque tokens. Long, unspaced, mixed-case, with
/// a digit, and high character entropy. The minimum length of 32 covers AWS
/// secret keys (40 characters) and random alphanumeric tokens without symbols.
/// Lowercase hex hashes (no uppercase) and dashed UUIDs (lowercase) do not match.
fn looks_like_high_entropy_token(text: &str) -> bool {
    if text.len() < 32 || text.chars().any(char::is_whitespace) {
        return false;
    }
    let has_upper = text.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = text.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = text.chars().any(|c| c.is_ascii_digit());
    if !(has_upper && has_lower && has_digit) {
        return false;
    }
    entropy(text) >= 4.0
}

fn entropy(text: &str) -> f64 {
    let mut counts = std::collections::BTreeMap::new();
    for byte in text.bytes() {
        *counts.entry(byte).or_insert(0usize) += 1;
    }
    let len = text.len() as f64;
    counts.values().fold(0.0, |acc, count| {
        let p = *count as f64 / len;
        acc - p * p.log2()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ok(value: &Value) -> bool {
        validate("note", "key", value, &[], 64 * 1024).is_ok()
    }

    #[test]
    fn accepts_plain_notes_and_references() {
        assert!(ok(&json!({"text": "prefers conventional commits"})));
        assert!(validate(
            "credential_ref",
            "github",
            &json!({"credential": "github", "action": "whoami", "account": "alex@rabinapps.com"}),
            &["git".to_string()],
            64 * 1024
        )
        .is_ok());
    }

    #[test]
    fn rejects_secret_named_fields() {
        assert!(!ok(&json!({"password": "hunter2"})));
        assert!(!ok(&json!({"nested": {"api_key": "abc123"}})));
        assert!(!ok(&json!({"token": 12345})));
    }

    #[test]
    fn rejects_more_secret_field_names() {
        for name in [
            "auth",
            "authorization",
            "pwd",
            "pin",
            "otp",
            "session",
            "api_token",
            "x-auth",
        ] {
            assert!(!ok(&json!({ name: "abc123" })), "{name} should be refused");
        }
    }

    #[test]
    fn allows_fields_that_only_contain_a_secret_word() {
        assert!(ok(&json!({"max_tokens": 4096})));
        assert!(ok(&json!({"pinned": true})));
        assert!(ok(&json!({"authority": "north"})));
    }

    #[test]
    fn rejects_credential_shapes() {
        assert!(!ok(
            &json!({"text": "ghp_abcdefghijklmnopqrstuvwxyz0123456789"})
        ));
        assert!(!ok(
            &json!({"text": "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."})
        ));
        assert!(!ok(
            &json!({"text": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature"})
        ));
        assert!(!ok(
            &json!({"text": "AbCdEf0123456789+/AbCdEf0123456789+/AbCdEf0123456789+/"})
        ));
    }

    #[test]
    fn scans_key_and_tags() {
        assert!(validate(
            "note",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            &json!("x"),
            &[],
            1024
        )
        .is_err());
        assert!(validate(
            "note",
            "key",
            &json!("x"),
            &["AKIAIOSFODNN7EXAMPLE".to_string()],
            1024
        )
        .is_err());
    }

    #[test]
    fn scans_through_zero_width_and_fullwidth_disguises() {
        // Zero-width spaces inside a GitHub token.
        assert!(!ok(
            &json!({"text": "g\u{200B}hp_abcdefghijklmnopqrstuvwxyz0123456789"})
        ));
        // Fullwidth "ghp_" prefix.
        assert!(!ok(
            &json!({"text": "\u{FF47}\u{FF48}\u{FF50}_abcdefghijklmnopqrstuvwxyz0123456789"})
        ));
    }

    #[test]
    fn scans_strings_joined_across_items() {
        assert!(!ok(
            &json!({"parts": ["gh", "p_abcdefghijklmnopqrstuvwxyz0123456789"]})
        ));
    }

    #[test]
    fn rejects_credential_field_outside_credential_ref() {
        assert!(!ok(&json!({"credential": "hunter2"})));
        assert!(validate(
            "credential_ref",
            "github",
            &json!({"credential": "github"}),
            &[],
            1024
        )
        .is_ok());
    }

    #[test]
    fn rejects_aws_style_secret_keys() {
        // 40 characters with symbols, as AWS secret access keys are written.
        assert!(!ok(
            &json!({"text": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})
        ));
    }

    #[test]
    fn allows_hashes_and_uuids() {
        assert!(ok(
            &json!({"commit": "0123456789abcdef0123456789abcdef01234567"})
        ));
        assert!(ok(&json!({"id": "550e8400-e29b-41d4-a716-446655440000"})));
    }

    #[test]
    fn validates_kind_and_size() {
        assert!(validate("nope", "key", &json!("x"), &[], 1024).is_err());
        assert!(validate("note", "key", &json!("x".repeat(2048)), &[], 1024).is_err());
        assert!(validate("note", " leading", &json!("x"), &[], 1024).is_err());
    }

    #[test]
    fn requires_credential_reference_shape() {
        assert!(validate("credential_ref", "x", &json!("github"), &[], 1024).is_err());
        assert!(validate("credential_ref", "x", &json!({}), &[], 1024).is_err());
    }
}
