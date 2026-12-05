use anyhow::{bail, Result};
use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

pub const KINDS: &[&str] = &["credential_ref", "preference", "fact", "task", "note"];

/// Field names that almost always introduce secret material. Matched on whole
/// words, so `max_tokens` is not a secret but `api_token` is. Names are split
/// at case boundaries first (see `field_name`), so `dbPassword` matches too.
/// `credential` is absent on purpose: a `credential` field is allowed only in a
/// `credential_ref` (see `scan`).
static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(^|[_.\-])(password|passwd|pwd|passphrase|pass|secret|token|api[_.\-]?key|private[_.\-]?key|access[_.\-]?key|cookie|session|sessionid|session[_.\-]?id|totp|otp|pin|auth|authorization|recovery[_.\-]?code|seed|bearer|credential[_.\-]?value)($|[_.\-])",
    )
    .unwrap()
});

/// Secret keys recognised in free text, as in `password=...` or `token: ...`.
/// Narrower than `SECRET_KEY`: words such as `session` or `auth` are common in
/// ordinary notes, so they count only as field names, not as assignments.
static ASSIGNED_SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(^|[_.\-])(password|passwd|passphrase|secret|token|api[_.\-]?key|private[_.\-]?key|access[_.\-]?key|client[_.\-]?secret|bearer)($|[_.\-])",
    )
    .unwrap()
});

/// Prefixes of well-known credential formats. Matched case-insensitively and
/// anywhere in the text. `sk-` needs a non-alphanumeric character before it,
/// so ordinary words such as `task-list` or `desk-top` are not refused.
static SECRET_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|(^|[^a-z0-9])sk-[a-z0-9]|sk_live_|rk_live_|xox[abprs]-|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----)",
    )
    .unwrap()
});

/// Credential shapes checked on the joined strings. Unlike `SECRET_PREFIX`, each
/// alternative needs the body length of its format, so a bare prefix that forms
/// by accident at a field boundary (`staging` + `hp_migration`) is not refused.
/// A full-length token split across fields is still refused.
static JOINED_CREDENTIAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(ghp_|gho_|ghu_|ghs_|ghr_)[a-z0-9]{36}|github_pat_[a-z0-9_]{22,}|(sk_live_|rk_live_)[a-z0-9]{24,}|xox[abprs]-[a-z0-9-]{10,}|(^|[^a-z0-9])sk-[a-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|-----BEGIN [A-Z ]*PRIVATE KEY-----",
    )
    .unwrap()
});

/// Start of a JWT-shaped run. The run is every token character after `eyJ`.
static JWT_RUN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"eyJ[A-Za-z0-9_.\-]*").unwrap());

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

    // A secret split across the key, the tags and the values ("gh", "p_...")
    // is only visible once the pieces are joined. Only full credential shapes,
    // PEM headers and JWTs are checked on the join: joining unrelated fields
    // makes the generic entropy check unreliable.
    let mut joined = String::from(key);
    for tag in tags {
        joined.push_str(tag);
    }
    collect_strings(value, &mut joined);
    scan_joined("$ (joined strings)", &joined)?;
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
                scan_text(&format!("{path} (field name)"), key)?;
                let name = field_name(key);
                // Only a credential_ref may name a credential. Anywhere else a
                // `credential` field is a secret placed where it would be kept.
                if name.eq_ignore_ascii_case("credential") && kind != "credential_ref" {
                    bail!("a credential field is allowed only in a credential_ref memory, at {path}.{key}");
                }
                if SECRET_KEY.is_match(&name) {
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

/// Appends every string in the value, in order, to `out`. Field names are not
/// included: they are scanned on their own, and joining them would put their
/// text between the pieces of a value.
fn collect_strings(value: &Value, out: &mut String) {
    match value {
        Value::String(text) => out.push_str(text),
        Value::Array(items) => items.iter().for_each(|item| collect_strings(item, out)),
        Value::Object(map) => map.values().for_each(|item| collect_strings(item, out)),
        _ => {}
    }
}

/// Prepares text for matching. Format characters (category Cf, such as zero
/// width spaces, joiners, soft hyphens, U+180E and U+2062) and combining marks
/// are removed, NFKC folds compatibility forms such as fullwidth ASCII, and a
/// small table maps Cyrillic and Greek letters that look like Latin ones.
/// The result is used only for detection. Stored values are never changed.
pub fn normalise(text: &str) -> String {
    let unmarked: String = text.chars().filter(|&c| !is_ignorable(c)).collect();
    unmarked
        .nfkc()
        .filter(|&c| !is_ignorable(c))
        .map(confusable_to_ascii)
        .collect()
}

fn is_ignorable(c: char) -> bool {
    matches!(
        c.general_category(),
        GeneralCategory::Format
            | GeneralCategory::NonspacingMark
            | GeneralCategory::SpacingMark
            | GeneralCategory::EnclosingMark
    )
}

/// Cyrillic and Greek letters that NFKC leaves alone but that are drawn like
/// Latin letters. Only the look-alikes are listed, as code points, so the
/// table is easy to audit.
fn confusable_to_ascii(c: char) -> char {
    match c {
        // Cyrillic, lowercase.
        '\u{0430}' => 'a',
        '\u{0435}' => 'e',
        '\u{043E}' => 'o',
        '\u{0440}' => 'p',
        '\u{0441}' => 'c',
        '\u{0443}' => 'y',
        '\u{0445}' => 'x',
        '\u{0455}' => 's',
        '\u{0456}' => 'i',
        '\u{0458}' => 'j',
        '\u{04BB}' => 'h',
        '\u{0501}' => 'd',
        '\u{051B}' => 'q',
        '\u{051D}' => 'w',
        // Cyrillic, uppercase.
        '\u{0405}' => 'S',
        '\u{0406}' => 'I',
        '\u{0408}' => 'J',
        '\u{0410}' => 'A',
        '\u{0412}' => 'B',
        '\u{0415}' => 'E',
        '\u{041A}' => 'K',
        '\u{041C}' => 'M',
        '\u{041D}' => 'H',
        '\u{041E}' => 'O',
        '\u{0420}' => 'P',
        '\u{0421}' => 'C',
        '\u{0422}' => 'T',
        '\u{0423}' => 'Y',
        '\u{0425}' => 'X',
        // Greek, lowercase.
        '\u{03B9}' => 'i',
        '\u{03BA}' => 'k',
        '\u{03BD}' => 'v',
        '\u{03BF}' => 'o',
        '\u{03C1}' => 'p',
        // Greek, uppercase.
        '\u{0391}' => 'A',
        '\u{0392}' => 'B',
        '\u{0395}' => 'E',
        '\u{0396}' => 'Z',
        '\u{0397}' => 'H',
        '\u{0399}' => 'I',
        '\u{039A}' => 'K',
        '\u{039C}' => 'M',
        '\u{039D}' => 'N',
        '\u{039F}' => 'O',
        '\u{03A1}' => 'P',
        '\u{03A4}' => 'T',
        '\u{03A5}' => 'Y',
        '\u{03A7}' => 'X',
        other => other,
    }
}

/// The form of a field name that the patterns are matched against: normalised,
/// with an underscore at each camelCase or PascalCase word boundary.
/// `dbPassword` becomes `db_Password` and `APIKey` becomes `API_Key`.
fn field_name(key: &str) -> String {
    let plain = normalise(key);
    let chars: Vec<char> = plain.chars().collect();
    let mut out = String::with_capacity(plain.len() + 4);
    for (index, &c) in chars.iter().enumerate() {
        if index > 0 && c.is_uppercase() {
            let prev = chars[index - 1];
            let next_is_lower = chars.get(index + 1).is_some_and(|next| next.is_lowercase());
            if prev.is_lowercase() || prev.is_numeric() || (prev.is_uppercase() && next_is_lower) {
                out.push('_');
            }
        }
        out.push(c);
    }
    out
}

/// Scans a text value, and every token in it, after normalisation.
fn scan_text(path: &str, text: &str) -> Result<()> {
    scan_text_at(path, text, 0)
}

/// `depth` counts the decoding steps that produced `text`. Decoding happens
/// once, so a value cannot hide a token behind two layers of encoding.
fn scan_text_at(path: &str, text: &str, depth: u8) -> Result<()> {
    let normalised = normalise(text);
    for candidate in [text, normalised.as_str()] {
        scan_candidate(path, candidate)?;
        scan_assignments(path, candidate)?;
        for token in tokens(candidate) {
            scan_candidate(path, token)?;
            if depth == 0 {
                scan_encoded(path, token)?;
            }
        }
    }
    Ok(())
}

/// Splits text into candidate tokens: runs of letters, digits and the
/// characters that occur inside tokens (`_ - . + /`). Spaces, commas, quotes,
/// `=` and `:` all end a token, so a secret inside a sentence stands alone.
fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/')))
        .filter(|token| !token.is_empty())
}

/// Decodes a hex or base64 run and scans the decoded text. Lowercase hex of a
/// token, and base64 of a token or sentence, are both covered. Ordinary hashes
/// and identifiers decode to binary or to non-text, so they are not refused.
fn scan_encoded(path: &str, token: &str) -> Result<()> {
    if token.len() >= 32
        && token.len().is_multiple_of(2)
        && token.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if let Ok(bytes) = hex::decode(token) {
            scan_decoded(path, bytes)?;
        }
    }
    if token.len() >= 40 {
        for bytes in [STANDARD_NO_PAD.decode(token), URL_SAFE_NO_PAD.decode(token)]
            .into_iter()
            .flatten()
        {
            scan_decoded(path, bytes)?;
        }
    }
    Ok(())
}

fn scan_decoded(path: &str, bytes: Vec<u8>) -> Result<()> {
    let Ok(text) = String::from_utf8(bytes) else {
        return Ok(());
    };
    if text.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        return Ok(());
    }
    scan_text_at(path, &text, 1)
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

/// Refuses `password=...`, `token: ...` and similar in free text. The key is
/// the part of a word before its first `=` or `:`. The value is the rest of
/// that word, or the next word when the separator ends the word. The message
/// names the key only, never the value.
fn scan_assignments(path: &str, text: &str) -> Result<()> {
    let words: Vec<&str> = text.split_whitespace().collect();
    for (index, word) in words.iter().enumerate() {
        let Some(split) = word.find(['=', ':']) else {
            continue;
        };
        let key = word[..split]
            .trim_matches(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.')));
        let rest = word[split + 1..].trim_matches(is_wrapping);
        let value = if rest.is_empty() {
            words
                .get(index + 1)
                .map_or("", |next| next.trim_matches(is_wrapping))
        } else {
            rest
        };
        if key.is_empty() || value.is_empty() {
            continue;
        }
        if ASSIGNED_SECRET_KEY.is_match(&field_name(key)) {
            bail!("refusing to store a secret assignment for '{key}' at {path}; store it in Coffer/OpenBao and keep only a credential reference here");
        }
    }
    Ok(())
}

fn is_wrapping(c: char) -> bool {
    matches!(
        c,
        '"' | '\'' | '`' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
    )
}

/// Scans the joined strings of a memory. Only full credential shapes, PEM
/// headers and JWTs are checked, because the joined text mixes unrelated fields.
fn scan_joined(path: &str, joined: &str) -> Result<()> {
    let normalised = normalise(joined);
    for candidate in [joined, normalised.as_str()] {
        if JOINED_CREDENTIAL.is_match(candidate) {
            bail!("refusing to store a value that looks like a credential at {path}");
        }
        if looks_like_pem(candidate) {
            bail!("refusing to store a private key at {path}");
        }
        if contains_jwt(candidate) {
            bail!("refusing to store a JWT at {path}");
        }
    }
    Ok(())
}

/// True when a JWT-shaped run appears anywhere in the text. `looks_like_jwt`
/// needs the whole text to be the token, which a joined string never is.
fn contains_jwt(text: &str) -> bool {
    JWT_RUN
        .find_iter(text)
        .any(|run| looks_like_jwt(run.as_str()))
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
/// Lowercase hex hashes (no uppercase) and UUIDs do not match, and neither do
/// mixed-case UUIDs, which are identifiers rather than secrets.
fn looks_like_high_entropy_token(text: &str) -> bool {
    if text.len() < 32 || text.chars().any(char::is_whitespace) || is_uuid(text) {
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

/// The 8-4-4-4-12 hexadecimal shape of a UUID.
fn is_uuid(text: &str) -> bool {
    let parts: Vec<&str> = text.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(part, len)| part.len() == len && part.bytes().all(|b| b.is_ascii_hexdigit()))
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
    fn rejects_camel_and_pascal_case_secret_fields() {
        for name in [
            "dbPassword",
            "myApiKey",
            "oauthToken",
            "DbPassword",
            "ApiKey",
            "APIKey",
            "privateKey",
            "clientSecret",
        ] {
            assert!(
                !ok(&json!({ name: "Xk29fLq8Zr7Mw3" })),
                "{name} should be refused"
            );
        }
    }

    #[test]
    fn allows_camel_case_fields_that_only_contain_a_secret_word() {
        assert!(ok(&json!({"maxTokens": 4096})));
        assert!(ok(&json!({"authorName": "Alex"})));
        assert!(ok(&json!({"isPinned": true})));
        assert!(ok(&json!({"keyboardLayout": "us"})));
        assert!(ok(&json!({"tokenizer": "bpe"})));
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
    fn rejects_token_inside_a_sentence() {
        assert!(!ok(&json!({
            "text": "the key is Xk29fLq8Zr7Mw3Nb5Vc1Lp0Qa9Ss2Dd4Ff6Gh8Jk, keep it safe"
        })));
    }

    #[test]
    fn rejects_assignments_of_secret_keys_in_text() {
        for text in [
            "password=correct-horse-battery-staple",
            "Note: DB_PASSWORD=hunter2-correct",
            "api_key: sk-proj-placeholder-value",
            "password= hunter2-correct",
            "\"password\": \"hunter2-correct\"",
        ] {
            assert!(!ok(&json!({ "text": text })), "{text} should be refused");
        }
    }

    #[test]
    fn rejects_base64_of_an_assignment() {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode("password=correct-horse-battery");
        assert!(!ok(&json!({ "text": encoded })));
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
    fn scans_a_token_split_across_key_and_tags() {
        let rest = "abcdefghijklmnopqrstuvwxyz0123456789";
        assert!(validate(
            "note",
            "gh",
            &json!({"text": format!("p_{rest}")}),
            &[],
            1024
        )
        .is_err());
        assert!(validate(
            "note",
            "f",
            &json!({"text": "note"}),
            &["gh".to_string(), format!("p_{rest}")],
            1024
        )
        .is_err());
    }

    #[test]
    fn accepts_bare_prefix_formed_across_field_boundaries() {
        // Joins to "staginghp_migrationscheduled": "ghp_" with no token body.
        assert!(validate(
            "note",
            "staging",
            &json!("scheduled"),
            &["hp_migration".to_string()],
            1024
        )
        .is_ok());
    }

    #[test]
    fn scans_a_jwt_split_across_items() {
        // Each item is under 32 characters and has one dot, so neither item is
        // a JWT or a high-entropy token on its own.
        assert!(validate(
            "note",
            "key",
            &json!({"parts": ["eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOi", "IxIn0.signature"]}),
            &[],
            1024
        )
        .is_err());
    }

    #[test]
    fn scans_homoglyphs_and_invisible_characters_in_prefixes() {
        let rest = "abcdefghijklmnopqrstuvwxyz0123456789";
        for prefix in [
            "gh\u{0440}_",
            "g\u{034F}hp_",
            "g\u{2062}hp_",
            "g\u{180E}hp_",
        ] {
            assert!(
                !ok(&json!({ "text": format!("{prefix}{rest}") })),
                "{prefix:?}"
            );
        }
    }

    #[test]
    fn scans_hex_encoded_tokens() {
        let token = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        assert!(!ok(&json!({ "text": hex::encode(token) })));
        assert!(!ok(
            &json!({ "text": format!("hex {}", hex::encode(token)) })
        ));
    }

    #[test]
    fn rejects_homoglyph_and_fullwidth_field_names() {
        assert!(!ok(&json!({"p\u{0430}ssword": "hunter2-real"})));
        assert!(!ok(&json!({
            "\u{FF50}\u{FF41}\u{FF53}\u{FF53}\u{FF57}\u{FF4F}\u{FF52}\u{FF44}": "hunter2-real"
        })));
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
        assert!(ok(&json!({"id": "550E8400-E29B-41D4-A716-446655440000"})));
        assert!(ok(&json!({"id": "550e8400-E29B-41d4-A716-446655440000"})));
        assert!(ok(
            &json!({"commit": "0123456789ABCDEF0123456789ABCDEF01234567"})
        ));
    }

    #[test]
    fn allows_ordinary_sentences() {
        for text in [
            "the staging database host is db01.internal",
            "remember to rotate keys monthly",
            "the key is in the vault",
            "password manager is 1Password",
            "set the password policy to twelve characters",
            "meeting at 10:30 with the team",
            "see https://example.com/docs for details",
            "task-list and desk-top notes",
        ] {
            assert!(ok(&json!({ "text": text })), "{text} should be accepted");
        }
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
