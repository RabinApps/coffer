use crate::config::MIN_SECRET_LEN;
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Every textual form a secret could take in an echoed response.
fn add_variants(variants: &mut BTreeSet<String>, text: &str) {
    variants.insert(text.to_string());
    variants.insert(utf8_percent_encode(text, NON_ALPHANUMERIC).to_string());
    variants.insert(hex::encode(text.as_bytes()));
    variants.insert(hex::encode_upper(text.as_bytes()));
    variants.insert(STANDARD.encode(text));
    variants.insert(URL_SAFE.encode(text));
    if let Ok(json) = serde_json::to_string(text) {
        if json.len() >= 2 {
            variants.insert(json[1..json.len() - 1].to_string());
        }
    }
}

/// Text an action would echo for a KV value. Strings are used as written;
/// numbers, booleans and nested values use their JSON text.
fn value_text(value: &Value) -> Option<String> {
    match value {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        other => Some(other.to_string()),
    }
}

/// Refuses a secret whose value in a field the action uses is too short to
/// redact reliably. Short values match inside unrelated output, so they are
/// rejected rather than used. Only the fields in `used` are checked: the set of
/// KV fields the selected action's templates read (see
/// `actions::exposed_fields`). A short value in a field the action never reads
/// cannot reach the action's output, so it does not block the action. Every
/// field is still redacted from output by `Redactor`.
///
/// Scalars are checked, including numbers and booleans, which are echoed as
/// text. Arrays and objects are not checked, so an empty `tags: []` does not
/// refuse the action. Their JSON text is still redacted in full by `Redactor`.
pub fn check_fields(
    fields: &BTreeMap<String, Value>,
    used: &BTreeSet<String>,
) -> Result<(), String> {
    for (name, value) in fields {
        if !used.contains(name) {
            continue;
        }
        if matches!(value, Value::Array(_) | Value::Object(_)) {
            continue;
        }
        let Some(text) = value_text(value) else {
            continue;
        };
        if !text.is_empty() && text.chars().count() < MIN_SECRET_LEN {
            return Err(format!(
                "field {name} is shorter than {MIN_SECRET_LEN} characters"
            ));
        }
    }
    Ok(())
}

/// Replaces every textual form of a secret we can reasonably anticipate.
///
/// We include raw, percent-encoded, hex, standard base64, URL-safe base64, and
/// JSON-escaped variants. This is defence in depth: actions should never return
/// the secret in the first place.
pub struct Redactor {
    variants: Vec<String>,
}

impl Redactor {
    pub fn from_fields(fields: &BTreeMap<String, Value>) -> Self {
        let mut variants = BTreeSet::new();

        for value in fields.values() {
            // Numbers, booleans and nested values are redacted by their JSON
            // text, which is what an action would echo back.
            let Some(text) = value_text(value) else {
                continue;
            };
            if text.is_empty() {
                continue;
            }
            add_variants(&mut variants, &text);
        }

        // Basic auth and similar schemes encode "user:secret" as one value, so
        // that composite form is redacted too.
        if let (Some(user), Some(secret)) = (
            fields.get("username").and_then(Value::as_str),
            fields.get("value").and_then(Value::as_str),
        ) {
            if !user.is_empty() && !secret.is_empty() {
                let pair = format!("{user}:{secret}");
                variants.insert(pair.clone());
                variants.insert(STANDARD.encode(&pair));
                variants.insert(URL_SAFE.encode(&pair));
            }
        }

        // No minimum length here. A short secret is still redacted; whether it
        // is accepted at all is decided by `check_fields`.
        let mut variants: Vec<String> = variants.into_iter().collect();
        variants.sort_by_key(|value| std::cmp::Reverse(value.len()));

        Self { variants }
    }

    /// Length in bytes of the longest redaction variant. Used by callers that
    /// stream text in chunks to keep a tail of that size unflushed, so a secret
    /// straddling a chunk boundary is never split across two redaction passes.
    pub fn max_variant_len(&self) -> usize {
        self.variants.iter().map(|v| v.len()).max().unwrap_or(0)
    }

    pub fn redact(&self, text: &str) -> String {
        let mut output = text.to_string();
        for variant in &self.variants {
            if output.contains(variant) {
                output = output.replace(variant, "[REDACTED]");
            }
        }
        output
    }

    pub fn redact_value(&self, value: &mut Value) {
        match value {
            Value::String(text) => *text = self.redact(text),
            Value::Array(items) => {
                for item in items {
                    self.redact_value(item);
                }
            }
            Value::Object(map) => {
                for item in map.values_mut() {
                    self.redact_value(item);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn redactor() -> Redactor {
        Redactor::from_fields(&BTreeMap::from([
            ("value".to_string(), json!("correct horse battery staple")),
            ("username".to_string(), json!("alice")),
        ]))
    }

    #[test]
    fn redacts_raw_value() {
        assert_eq!(
            redactor().redact("login: correct horse battery staple"),
            "login: [REDACTED]"
        );
    }

    #[test]
    fn redacts_hex_and_base64() {
        let r = redactor();
        let hex = hex::encode("correct horse battery staple");
        let b64 = STANDARD.encode("correct horse battery staple");
        assert_eq!(r.redact(&hex), "[REDACTED]");
        assert_eq!(r.redact(&b64), "[REDACTED]");
    }

    #[test]
    fn redacts_nested_json() {
        let mut value = json!({
            "headers": {"authorization": "Bearer correct horse battery staple"},
            "list": ["alice", "ok"],
        });
        redactor().redact_value(&mut value);
        assert_eq!(value["headers"]["authorization"], "Bearer [REDACTED]");
        assert_eq!(value["list"][0], "[REDACTED]");
        assert_eq!(value["list"][1], "ok");
    }

    #[test]
    fn redacts_numeric_and_boolean_secrets() {
        let r = Redactor::from_fields(&BTreeMap::from([
            ("pin".to_string(), json!(123456)),
            ("flag".to_string(), json!(true)),
        ]));
        assert_eq!(r.redact("pin is 123456"), "pin is [REDACTED]");
        assert_eq!(r.redact("enabled: true"), "enabled: [REDACTED]");
    }

    #[test]
    fn redacts_short_secrets() {
        let r = Redactor::from_fields(&BTreeMap::from([("value".to_string(), json!("42"))]));
        assert_eq!(r.redact("code 42"), "code [REDACTED]");
    }

    fn used(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn check_refuses_short_numeric_and_boolean_fields() {
        let short_number = BTreeMap::from([("pin".to_string(), json!(42))]);
        assert!(check_fields(&short_number, &used(&["pin"])).is_err());
        let long_number = BTreeMap::from([("pin".to_string(), json!(123456))]);
        assert!(check_fields(&long_number, &used(&["pin"])).is_ok());
        let boolean = BTreeMap::from([("flag".to_string(), json!(true))]);
        assert!(check_fields(&boolean, &used(&["flag"])).is_ok());
    }

    #[test]
    fn check_ignores_short_container_values() {
        let containers = BTreeMap::from([
            ("tags".to_string(), json!([])),
            ("meta".to_string(), json!({})),
            ("list".to_string(), json!(["ab"])),
        ]);
        assert!(check_fields(&containers, &used(&["tags", "meta", "list"])).is_ok());
        let short_scalar = BTreeMap::from([("pin".to_string(), json!("42"))]);
        assert!(check_fields(&short_scalar, &used(&["pin"])).is_err());
    }

    #[test]
    fn check_scopes_to_used_fields() {
        let fields = BTreeMap::from([
            ("value".to_string(), json!("correct horse battery staple")),
            ("pin".to_string(), json!(42)),
            ("code".to_string(), json!("ab")),
            ("tags".to_string(), json!(["ab"])),
        ]);
        // Unused short numeric and short container values never block.
        assert!(check_fields(&fields, &used(&["value"])).is_ok());
        // A used short numeric value blocks, and so does a used short string.
        assert!(check_fields(&fields, &used(&["value", "pin"])).is_err());
        assert!(check_fields(&fields, &used(&["code"])).is_err());
        // A used short container value still does not block.
        assert!(check_fields(&fields, &used(&["tags"])).is_ok());
        // Nothing used means nothing is checked.
        assert!(check_fields(&fields, &BTreeSet::new()).is_ok());
    }

    #[test]
    fn response_without_secret_passes_unchanged() {
        let mut value = json!({
            "status": 200,
            "body": "ok: 7 items, done",
            "truncated": false,
        });
        let before = value.clone();
        redactor().redact_value(&mut value);
        assert_eq!(value, before);
    }
}
