use anyhow::{bail, Context, Result};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use url::Url;

static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}").unwrap());
static ANY_PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\{[^}]*\}\}").unwrap());

/// Replace every `{{...}}` with `x` so a templated URL can be parsed.
pub fn strip_placeholders(input: &str) -> String {
    ANY_PLACEHOLDER.replace_all(input, "x").into_owned()
}

/// The scheme-relative authority part of a URL (`host[:port]`, including any
/// userinfo). Used to reject templates that let an agent choose the host.
pub fn authority_of(url: &str) -> Result<&str> {
    let (_, rest) = url
        .split_once("://")
        .with_context(|| format!("URL is missing a scheme: {url}"))?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    if end == 0 {
        bail!("URL is missing a host: {url}");
    }
    Ok(&rest[..end])
}

/// How a rendered value is encoded for the position it lands in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Insert the text unchanged. Used for header values and exec arguments.
    Raw,
    /// Percent-encode everything except ASCII letters and digits. Used for URL
    /// path and query values.
    UrlComponent,
    /// Escape for the inside of a JSON string literal. Used for request bodies,
    /// so a value cannot close the string and add fields.
    JsonString,
}

fn scalar_text(value: Option<&Value>) -> Option<String> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        // Numbers, booleans, objects and arrays render as their JSON text, so
        // the same text is what redaction later looks for.
        Some(other) => Some(other.to_string()),
    }
}

fn encode(raw: &str, encoding: Encoding) -> String {
    match encoding {
        Encoding::Raw => raw.to_string(),
        Encoding::UrlComponent => utf8_percent_encode(raw, NON_ALPHANUMERIC).to_string(),
        Encoding::JsonString => {
            let quoted = serde_json::to_string(raw).unwrap_or_else(|_| "\"\"".to_string());
            quoted[1..quoted.len() - 1].to_string()
        }
    }
}

/// Render `{{value}}`, `{{username}}`, `{{field.NAME}}`, and `{{param.NAME}}`.
///
/// A placeholder that names a missing field or parameter is an error. Silently
/// rendering it as empty would send, say, `Authorization: Bearer ` upstream.
///
/// `allow_params` guards request destinations: an agent-supplied parameter must
/// never be able to change where an authenticated request goes.
pub fn render(
    template: &str,
    fields: &BTreeMap<String, Value>,
    params: &BTreeMap<String, Value>,
    allow_params: bool,
    allow_fields: bool,
    encoding: Encoding,
) -> Result<String> {
    let mut error: Option<String> = None;

    let rendered = PLACEHOLDER
        .replace_all(template, |caps: &regex::Captures<'_>| {
            let key = &caps[1];
            let (name, lookup, is_param): (&str, &BTreeMap<String, Value>, bool) =
                if let Some(name) = key.strip_prefix("param.") {
                    (name, params, true)
                } else if let Some(name) = key.strip_prefix("field.") {
                    (name, fields, false)
                } else if key == "value" || key == "username" {
                    (key, fields, false)
                } else {
                    error = Some(format!("unknown placeholder: {key}"));
                    return String::new();
                };

            if is_param && !allow_params {
                error = Some(format!("parameter placeholder not allowed here: {key}"));
                return String::new();
            }
            if !is_param && !allow_fields {
                return String::new();
            }

            let Some(raw) = scalar_text(lookup.get(name)) else {
                error = Some(format!("missing value for placeholder: {key}"));
                return String::new();
            };

            // "." and ".." are path segments with special meaning. Percent-encoding
            // does not neutralise them, because URL parsers decode %2E before
            // resolving, so they are refused outright.
            if is_param && encoding == Encoding::UrlComponent && (raw == "." || raw == "..") {
                error = Some(format!("parameter value not allowed in a URL: {key}"));
                return String::new();
            }

            encode(&raw, encoding)
        })
        .into_owned();

    if let Some(message) = error {
        bail!(message);
    }
    Ok(rendered)
}

/// Confirm that a rendered URL points at the same scheme, host, and port as its
/// template. This blocks SSRF/exfiltration through agent-controlled parameters.
pub fn ensure_same_origin(template: &str, rendered: &str) -> Result<()> {
    let template_url = Url::parse(&strip_placeholders(template)).context("invalid template URL")?;
    let rendered_url = Url::parse(rendered).context("invalid rendered URL")?;

    if template_url.scheme() != rendered_url.scheme()
        || template_url.host_str() != rendered_url.host_str()
        || template_url.port_or_known_default() != rendered_url.port_or_known_default()
    {
        bail!("rendered URL changed origin");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn fields() -> BTreeMap<String, Value> {
        BTreeMap::from([
            ("value".to_string(), json!("s3cr3t value")),
            ("username".to_string(), json!("alice")),
            ("account".to_string(), json!("acct-1")),
        ])
    }

    #[test]
    fn renders_fields() {
        let out = render(
            "Bearer {{value}} for {{username}} ({{field.account}})",
            &fields(),
            &BTreeMap::new(),
            false,
            true,
            Encoding::Raw,
        )
        .unwrap();
        assert_eq!(out, "Bearer s3cr3t value for alice (acct-1)");
    }

    #[test]
    fn url_encodes_when_requested() {
        let out = render(
            "https://example.com/?q={{value}}",
            &fields(),
            &BTreeMap::new(),
            false,
            true,
            Encoding::UrlComponent,
        )
        .unwrap();
        assert_eq!(out, "https://example.com/?q=s3cr3t%20value");
    }

    #[test]
    fn renders_params_when_allowed() {
        let params = BTreeMap::from([("id".to_string(), json!("a b"))]);
        let out = render(
            "https://example.com/{{param.id}}",
            &fields(),
            &params,
            true,
            true,
            Encoding::UrlComponent,
        )
        .unwrap();
        assert_eq!(out, "https://example.com/a%20b");
    }

    #[test]
    fn rejects_params_when_disallowed() {
        let params = BTreeMap::from([("id".to_string(), json!("1"))]);
        assert!(render(
            "https://example.com/{{param.id}}",
            &fields(),
            &params,
            false,
            true,
            Encoding::UrlComponent
        )
        .is_err());
    }

    #[test]
    fn rejects_unknown_placeholder() {
        assert!(render(
            "{{nope}}",
            &fields(),
            &BTreeMap::new(),
            false,
            true,
            Encoding::Raw
        )
        .is_err());
    }

    #[test]
    fn same_origin_accepts_path_params() {
        ensure_same_origin(
            "https://example.com/items/{{param.id}}",
            "https://example.com/items/42",
        )
        .unwrap();
    }

    #[test]
    fn same_origin_rejects_host_change() {
        assert!(ensure_same_origin(
            "https://example.com/{{param.id}}",
            "https://evil.example/42"
        )
        .is_err());
    }

    #[test]
    fn missing_field_is_an_error_not_empty() {
        let err = render(
            "Bearer {{field.nope}}",
            &fields(),
            &BTreeMap::new(),
            false,
            true,
            Encoding::Raw,
        );
        assert!(err.is_err());
        let err = render(
            "{{param.missing}}",
            &fields(),
            &BTreeMap::new(),
            true,
            true,
            Encoding::UrlComponent,
        );
        assert!(err.is_err());
    }

    #[test]
    fn dot_segment_parameters_are_refused_in_urls() {
        let params = |v: &str| BTreeMap::from([("id".to_string(), json!(v))]);
        for bad in [".", ".."] {
            assert!(render(
                "https://example.com/items/{{param.id}}",
                &fields(),
                &params(bad),
                true,
                true,
                Encoding::UrlComponent
            )
            .is_err());
        }
        // The same values are fine where they are not path segments.
        assert_eq!(
            render(
                "{{param.id}}",
                &fields(),
                &params(".."),
                true,
                true,
                Encoding::Raw
            )
            .unwrap(),
            ".."
        );
    }

    #[test]
    fn json_string_encoding_cannot_break_out_of_the_string() {
        let params = BTreeMap::from([("text".to_string(), json!("x\",\"role\":\"admin"))]);
        let out = render(
            "{\"text\":\"{{param.text}}\"}",
            &fields(),
            &params,
            true,
            true,
            Encoding::JsonString,
        )
        .unwrap();
        let parsed: Value = serde_json::from_str(&out).expect("body stays valid JSON");
        assert_eq!(parsed, json!({"text": "x\",\"role\":\"admin"}));
        assert!(parsed.get("role").is_none());
    }

    #[test]
    fn renders_numeric_fields_as_text() {
        let fields = BTreeMap::from([("pin".to_string(), json!(123456))]);
        let out = render(
            "{{field.pin}}",
            &fields,
            &BTreeMap::new(),
            false,
            true,
            Encoding::Raw,
        )
        .unwrap();
        assert_eq!(out, "123456");
    }

    #[test]
    fn authority_parsing() {
        assert_eq!(
            authority_of("https://example.com:8443/a?b").unwrap(),
            "example.com:8443"
        );
        assert_eq!(authority_of("http://127.0.0.1/x").unwrap(), "127.0.0.1");
        assert!(authority_of("example.com/x").is_err());
    }
}
