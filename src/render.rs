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

fn value_to_string(value: Option<&Value>) -> String {
    match value {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    }
}

/// Render `{{value}}`, `{{username}}`, `{{field.NAME}}`, and `{{param.NAME}}`.
///
/// `allow_params` guards request destinations: an agent-supplied parameter must
/// never be able to change where an authenticated request goes.
pub fn render(
    template: &str,
    fields: &BTreeMap<String, Value>,
    params: &BTreeMap<String, Value>,
    allow_params: bool,
    allow_fields: bool,
    url_encode: bool,
) -> Result<String> {
    let mut error: Option<String> = None;

    let rendered = PLACEHOLDER
        .replace_all(template, |caps: &regex::Captures<'_>| {
            let key = &caps[1];
            let (raw, is_param) = if key == "value" {
                if !allow_fields {
                    return String::new();
                }
                (value_to_string(fields.get("value")), false)
            } else if key == "username" {
                if !allow_fields {
                    return String::new();
                }
                (value_to_string(fields.get("username")), false)
            } else if let Some(name) = key.strip_prefix("field.") {
                if !allow_fields {
                    return String::new();
                }
                (value_to_string(fields.get(name)), false)
            } else if let Some(name) = key.strip_prefix("param.") {
                (value_to_string(params.get(name)), true)
            } else {
                error = Some(format!("unknown placeholder: {key}"));
                return String::new();
            };

            if is_param && !allow_params {
                error = Some(format!("parameter placeholder not allowed here: {key}"));
                return String::new();
            }

            if url_encode {
                utf8_percent_encode(&raw, NON_ALPHANUMERIC).to_string()
            } else {
                raw
            }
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
            false,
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
            true,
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
            true,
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
            true
        )
        .is_err());
    }

    #[test]
    fn rejects_unknown_placeholder() {
        assert!(render("{{nope}}", &fields(), &BTreeMap::new(), false, true, false).is_err());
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
    fn authority_parsing() {
        assert_eq!(
            authority_of("https://example.com:8443/a?b").unwrap(),
            "example.com:8443"
        );
        assert_eq!(authority_of("http://127.0.0.1/x").unwrap(), "127.0.0.1");
        assert!(authority_of("example.com/x").is_err());
    }
}
