use crate::config::ActionSpec;
use crate::redact::Redactor;
use crate::render::{ensure_same_origin, render};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

/// Maximum bytes returned for one exec stream or one HTTP response body.
pub const MAX_BODY: usize = 64 * 1024;

#[derive(Debug)]
pub struct ActionFailure {
    pub forbidden: bool,
    pub kind: &'static str,
}

impl ActionFailure {
    fn forbidden(kind: &'static str) -> Self {
        Self {
            forbidden: true,
            kind,
        }
    }

    fn failed(kind: &'static str) -> Self {
        Self {
            forbidden: false,
            kind,
        }
    }
}

/// Upper bound on how many bytes any textual form of a secret can occupy.
/// Percent-encoding, JSON escaping, hex and base64 all lengthen a value, and
/// six times the raw length covers every form the redactor emits.
fn guard_len(fields: &BTreeMap<String, Value>) -> usize {
    fields
        .values()
        .filter_map(Value::as_str)
        .map(|text| text.len() * 6)
        .max()
        .unwrap_or(0)
}

/// Refuse to run an action whose templates reference a KV field that is absent.
/// Rendering would otherwise substitute an empty string, and the action would
/// run with a silently wrong credential.
fn ensure_fields_present<'a>(
    templates: impl IntoIterator<Item = &'a str>,
    fields: &BTreeMap<String, Value>,
) -> Result<(), ActionFailure> {
    for template in templates {
        let mut rest = template;
        while let Some(start) = rest.find("{{") {
            let after = &rest[start + 2..];
            let Some(end) = after.find("}}") else {
                break;
            };
            let key = after[..end].trim();
            rest = &after[end + 2..];

            let field = if key == "value" || key == "username" {
                Some(key)
            } else {
                key.strip_prefix("field.")
            };
            if let Some(name) = field {
                if fields.get(name).map_or(true, Value::is_null) {
                    return Err(ActionFailure::failed("missing_field"));
                }
            }
        }
    }
    Ok(())
}

/// Read at most `limit` bytes. The flag reports whether the stream had more.
async fn read_capped<R: AsyncRead + Unpin>(
    reader: Option<R>,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let Some(mut reader) = reader else {
        return Ok((Vec::new(), false));
    };
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Ok((buffer, false));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > limit {
            buffer.truncate(limit);
            return Ok((buffer, true));
        }
    }
}

/// Redact a captured stream and then cap it at `MAX_BODY` bytes.
///
/// Redaction runs before truncation, so a secret that straddles the cap is
/// removed whole. When the capture was cut short, the last `guard` bytes are
/// also dropped: a partial secret can only sit in that tail, so no fragment of
/// a secret survives into the output.
fn finish_stream(raw: &[u8], exceeded: bool, guard: usize, redactor: &Redactor) -> (String, bool) {
    let redacted = redactor.redact(&String::from_utf8_lossy(raw));
    let available = if exceeded {
        redacted.len().saturating_sub(guard)
    } else {
        redacted.len()
    };
    let truncated = exceeded || available > MAX_BODY;

    let mut end = available.min(MAX_BODY);
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    (redacted[..end].to_string(), truncated)
}

async fn read_body(
    mut response: reqwest::Response,
    fields: &BTreeMap<String, Value>,
    redactor: &Redactor,
) -> Result<(String, bool), ActionFailure> {
    let guard = guard_len(fields);
    let limit = MAX_BODY + guard;
    let mut body = Vec::new();
    let mut exceeded = false;

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ActionFailure::failed("http_body"))?
    {
        body.extend_from_slice(&chunk);
        if body.len() > limit {
            body.truncate(limit);
            exceeded = true;
            break;
        }
    }

    Ok(finish_stream(&body, exceeded, guard, redactor))
}

pub async fn run_http(
    client: &reqwest::Client,
    action: &ActionSpec,
    fields: &BTreeMap<String, Value>,
    params: &BTreeMap<String, Value>,
    redactor: &Redactor,
) -> Result<Value, ActionFailure> {
    let ActionSpec::Http {
        method,
        url,
        headers,
        body,
        timeout,
    } = action
    else {
        return Err(ActionFailure::failed("invalid_action"));
    };

    ensure_fields_present(
        std::iter::once(url.as_str())
            .chain(headers.values().map(String::as_str))
            .chain(body.as_deref()),
        fields,
    )?;

    let rendered_url = render(url, fields, params, true, true, true)
        .map_err(|_| ActionFailure::failed("render"))?;
    ensure_same_origin(url, &rendered_url)
        .map_err(|_| ActionFailure::forbidden("url_origin_changed"))?;

    let mut header_map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| ActionFailure::failed("header_name"))?;
        // Parameters are deliberately not allowed in headers: a caller must
        // not be able to smuggle data into (or out of) an authenticated header.
        let value = render(value, fields, params, false, true, false)
            .map_err(|_| ActionFailure::failed("render"))?;
        let value =
            HeaderValue::from_str(&value).map_err(|_| ActionFailure::failed("header_value"))?;
        header_map.insert(name, value);
    }

    let body = match body {
        Some(template) => Some(
            render(template, fields, params, true, true, false)
                .map_err(|_| ActionFailure::failed("render"))?,
        ),
        None => None,
    };

    let method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| ActionFailure::failed("method"))?;

    let mut request = client
        .request(method, rendered_url.as_str())
        .headers(header_map)
        .timeout(Duration::from_secs_f64(*timeout));
    if let Some(body) = body {
        request = request.body(body);
    }

    let response = request
        .send()
        .await
        .map_err(|_| ActionFailure::failed("http_request"))?;
    let status = response.status().as_u16();
    let response_headers: BTreeMap<String, String> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                value.to_str().unwrap_or("<binary>").to_string(),
            )
        })
        .collect();

    let (body, truncated) = read_body(response, fields, redactor).await?;
    let mut result = json!({
        "status": status,
        "headers": response_headers,
        "body": body,
        "truncated": truncated,
    });
    if status >= 400 {
        result["error"] = json!("http_error");
    }
    Ok(result)
}

pub async fn run_exec(
    action: &ActionSpec,
    fields: &BTreeMap<String, Value>,
    params: &BTreeMap<String, Value>,
    redactor: &Redactor,
) -> Result<Value, ActionFailure> {
    let ActionSpec::Exec {
        command,
        stdin,
        allow_params,
        timeout,
    } = action
    else {
        return Err(ActionFailure::failed("invalid_action"));
    };

    ensure_fields_present(
        command.iter().map(String::as_str).chain(stdin.as_deref()),
        fields,
    )?;

    let command: Vec<String> = command
        .iter()
        .map(|argument| render(argument, fields, params, *allow_params, true, false))
        .collect::<anyhow::Result<_>>()
        .map_err(|_| ActionFailure::failed("render"))?;

    let stdin_text = match stdin {
        Some(template) => Some(
            render(template, fields, params, *allow_params, true, false)
                .map_err(|_| ActionFailure::failed("render"))?,
        ),
        None => None,
    };

    let mut process = tokio::process::Command::new(&command[0]);
    process.args(&command[1..]);
    process.env_clear();
    process.env(
        "PATH",
        "/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",
    );
    process.env(
        "HOME",
        std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string()),
    );
    process.env("LANG", "en_US.UTF-8");
    process
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = process
        .spawn()
        .map_err(|_| ActionFailure::failed("spawn"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdin_pipe = child.stdin.take();

    let guard = guard_len(fields);
    let limit = MAX_BODY + guard;
    let deadline = Duration::from_secs_f64(*timeout);

    // Everything, including the stdin write, runs under the deadline. A child
    // that never reads its stdin must not be able to hang the broker.
    let outcome = tokio::time::timeout(deadline, async {
        let feed = async {
            if let (Some(mut pipe), Some(text)) = (stdin_pipe, stdin_text) {
                // A child may exit without reading its stdin. That is not an
                // action failure, so the write error is ignored.
                let _ = pipe.write_all(text.as_bytes()).await;
                let _ = pipe.shutdown().await;
            }
        };
        let (out, err, ()) =
            tokio::join!(read_capped(stdout, limit), read_capped(stderr, limit), feed);
        let (stdout_bytes, stdout_exceeded) = out.map_err(|_| ActionFailure::failed("exec_io"))?;
        let (stderr_bytes, stderr_exceeded) = err.map_err(|_| ActionFailure::failed("exec_io"))?;

        if stdout_exceeded || stderr_exceeded {
            // Output past the cap is discarded, so stop the child producing it.
            let _ = child.start_kill();
        }
        let status = child
            .wait()
            .await
            .map_err(|_| ActionFailure::failed("exec"))?;
        Ok::<_, ActionFailure>((
            status,
            stdout_bytes,
            stdout_exceeded,
            stderr_bytes,
            stderr_exceeded,
        ))
    })
    .await;

    let (status, stdout_bytes, stdout_exceeded, stderr_bytes, stderr_exceeded) = match outcome {
        Ok(result) => result?,
        Err(_) => {
            // Dropping the child also kills it (kill_on_drop); do it explicitly so
            // the process is signalled before the error is returned.
            let _ = child.start_kill();
            return Err(ActionFailure::failed("exec_timeout"));
        }
    };

    let (stdout, stdout_truncated) = finish_stream(&stdout_bytes, stdout_exceeded, guard, redactor);
    let (stderr, stderr_truncated) = finish_stream(&stderr_bytes, stderr_exceeded, guard, redactor);

    Ok(json!({
        "exit_code": status.code().unwrap_or(-1),
        "stdout": stdout,
        "stderr": stderr,
        "truncated": stdout_truncated || stderr_truncated,
    }))
}
