use crate::config::ActionSpec;
use crate::render::{ensure_same_origin, render};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::time::Duration;

const MAX_BODY: usize = 64 * 1024;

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

async fn read_body(mut response: reqwest::Response) -> Result<(String, bool), ActionFailure> {
    let mut body = Vec::new();
    let mut truncated = false;

    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ActionFailure::failed("http_body"))?
    {
        if body.len() + chunk.len() > MAX_BODY {
            let remaining = MAX_BODY - body.len();
            body.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        body.extend_from_slice(&chunk);
    }

    Ok((String::from_utf8_lossy(&body).into_owned(), truncated))
}

pub async fn run_http(
    client: &reqwest::Client,
    action: &ActionSpec,
    fields: &BTreeMap<String, Value>,
    params: &BTreeMap<String, Value>,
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

    let (body, truncated) = read_body(response).await?;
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

    if let Some(text) = stdin_text {
        if let Some(mut pipe) = child.stdin.take() {
            use tokio::io::AsyncWriteExt;
            pipe.write_all(text.as_bytes())
                .await
                .map_err(|_| ActionFailure::failed("stdin"))?;
        }
    }

    let output = tokio::time::timeout(Duration::from_secs_f64(*timeout), child.wait_with_output())
        .await
        .map_err(|_| ActionFailure::failed("exec_timeout"))?
        .map_err(|_| ActionFailure::failed("exec"))?;

    let stdout: String = String::from_utf8_lossy(&output.stdout)
        .chars()
        .take(MAX_BODY)
        .collect();
    let stderr: String = String::from_utf8_lossy(&output.stderr)
        .chars()
        .take(MAX_BODY)
        .collect();

    Ok(json!({
        "exit_code": output.status.code().unwrap_or(-1),
        "stdout": stdout,
        "stderr": stderr,
    }))
}
