use crate::config::{validate_env_entries, ActionSpec, EnvEntry};
use crate::redact::Redactor;
use crate::render::{ensure_same_origin, render, Encoding};
use regex::Regex;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::process::Stdio;
use std::sync::LazyLock;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

/// Longest output returned to the agent, in characters.
const MAX_OUTPUT: usize = 64 * 1024;

/// Raw bytes read per stream before redaction. Redaction runs on this buffer
/// and the result is cut to `MAX_OUTPUT` afterwards. A secret that crosses the
/// final cut is therefore already replaced, not leaked as a prefix.
const MAX_RAW: usize = 2 * MAX_OUTPUT;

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

/// Maps a render error to a reason the audit log can record. A placeholder
/// that names a KV field the secret does not have is reported as
/// `missing_field`, so a renamed or absent field is easy to spot.
fn render_failure(error: anyhow::Error) -> ActionFailure {
    if error
        .to_string()
        .starts_with("missing value for placeholder")
    {
        ActionFailure::failed("missing_field")
    } else {
        ActionFailure::failed("render")
    }
}

fn timeout_of(seconds: f64) -> Result<Duration, ActionFailure> {
    Duration::try_from_secs_f64(seconds).map_err(|_| ActionFailure::failed("timeout"))
}

/// Same placeholder syntax as `render::render`. Kept here so the field set is
/// read from exactly the text that rendering will fill.
static FIELD_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}").unwrap());

/// The KV fields an action's templates read: `{{value}}`, `{{username}}` and
/// `{{field.NAME}}`. Parameters are agent input, not KV fields, so they are
/// left out. Only these fields are checked for a too-short value; every field
/// is still redacted from output.
pub fn exposed_fields(action: &ActionSpec) -> BTreeSet<String> {
    let templates: Vec<&String> = match action {
        ActionSpec::Http {
            url, headers, body, ..
        } => std::iter::once(url)
            .chain(headers.values())
            .chain(body.iter())
            .collect(),
        ActionSpec::Exec {
            command,
            stdin,
            env,
            ..
        } => command
            .iter()
            .chain(stdin.iter())
            .chain(env.iter().map(|entry| &entry.template))
            .collect(),
    };

    let mut fields = BTreeSet::new();
    for template in templates {
        for captures in FIELD_PLACEHOLDER.captures_iter(template) {
            let key = &captures[1];
            if let Some(name) = key.strip_prefix("field.") {
                fields.insert(name.to_string());
            } else if key == "value" || key == "username" {
                fields.insert(key.to_string());
            }
        }
    }
    fields
}

/// Redacts a raw capture, then cuts it to the output limit.
/// Returns the text and whether anything was cut.
fn finish_text(raw: &[u8], raw_overflow: bool, redactor: &Redactor) -> (String, bool) {
    let redacted = redactor.redact(&String::from_utf8_lossy(raw));
    let over_limit = redacted.chars().count() > MAX_OUTPUT;
    let text: String = redacted.chars().take(MAX_OUTPUT).collect();
    (text, raw_overflow || over_limit)
}

/// Reads a stream, keeping at most `limit` bytes. It keeps reading past the
/// limit, so the child never blocks on a full pipe and the timeout still
/// governs it.
async fn read_capped<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> std::io::Result<(Vec<u8>, bool)> {
    let mut kept = Vec::new();
    let mut overflow = false;
    let mut chunk = [0u8; 8192];
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        let room = limit.saturating_sub(kept.len());
        if read <= room {
            kept.extend_from_slice(&chunk[..read]);
        } else {
            kept.extend_from_slice(&chunk[..room]);
            overflow = true;
        }
    }
    Ok((kept, overflow))
}

async fn read_http_body(mut response: reqwest::Response) -> Result<(Vec<u8>, bool), ActionFailure> {
    let mut body = Vec::new();
    let mut overflow = false;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ActionFailure::failed("http_body"))?
    {
        let room = MAX_RAW.saturating_sub(body.len());
        if chunk.len() <= room {
            body.extend_from_slice(&chunk);
        } else {
            body.extend_from_slice(&chunk[..room]);
            overflow = true;
            break;
        }
    }
    Ok((body, overflow))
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

    // Path and query values are URL-encoded, so a parameter cannot add path
    // segments or query fields beyond the one it fills.
    let rendered_url =
        render(url, fields, params, true, true, Encoding::UrlComponent).map_err(render_failure)?;
    ensure_same_origin(url, &rendered_url)
        .map_err(|_| ActionFailure::forbidden("url_origin_changed"))?;

    let mut header_map = HeaderMap::new();
    for (name, value) in headers {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| ActionFailure::failed("header_name"))?;
        // Parameters are deliberately not allowed in headers: a caller must
        // not be able to smuggle data into (or out of) an authenticated header.
        let value =
            render(value, fields, params, false, true, Encoding::Raw).map_err(render_failure)?;
        let value =
            HeaderValue::from_str(&value).map_err(|_| ActionFailure::failed("header_value"))?;
        header_map.insert(name, value);
    }

    // Bodies are JSON, so every inserted value is escaped for a JSON string.
    // A value cannot close the string and add fields.
    let body = match body {
        Some(template) => Some(
            render(template, fields, params, true, true, Encoding::JsonString)
                .map_err(render_failure)?,
        ),
        None => None,
    };

    let method = reqwest::Method::from_bytes(method.as_bytes())
        .map_err(|_| ActionFailure::failed("method"))?;

    let mut request = client
        .request(method, rendered_url.as_str())
        .headers(header_map)
        .timeout(timeout_of(*timeout)?);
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

    let (raw, raw_overflow) = read_http_body(response).await?;
    let (text, truncated) = finish_text(&raw, raw_overflow, redactor);
    let mut result = json!({
        "status": status,
        "headers": response_headers,
        "body": text,
        "truncated": truncated,
    });
    if status >= 400 {
        result["error"] = json!("http_error");
    }
    Ok(result)
}

/// Kills every process in the group led by `pid`. The exec child is spawned as
/// a group leader, so this reaches its forked descendants. Those descendants
/// hold the stdout and stderr pipes open, and killing only the child would
/// leave the request waiting on them.
#[cfg(unix)]
fn kill_process_group(pid: Option<u32>) {
    let Some(pid) = pid.and_then(|pid| libc::pid_t::try_from(pid).ok()) else {
        return;
    };
    // SAFETY: killpg only sends a signal. If the group has already exited, it
    // fails with ESRCH, which is harmless here.
    unsafe {
        libc::killpg(pid, libc::SIGKILL);
    }
}

#[cfg(not(unix))]
fn kill_process_group(_pid: Option<u32>) {}

/// Kills an exec action's process group when dropped. The request future is
/// dropped when a client disconnects, which otherwise leaves the action's
/// descendants running after its concurrency slot is released.
struct KillGroupOnDrop(Option<u32>);

impl Drop for KillGroupOnDrop {
    fn drop(&mut self) {
        kill_process_group(self.0.take());
    }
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
        env,
        ..
    } = action
    else {
        return Err(ActionFailure::failed("invalid_action"));
    };

    // command[0] is validated to contain no placeholders, so it is used as
    // written. Parameters can only fill the arguments after it.
    let program = command
        .first()
        .ok_or_else(|| ActionFailure::failed("command"))?;
    let args: Vec<String> = command[1..]
        .iter()
        .map(|argument| render(argument, fields, params, *allow_params, true, Encoding::Raw))
        .collect::<anyhow::Result<_>>()
        .map_err(render_failure)?;

    let stdin_text = match stdin {
        Some(template) => Some(
            render(template, fields, params, *allow_params, true, Encoding::Raw)
                .map_err(render_failure)?,
        ),
        None => None,
    };

    // Validate the full env-entry list before any value can reach the child
    // process.
    validate_env_entries(env).map_err(|_| ActionFailure::failed("invalid_env_entry"))?;

    // Environment entries are config-authored secret-sourced values. They are
    // rendered from secret fields only and applied after `env_clear`, after the
    // fixed safe environment variables the broker sets. The rendered value
    // becomes a real environment variable in the child and is readable through
    // `/proc` and similar mechanisms by the same user or root.
    let env_entries: Vec<(String, String)> = env
        .iter()
        .map(|entry: &EnvEntry| {
            let value = render(&entry.template, fields, params, false, true, Encoding::Raw)
                .map_err(render_failure)?;
            Ok((entry.name.clone(), value))
        })
        .collect::<Result<Vec<_>, ActionFailure>>()?;

    let deadline = timeout_of(*timeout)?;

    let mut process = tokio::process::Command::new(program);
    process.args(&args);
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
    process.envs(env_entries);
    process
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // The child leads its own process group, so a timeout can kill anything it
    // forked, not only the child itself.
    #[cfg(unix)]
    process.process_group(0);

    let mut child = process
        .spawn()
        .map_err(|_| ActionFailure::failed("spawn"))?;
    let group_id = child.id();
    // Armed until the timeout future resolves; a cancelled request drops it
    // while armed and takes the descendants down with the child.
    let mut group = KillGroupOnDrop(group_id);
    let stdin_pipe = child.stdin.take();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    // Writing stdin, reading both outputs, and waiting share one deadline. A
    // child that never reads its stdin therefore cannot hold the request open.
    let run = async {
        let write_stdin = async {
            if let (Some(mut pipe), Some(text)) = (stdin_pipe, stdin_text) {
                // A child that exits without reading closes the pipe. That is
                // the child's choice, and its exit status reports the outcome.
                let _ = pipe.write_all(text.as_bytes()).await;
                let _ = pipe.shutdown().await;
            }
        };
        let read_stdout = async {
            match stdout_pipe.as_mut() {
                Some(reader) => read_capped(reader, MAX_RAW).await,
                None => Ok((Vec::new(), false)),
            }
        };
        let read_stderr = async {
            match stderr_pipe.as_mut() {
                Some(reader) => read_capped(reader, MAX_RAW).await,
                None => Ok((Vec::new(), false)),
            }
        };
        let ((), stdout, stderr) = tokio::join!(write_stdin, read_stdout, read_stderr);
        let status = child.wait().await?;
        Ok::<_, std::io::Error>((status, stdout?, stderr?))
    };

    let outcome = tokio::time::timeout(deadline, run).await;
    // The future resolved, so it was not cancelled. Disarm the guard; the
    // timeout branch below kills the group explicitly.
    group.0 = None;
    let (status, (stdout_raw, stdout_overflow), (stderr_raw, stderr_overflow)) = match outcome {
        Ok(Ok(parts)) => parts,
        Ok(Err(_)) => return Err(ActionFailure::failed("exec")),
        Err(_) => {
            // Explicit kill: kill_on_drop would also do this, but a timed
            // out child and its descendants should be gone before the
            // response is sent.
            kill_process_group(group_id);
            let _ = child.start_kill();
            return Err(ActionFailure::failed("exec_timeout"));
        }
    };

    let (stdout, stdout_cut) = finish_text(&stdout_raw, stdout_overflow, redactor);
    let (stderr, stderr_cut) = finish_text(&stderr_raw, stderr_overflow, redactor);

    Ok(json!({
        "exit_code": status.code().unwrap_or(-1),
        "stdout": stdout,
        "stderr": stderr,
        "truncated": stdout_cut || stderr_cut,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConfigStore;
    use std::time::Instant;

    /// True while a process with this pid exists and is not a zombie. Signal 0
    /// alone also succeeds for an unreaped zombie, so the state is read too.
    #[cfg(unix)]
    fn process_alive(pid: libc::pid_t) -> bool {
        let output = std::process::Command::new("ps")
            .args(["-o", "stat=", "-p", &pid.to_string()])
            .output()
            .expect("run ps");
        let stat = String::from_utf8_lossy(&output.stdout).trim().to_string();
        !stat.is_empty() && !stat.starts_with('Z')
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_kills_forked_grandchild() {
        let dir = tempfile::TempDir::new().unwrap();
        let pid_file = dir.path().join("pid");
        let script = format!("sleep 100 & echo $! > '{}'; wait", pid_file.display());
        let action = ActionSpec::Exec {
            command: vec!["/bin/sh".to_string(), "-c".to_string(), script],
            stdin: None,
            allow_params: false,
            timeout: 0.5,
            allow_on_untrusted_host: false,
            long_lived: false,
            max_restarts: 5,
            restart_backoff_ms: 1000,
            env: Vec::new(),
        };
        let redactor = Redactor::from_fields(&BTreeMap::new());

        let started = Instant::now();
        let outcome = run_exec(&action, &BTreeMap::new(), &BTreeMap::new(), &redactor).await;
        assert!(outcome.is_err(), "the action should time out");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "timeout returned after {:?}",
            started.elapsed()
        );

        let pid: libc::pid_t = std::fs::read_to_string(&pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // The group is signalled, then init reaps the orphan. Poll briefly.
        let deadline = Instant::now() + Duration::from_secs(5);
        while process_alive(pid) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!process_alive(pid), "grandchild {pid} survived the timeout");
    }

    #[test]
    fn config_with_secret_and_param_in_one_exec_action_fails_to_load() {
        let dir = tempfile::TempDir::new().unwrap();
        let config = json!({
            "trusted_host": true,
            "token_file": dir.path().join("token").display().to_string(),
            "audit_log": dir.path().join("audit.log").display().to_string(),
            "agents": {
                "agent": {
                    "token_sha256": "a".repeat(64),
                    "secrets": {
                        "demo": {
                            "path": "secret/data/agents/agent/demo",
                            "actions": {
                                "mix": {
                                    "type": "exec",
                                    "command": ["/bin/echo", "{{value}}", "{{param.x}}"],
                                    "allow_params": true
                                }
                            }
                        }
                    }
                }
            }
        });
        let path = dir.path().join("config.json");
        std::fs::write(&path, config.to_string()).unwrap();

        let error = ConfigStore::new(path).get().unwrap_err();
        assert!(
            format!("{error:#}").contains("secret placeholder"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn exposed_fields_come_from_templates_not_params() {
        let http = ActionSpec::Http {
            method: "POST".to_string(),
            url: "https://api.example.com/{{field.account}}/x?k={{param.q}}".to_string(),
            headers: BTreeMap::from([(
                "authorization".to_string(),
                "Bearer {{value}}".to_string(),
            )]),
            body: Some(r#"{"user":"{{username}}","n":"{{param.n}}"}"#.to_string()),
            timeout: 5.0,
        };
        assert_eq!(
            exposed_fields(&http),
            BTreeSet::from([
                "account".to_string(),
                "value".to_string(),
                "username".to_string(),
            ])
        );

        let exec = ActionSpec::Exec {
            command: vec![
                "/usr/bin/printf".to_string(),
                "%s".to_string(),
                "{{field.pin}}".to_string(),
            ],
            stdin: Some("{{ value }}".to_string()),
            allow_params: false,
            timeout: 5.0,
            allow_on_untrusted_host: false,
            long_lived: false,
            max_restarts: 5,
            restart_backoff_ms: 1000,
            env: vec![EnvEntry {
                name: "APP_TOKEN".to_string(),
                template: "{{field.token}}".to_string(),
            }],
        };
        assert_eq!(
            exposed_fields(&exec),
            BTreeSet::from(["pin".to_string(), "value".to_string(), "token".to_string(),])
        );
    }
}
