use super::audit::AuditLog;
use super::auth::{allows_namespace, authenticate_digest, hash_token};
use super::config::{validate_namespace, Limits, MemoryAgent, MemoryConfigStore};
use super::guard;
use super::store::{ListFilter, MemoryStore, SaveInput};
use super::upstream::{Upstream, UpstreamError};
use anyhow::Result;
use serde_json::{json, Value};
use std::fmt;
use std::sync::Arc;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};

const PROTOCOL_VERSION: &str = "2024-11-05";

/// Longest accepted JSON-RPC line, excluding the newline.
pub const MAX_LINE_BYTES: usize = 256 * 1024;

/// JSON-RPC server error returned when the agent's credentials no longer
/// match the config. The session is closed after this response.
const SESSION_REVOKED: i64 = -32001;

/// Session state fixed at startup. The token itself is not kept, only its
/// digest, and the agent is re-checked against the current config on every
/// tool call so revocation takes effect without restarting.
///
/// Two modes. Direct mode opens the store and needs the key. Proxy mode
/// forwards each tool call to a running `serve` and holds no key.
pub struct McpServer {
    agent_name: String,
    token_hash: String,
    config_store: Option<Arc<MemoryConfigStore>>,
    store: Option<Arc<MemoryStore>>,
    audit: Option<AuditLog>,
    upstream: Option<Upstream>,
}

/// The agent and limits resolved from the config that was current for one call.
struct Caller {
    agent: MemoryAgent,
    limits: Limits,
}

/// An error the server wrote deliberately and may return to the client.
/// Everything else is replaced with "internal error" by [`tool_error_text`].
#[derive(Debug)]
struct ClientError(String);

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ClientError {}

fn client_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ClientError(message.into()))
}

/// Marks the message of an error that comes from a deliberate validation
/// function (guard, namespace checks) as safe to return to the client.
fn trusted(error: anyhow::Error) -> anyhow::Error {
    client_error(error.to_string())
}

/// Map a tool error to the text returned to the client. Only deliberate
/// client errors pass through. Anything else, such as SQL, file paths, or
/// library text, is logged and replaced.
fn tool_error_text(error: &anyhow::Error) -> String {
    match error.downcast_ref::<ClientError>() {
        Some(client) => client.0.clone(),
        None => {
            tracing::error!(error = ?error, "memory tool failed");
            "internal error".to_string()
        }
    }
}

/// One framing outcome from the bounded line reader.
#[derive(Debug, PartialEq)]
enum LineRead {
    Eof,
    Line(Vec<u8>),
    TooLong,
}

/// Read one newline-terminated line of at most `max` bytes. Bytes beyond the
/// limit are discarded up to the next newline, so the buffer never grows past
/// `max` and an oversized line never fully sits in memory.
async fn read_bounded_line<R>(reader: &mut R, max: usize) -> std::io::Result<LineRead>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = Vec::new();
    let mut too_long = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            // End of input. A partial final line is still delivered.
            if line.is_empty() && !too_long {
                return Ok(LineRead::Eof);
            }
            return Ok(if too_long {
                LineRead::TooLong
            } else {
                LineRead::Line(line)
            });
        }

        let newline = available.iter().position(|&byte| byte == b'\n');
        let chunk_len = newline.unwrap_or(available.len());
        if !too_long {
            if line.len() + chunk_len > max {
                too_long = true;
                line = Vec::new();
            } else {
                line.extend_from_slice(&available[..chunk_len]);
            }
        }
        let consumed = newline.map_or(chunk_len, |position| position + 1);
        reader.consume(consumed);

        if newline.is_some() {
            return Ok(if too_long {
                LineRead::TooLong
            } else {
                LineRead::Line(line)
            });
        }
    }
}

/// What the stdio loop should do with the next input unit.
#[derive(Debug, PartialEq)]
enum Incoming {
    Eof,
    Message(Vec<u8>),
    /// A framing error to send back. The session stays open.
    Rejected(Value),
}

async fn read_incoming<R>(reader: &mut R, max: usize) -> std::io::Result<Incoming>
where
    R: AsyncBufRead + Unpin,
{
    Ok(match read_bounded_line(reader, max).await? {
        LineRead::Eof => Incoming::Eof,
        LineRead::Line(bytes) => Incoming::Message(bytes),
        LineRead::TooLong => {
            Incoming::Rejected(error(None, -32600, "invalid request: line exceeds 256 KiB"))
        }
    })
}

impl McpServer {
    /// `token` is the agent token given at startup. Only its digest is kept.
    pub fn new(
        agent_name: String,
        token: &str,
        config_store: Arc<MemoryConfigStore>,
        store: Arc<MemoryStore>,
        audit: AuditLog,
    ) -> Self {
        Self {
            agent_name,
            token_hash: hash_token(token),
            config_store: Some(config_store),
            store: Some(store),
            audit: Some(audit),
            upstream: None,
        }
    }

    /// Proxy mode: tool calls go to `upstream`. No key or store is opened here.
    pub fn proxy(agent_name: String, token: &str, upstream: Upstream) -> Self {
        Self {
            agent_name,
            token_hash: hash_token(token),
            config_store: None,
            store: None,
            audit: None,
            upstream: Some(upstream),
        }
    }

    /// Serve newline-delimited JSON-RPC over stdin/stdout, the MCP stdio
    /// transport. Logs go to stderr; stdout carries protocol messages only.
    pub async fn run(self) -> Result<()> {
        let mut reader = BufReader::new(tokio::io::stdin());
        let mut stdout = tokio::io::stdout();

        loop {
            let bytes = match read_incoming(&mut reader, MAX_LINE_BYTES).await? {
                Incoming::Eof => break,
                Incoming::Rejected(response) => {
                    write_message(&mut stdout, response).await?;
                    continue;
                }
                Incoming::Message(bytes) => bytes,
            };

            let line = match std::str::from_utf8(&bytes) {
                Ok(text) => text.trim(),
                Err(_) => {
                    write_message(&mut stdout, error(None, -32700, "parse error")).await?;
                    continue;
                }
            };
            if line.is_empty() {
                continue;
            }

            let request: Value = match serde_json::from_str(line) {
                Ok(value) => value,
                Err(_) => {
                    write_message(&mut stdout, error(None, -32700, "parse error")).await?;
                    continue;
                }
            };
            // Valid JSON that is not an object (a batch array, null, a number,
            // a string) is an invalid request. Answer it so a client that sent
            // a batch does not wait forever. Batches are not supported.
            if !request.is_object() {
                write_message(
                    &mut stdout,
                    error(None, -32600, "invalid request: expected a JSON object"),
                )
                .await?;
                continue;
            }

            let id = request.get("id").cloned();
            let method = request.get("method").and_then(Value::as_str).unwrap_or("");
            let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
            // tools/call is a request. Without an id it cannot be answered, and
            // a write whose outcome the client can never see is not run.
            if method == "tools/call" && id.is_none() {
                tracing::warn!("ignoring tools/call without an id; tool calls must be requests");
                continue;
            }
            // A present id must be a string or an integer. An explicit null is
            // not a notification, so it is refused here, before any tool runs.
            if method == "tools/call" {
                if let Some(value) = &id {
                    if !(value.is_string() || value.is_i64() || value.is_u64()) {
                        write_message(
                            &mut stdout,
                            error(
                                None,
                                -32600,
                                "invalid request: id must be a string or integer",
                            ),
                        )
                        .await?;
                        continue;
                    }
                }
            }
            let mut close_session = false;

            let response = match method {
                "initialize" => Some(success(
                    id.clone(),
                    json!({
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": { "tools": { "listChanged": false } },
                        "serverInfo": {
                            "name": "coffer-memory",
                            "version": env!("CARGO_PKG_VERSION"),
                        }
                    }),
                )),
                "notifications/initialized" | "notifications/cancelled" => None,
                "ping" => Some(success(id.clone(), json!({}))),
                "tools/list" => Some(success(id.clone(), json!({ "tools": tool_definitions() }))),
                "tools/call" if self.upstream.is_some() => match self.call_upstream(params).await {
                    Some(result) => Some(success(id.clone(), result)),
                    None => {
                        close_session = true;
                        Some(error(
                            id.clone(),
                            SESSION_REVOKED,
                            "agent authentication failed; session closed",
                        ))
                    }
                },
                "tools/call" => match self.authenticate() {
                    Some(caller) => {
                        Some(success(id.clone(), self.call_tool(params, &caller).await))
                    }
                    None => {
                        close_session = true;
                        Some(error(
                            id.clone(),
                            SESSION_REVOKED,
                            "agent authentication failed; session closed",
                        ))
                    }
                },
                _ => Some(error(id.clone(), -32601, "method not found")),
            };

            // Notifications carry no id and must not receive a response.
            if id.is_some() {
                if let Some(response) = response {
                    write_message(&mut stdout, response).await?;
                }
            }
            if close_session {
                break;
            }
        }

        Ok(())
    }

    /// Re-check the agent against the current config. Returns `None` when the
    /// agent is gone, its token digest no longer matches, or the config cannot
    /// be read. An unreadable config fails closed.
    fn authenticate(&self) -> Option<Caller> {
        let config_store = self.config_store.as_ref()?;
        let config = match config_store.get() {
            Ok(config) => config,
            Err(error) => {
                tracing::error!(error = ?error, "memory config unavailable; closing session");
                return None;
            }
        };
        let agent = authenticate_digest(&config, &self.agent_name, &self.token_hash)?.clone();
        Some(Caller {
            agent,
            limits: config.limits.clone(),
        })
    }

    async fn call_tool(&self, params: Value, caller: &Caller) -> Value {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        tool_result(self.dispatch(name, arguments, caller).await)
    }

    /// Proxy mode: runs one tool call against the upstream service. `None`
    /// means the service refused the agent token, so the session must end.
    async fn call_upstream(&self, params: Value) -> Option<Value> {
        let upstream = self.upstream.as_ref()?;
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        match self.dispatch_upstream(upstream, name, arguments).await {
            Ok(value) => Some(tool_result(Ok(value))),
            Err(error)
                if matches!(
                    error.downcast_ref::<UpstreamError>(),
                    Some(UpstreamError::Unauthorized)
                ) =>
            {
                None
            }
            Err(error) => Some(tool_result(Err(error))),
        }
    }

    /// The same tools as direct mode, validated the same way, but executed by
    /// `serve`, which does the namespace, size, and guard checks and the audit.
    async fn dispatch_upstream(
        &self,
        upstream: &Upstream,
        name: &str,
        arguments: Value,
    ) -> Result<Value> {
        match name {
            "memory_save" => {
                let _: SaveInput = serde_json::from_value(arguments.clone())
                    .map_err(|_| client_error("invalid arguments"))?;
                let response = remote(upstream.save(&arguments).await)?;
                Ok(json!({ "memory": response["memory"] }))
            }
            "memory_search" | "memory_list" => {
                let filter = parse_list_filter(&arguments)?;
                let mut query: Vec<(&str, String)> = vec![
                    ("limit", filter.limit.to_string()),
                    ("offset", filter.offset.to_string()),
                ];
                if let Some(text) = filter.query {
                    query.push(("q", text));
                }
                if let Some(kind) = filter.kind {
                    query.push(("kind", kind));
                }
                if let Some(namespace) = filter.namespace {
                    query.push(("namespace", namespace));
                }
                let response = remote(upstream.list(&query).await)?;
                Ok(json!({
                    "count": response["count"],
                    "memories": response["memories"],
                    "truncated": response["truncated"],
                }))
            }
            "memory_get" => {
                let id = required_string(&arguments, "id")?;
                let response = remote(upstream.get(&id).await)?;
                Ok(json!({ "memory": response["memory"] }))
            }
            "memory_forget" => {
                let id = required_string(&arguments, "id")?;
                remote(upstream.forget(&id).await)?;
                Ok(json!({ "id": id, "forgotten": true }))
            }
            _ => Err(client_error(format!("unknown tool: {name}"))),
        }
    }

    async fn dispatch(&self, name: &str, arguments: Value, caller: &Caller) -> Result<Value> {
        let (Some(store), Some(audit)) = (self.store.as_ref(), self.audit.as_ref()) else {
            anyhow::bail!("direct mode is not configured");
        };
        let agent = &caller.agent;
        match name {
            "memory_save" => {
                let input: SaveInput = serde_json::from_value(arguments)
                    .map_err(|_| client_error("invalid arguments"))?;
                ensure_namespace(agent, &input.namespace)?;
                guard::validate(
                    &input.kind,
                    &input.key,
                    &input.value,
                    &input.tags,
                    caller.limits.max_value_bytes,
                )
                .map_err(trusted)?;
                if matches!(input.ttl_seconds, Some(ttl) if ttl <= 0) {
                    return Err(client_error("ttl_seconds must be positive"));
                }
                audit
                    .append(json!({
                        "event": "memory_save",
                        "agent": self.agent_name,
                        "namespace": input.namespace,
                        "kind": input.kind,
                        "key": input.key,
                        "transport": "mcp",
                        "status": "attempt",
                    }))
                    .await?;
                let record = store
                    .save(&self.agent_name, &input)
                    .map_err(classify_store_error)?;
                audit
                    .append(json!({
                        "event": "memory_save",
                        "agent": self.agent_name,
                        "id": record.id,
                        "namespace": record.namespace,
                        "kind": record.kind,
                        "key": record.key,
                        "tags": record.tags,
                        "transport": "mcp",
                        "status": "ok",
                    }))
                    .await?;
                Ok(json!({ "memory": record }))
            }
            "memory_search" | "memory_list" => {
                let filter = parse_list_filter(&arguments)?;
                if let Some(namespace) = &filter.namespace {
                    ensure_namespace(agent, namespace)?;
                } else if !agent.namespaces.is_empty() {
                    return Err(client_error("namespace is required for this agent"));
                }
                let page = store
                    .search(&self.agent_name, &filter)
                    .map_err(classify_store_error)?;
                let truncated = page.truncated;
                let memories = page.records;
                audit
                    .append(json!({
                        "event": if name == "memory_search" { "memory_search" } else { "memory_list" },
                        "agent": self.agent_name,
                        "namespace": filter.namespace,
                        "kind": filter.kind,
                        "query": filter.query,
                        "count": memories.len(),
                        "transport": "mcp",
                        "status": "ok",
                    }))
                    .await?;
                Ok(json!({ "count": memories.len(), "memories": memories, "truncated": truncated }))
            }
            "memory_get" => {
                let id = required_string(&arguments, "id")?;
                let record = store
                    .get(&self.agent_name, &id)?
                    .filter(|record| allows_namespace(agent, &record.namespace))
                    .ok_or_else(|| client_error("memory not found"))?;
                audit
                    .append(json!({
                        "event": "memory_get",
                        "agent": self.agent_name,
                        "id": record.id,
                        "namespace": record.namespace,
                        "key": record.key,
                        "transport": "mcp",
                        "status": "ok",
                    }))
                    .await?;
                Ok(json!({ "memory": record }))
            }
            "memory_forget" => {
                let id = required_string(&arguments, "id")?;
                if let Some(record) = store.get(&self.agent_name, &id)? {
                    if !allows_namespace(agent, &record.namespace) {
                        return Err(client_error("memory not found"));
                    }
                }
                audit
                    .append(json!({
                        "event": "memory_forget",
                        "agent": self.agent_name,
                        "id": id,
                        "transport": "mcp",
                        "status": "attempt",
                    }))
                    .await?;
                if !store.forget(&self.agent_name, &id)? {
                    return Err(client_error("memory not found"));
                }
                audit
                    .append(json!({
                        "event": "memory_forget",
                        "agent": self.agent_name,
                        "id": id,
                        "transport": "mcp",
                        "status": "ok",
                    }))
                    .await?;
                Ok(json!({ "id": id, "forgotten": true }))
            }
            _ => Err(client_error(format!("unknown tool: {name}"))),
        }
    }
}

/// Wraps a tool outcome in the MCP `tools/call` result shape.
fn tool_result(result: Result<Value>) -> Value {
    match result {
        Ok(value) => json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string_pretty(&value).unwrap_or_default(),
            }],
            "isError": false,
        }),
        Err(error) => json!({
            "content": [{ "type": "text", "text": tool_error_text(&error) }],
            "isError": true,
        }),
    }
}

/// Turns an upstream outcome into a tool error. Refusals keep their
/// client-facing detail. An unreachable service gets a fixed message. A
/// rejected token is passed up unchanged so the session can close.
fn remote(result: std::result::Result<Value, UpstreamError>) -> Result<Value> {
    result.map_err(|error| match error {
        UpstreamError::Unauthorized => anyhow::Error::new(UpstreamError::Unauthorized),
        UpstreamError::Refused(detail) => client_error(detail),
        UpstreamError::Unavailable => client_error("memory service unavailable"),
    })
}

/// The store reports two deliberate client errors as plain text. Pass those
/// through and leave everything else as an internal error.
fn classify_store_error(error: anyhow::Error) -> anyhow::Error {
    let message = error.to_string();
    if message.starts_with("memory limit reached") || message.starts_with("list page") {
        client_error(message)
    } else {
        error
    }
}

fn ensure_namespace(agent: &MemoryAgent, namespace: &str) -> Result<()> {
    validate_namespace(namespace).map_err(trusted)?;
    if !allows_namespace(agent, namespace) {
        return Err(client_error("namespace not allowed"));
    }
    Ok(())
}

/// Validate `memory_search` and `memory_list` arguments. Wrong types and
/// out-of-range numbers are rejected rather than silently defaulted.
fn parse_list_filter(arguments: &Value) -> Result<ListFilter> {
    let kind = optional_string(arguments, "kind")?;
    if let Some(kind) = &kind {
        if !guard::KINDS.contains(&kind.as_str()) {
            return Err(client_error(format!(
                "kind must be one of: {}",
                guard::KINDS.join(", ")
            )));
        }
    }

    let limit = match arguments.get("limit") {
        None => 50,
        Some(value) => match value.as_u64() {
            Some(number @ 1..=500) => number as usize,
            _ => return Err(client_error("limit must be an integer from 1 to 500")),
        },
    };

    let offset = match arguments.get("offset") {
        None => 0,
        Some(value) => value
            .as_u64()
            .and_then(|number| usize::try_from(number).ok())
            .ok_or_else(|| client_error("offset must be a non-negative integer"))?,
    };

    Ok(ListFilter {
        namespace: optional_string(arguments, "namespace")?,
        kind,
        query: optional_string(arguments, "query")?,
        limit,
        offset,
    })
}

fn tool_definitions() -> Value {
    json!([
        {
            "name": "memory_save",
            "description": "Store a non-secret reference or fact. Passwords, tokens, cookies, and private keys are rejected. Keep secrets in Coffer/OpenBao and store only a credential reference here.",
            "inputSchema": {
                "type": "object",
                "required": ["kind", "key", "value"],
                "properties": {
                    "namespace": { "type": "string", "default": "default" },
                    "kind": {
                        "type": "string",
                        "enum": guard::KINDS
                    },
                    "key": { "type": "string", "minLength": 1, "maxLength": 200 },
                    "value": {},
                    "tags": {
                        "type": "array",
                        "items": { "type": "string", "maxLength": 64 },
                        "maxItems": 32
                    },
                    "ttl_seconds": { "type": "integer", "minimum": 1 }
                }
            }
        },
        {
            "name": "memory_search",
            "description": "Search this agent's memories. Returns decrypted non-secret values. Never returns secrets from Coffer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "kind": { "type": "string", "enum": guard::KINDS },
                    "namespace": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 }
                }
            }
        },
        {
            "name": "memory_list",
            "description": "List this agent's memories, newest first.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": guard::KINDS },
                    "namespace": { "type": "string" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 500, "default": 50 },
                    "offset": { "type": "integer", "minimum": 0, "default": 0 }
                }
            }
        },
        {
            "name": "memory_get",
            "description": "Read one memory by id.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": { "id": { "type": "string" } }
            }
        },
        {
            "name": "memory_forget",
            "description": "Delete one memory by id.",
            "inputSchema": {
                "type": "object",
                "required": ["id"],
                "properties": { "id": { "type": "string" } }
            }
        }
    ])
}

fn success(id: Option<Value>, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error(id: Option<Value>, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

async fn write_message(stdout: &mut tokio::io::Stdout, message: Value) -> std::io::Result<()> {
    let line = serde_json::to_string(&message).map_err(std::io::Error::other)?;
    stdout.write_all(line.as_bytes()).await?;
    stdout.write_all(b"\n").await?;
    stdout.flush().await
}

fn optional_string(value: &Value, name: &str) -> Result<Option<String>> {
    match value.get(name) {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(client_error(format!("{name} must be a string"))),
    }
}

fn required_string(value: &Value, name: &str) -> Result<String> {
    match value.get(name) {
        Some(Value::String(text)) => Ok(text.clone()),
        Some(_) => Err(client_error(format!("{name} must be a string"))),
        None => Err(client_error(format!("missing required field: {name}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn oversized_line_is_rejected_and_session_recovers() {
        let mut input = vec![b'a'; MAX_LINE_BYTES + 1];
        input.extend_from_slice(b"\n{\"ok\":1}\n");
        // A tiny buffer forces the reader to work across many fill_buf calls.
        let mut reader = BufReader::with_capacity(7, &input[..]);

        match read_incoming(&mut reader, MAX_LINE_BYTES).await.unwrap() {
            Incoming::Rejected(response) => {
                assert_eq!(response["error"]["code"], -32600);
                assert_eq!(response["id"], Value::Null);
            }
            other => panic!("expected rejection, got {other:?}"),
        }
        assert_eq!(
            read_incoming(&mut reader, MAX_LINE_BYTES).await.unwrap(),
            Incoming::Message(b"{\"ok\":1}".to_vec())
        );
        assert_eq!(
            read_incoming(&mut reader, MAX_LINE_BYTES).await.unwrap(),
            Incoming::Eof
        );
    }

    #[tokio::test]
    async fn line_at_limit_is_accepted() {
        let mut input = vec![b'a'; MAX_LINE_BYTES];
        input.push(b'\n');
        let mut reader = BufReader::with_capacity(4096, &input[..]);
        assert_eq!(
            read_bounded_line(&mut reader, MAX_LINE_BYTES)
                .await
                .unwrap(),
            LineRead::Line(vec![b'a'; MAX_LINE_BYTES])
        );
    }

    #[tokio::test]
    async fn partial_final_line_is_delivered() {
        let mut reader = BufReader::new(&b"{\"a\":1}"[..]);
        assert_eq!(
            read_bounded_line(&mut reader, 64).await.unwrap(),
            LineRead::Line(b"{\"a\":1}".to_vec())
        );
        assert_eq!(
            read_bounded_line(&mut reader, 64).await.unwrap(),
            LineRead::Eof
        );
    }

    #[test]
    fn database_errors_are_not_returned_verbatim() {
        let leaky = anyhow::anyhow!(
            "UNIQUE constraint failed: memories.key (rusqlite) at /Users/alex/.coffer/memory.db"
        );
        let text = tool_error_text(&leaky);
        assert_eq!(text, "internal error");
        assert!(!text.contains("rusqlite"));
        assert!(!text.contains("/Users"));
    }

    #[test]
    fn deliberate_errors_pass_through() {
        assert_eq!(
            tool_error_text(&client_error("memory not found")),
            "memory not found"
        );
        assert_eq!(
            tool_error_text(&client_error("unknown tool: nope")),
            "unknown tool: nope"
        );
        let guarded = trusted(anyhow::anyhow!("kind must be one of: note"));
        assert_eq!(tool_error_text(&guarded), "kind must be one of: note");
    }

    #[test]
    fn wrapped_internal_errors_stay_hidden() {
        let wrapped =
            anyhow::anyhow!("sqlite prepare failed: no such table").context("count memories");
        assert_eq!(tool_error_text(&wrapped), "internal error");
    }

    #[test]
    fn store_limit_message_is_client_facing() {
        let limit = classify_store_error(anyhow::anyhow!("memory limit reached (10 per agent)"));
        assert_eq!(
            tool_error_text(&limit),
            "memory limit reached (10 per agent)"
        );
        let other = classify_store_error(anyhow::anyhow!("disk I/O error"));
        assert_eq!(tool_error_text(&other), "internal error");
    }

    #[test]
    fn non_string_filters_are_rejected() {
        for arguments in [
            json!({ "namespace": 5 }),
            json!({ "kind": ["note"] }),
            json!({ "query": true }),
        ] {
            let error = parse_list_filter(&arguments).unwrap_err();
            assert!(tool_error_text(&error).ends_with("must be a string"));
        }
    }

    #[test]
    fn unknown_kind_is_rejected() {
        let error = parse_list_filter(&json!({ "kind": "secret" })).unwrap_err();
        assert!(tool_error_text(&error).starts_with("kind must be one of:"));
        assert!(parse_list_filter(&json!({ "kind": "note" })).is_ok());
    }

    #[test]
    fn limit_and_offset_are_bounded() {
        assert_eq!(parse_list_filter(&json!({})).unwrap().limit, 50);
        assert_eq!(
            parse_list_filter(&json!({ "limit": 500 })).unwrap().limit,
            500
        );
        for bad in [
            json!({ "limit": 0 }),
            json!({ "limit": 501 }),
            json!({ "limit": -1 }),
            json!({ "limit": 1.5 }),
            json!({ "limit": "10" }),
        ] {
            assert!(parse_list_filter(&bad).is_err(), "{bad}");
        }
        assert_eq!(
            parse_list_filter(&json!({ "offset": 0 })).unwrap().offset,
            0
        );
        assert!(parse_list_filter(&json!({ "offset": -3 })).is_err());
    }
}
