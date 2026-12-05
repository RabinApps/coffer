use super::audit::AuditLog;
use super::auth::allows_namespace;
use super::config::{Limits, MemoryAgent};
use super::guard;
use super::store::{ListFilter, MemoryStore, SaveInput};
use anyhow::{bail, Result};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const PROTOCOL_VERSION: &str = "2024-11-05";

pub struct McpServer {
    agent_name: String,
    agent: MemoryAgent,
    store: Arc<MemoryStore>,
    audit: AuditLog,
    limits: Limits,
}

impl McpServer {
    pub fn new(
        agent_name: String,
        agent: MemoryAgent,
        store: Arc<MemoryStore>,
        audit: AuditLog,
        limits: Limits,
    ) -> Self {
        Self {
            agent_name,
            agent,
            store,
            audit,
            limits,
        }
    }

    /// Serve newline-delimited JSON-RPC over stdin/stdout, the MCP stdio
    /// transport. Logs go to stderr; stdout carries protocol messages only.
    pub async fn run(self) -> Result<()> {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        let mut stdout = tokio::io::stdout();

        while let Some(line) = lines.next_line().await? {
            let line = line.trim();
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

            let id = request.get("id").cloned();
            let method = request.get("method").and_then(Value::as_str).unwrap_or("");
            let params = request.get("params").cloned().unwrap_or_else(|| json!({}));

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
                "tools/call" => Some(success(id.clone(), self.call_tool(params).await)),
                _ => Some(error(id.clone(), -32601, "method not found")),
            };

            // Notifications carry no id and must not receive a response.
            if id.is_some() {
                if let Some(response) = response {
                    write_message(&mut stdout, response).await?;
                }
            }
        }

        Ok(())
    }

    async fn call_tool(&self, params: Value) -> Value {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let arguments = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let result = self.dispatch(name, arguments).await;
        match result {
            Ok(value) => json!({
                "content": [{
                    "type": "text",
                    "text": serde_json::to_string_pretty(&value).unwrap_or_default(),
                }],
                "isError": false,
            }),
            Err(error) => json!({
                "content": [{ "type": "text", "text": error.to_string() }],
                "isError": true,
            }),
        }
    }

    async fn dispatch(&self, name: &str, arguments: Value) -> Result<Value> {
        match name {
            "memory_save" => {
                let input: SaveInput = serde_json::from_value(arguments)?;
                self.ensure_namespace(&input.namespace)?;
                guard::validate(
                    &input.kind,
                    &input.key,
                    &input.value,
                    &input.tags,
                    self.limits.max_value_bytes,
                )?;
                self.audit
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
                let record = self.store.save(&self.agent_name, &input)?;
                self.audit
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
                let namespace = string_field(&arguments, "namespace");
                if let Some(namespace) = &namespace {
                    self.ensure_namespace(namespace)?;
                } else if !self.agent.namespaces.is_empty() {
                    bail!("namespace is required for this agent");
                }
                let filter = ListFilter {
                    namespace,
                    kind: string_field(&arguments, "kind"),
                    query: string_field(&arguments, "query"),
                    limit: usize_field(&arguments, "limit").unwrap_or(50),
                    offset: usize_field(&arguments, "offset").unwrap_or(0),
                };
                let memories = self.store.list(&self.agent_name, &filter)?;
                self.audit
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
                Ok(json!({ "count": memories.len(), "memories": memories }))
            }
            "memory_get" => {
                let id = required_string(&arguments, "id")?;
                let record = self
                    .store
                    .get(&self.agent_name, &id)?
                    .filter(|record| allows_namespace(&self.agent, &record.namespace))
                    .ok_or_else(|| anyhow::anyhow!("memory not found"))?;
                self.audit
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
                if let Some(record) = self.store.get(&self.agent_name, &id)? {
                    if !allows_namespace(&self.agent, &record.namespace) {
                        bail!("memory not found");
                    }
                }
                self.audit
                    .append(json!({
                        "event": "memory_forget",
                        "agent": self.agent_name,
                        "id": id,
                        "transport": "mcp",
                        "status": "attempt",
                    }))
                    .await?;
                if !self.store.forget(&self.agent_name, &id)? {
                    bail!("memory not found");
                }
                self.audit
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
            _ => bail!("unknown tool: {name}"),
        }
    }

    fn ensure_namespace(&self, namespace: &str) -> Result<()> {
        super::config::validate_namespace(namespace)?;
        if !allows_namespace(&self.agent, namespace) {
            bail!("namespace not allowed");
        }
        Ok(())
    }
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

fn string_field(value: &Value, name: &str) -> Option<String> {
    value.get(name).and_then(Value::as_str).map(str::to_string)
}

fn required_string(value: &Value, name: &str) -> Result<String> {
    value
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("missing required field: {name}"))
}

fn usize_field(value: &Value, name: &str) -> Option<usize> {
    value
        .get(name)
        .and_then(Value::as_u64)
        .map(|number| number as usize)
}
