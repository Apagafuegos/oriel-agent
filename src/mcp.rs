//! Model Context Protocol (MCP) JSON-RPC 2.0 server exposing strictly the 6
//! Zero-Exposure Blind Secret tools (`stdio` transport + schema introspection).
//!
//! Structurally exposes ZERO plaintext-read tools.

use std::sync::Arc;

use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::{
    blind_exec::{BlindExecRequest, BlindExecRunner},
    blind_http::{BlindHttpProxy, BlindHttpRequest},
    browser_fill::{BrowserFillDispatcher, BrowserFillRequest, BrowserFillService},
    handles::{BlindGenerateRequest, PkRef, VaultBackend},
    policy::{GrantOperation, PolicyEngine},
};

/// MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct ListHandlesArgs {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub domain: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetMetadataArgs {
    pub handle: PkRef,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i32,
    message: String,
}

/// Zero-Exposure Blind Secrets MCP Server handler.
#[derive(Clone)]
pub struct BlindSecretsMcpServer {
    vault: Arc<dyn VaultBackend>,
    policy: PolicyEngine,
    http_proxy: BlindHttpProxy,
    exec_runner: BlindExecRunner,
    browser_fill: BrowserFillService,
}

impl BlindSecretsMcpServer {
    pub fn new(
        vault: Arc<dyn VaultBackend>,
        policy: PolicyEngine,
        browser_dispatcher: Arc<dyn BrowserFillDispatcher>,
    ) -> Self {
        let http_proxy = BlindHttpProxy::new(Arc::clone(&vault), policy.clone());
        let exec_runner = BlindExecRunner::new(Arc::clone(&vault), policy.clone());
        let browser_fill =
            BrowserFillService::new(Arc::clone(&vault), policy.clone(), browser_dispatcher);
        Self {
            vault,
            policy,
            http_proxy,
            exec_runner,
            browser_fill,
        }
    }

    pub fn with_http_proxy(mut self, http_proxy: BlindHttpProxy) -> Self {
        self.http_proxy = http_proxy;
        self
    }

    /// Return the JSON Schema tool catalog for `tools/list`.
    pub fn tool_definitions(&self) -> Value {
        json!({
            "tools": [
                {
                    "name": "list_secret_handles",
                    "description": "Search available vault credentials returning strictly opaque pk_ref handles and non-secret metadata.",
                    "inputSchema": schema_for!(ListHandlesArgs),
                },
                {
                    "name": "get_secret_metadata",
                    "description": "Retrieve non-secret metadata (label, fields, allowed_domains, tags) for a single pk_ref handle.",
                    "inputSchema": schema_for!(GetMetadataArgs),
                },
                {
                    "name": "generate_and_store_secret",
                    "description": "Generate a strong password, passphrase, API token, or Ed25519 SSH keypair inside the vault and return only its pk_ref handle (plus SSH public key).",
                    "inputSchema": schema_for!(BlindGenerateRequest),
                },
                {
                    "name": "blind_http_request",
                    "description": "Execute a domain-bound HTTPS request substituting {{pk_ref:<id>:<field>}} placeholders or Bearer/Basic auth bindings and redacting all reflected secret encodings from the response.",
                    "inputSchema": schema_for!(BlindHttpRequest),
                },
                {
                    "name": "blind_exec",
                    "description": "Run an explicitly allowlisted CLI binary with blind env/file secret injection and multi-encoding stdout/stderr redaction (shells/interpreters are strictly blocked).",
                    "inputSchema": schema_for!(BlindExecRequest),
                },
                {
                    "name": "browser_fill_credential",
                    "description": "Trigger an origin-verified blind browser autofill via oriel-desktop and oriel-extension without returning any secret bytes.",
                    "inputSchema": schema_for!(BrowserFillRequest),
                },
            ]
        })
    }

    /// Handle one JSON-RPC 2.0 request line and return the serialized response (or `None` for notifications).
    pub async fn handle_json_line(&self, line: &str) -> Option<String> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(err) => {
                let resp = JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!("parse error: {err}"),
                    }),
                };
                return serde_json::to_string(&resp).ok();
            }
        };

        // Notifications omit `id` and expect no reply.
        let id = req.id?;

        if req.jsonrpc != "2.0" {
            let resp = JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(JsonRpcError {
                    code: -32600,
                    message: "invalid jsonrpc version".to_owned(),
                }),
            };
            return serde_json::to_string(&resp).ok();
        }

        let resp = match req.method.as_str() {
            "initialize" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "oriel-agent",
                        "version": env!("CARGO_PKG_VERSION"),
                    }
                })),
                error: None,
            },
            "ping" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({})),
                error: None,
            },
            "tools/list" => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(self.tool_definitions()),
                error: None,
            },
            "tools/call" => self.handle_tool_call(id, req.params).await,
            other => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: None,
                error: Some(JsonRpcError {
                    code: -32601,
                    message: format!("method not found: {other}"),
                }),
            },
        };

        serde_json::to_string(&resp).ok()
    }

    async fn handle_tool_call(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        #[derive(Deserialize)]
        struct ToolCallParams {
            name: String,
            #[serde(default)]
            arguments: Value,
        }

        let Some(params_val) = params else {
            return err_response(id, -32602, "missing params".to_owned());
        };
        let parsed: ToolCallParams = match serde_json::from_value(params_val) {
            Ok(p) => p,
            Err(err) => {
                return err_response(id, -32602, format!("invalid tool call params: {err}"));
            }
        };

        let now_ms = chrono::Utc::now().timestamp_millis();
        let tool_res: Result<Value, String> = match parsed.name.as_str() {
            "list_secret_handles" => {
                let args: ListHandlesArgs = match serde_json::from_value(parsed.arguments) {
                    Ok(a) => a,
                    Err(e) => return err_response(id, -32602, format!("invalid arguments: {e}")),
                };
                match self
                    .policy
                    .authorize_operation(GrantOperation::List, None, "list_secret_handles", now_ms)
                    .await
                {
                    Ok(()) => self
                        .vault
                        .list_handles(args.query.as_deref(), args.domain.as_deref())
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|list| serde_json::to_value(list).map_err(|e| e.to_string())),
                    Err(e) => Err(e.to_string()),
                }
            }
            "get_secret_metadata" => {
                let args: GetMetadataArgs = match serde_json::from_value(parsed.arguments) {
                    Ok(a) => a,
                    Err(e) => return err_response(id, -32602, format!("invalid arguments: {e}")),
                };
                match self
                    .policy
                    .authorize_operation(GrantOperation::List, None, args.handle.as_str(), now_ms)
                    .await
                {
                    Ok(()) => self
                        .vault
                        .get_metadata(&args.handle)
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|m| serde_json::to_value(m).map_err(|e| e.to_string())),
                    Err(e) => Err(e.to_string()),
                }
            }
            "generate_and_store_secret" => {
                let args: BlindGenerateRequest = match serde_json::from_value(parsed.arguments) {
                    Ok(a) => a,
                    Err(e) => return err_response(id, -32602, format!("invalid arguments: {e}")),
                };
                match self
                    .policy
                    .authorize_operation(GrantOperation::Generate, None, &args.label, now_ms)
                    .await
                {
                    Ok(()) => self
                        .vault
                        .generate_and_store(&args)
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|r| serde_json::to_value(r).map_err(|e| e.to_string())),
                    Err(e) => Err(e.to_string()),
                }
            }
            "blind_http_request" => {
                let args: BlindHttpRequest = match serde_json::from_value(parsed.arguments) {
                    Ok(a) => a,
                    Err(e) => return err_response(id, -32602, format!("invalid arguments: {e}")),
                };
                self.http_proxy
                    .execute(&args)
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| serde_json::to_value(r).map_err(|e| e.to_string()))
            }
            "blind_exec" => {
                let args: BlindExecRequest = match serde_json::from_value(parsed.arguments) {
                    Ok(a) => a,
                    Err(e) => return err_response(id, -32602, format!("invalid arguments: {e}")),
                };
                self.exec_runner
                    .execute(&args)
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| serde_json::to_value(r).map_err(|e| e.to_string()))
            }
            "browser_fill_credential" => {
                let args: BrowserFillRequest = match serde_json::from_value(parsed.arguments) {
                    Ok(a) => a,
                    Err(e) => return err_response(id, -32602, format!("invalid arguments: {e}")),
                };
                self.browser_fill
                    .execute(&args)
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| serde_json::to_value(r).map_err(|e| e.to_string()))
            }
            other => {
                return err_response(id, -32601, format!("unknown tool: {other}"));
            }
        };

        match tool_res {
            Ok(payload) => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string(&payload).unwrap_or_default(),
                    }],
                    "structuredContent": payload,
                    "isError": false,
                })),
                error: None,
            },
            Err(message) => JsonRpcResponse {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "content": [{
                        "type": "text",
                        "text": message,
                    }],
                    "isError": true,
                })),
                error: None,
            },
        }
    }

    /// Run the MCP server over newline-delimited JSON-RPC `stdio`.
    pub async fn serve_stdio(&self) -> std::io::Result<()> {
        let stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        let mut lines = BufReader::new(stdin).lines();
        while let Some(line) = lines.next_line().await? {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(reply) = self.handle_json_line(trimmed).await {
                stdout.write_all(reply.as_bytes()).await?;
                stdout.write_all(b"\n").await?;
                stdout.flush().await?;
            }
        }
        Ok(())
    }
}

fn err_response(id: Value, code: i32, message: String) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcError { code, message }),
    }
}
