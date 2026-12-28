//! Lean 3-tool MCP server (`find_logins`, `ask_access`, `agent_status`) per
//! `specs/agent-tools-and-setup/spec.md` (*Few MCP Tools*, Task 1.13).
//!
//! Structurally exposes ZERO secret values, ZERO unshared logins, and ZERO
//! direct secret-execution tools. All actual HTTP/SSH requests flow through
//! `oriel run` and the holder.

use std::sync::Arc;

use async_trait::async_trait;
use oriel_agent_proto::{GrantInfo, LoginName, Want};
use oriel_domain::agent::{AccessLevel, SecretHandle};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::doctor::{DoctorReport, run_doctor};

pub const AGENT_MCP_PROTOCOL_VERSION: &str = "2024-11-05";

#[derive(Debug, Deserialize, JsonSchema)]
pub struct FindLoginsArgs {
    #[serde(default)]
    pub query: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AskAccessItem {
    pub handle: String,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub host_hint: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AskAccessArgs {
    pub wants: Vec<AskAccessItem>,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct AgentStatusResult {
    pub paired: bool,
    pub active_holder: Option<String>,
    pub doctor: DoctorReport,
}

/// Abstract holder backend for the 3-tool MCP server.
#[async_trait]
pub trait AgentMcpBackend: Send + Sync {
    async fn find_shared_logins(&self, query: &str) -> Result<Vec<LoginName>, String>;
    async fn ask_access(&self, wants: Vec<Want>, reason: String) -> Result<Vec<GrantInfo>, String>;
    async fn status(&self) -> (bool, Option<String>);
}

#[derive(Debug, Deserialize)]
struct RpcReq {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug, Serialize)]
struct RpcResp {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<RpcErr>,
}

#[derive(Debug, Serialize)]
struct RpcErr {
    code: i32,
    message: String,
}

/// Minimal 3-tool MCP server for `oriel mcp`.
pub struct AgentMcpServer {
    backend: Arc<dyn AgentMcpBackend>,
    broker_uid: Option<u32>,
}

impl AgentMcpServer {
    #[must_use]
    pub fn new(backend: Arc<dyn AgentMcpBackend>, broker_uid: Option<u32>) -> Self {
        Self {
            backend,
            broker_uid,
        }
    }

    /// Return the exact 3-tool schema catalog (`find_logins`, `ask_access`, `agent_status`).
    #[must_use]
    pub fn tool_definitions(&self) -> Value {
        json!({
            "tools": [
                {
                    "name": "find_logins",
                    "description": "Search logins explicitly shared with agents. Returns handle, name, and hosts (never secrets, never unshared logins).",
                    "inputSchema": schema_for!(FindLoginsArgs),
                },
                {
                    "name": "ask_access",
                    "description": "Request user approval at the holder for one or more shared logins. Returns run placeholders and hosts (never raw secrets).",
                    "inputSchema": schema_for!(AskAccessArgs),
                },
                {
                    "name": "agent_status",
                    "description": "Inspect pairing state, active holder, and host privilege isolation verdict.",
                    "inputSchema": { "type": "object", "properties": {} },
                }
            ]
        })
    }

    pub async fn handle_json_line(&self, line: &str) -> Option<String> {
        let req: RpcReq = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(err) => {
                return serde_json::to_string(&RpcResp {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(RpcErr {
                        code: -32700,
                        message: format!("parse error: {err}"),
                    }),
                })
                .ok();
            }
        };
        let id = req.id?;
        if req.jsonrpc != "2.0" {
            return serde_json::to_string(&err_resp(id, -32600, "invalid jsonrpc version".into()))
                .ok();
        }
        let resp = match req.method.as_str() {
            "initialize" => RpcResp {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "protocolVersion": AGENT_MCP_PROTOCOL_VERSION,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "oriel", "version": env!("CARGO_PKG_VERSION") }
                })),
                error: None,
            },
            "ping" => RpcResp {
                jsonrpc: "2.0",
                id,
                result: Some(json!({})),
                error: None,
            },
            "tools/list" => RpcResp {
                jsonrpc: "2.0",
                id,
                result: Some(self.tool_definitions()),
                error: None,
            },
            "tools/call" => self.call_tool(id, req.params).await,
            other => err_resp(id, -32601, format!("method not found: {other}")),
        };
        serde_json::to_string(&resp).ok()
    }

    async fn call_tool(&self, id: Value, params: Option<Value>) -> RpcResp {
        #[derive(Deserialize)]
        struct Params {
            name: String,
            #[serde(default)]
            arguments: Value,
        }
        let Some(p) = params else {
            return err_resp(id, -32602, "missing params".into());
        };
        let Ok(parsed) = serde_json::from_value::<Params>(p) else {
            return err_resp(id, -32602, "invalid params".into());
        };

        let out: Result<Value, String> = match parsed.name.as_str() {
            "find_logins" => {
                let args: FindLoginsArgs = match serde_json::from_value(parsed.arguments) {
                    Ok(a) => a,
                    Err(e) => return err_resp(id, -32602, format!("invalid args: {e}")),
                };
                self.backend
                    .find_shared_logins(&args.query)
                    .await
                    .and_then(|list| serde_json::to_value(list).map_err(|e| e.to_string()))
            }
            "ask_access" => {
                let args: AskAccessArgs = match serde_json::from_value(parsed.arguments) {
                    Ok(a) => a,
                    Err(e) => return err_resp(id, -32602, format!("invalid args: {e}")),
                };
                let mut wants = Vec::with_capacity(args.wants.len());
                for item in args.wants {
                    let handle = match SecretHandle::parse(&item.handle) {
                        Ok(h) => h,
                        Err(_) => {
                            return err_resp(
                                id,
                                -32602,
                                format!("invalid handle: {}", item.handle),
                            );
                        }
                    };
                    let access = if item.access.eq_ignore_ascii_case("read_write") {
                        AccessLevel::ReadWrite
                    } else {
                        AccessLevel::Read
                    };
                    wants.push(Want {
                        handle,
                        access,
                        host_hint: item.host_hint,
                    });
                }
                self.backend
                    .ask_access(wants, args.reason)
                    .await
                    .and_then(|g| serde_json::to_value(g).map_err(|e| e.to_string()))
            }
            "agent_status" => {
                let (paired, active_holder) = self.backend.status().await;
                let report = AgentStatusResult {
                    paired,
                    active_holder,
                    doctor: run_doctor(self.broker_uid),
                };
                serde_json::to_value(report).map_err(|e| e.to_string())
            }
            other => return err_resp(id, -32601, format!("unknown tool: {other}")),
        };

        match out {
            Ok(payload) => RpcResp {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string(&payload).unwrap_or_default()
                    }],
                    "structuredContent": payload,
                    "isError": false,
                })),
                error: None,
            },
            Err(message) => RpcResp {
                jsonrpc: "2.0",
                id,
                result: Some(json!({
                    "content": [{ "type": "text", "text": message }],
                    "isError": true,
                })),
                error: None,
            },
        }
    }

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

fn err_resp(id: Value, code: i32, message: String) -> RpcResp {
    RpcResp {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(RpcErr { code, message }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use oriel_domain::agent::SecretPlace;

    use super::*;

    struct MockBackend {
        shared: Vec<LoginName>,
    }

    #[async_trait]
    impl AgentMcpBackend for MockBackend {
        async fn find_shared_logins(&self, query: &str) -> Result<Vec<LoginName>, String> {
            let q = query.to_ascii_lowercase();
            Ok(self
                .shared
                .iter()
                .filter(|l| l.name.to_ascii_lowercase().contains(&q))
                .cloned()
                .collect())
        }

        async fn ask_access(
            &self,
            wants: Vec<Want>,
            _reason: String,
        ) -> Result<Vec<GrantInfo>, String> {
            Ok(wants
                .into_iter()
                .map(|w| GrantInfo {
                    handle: w.handle,
                    placeholder: "ghp_placeholder_only_0123456789abcdef".into(),
                    hosts: vec!["api.github.com".into()],
                    place: SecretPlace::Bearer,
                    access: w.access,
                    expires_at_unix: 2_000_000_000,
                    env_vars: vec!["GH_TOKEN".into()],
                    base_url_env_vars: vec![],
                })
                .collect())
        }

        async fn status(&self) -> (bool, Option<String>) {
            (true, Some("desktop-linux".into()))
        }
    }

    #[tokio::test]
    async fn mcp_exposes_exactly_three_tools_and_hides_unshared_logins() {
        let handle = SecretHandle::parse("pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap();
        let backend = Arc::new(MockBackend {
            shared: vec![LoginName {
                handle: handle.clone(),
                name: "GitHub".into(),
                hosts: vec!["api.github.com".into()],
                service_id: Some("github".into()),
                username: None,
            }],
        });
        let srv = AgentMcpServer::new(backend, None);

        let list = srv
            .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .await
            .unwrap();
        let v: Value = serde_json::from_str(&list).unwrap();
        let names: Vec<&str> = v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert_eq!(names, vec!["find_logins", "ask_access", "agent_status"]);

        // Searching for an unshared login ("Bank") returns empty list, never revealing existence.
        let unshared = srv
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"find_logins","arguments":{"query":"Bank"}}}"#,
            )
            .await
            .unwrap();
        let uv: Value = serde_json::from_str(&unshared).unwrap();
        assert_eq!(uv["result"]["structuredContent"], json!([]));

        // Searching for shared login returns handle + hosts without username.
        let found = srv
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"find_logins","arguments":{"query":"git"}}}"#,
            )
            .await
            .unwrap();
        let fv: Value = serde_json::from_str(&found).unwrap();
        assert_eq!(fv["result"]["structuredContent"][0]["name"], "GitHub");
        assert!(fv["result"]["structuredContent"][0]["username"].is_null());

        // `ask_access` returns placeholder grant.
        let ask = srv
            .handle_json_line(
                &json!({
                    "jsonrpc":"2.0","id":4,"method":"tools/call",
                    "params":{"name":"ask_access","arguments":{"wants":[{"handle":handle.as_str(),"access":"read"}],"reason":"list prs"}}
                })
                .to_string(),
            )
            .await
            .unwrap();
        assert!(ask.contains("ghp_placeholder_only_"));
    }
}
