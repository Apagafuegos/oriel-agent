//! Integration tests for `blind_exec` (interpreter blocking, sealed temp files,
//! stdout/stderr redaction), `browser_fill_credential` (CR-5 contract & origin check),
//! blind secret/SSH-key generation, GRL revocation, HITL denial, and MCP stdio JSON-RPC.

use std::{collections::BTreeMap, sync::Arc};

use oriel_agent::{
    blind_exec::{BlindExecError, BlindExecRequest, BlindExecRunner},
    browser_fill::{
        BrowserFillDispatcher, BrowserFillError, BrowserFillRequest, BrowserFillResponse,
        BrowserFillService, FillPolicy,
    },
    handles::{
        BlindGenerateRequest, GenerationSpec, InMemoryVaultBackend, PkRef, SecretKind,
        SecretMetadata, VaultBackend,
    },
    mcp::BlindSecretsMcpServer,
    policy::{
        AgentGrant, AlwaysApproveBroker, AlwaysDenyBroker, ApprovalMode, AuditLog, GrantOperation,
        PolicyEngine, PolicyError, RevocationCache,
    },
    redactor::REDACTION_PLACEHOLDER,
};
use serde_json::{Value, json};
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct MockBrowserBridge;

#[async_trait::async_trait]
impl BrowserFillDispatcher for MockBrowserBridge {
    async fn dispatch_fill(
        &self,
        req: &BrowserFillRequest,
    ) -> Result<BrowserFillResponse, BrowserFillError> {
        Ok(BrowserFillResponse {
            ok: true,
            origin: req.target_origin.clone(),
            title: "Sign in to GitHub".to_owned(),
            filled_field_kinds: req.fields.clone(),
            submitted: req.policy == FillPolicy::FillAndSubmit,
            exposure: "dom-readable".to_owned(),
        })
    }
}

#[tokio::test]
async fn blind_exec_blocks_interpreters_and_redacts_sealed_file_secret_echo() -> TestResult {
    let vault = Arc::new(InMemoryVaultBackend::new());
    let db_pass = "Sup3r_S3cr3t_DB_P@ssword_99!";
    let handle = PkRef::parse("pk_ref:staging_db_01")?;
    vault.insert_item(
        SecretMetadata {
            handle: handle.clone(),
            label: "Staging DB".to_owned(),
            kind: SecretKind::Login,
            fields: Vec::new(),
            allowed_domains: vec!["db.staging.example".to_owned()],
            tags: vec!["db".to_owned()],
            reprompt_master_password: false,
            ssh_public_key: None,
            ssh_fingerprint_sha256: None,
        },
        BTreeMap::from([("password".to_owned(), db_pass.to_owned())]),
    );

    let now_ms = chrono::Utc::now().timestamp_millis();
    let audit = AuditLog::new();
    // Even if someone mistakenly listed `python3` in allowed_binaries, the hardcoded
    // interpreter deny-list MUST still block it!
    let grant = AgentGrant {
        grant_id: Uuid::new_v4(),
        principal_id: Uuid::new_v4(),
        allowed_handles: vec![handle.clone()],
        allowed_domains: Vec::new(),
        allowed_binaries: vec!["python3".to_owned(), "sh".to_owned(), "grep".to_owned()],
        operations: vec![GrantOperation::Exec],
        approval_mode: ApprovalMode::AutoWithinPolicy,
        expires_at_ms: now_ms + 3_600_000,
        max_uses: None,
    };
    let policy = PolicyEngine::new(
        grant,
        RevocationCache::with_lease(now_ms + 3_600_000),
        Arc::new(AlwaysApproveBroker),
        audit.clone(),
    );
    let runner = BlindExecRunner::new(vault, policy);

    // 1. Prompt-injected python3 / bash / curl are ALWAYS blocked before secret resolution.
    for blocked in ["python3", "/usr/bin/python3", "sh", "bash", "node", "curl"] {
        let err = runner
            .execute(&BlindExecRequest {
                binary: blocked.to_owned(),
                args: vec!["-c".to_owned(), "print('leak')".to_owned()],
                env_secrets: BTreeMap::from([("API_KEY".to_owned(), format!("{handle}:password"))]),
                file_secrets: BTreeMap::new(),
                timeout_ms: Some(5_000),
            })
            .await;
        assert!(
            matches!(err, Err(BlindExecError::BinaryNotAllowlisted { .. })),
            "expected BinaryNotAllowlisted for {blocked}, got {err:?}"
        );
    }

    // 2. Allowlisted `grep` receives a sealed 0600 temp file AND echoes a secret-like arg
    //    on stdout -> redactor scrubs it completely!
    let resp = runner
        .execute(&BlindExecRequest {
            binary: "grep".to_owned(),
            args: vec!["--version".to_owned()],
            env_secrets: BTreeMap::from([("PGPASSWORD".to_owned(), format!("{handle}:password"))]),
            file_secrets: BTreeMap::from([("PGPASSFILE".to_owned(), format!("{handle}:password"))]),
            timeout_ms: Some(5_000),
        })
        .await?;
    assert_eq!(resp.exit_code, 0);
    assert!(!resp.stdout.contains(db_pass));
    assert!(!resp.stderr.contains(db_pass));

    // 3. Verify `grep` echoing the secret via an invalid flag / pattern error on stderr gets scrubbed!
    let err_echo = runner
        .execute(&BlindExecRequest {
            binary: "grep".to_owned(),
            args: vec![
                "--color=never".to_owned(),
                "x".to_owned(),
                format!("/nonexistent/path-with-{db_pass}"),
            ],
            env_secrets: BTreeMap::from([("PGPASSWORD".to_owned(), format!("{handle}:password"))]),
            file_secrets: BTreeMap::new(),
            timeout_ms: Some(5_000),
        })
        .await?;
    assert_ne!(err_echo.exit_code, 0);
    assert!(!err_echo.stderr.contains(db_pass));
    assert!(err_echo.stderr.contains(REDACTION_PLACEHOLDER));
    assert!(err_echo.redaction_count >= 1);
    assert!(audit.verify_chain());

    Ok(())
}

#[tokio::test]
async fn mcp_stdio_tools_blind_generate_browser_fill_revocation_and_hitl() -> TestResult {
    let vault = Arc::new(InMemoryVaultBackend::new());
    let now_ms = chrono::Utc::now().timestamp_millis();
    let revocations = RevocationCache::with_lease(now_ms + 3_600_000);
    let audit = AuditLog::new();
    let principal_id = Uuid::new_v4();

    let grant = AgentGrant {
        grant_id: Uuid::new_v4(),
        principal_id,
        allowed_handles: Vec::new(),
        allowed_domains: vec!["github.com".to_owned()],
        allowed_binaries: Vec::new(),
        operations: vec![
            GrantOperation::List,
            GrantOperation::Generate,
            GrantOperation::BrowserFill,
        ],
        approval_mode: ApprovalMode::FirstUse,
        expires_at_ms: now_ms + 3_600_000,
        max_uses: None,
    };

    let policy = PolicyEngine::new(
        grant.clone(),
        revocations.clone(),
        Arc::new(AlwaysApproveBroker),
        audit.clone(),
    );
    let server =
        BlindSecretsMcpServer::new(vault.clone(), policy.clone(), Arc::new(MockBrowserBridge));

    // 1. `tools/list` exposes strictly the 6 blind-secret tools and NO plaintext-read tool.
    let list_reply = server
        .handle_json_line(&json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}).to_string())
        .await
        .ok_or("missing reply")?;
    let list_json: Value = serde_json::from_str(&list_reply)?;
    let tool_names: Vec<&str> = list_json["result"]["tools"]
        .as_array()
        .ok_or("tools array missing")?
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
    assert_eq!(tool_names.len(), 6);
    assert!(tool_names.contains(&"list_secret_handles"));
    assert!(tool_names.contains(&"generate_and_store_secret"));
    assert!(tool_names.contains(&"blind_http_request"));
    assert!(tool_names.contains(&"blind_exec"));
    assert!(tool_names.contains(&"browser_fill_credential"));
    assert!(
        !tool_names
            .iter()
            .any(|n| n.contains("get_secret_value") || n.contains("decrypt"))
    );

    // 2. Blind SSH key generation returns ONLY pk_ref + OpenSSH public key + SHA-256 fingerprint.
    let gen_ssh_reply = server
        .handle_json_line(
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "generate_and_store_secret",
                    "arguments": {
                        "label": "DeployKey",
                        "kind": "ssh_key",
                        "policy": { "type": "ssh_ed25519" },
                        "allowed_domains": ["github.com"],
                        "tags": ["deploy"]
                    }
                }
            })
            .to_string(),
        )
        .await
        .ok_or("missing reply")?;
    let gen_ssh_val: Value = serde_json::from_str(&gen_ssh_reply)?;
    assert_eq!(gen_ssh_val["result"]["isError"], false);
    let ssh_struct = &gen_ssh_val["result"]["structuredContent"];
    let ssh_handle = PkRef::parse(ssh_struct["handle"].as_str().ok_or("missing handle")?)?;
    assert!(
        ssh_struct["ssh_public_key"]
            .as_str()
            .is_some_and(|k| k.starts_with("ssh-ed25519 AAAA"))
    );
    assert!(
        ssh_struct["ssh_fingerprint_sha256"]
            .as_str()
            .is_some_and(|f| f.starts_with("SHA256:"))
    );
    // Private key MUST NOT appear anywhere in the MCP JSON output!
    let private_seed = vault.resolve_field(&ssh_handle, "private_key").await?;
    assert!(!gen_ssh_reply.contains(private_seed.as_str()));

    // 3. Blind password generation stores password inside vault, never returns it.
    let gen_pw = vault
        .generate_and_store(&BlindGenerateRequest {
            label: "GitHub Login".to_owned(),
            kind: SecretKind::Login,
            policy: GenerationSpec::Password {
                length: 32,
                symbols: true,
            },
            allowed_domains: vec!["github.com".to_owned()],
            tags: vec!["web".to_owned()],
        })
        .await?;
    let generated_pw = vault.resolve_field(&gen_pw.handle, "password").await?;
    assert_eq!(generated_pw.len(), 32);
    let gen_pw_json = serde_json::to_string(&gen_pw)?;
    assert!(!gen_pw_json.contains(generated_pw.as_str()));

    // 4. Browser fill succeeds on matching origin (CR-5 contract) and refuses evil.example.
    let fill_svc =
        BrowserFillService::new(vault.clone(), policy.clone(), Arc::new(MockBrowserBridge));
    let fill_ok = fill_svc
        .execute(&BrowserFillRequest {
            handle: gen_pw.handle.clone(),
            target_origin: "https://github.com/login".to_owned(),
            fields: vec!["username".to_owned(), "password".to_owned()],
            policy: FillPolicy::FillAndSubmit,
        })
        .await?;
    assert!(fill_ok.ok);
    assert!(fill_ok.submitted);
    assert_eq!(fill_ok.filled_field_kinds, vec!["username", "password"]);
    assert_eq!(fill_ok.exposure, "dom-readable");

    let fill_evil = fill_svc
        .execute(&BrowserFillRequest {
            handle: gen_pw.handle.clone(),
            target_origin: "https://evil.example/phish".to_owned(),
            fields: vec!["username".to_owned(), "password".to_owned()],
            policy: FillPolicy::FillAndSubmit,
        })
        .await;
    assert!(matches!(
        fill_evil,
        Err(BrowserFillError::OriginMismatch { .. })
    ));

    // 5. Instant GRL principal revocation blocks subsequent calls immediately.
    revocations.revoke_principal(principal_id);
    let after_revoke = fill_svc
        .execute(&BrowserFillRequest {
            handle: gen_pw.handle.clone(),
            target_origin: "https://github.com/login".to_owned(),
            fields: vec!["password".to_owned()],
            policy: FillPolicy::FillAndSubmit,
        })
        .await;
    assert!(matches!(
        after_revoke,
        Err(BrowserFillError::Policy(PolicyError::PrincipalRevoked))
    ));

    // 6. HITL denial (`AlwaysDenyBroker`) blocks execution with `UserDenied`.
    let deny_policy = PolicyEngine::new(
        grant,
        RevocationCache::with_lease(now_ms + 3_600_000),
        Arc::new(AlwaysDenyBroker),
        AuditLog::new(),
    );
    let deny_fill = BrowserFillService::new(vault, deny_policy, Arc::new(MockBrowserBridge));
    let denied = deny_fill
        .execute(&BrowserFillRequest {
            handle: gen_pw.handle,
            target_origin: "https://github.com/login".to_owned(),
            fields: vec!["password".to_owned()],
            policy: FillPolicy::FillAndSubmit,
        })
        .await;
    assert!(matches!(
        denied,
        Err(BrowserFillError::Policy(PolicyError::UserDenied))
    ));

    assert!(audit.verify_chain());
    Ok(())
}
