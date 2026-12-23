use std::{collections::BTreeMap, process::ExitCode, sync::Arc};

use clap::{Parser, Subcommand, ValueEnum};
use oriel_agent::{
    blind_exec::{BlindExecRequest, BlindExecRunner},
    browser_fill::UnconnectedBrowserBridge,
    handles::{InMemoryVaultBackend, VaultBackend},
    mcp::BlindSecretsMcpServer,
    policy::{
        AgentGrant, AlwaysDenyBroker, ApprovalMode, AuditLog, GrantOperation, PolicyEngine,
        RevocationCache,
    },
};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "oriel",
    version,
    about = "Oriel (oriel) Zero-Exposure Blind Secrets CLI and MCP Server"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum McpTransport {
    Stdio,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the Zero-Exposure Blind Secrets MCP server
    Mcp {
        /// MCP transport mode
        #[arg(long, value_enum, default_value_t = McpTransport::Stdio)]
        transport: McpTransport,

        /// Registered agent principal UUID
        #[arg(long)]
        principal: Option<Uuid>,
    },
    /// Run an allowlisted subprocess with blind env/file secret injection and redacted output
    Run {
        /// Inject a secret into child environment (`VAR=pk_ref:<id>:<field>`)
        #[arg(long = "env", value_name = "VAR=PK_REF")]
        env_bindings: Vec<String>,

        /// Inject a secret via sealed 0600 temp file (`VAR=pk_ref:<id>:<field>`)
        #[arg(long = "file-env", value_name = "VAR=PK_REF")]
        file_bindings: Vec<String>,

        /// Timeout in milliseconds (500..=300000)
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,

        /// Executable to run (shells and general interpreters are blocked in agent mode)
        #[arg(required = true)]
        binary: String,

        /// Arguments passed to the executable
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// List opaque secret handles (metadata only, zero secret values)
    Handles {
        /// Optional free-text search filter
        #[arg(long)]
        query: Option<String>,

        /// Optional allowed_domains filter
        #[arg(long)]
        domain: Option<String>,
    },
    /// Inspect configured MCP blind-secret tool schemas
    Tools,
}

fn parse_binding(raw: &str) -> Result<(String, String), String> {
    let Some((k, v)) = raw.split_once('=') else {
        return Err(format!(
            "invalid binding '{raw}': expected VAR=pk_ref:<id>:<field>"
        ));
    };
    if k.trim().is_empty() || v.trim().is_empty() {
        return Err(format!(
            "invalid binding '{raw}': variable name and handle must be non-empty"
        ));
    }
    Ok((k.trim().to_owned(), v.trim().to_owned()))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let principal_id = match &cli.command {
        Commands::Mcp { principal, .. } => principal.unwrap_or_else(Uuid::new_v4),
        Commands::Run { .. } | Commands::Handles { .. } | Commands::Tools => Uuid::new_v4(),
    };

    // Fail-closed default grant when no oriel-desktop IPC session is attached.
    let now_ms = chrono::Utc::now().timestamp_millis();
    let grant = AgentGrant {
        grant_id: Uuid::new_v4(),
        principal_id,
        allowed_handles: Vec::new(),
        allowed_domains: Vec::new(),
        allowed_binaries: Vec::new(),
        operations: vec![GrantOperation::List],
        approval_mode: ApprovalMode::Always,
        expires_at_ms: now_ms + 3_600_000,
        max_uses: None,
    };

    let vault = Arc::new(InMemoryVaultBackend::new());
    let policy = PolicyEngine::new(
        grant,
        RevocationCache::with_lease(now_ms + 3_600_000),
        Arc::new(AlwaysDenyBroker),
        AuditLog::new(),
    );
    let server = BlindSecretsMcpServer::new(
        Arc::clone(&vault) as Arc<dyn VaultBackend>,
        policy.clone(),
        Arc::new(UnconnectedBrowserBridge),
    );

    match cli.command {
        Commands::Tools => {
            match serde_json::to_string_pretty(&server.tool_definitions()) {
                Ok(text) => println!("{text}"),
                Err(err) => {
                    eprintln!("failed to serialize tool schema: {err}");
                    return ExitCode::FAILURE;
                }
            }
            ExitCode::SUCCESS
        }
        Commands::Handles { query, domain } => {
            match vault
                .list_handles(query.as_deref(), domain.as_deref())
                .await
            {
                Ok(handles) => match serde_json::to_string_pretty(&handles) {
                    Ok(text) => {
                        println!("{text}");
                        ExitCode::SUCCESS
                    }
                    Err(err) => {
                        eprintln!("failed to serialize handles: {err}");
                        ExitCode::FAILURE
                    }
                },
                Err(err) => {
                    eprintln!("handles error: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Run {
            env_bindings,
            file_bindings,
            timeout_ms,
            binary,
            args,
        } => {
            let mut env_secrets = BTreeMap::new();
            for item in &env_bindings {
                match parse_binding(item) {
                    Ok((k, v)) => {
                        env_secrets.insert(k, v);
                    }
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::from(2);
                    }
                }
            }
            let mut file_secrets = BTreeMap::new();
            for item in &file_bindings {
                match parse_binding(item) {
                    Ok((k, v)) => {
                        file_secrets.insert(k, v);
                    }
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::from(2);
                    }
                }
            }

            let runner = BlindExecRunner::new(vault, policy);
            match runner
                .execute(&BlindExecRequest {
                    binary,
                    args,
                    env_secrets,
                    file_secrets,
                    timeout_ms: Some(timeout_ms),
                })
                .await
            {
                Ok(resp) => {
                    print!("{}", resp.stdout);
                    eprint!("{}", resp.stderr);
                    ExitCode::from(u8::try_from(resp.exit_code.clamp(0, 255)).unwrap_or(1))
                }
                Err(err) => {
                    eprintln!("oriel run rejected: {err}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Mcp {
            transport: McpTransport::Stdio,
            ..
        } => {
            if let Err(err) = server.serve_stdio().await {
                eprintln!("oriel mcp stdio error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}
