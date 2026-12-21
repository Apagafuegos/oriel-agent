use std::{process::ExitCode, sync::Arc};

use clap::{Parser, Subcommand, ValueEnum};
use pk_agent::{
    browser_fill::UnconnectedBrowserBridge,
    handles::InMemoryVaultBackend,
    mcp::BlindSecretsMcpServer,
    policy::{
        AgentGrant, AlwaysDenyBroker, ApprovalMode, AuditLog, GrantOperation, PolicyEngine,
        RevocationCache,
    },
};
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "pk",
    version,
    about = "Password Keeper (pk) Zero-Exposure Blind Secrets CLI and MCP Server"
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
    /// Inspect configured MCP blind-secret tool schemas
    Tools,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let principal_id = match &cli.command {
        Commands::Mcp { principal, .. } => principal.unwrap_or_else(Uuid::new_v4),
        Commands::Tools => Uuid::new_v4(),
    };

    // Fail-closed default grant when no pk-desktop IPC session is attached.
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
    let server = BlindSecretsMcpServer::new(vault, policy, Arc::new(UnconnectedBrowserBridge));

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
        Commands::Mcp {
            transport: McpTransport::Stdio,
            ..
        } => {
            if let Err(err) = server.serve_stdio().await {
                eprintln!("pk mcp stdio error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}
