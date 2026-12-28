use std::{path::PathBuf, process::ExitCode, sync::Arc};

use clap::{Parser, Subcommand, ValueEnum};
use oriel_agent::{
    browser_fill::UnconnectedBrowserBridge,
    doctor::run_doctor,
    errors::ActionableError,
    handles::{InMemoryVaultBackend, VaultBackend},
    mcp::BlindSecretsMcpServer,
    policy::{
        AgentGrant, AlwaysDenyBroker, ApprovalMode, AuditLog, GrantOperation, PolicyEngine,
        RevocationCache,
    },
    project::{PROJECT_FILE_NAME, ProjectConfig, ProjectLogin},
};
use oriel_domain::services::find_service_by_id;
use oriel_ipc_proto::BridgeIdentity;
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
    /// Pair this machine with an Oriel holder using 5-word Noise verification
    Link {
        /// Optional holder label or server URL
        #[arg(long)]
        server: Option<String>,
    },
    /// Show pairing status, holder reachability, and host isolation verdict
    Status {
        /// Optional UID of a local `oriel-broker` service process
        #[arg(long)]
        broker_uid: Option<u32>,
    },
    /// Audit OS host privileges (`Kernel-Isolated` vs `CoT-Blind Only`)
    Doctor {
        /// Optional UID of a local `oriel-broker` service process
        #[arg(long)]
        broker_uid: Option<u32>,

        /// Output JSON instead of human-readable report
        #[arg(long)]
        json: bool,
    },
    /// Record a login reference in `.oriel.toml` (never stores secrets)
    Use {
        /// Name of the login in Oriel
        login: String,

        /// Optional known service id (e.g., github, gitlab, openai, anthropic)
        #[arg(long)]
        service: Option<String>,

        /// Requested access level (`read` or `read_write`)
        #[arg(long, default_value = "read")]
        access: String,

        /// Environment variable names to bind placeholders to
        #[arg(long = "env")]
        env_vars: Vec<String>,
    },
    /// Run any program with placeholders and the private loopback proxy
    Run {
        /// Program to execute (shells and interpreters included; zero real secrets on this host)
        #[arg(required = true)]
        program: String,

        /// Arguments passed to the program
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Start the Zero-Exposure Blind Secrets MCP server
    Mcp {
        /// MCP transport mode
        #[arg(long, value_enum, default_value_t = McpTransport::Stdio)]
        transport: McpTransport,

        /// Registered agent principal UUID
        #[arg(long)]
        principal: Option<Uuid>,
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let principal_id = match &cli.command {
        Commands::Mcp { principal, .. } => principal.unwrap_or_else(Uuid::new_v4),
        _ => Uuid::new_v4(),
    };

    // Fail-closed default grant when no holder session is attached.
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
        policy,
        Arc::new(UnconnectedBrowserBridge),
    );

    match cli.command {
        Commands::Link { server: srv } => match BridgeIdentity::generate() {
            Ok(id) => {
                let target = srv.unwrap_or_else(|| "oriel-server relay".to_owned());
                println!("Generated hybrid agent identity (X-Wing + Ed25519/ML-DSA-65).");
                println!("Target: {target}");
                println!(
                    "Public key size: {} bytes (compare the 5 pairing words on your holder to finish).",
                    id.public().kem_pk.len() + id.public().sig_pk.len()
                );
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("failed to initialize agent identity: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Status { broker_uid } => {
            let report = run_doctor(broker_uid);
            println!("Oriel Agent Status");
            println!("{report}");
            if let Ok(cwd) = std::env::current_dir()
                && let Ok(Some((path, cfg))) = ProjectConfig::load_from_dir(&cwd)
            {
                println!(
                    "Project config: {} ({} login reference(s))",
                    path.display(),
                    cfg.logins.len()
                );
            }
            ExitCode::SUCCESS
        }
        Commands::Doctor { broker_uid, json } => {
            let report = run_doctor(broker_uid);
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => println!("{text}"),
                    Err(err) => {
                        eprintln!("failed to serialize doctor report: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print!("{report}");
            }
            ExitCode::SUCCESS
        }
        Commands::Use {
            login,
            service,
            access,
            mut env_vars,
        } => {
            if access != "read" && access != "read_write" {
                eprintln!("invalid --access '{access}': expected 'read' or 'read_write'");
                return ExitCode::from(2);
            }
            if env_vars.is_empty()
                && let Some(svc_id) = service.as_deref()
                && let Some(known) = find_service_by_id(svc_id)
            {
                env_vars = known.env_vars.iter().map(|s| (*s).to_owned()).collect();
            }
            let cwd = match std::env::current_dir() {
                Ok(d) => d,
                Err(err) => {
                    eprintln!("cannot determine current directory: {err}");
                    return ExitCode::FAILURE;
                }
            };
            let (path, mut cfg) = match ProjectConfig::load_from_dir(&cwd) {
                Ok(Some(found)) => found,
                Ok(None) => (
                    PathBuf::from(PROJECT_FILE_NAME),
                    ProjectConfig { logins: Vec::new() },
                ),
                Err(err) => {
                    eprintln!("{err}");
                    return ExitCode::FAILURE;
                }
            };
            cfg.upsert_login(ProjectLogin {
                name: login.clone(),
                service,
                env_vars,
                access,
            });
            if let Err(err) = cfg.save_to_path(&path) {
                eprintln!("failed to write {}: {err}", path.display());
                return ExitCode::FAILURE;
            }
            println!("Recorded login reference `{login}` in {}", path.display());
            ExitCode::SUCCESS
        }
        Commands::Run { program, args } => {
            // Check pairing/holder reachability before spawning when project logins are configured.
            if let Ok(cwd) = std::env::current_dir()
                && let Ok(Some((_, cfg))) = ProjectConfig::load_from_dir(&cwd)
                && !cfg.logins.is_empty()
            {
                eprintln!("{}", ActionableError::NotPaired);
                return ExitCode::FAILURE;
            }
            match tokio::process::Command::new(&program)
                .args(&args)
                .status()
                .await
            {
                Ok(status) => ExitCode::from(
                    status
                        .code()
                        .and_then(|c| u8::try_from(c.clamp(0, 255)).ok())
                        .unwrap_or(1),
                ),
                Err(err) => {
                    eprintln!("failed to execute `{program}`: {err}");
                    ExitCode::FAILURE
                }
            }
        }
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
