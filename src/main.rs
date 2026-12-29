use std::{collections::HashMap, path::PathBuf, process::ExitCode, sync::Arc};

use async_trait::async_trait;
use clap::{Parser, Subcommand, ValueEnum};
use oriel_agent::{
    doctor::run_doctor,
    errors::ActionableError,
    mcp_v2::{AgentMcpBackend, AgentMcpServer},
    project::{PROJECT_FILE_NAME, ProjectConfig, ProjectLogin},
    proxy::{HolderClient, LocalBaseUrlProxy, RunProxy, merge_no_proxy},
    relay_client::{
        AgentPairingState, RelayClientError, bootstrap_pairing_ticket,
        connect_holder_with_failover, fetch_relay_ticket, http_to_ws_origin, pair_over_ws,
    },
};
use oriel_agent_proto::{GrantInfo, LoginName, Refusal, RunId, Want};
use oriel_domain::{agent::AccessLevel, services::find_service_by_id};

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
        /// Oriel server URL (e.g. https://vault.example.com)
        #[arg(long)]
        server: Option<String>,

        /// Pairing code displayed on your Desktop or Android holder
        #[arg(long)]
        code: Option<String>,

        /// Short-lived relay ticket from `/api/v1/relay/ticket` (or set `ORIEL_RELAY_TICKET`)
        #[arg(long)]
        ticket: Option<String>,

        /// Human label for this paired holder (e.g. "Work Laptop" or "Pixel 9")
        #[arg(long, default_value = "Oriel Holder")]
        label: String,
    },
    /// Show pairing status, holder configuration, and host isolation verdict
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
        /// Optional relay WebSocket URL (or set `ORIEL_RELAY_WS`)
        #[arg(long)]
        relay_ws: Option<String>,

        /// Program to execute (shells and interpreters included; zero real secrets on this host)
        #[arg(required = true)]
        program: String,

        /// Arguments passed to the program
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Start the 3-tool Zero-Exposure Blind Secrets MCP server (`find_logins`, `ask_access`, `agent_status`)
    Mcp {
        /// MCP transport mode
        #[arg(long, value_enum, default_value_t = McpTransport::Stdio)]
        transport: McpTransport,

        /// Optional relay WebSocket URL override
        #[arg(long)]
        relay_ws: Option<String>,

        /// Optional UID of a local `oriel-broker` service process
        #[arg(long)]
        broker_uid: Option<u32>,
    },
    /// Inspect configured MCP blind-secret tool schemas
    Tools,
}

struct LiveAgentMcpBackend {
    relay_ws: Option<String>,
}

#[async_trait]
impl AgentMcpBackend for LiveAgentMcpBackend {
    async fn find_shared_logins(&self, query: &str) -> Result<Vec<LoginName>, String> {
        let state = load_paired_state().map_err(|e| e.to_string())?;
        let client = connect_holder_with_failover(&state, self.relay_ws.as_deref())
            .await
            .map_err(|err| format_connect_error(&state, &err))?;
        client
            .find(query.to_owned())
            .await
            .map_err(|err| format_holder_error("login", &err))
    }

    async fn ask_access(&self, wants: Vec<Want>, reason: String) -> Result<Vec<GrantInfo>, String> {
        let state = load_paired_state().map_err(|e| e.to_string())?;
        let client = connect_holder_with_failover(&state, self.relay_ws.as_deref())
            .await
            .map_err(|err| format_connect_error(&state, &err))?;
        client
            .ask(None, wants, reason)
            .await
            .map_err(|err| format_holder_error("login", &err))
    }

    async fn status(&self) -> (bool, Option<String>) {
        let Ok(Some(state)) = AgentPairingState::load(&AgentPairingState::default_path()) else {
            return (false, None);
        };
        if state.paired_holders.is_empty() {
            return (false, None);
        }
        match connect_holder_with_failover(&state, self.relay_ws.as_deref()).await {
            Ok(client) => (
                true,
                client
                    .holder_label()
                    .map(str::to_owned)
                    .or_else(|| state.paired_holders.first().map(|h| h.label.clone())),
            ),
            Err(_) => (true, None),
        }
    }
}

fn load_paired_state() -> Result<AgentPairingState, ActionableError> {
    let state_path = AgentPairingState::default_path();
    let Ok(Some(state)) = AgentPairingState::load(&state_path) else {
        return Err(ActionableError::NotPaired);
    };
    if state.paired_holders.is_empty() {
        return Err(ActionableError::NotPaired);
    }
    Ok(state)
}

fn format_connect_error(state: &AgentPairingState, err: &RelayClientError) -> String {
    let offline_holders = state
        .paired_holders
        .iter()
        .map(|h| h.label.clone())
        .collect();
    format!(
        "{}\n({err})",
        ActionableError::NoHolderReachable { offline_holders }
    )
}

fn format_holder_error(login: &str, err: &RelayClientError) -> String {
    match err {
        RelayClientError::Refused(Refusal::HolderLocked) => {
            ActionableError::HolderLocked.to_string()
        }
        RelayClientError::Refused(Refusal::HolderStopped) => {
            ActionableError::HolderStopped.to_string()
        }
        RelayClientError::Refused(Refusal::RateLimited) => ActionableError::RateLimited.to_string(),
        RelayClientError::Refused(Refusal::DeniedByUser | Refusal::Unapproved) => {
            ActionableError::ApprovalDenied {
                login: login.to_owned(),
            }
            .to_string()
        }
        RelayClientError::Refused(Refusal::WaitingForUser) => ActionableError::ApprovalTimedOut {
            login: login.to_owned(),
        }
        .to_string(),
        RelayClientError::Refused(Refusal::HostNotAllowed { host }) => {
            ActionableError::HostNotAllowed {
                login: login.to_owned(),
                host: host.clone(),
            }
            .to_string()
        }
        RelayClientError::Refused(Refusal::AccessLevelInsufficient { required }) => {
            ActionableError::AccessInsufficient {
                login: login.to_owned(),
                required: format!("{required:?}"),
            }
            .to_string()
        }
        other => format!("holder request failed: {other}"),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Link {
            server: srv,
            code,
            ticket,
            label,
        } => {
            let state_path = AgentPairingState::default_path();
            let mut state = match AgentPairingState::load(&state_path) {
                Ok(Some(existing)) => existing,
                Ok(None) => match AgentPairingState::generate(srv.clone()) {
                    Ok(fresh) => fresh,
                    Err(err) => {
                        eprintln!("failed to initialize agent identity: {err}");
                        return ExitCode::FAILURE;
                    }
                },
                Err(err) => {
                    eprintln!("failed to load pairing state: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(s) = &srv {
                state.server_url = Some(s.clone());
            }
            let identity = match state.identity() {
                Ok(id) => id,
                Err(err) => {
                    eprintln!("invalid agent identity: {err}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(err) = state.save(&state_path) {
                eprintln!("failed to save pairing state: {err}");
                return ExitCode::FAILURE;
            }

            let resolved_ticket = match ticket.or_else(|| std::env::var("ORIEL_RELAY_TICKET").ok())
            {
                Some(t) => Some(t),
                None => {
                    if let (Some(srv_url), Ok(tok)) = (
                        state.server_url.as_deref(),
                        std::env::var("ORIEL_ACCESS_TOKEN"),
                    ) {
                        fetch_relay_ticket(srv_url, &tok).await.ok()
                    } else {
                        None
                    }
                }
            };
            match (
                state.server_url.as_deref(),
                code.as_deref(),
                resolved_ticket.as_deref(),
            ) {
                (Some(srv_url), Some(pair_code), Some(tok)) => {
                    let boot = match bootstrap_pairing_ticket(srv_url, tok).await {
                        Ok(b) => b,
                        Err(err) => {
                            eprintln!("pairing bootstrap failed: {err}");
                            return ExitCode::FAILURE;
                        }
                    };
                    let ws_base = http_to_ws_origin(srv_url);
                    let ws_url = format!(
                        "{ws_base}/api/v1/relay/pair/ws?ticket={}&code={pair_code}&role=agent",
                        boot.ws_ticket
                    );
                    match pair_over_ws(&ws_url, &identity, |words| {
                        println!("Compare these 5 words on your Oriel holder:");
                        println!("  {}", words.join(" "));
                    })
                    .await
                    {
                        Ok(peer) => {
                            let has_relay_token = boot.relay_token.is_some();
                            if let Err(err) = state
                                .add_holder_with_token(label.clone(), &peer, boot.relay_token)
                                .and_then(|()| state.save(&state_path))
                            {
                                eprintln!("failed to persist paired holder: {err}");
                                return ExitCode::FAILURE;
                            }
                            if has_relay_token {
                                println!(
                                    "Paired with `{label}` (relay token saved; `oriel run` requires no env vars)."
                                );
                            } else {
                                println!("Paired with `{label}`.");
                            }
                            ExitCode::SUCCESS
                        }
                        Err(err) => {
                            eprintln!("pairing failed: {err}");
                            ExitCode::FAILURE
                        }
                    }
                }
                _ => {
                    let target = state.server_url.as_deref().unwrap_or("oriel-server relay");
                    println!("Initialized hybrid agent identity (X-Wing + Ed25519/ML-DSA-65).");
                    println!("Target: {target}");
                    println!(
                        "Public key size: {} bytes (pass --server, --code, and --ticket to complete 5-word pairing).",
                        identity.public().kem_pk.len() + identity.public().sig_pk.len()
                    );
                    ExitCode::SUCCESS
                }
            }
        }
        Commands::Status { broker_uid } => {
            let report = run_doctor(broker_uid);
            println!("Oriel Agent Status");
            let state_path = AgentPairingState::default_path();
            if let Ok(Some(state)) = AgentPairingState::load(&state_path) {
                let names: Vec<&str> = state
                    .paired_holders
                    .iter()
                    .map(|h| h.label.as_str())
                    .collect();
                let list = if names.is_empty() {
                    String::new()
                } else {
                    format!(" [{}]", names.join(", "))
                };
                println!(
                    "Paired holders: {}{list} (server: {})",
                    state.paired_holders.len(),
                    state.server_url.as_deref().unwrap_or("not set")
                );
                if let Some(sock) = std::env::var("ORIEL_BROKER_SOCKET")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .or(state.broker_socket.clone())
                {
                    println!("Local broker socket: {sock}");
                }
                let relay_auth = if state.relay_tokens().is_empty() {
                    "manual (set ORIEL_ACCESS_TOKEN or re-run `oriel link`)"
                } else {
                    "ready (automatic relay-only token)"
                };
                println!("Relay auth: {relay_auth}");
            } else {
                println!("Paired holders: 0 (run `oriel link`)");
            }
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
        Commands::Run {
            relay_ws,
            program,
            args,
        } => run_command_with_holder(relay_ws, program, args).await,
        Commands::Tools => {
            let mcp = AgentMcpServer::new(Arc::new(LiveAgentMcpBackend { relay_ws: None }), None);
            match serde_json::to_string_pretty(&mcp.tool_definitions()) {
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
            relay_ws,
            broker_uid,
        } => {
            let mcp = AgentMcpServer::new(Arc::new(LiveAgentMcpBackend { relay_ws }), broker_uid);
            if let Err(err) = mcp.serve_stdio().await {
                eprintln!("oriel mcp stdio error: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

async fn run_command_with_holder(
    relay_ws: Option<String>,
    program: String,
    args: Vec<String>,
) -> ExitCode {
    let project_cfg = std::env::current_dir()
        .ok()
        .and_then(|cwd| ProjectConfig::load_from_dir(&cwd).ok().flatten())
        .map(|(_, cfg)| cfg);

    let needs_holder = project_cfg
        .as_ref()
        .is_some_and(|cfg| !cfg.logins.is_empty());

    let state = match load_paired_state() {
        Ok(st) => st,
        Err(err) => {
            if !needs_holder && relay_ws.is_none() && std::env::var("ORIEL_RELAY_WS").is_err() {
                return exec_direct(&program, &args).await;
            }
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };

    let holder = match connect_holder_with_failover(&state, relay_ws.as_deref()).await {
        Ok(client) => Arc::new(client),
        Err(err) => {
            eprintln!("{}", format_connect_error(&state, &err));
            return ExitCode::FAILURE;
        }
    };

    let mut run_id: RunId = [0u8; 16];
    if getrandom::fill(&mut run_id).is_err() {
        eprintln!("CSPRNG failure generating run id");
        return ExitCode::FAILURE;
    }

    let mut grants = match holder.begin(run_id, format!("oriel run {program}")).await {
        Ok(existing) => existing,
        Err(err) => {
            let _ = holder.end_run(run_id).await;
            eprintln!("{}", format_holder_error("login", &err));
            return ExitCode::FAILURE;
        }
    };

    let mut handle_extra_envs: HashMap<String, Vec<String>> = HashMap::new();

    if let Some(cfg) = &project_cfg
        && !cfg.logins.is_empty()
    {
        let found = match holder.find(String::new()).await {
            Ok(list) => list,
            Err(err) => {
                let _ = holder.end_run(run_id).await;
                eprintln!("{}", format_holder_error("login", &err));
                return ExitCode::FAILURE;
            }
        };

        let mut missing_wants = Vec::new();
        for want_login in &cfg.logins {
            if let Some(matched) = found
                .iter()
                .find(|f| f.name.eq_ignore_ascii_case(&want_login.name))
            {
                if !want_login.env_vars.is_empty() {
                    handle_extra_envs.insert(
                        matched.handle.as_str().to_owned(),
                        want_login.env_vars.clone(),
                    );
                }
                let wanted_access = if want_login.access == "read_write" {
                    AccessLevel::ReadWrite
                } else {
                    AccessLevel::Read
                };
                let already_satisfied = grants
                    .iter()
                    .any(|g| g.handle == matched.handle && g.access.allows(wanted_access));
                if !already_satisfied {
                    missing_wants.push(Want {
                        handle: matched.handle.clone(),
                        access: wanted_access,
                        host_hint: matched.hosts.first().cloned(),
                    });
                }
            }
        }

        if !missing_wants.is_empty() {
            match holder
                .ask(Some(run_id), missing_wants, format!("oriel run {program}"))
                .await
            {
                Ok(approved) => {
                    for g in approved {
                        if let Some(existing) = grants.iter_mut().find(|e| e.handle == g.handle) {
                            *existing = g;
                        } else {
                            grants.push(g);
                        }
                    }
                }
                Err(err) => {
                    let login_label = cfg
                        .logins
                        .first()
                        .map_or_else(|| "login".to_owned(), |l| l.name.clone());
                    let _ = holder.end_run(run_id).await;
                    eprintln!("{}", format_holder_error(&login_label, &err));
                    return ExitCode::FAILURE;
                }
            }
        }
    }

    if needs_holder && grants.is_empty() {
        let _ = holder.end_run(run_id).await;
        eprintln!(
            "{}",
            ActionableError::ApprovalDenied {
                login: project_cfg
                    .as_ref()
                    .and_then(|c| c.logins.first())
                    .map_or_else(|| "login".to_owned(), |l| l.name.clone()),
            }
        );
        return ExitCode::FAILURE;
    }

    let approved_hosts: Vec<String> = grants
        .iter()
        .flat_map(|g| g.hosts.iter().cloned())
        .collect();
    let run_placeholders: Vec<String> = grants.iter().map(|g| g.placeholder.clone()).collect();

    let proxy = match RunProxy::start_with_placeholders(
        run_id,
        approved_hosts,
        run_placeholders,
        Arc::clone(&holder) as Arc<dyn HolderClient>,
    )
    .await
    {
        Ok(p) => p,
        Err(err) => {
            let _ = holder.end_run(run_id).await;
            eprintln!("failed to start loopback proxy: {err}");
            return ExitCode::FAILURE;
        }
    };

    let ca_path = std::env::temp_dir().join(format!("oriel-run-ca-{}.pem", hex::encode(run_id)));
    if let Err(err) = std::fs::write(&ca_path, proxy.ca_pem()) {
        proxy.shutdown();
        let _ = holder.end_run(run_id).await;
        eprintln!("failed to write run CA certificate: {err}");
        return ExitCode::FAILURE;
    }

    let merged_no_proxy = merge_no_proxy(
        std::env::var("NO_PROXY")
            .ok()
            .or_else(|| std::env::var("no_proxy").ok())
            .as_deref(),
    );

    let mut base_url_proxies = Vec::new();
    let mut cmd = tokio::process::Command::new(&program);
    cmd.args(&args)
        .env("HTTP_PROXY", proxy.proxy_url())
        .env("HTTPS_PROXY", proxy.proxy_url())
        .env("ALL_PROXY", proxy.proxy_url())
        .env("http_proxy", proxy.proxy_url())
        .env("https_proxy", proxy.proxy_url())
        .env("NO_PROXY", &merged_no_proxy)
        .env("no_proxy", &merged_no_proxy)
        .env("SSL_CERT_FILE", &ca_path)
        .env("NODE_EXTRA_CA_CERTS", &ca_path)
        .env("REQUESTS_CA_BUNDLE", &ca_path)
        .env("CURL_CA_BUNDLE", &ca_path)
        .env("GIT_SSL_CAINFO", &ca_path);

    for grant in &grants {
        for var in &grant.env_vars {
            cmd.env(var, &grant.placeholder);
        }
        if let Some(extra) = handle_extra_envs.get(grant.handle.as_str()) {
            for var in extra {
                cmd.env(var, &grant.placeholder);
            }
        }
        if !grant.base_url_env_vars.is_empty()
            && let Some(first_host) = grant.hosts.first()
            && let Ok(local) = LocalBaseUrlProxy::start(
                run_id,
                first_host.clone(),
                443,
                Arc::clone(&holder) as Arc<dyn HolderClient>,
            )
            .await
        {
            let url = local.base_url();
            for var in &grant.base_url_env_vars {
                cmd.env(var, &url);
            }
            base_url_proxies.push(local);
        }
    }

    let exit_code = match cmd.status().await {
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
    };

    for p in base_url_proxies {
        p.shutdown();
    }
    proxy.shutdown();
    let _ = std::fs::remove_file(&ca_path);
    let _ = holder.end_run(run_id).await;
    exit_code
}

async fn exec_direct(program: &str, args: &[String]) -> ExitCode {
    match tokio::process::Command::new(program)
        .args(args)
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
