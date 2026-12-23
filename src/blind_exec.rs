//! Allowlisted Blind Subprocess Runner (`oriel run` & MCP `blind_exec`, Task 4.1 `[MASTER-ONLY]`).
//!
//! Security invariants:
//! 1. Hardcoded deny-list of general-purpose shells and interpreters (`sh`, `bash`,
//!    `python`, `python3`, `node`, `perl`, `ruby`, `curl`, etc.) ALWAYS rejected
//!    in agent mode BEFORE secret resolution or process spawn.
//! 2. Per-grant explicit binary allowlist enforced by canonical basename.
//! 3. Injects secrets via child environment variables or sealed `0600` temp files
//!    (overwritten with zeros and unlinked immediately on child exit).
//! 4. Streams both `stdout` and `stderr` concurrently through [`MultiEncodingRedactor`]
//!    with sliding chunk-boundary overlap so reflected secrets in CLI errors never leak.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::{io::AsyncReadExt, process::Command};
use zeroize::Zeroizing;

use crate::{
    handles::{HandleError, PkRef, VaultBackend},
    policy::{GrantOperation, PolicyEngine, PolicyError},
    redactor::{MultiEncodingRedactor, RedactorError},
};

/// Hardcoded deny-list of shells, interpreters, and arbitrary-network/exec launchers
/// that MUST NEVER receive blind env secrets in agent mode.
pub const DENIED_INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "fish",
    "ash",
    "ksh",
    "csh",
    "tcsh",
    "pwsh",
    "powershell",
    "cmd",
    "cmd.exe",
    "python",
    "python2",
    "python3",
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "irb",
    "php",
    "lua",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "env",
    "xargs",
    "eval",
    "exec",
    "printenv",
    "cat",
    "head",
    "tail",
    "od",
    "xxd",
    "hexdump",
    "base64",
    "strings",
];

#[derive(Debug, Error)]
pub enum BlindExecError {
    #[error("binary '{binary}' is denied or not allowlisted for blind_exec")]
    BinaryNotAllowlisted { binary: String },

    #[error("invalid secret injection reference '{0}' (expected pk_ref:<id>:<field>)")]
    InvalidSecretRef(String),

    #[error("invalid environment variable name '{0}'")]
    InvalidEnvName(String),

    #[error(transparent)]
    Policy(#[from] PolicyError),

    #[error(transparent)]
    Handle(#[from] HandleError),

    #[error(transparent)]
    Redactor(#[from] RedactorError),

    #[error("subprocess execution failed: {0}")]
    Process(String),

    #[error("subprocess timed out after {timeout_ms} ms")]
    TimedOut { timeout_ms: u64 },
}

/// Request payload for `blind_exec`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlindExecRequest {
    /// Executable name or path (must be allowlisted in active grant and NOT an interpreter).
    pub binary: String,
    #[serde(default)]
    pub args: Vec<String>,
    /// Map of `ENV_VAR_NAME -> "pk_ref:<id>:<field>"` injected strictly into child env.
    #[serde(default)]
    pub env_secrets: BTreeMap<String, String>,
    /// Map of `ENV_VAR_NAME -> "pk_ref:<id>:<field>"` written to a sealed `0600` temp file
    /// whose path is passed in `ENV_VAR_NAME` (zeroized & unlinked on exit).
    #[serde(default)]
    pub file_secrets: BTreeMap<String, String>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Redacted subprocess output returned to the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlindExecResponse {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub redaction_count: usize,
}

/// Check whether `binary` is permitted by `allowed_binaries` and NOT in [`DENIED_INTERPRETERS`].
pub fn validate_exec_binary(
    binary: &str,
    allowed_binaries: &[String],
) -> Result<String, BlindExecError> {
    let trimmed = binary.trim();
    if trimmed.is_empty() {
        return Err(BlindExecError::BinaryNotAllowlisted {
            binary: trimmed.to_owned(),
        });
    }
    let basename = Path::new(trimmed)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if basename.is_empty() || is_denied_interpreter(&basename) {
        return Err(BlindExecError::BinaryNotAllowlisted {
            binary: trimmed.to_owned(),
        });
    }

    let allowlisted = allowed_binaries.iter().any(|allowed| {
        let a = allowed.trim();
        a == trimmed
            || Path::new(a)
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|ab| ab.eq_ignore_ascii_case(&basename))
    });

    if !allowlisted {
        return Err(BlindExecError::BinaryNotAllowlisted {
            binary: trimmed.to_owned(),
        });
    }

    Ok(basename)
}

fn is_denied_interpreter(basename: &str) -> bool {
    let base_no_ver = basename.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    DENIED_INTERPRETERS
        .iter()
        .any(|&d| basename == d || base_no_ver == d)
}

fn parse_secret_ref(raw: &str) -> Result<(PkRef, String), BlindExecError> {
    let trimmed = raw.trim();
    let Some(after) = trimmed.strip_prefix("pk_ref:") else {
        return Err(BlindExecError::InvalidSecretRef(raw.to_owned()));
    };
    let Some((id, field)) = after.split_once(':') else {
        return Err(BlindExecError::InvalidSecretRef(raw.to_owned()));
    };
    let handle = PkRef::parse(&format!("pk_ref:{id}"))?;
    if field.is_empty()
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(BlindExecError::Handle(HandleError::InvalidFieldReference));
    }
    Ok((handle, field.to_owned()))
}

fn validate_env_name(name: &str) -> Result<(), BlindExecError> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || name.as_bytes()[0].is_ascii_digit()
    {
        return Err(BlindExecError::InvalidEnvName(name.to_owned()));
    }
    // Never allow overriding dynamic linker or shell preload variables!
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LD_") || upper.starts_with("DYLD_") || upper == "PATH" || upper == "IFS" {
        return Err(BlindExecError::InvalidEnvName(name.to_owned()));
    }
    Ok(())
}

/// RAII guard for sealed `0600` secret files that zeroes contents and unlinks on drop.
struct SealedTempFile {
    path: PathBuf,
    len: usize,
}

impl SealedTempFile {
    fn create(data: &[u8]) -> Result<Self, BlindExecError> {
        let path = std::env::temp_dir().join(format!("oriel-secret-{}.tmp", uuid::Uuid::new_v4()));
        #[cfg(unix)]
        {
            use std::{io::Write, os::unix::fs::OpenOptionsExt};
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|e| {
                    BlindExecError::Process(format!("failed to create secret file: {e}"))
                })?;
            f.write_all(data).map_err(|e| {
                BlindExecError::Process(format!("failed to write secret file: {e}"))
            })?;
            f.sync_all()
                .map_err(|e| BlindExecError::Process(format!("failed to sync secret file: {e}")))?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&path, data).map_err(|e| {
                BlindExecError::Process(format!("failed to write secret file: {e}"))
            })?;
        }
        Ok(Self {
            path,
            len: data.len(),
        })
    }
}

impl Drop for SealedTempFile {
    fn drop(&mut self) {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
            use std::io::Write;
            let zeros = vec![0u8; self.len.max(64)];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Allowlisted Blind Subprocess Runner.
#[derive(Clone)]
pub struct BlindExecRunner {
    vault: Arc<dyn VaultBackend>,
    policy: PolicyEngine,
}

impl BlindExecRunner {
    pub fn new(vault: Arc<dyn VaultBackend>, policy: PolicyEngine) -> Self {
        Self { vault, policy }
    }

    pub async fn execute(
        &self,
        req: &BlindExecRequest,
    ) -> Result<BlindExecResponse, BlindExecError> {
        let now_ms = chrono::Utc::now().timestamp_millis();

        // 1. Validate binary against hardcoded interpreter deny-list & grant allowlist BEFORE
        //    resolving ANY secret or touching the vault!
        let binary_name = validate_exec_binary(&req.binary, &self.policy.grant().allowed_binaries)?;

        // 2. Parse & authorize all referenced secret handles.
        let mut env_refs = Vec::new();
        for (env_name, ref_str) in &req.env_secrets {
            validate_env_name(env_name)?;
            env_refs.push((env_name.clone(), parse_secret_ref(ref_str)?));
        }
        let mut file_refs = Vec::new();
        for (env_name, ref_str) in &req.file_secrets {
            validate_env_name(env_name)?;
            file_refs.push((env_name.clone(), parse_secret_ref(ref_str)?));
        }

        let mut first_handle: Option<PkRef> = None;
        for (_, (handle, _)) in env_refs.iter().chain(file_refs.iter()) {
            let meta = self.vault.get_metadata(handle).await?;
            self.policy
                .authorize_operation(GrantOperation::Exec, Some(&meta), &binary_name, now_ms)
                .await?;
            if first_handle.is_none() {
                first_handle = Some(handle.clone());
            }
        }
        if first_handle.is_none() {
            self.policy
                .authorize_operation(GrantOperation::Exec, None, &binary_name, now_ms)
                .await?;
        }

        // 3. Resolve secrets strictly into Zeroizing buffers.
        let mut env_values: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(env_refs.len());
        let mut sealed_files: Vec<(String, SealedTempFile)> = Vec::with_capacity(file_refs.len());
        let mut redactor_secrets: Vec<Zeroizing<String>> = Vec::new();

        for (env_name, (handle, field)) in &env_refs {
            let val = self.vault.resolve_field(handle, field).await?;
            redactor_secrets.push(val.clone());
            env_values.push((env_name.clone(), val));
        }
        for (env_name, (handle, field)) in &file_refs {
            let val = self.vault.resolve_field(handle, field).await?;
            let temp = SealedTempFile::create(val.as_bytes())?;
            redactor_secrets.push(val);
            sealed_files.push((env_name.clone(), temp));
        }

        let redactor = Arc::new(MultiEncodingRedactor::from_secrets(&redactor_secrets)?);
        drop(redactor_secrets);

        // 4. Spawn child process with piped stdout/stderr.
        let mut cmd = Command::new(&req.binary);
        cmd.args(&req.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for (k, v) in &env_values {
            cmd.env(k, v.as_str());
        }
        for (k, file) in &sealed_files {
            cmd.env(k, &file.path);
        }

        let mut child = cmd.spawn().map_err(|err| {
            let (scrubbed, _) = redactor.redact_str(&err.to_string());
            BlindExecError::Process(scrubbed)
        })?;
        // Zeroize env secret copies immediately after fork/exec!
        drop(env_values);

        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| BlindExecError::Process("missing stdout pipe".to_owned()))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| BlindExecError::Process("missing stderr pipe".to_owned()))?;

        let red_out = Arc::clone(&redactor);
        let stdout_task =
            tokio::spawn(async move { drain_and_redact(stdout_pipe, &red_out).await });
        let red_err = Arc::clone(&redactor);
        let stderr_task =
            tokio::spawn(async move { drain_and_redact(stderr_pipe, &red_err).await });

        let timeout_ms = req.timeout_ms.unwrap_or(30_000).clamp(500, 300_000);
        let status =
            match tokio::time::timeout(Duration::from_millis(timeout_ms), child.wait()).await {
                Ok(Ok(status)) => status,
                Ok(Err(err)) => {
                    let (scrubbed, _) = redactor.redact_str(&err.to_string());
                    return Err(BlindExecError::Process(scrubbed));
                }
                Err(_) => {
                    let _ = child.kill().await;
                    return Err(BlindExecError::TimedOut { timeout_ms });
                }
            };

        // Sealed temp files are zeroed & unlinked as soon as `sealed_files` drops here.
        drop(sealed_files);

        let (stdout_bytes, out_redactions) = stdout_task
            .await
            .map_err(|e| BlindExecError::Process(e.to_string()))?
            .map_err(|e| BlindExecError::Process(e.to_string()))?;
        let (stderr_bytes, err_redactions) = stderr_task
            .await
            .map_err(|e| BlindExecError::Process(e.to_string()))?
            .map_err(|e| BlindExecError::Process(e.to_string()))?;

        let total_redactions = out_redactions.saturating_add(err_redactions);
        let decision = if total_redactions > 0 {
            "redacted"
        } else {
            "allow"
        };
        self.policy.audit().record(
            self.policy.grant().principal_id,
            first_handle.as_ref(),
            "blind_exec",
            Some(&binary_name),
            decision,
            u32::try_from(total_redactions).unwrap_or(u32::MAX),
            chrono::Utc::now().timestamp_millis(),
        );

        Ok(BlindExecResponse {
            exit_code: status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
            stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            redaction_count: total_redactions,
        })
    }
}

async fn drain_and_redact<R: AsyncReadExt + Unpin>(
    mut reader: R,
    redactor: &MultiEncodingRedactor,
) -> std::io::Result<(Vec<u8>, usize)> {
    let mut stream_redactor = redactor.stream_writer(Vec::new());
    let mut buf = [0u8; 4096];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        stream_redactor.write_chunk(&buf[..n])?;
    }
    stream_redactor.finish()
}
