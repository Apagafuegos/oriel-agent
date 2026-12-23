//! Opaque Secret Handles (`pk_ref:<id>`), strictly non-secret metadata DTOs,
//! and Blind Secret / Ed25519 SSH Keypair generation (Tasks 2.1 & 2.2).
//!
//! Plaintext secret bytes NEVER appear in [`SecretMetadata`] or [`BlindGenerateResult`].

use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex, MutexGuard},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use ed25519_dalek::SigningKey;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Required prefix for every opaque secret handle.
pub const PK_REF_PREFIX: &str = "pk_ref:";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum HandleError {
    #[error("invalid opaque handle format (expected pk_ref:<id>)")]
    InvalidHandle,

    #[error("invalid field reference")]
    InvalidFieldReference,

    #[error("handle not found")]
    NotFound,

    #[error("invalid generation policy: {0}")]
    InvalidPolicy(String),

    #[error("vault backend error: {0}")]
    Backend(String),
}

/// Validated opaque handle (`pk_ref:<id>`).
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(transparent)]
pub struct PkRef(String);

impl PkRef {
    pub fn parse(raw: &str) -> Result<Self, HandleError> {
        let trimmed = raw.trim();
        let Some(id) = trimmed.strip_prefix(PK_REF_PREFIX) else {
            return Err(HandleError::InvalidHandle);
        };
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(HandleError::InvalidHandle);
        }
        Ok(Self(trimmed.to_owned()))
    }

    pub fn new_random() -> Self {
        Self(format!("{PK_REF_PREFIX}{}", Uuid::new_v4().simple()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PkRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Supported vault item kinds exposed to agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    Login,
    ApiKey,
    SshKey,
    Custom,
}

/// Strictly metadata-only view of a secret item. Structurally contains ZERO secret values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretMetadata {
    pub handle: PkRef,
    pub label: String,
    pub kind: SecretKind,
    pub fields: Vec<String>,
    pub allowed_domains: Vec<String>,
    pub tags: Vec<String>,
    #[serde(default)]
    pub reprompt_master_password: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_fingerprint_sha256: Option<String>,
}

/// Specification for blind secret generation inside the trusted vault boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GenerationSpec {
    Password {
        #[serde(default = "default_password_len")]
        length: usize,
        #[serde(default = "default_true")]
        symbols: bool,
    },
    Passphrase {
        #[serde(default = "default_word_count")]
        words: usize,
    },
    ApiToken {
        #[serde(default = "default_token_bytes")]
        bytes: usize,
    },
    SshEd25519,
}

const fn default_password_len() -> usize {
    32
}

const fn default_true() -> bool {
    true
}

const fn default_word_count() -> usize {
    6
}

const fn default_token_bytes() -> usize {
    32
}

/// Request payload for `generate_and_store_secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlindGenerateRequest {
    pub label: String,
    pub kind: SecretKind,
    pub policy: GenerationSpec,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Strictly non-secret response from `generate_and_store_secret`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlindGenerateResult {
    pub handle: PkRef,
    pub label: String,
    pub kind: SecretKind,
    pub fields: Vec<String>,
    pub allowed_domains: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_fingerprint_sha256: Option<String>,
}

/// Trusted vault boundary interface (backed by `oriel-desktop` Noise-XX IPC or `oriel-vaultd`).
#[async_trait::async_trait]
pub trait VaultBackend: Send + Sync {
    async fn list_handles(
        &self,
        query: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Vec<SecretMetadata>, HandleError>;

    async fn get_metadata(&self, handle: &PkRef) -> Result<SecretMetadata, HandleError>;

    /// Resolve a single authorized field strictly into a zeroizing buffer for the duration
    /// of a blind proxy / blind exec call. Never exposed directly to MCP callers!
    async fn resolve_field(
        &self,
        handle: &PkRef,
        field: &str,
    ) -> Result<Zeroizing<String>, HandleError>;

    /// Generate a secret strictly inside the vault boundary and return metadata only.
    async fn generate_and_store(
        &self,
        request: &BlindGenerateRequest,
    ) -> Result<BlindGenerateResult, HandleError>;
}

// ---------------------------------------------------------------------------
// Reference in-memory vault backend (for tests, local dev & headless vaultd)
// ---------------------------------------------------------------------------

struct StoredVaultEntry {
    metadata: SecretMetadata,
    fields: BTreeMap<String, Zeroizing<String>>,
}

/// In-memory zeroizing vault backend implementing CSPRNG blind generation
/// (passwords, passphrases, API tokens, and OpenSSH Ed25519 keypairs).
#[derive(Clone, Default)]
pub struct InMemoryVaultBackend {
    entries: Arc<Mutex<BTreeMap<PkRef, StoredVaultEntry>>>,
}

impl InMemoryVaultBackend {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<PkRef, StoredVaultEntry>> {
        match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Seed an entry with explicit secret fields (used by tests and `oriel-vaultd` loader).
    pub fn insert_item(
        &self,
        mut metadata: SecretMetadata,
        secret_fields: BTreeMap<String, String>,
    ) -> PkRef {
        metadata.fields = secret_fields.keys().cloned().collect();
        metadata.allowed_domains = metadata
            .allowed_domains
            .into_iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .collect();
        let handle = metadata.handle.clone();
        let fields = secret_fields
            .into_iter()
            .map(|(k, v)| (k, Zeroizing::new(v)))
            .collect();
        self.lock()
            .insert(handle.clone(), StoredVaultEntry { metadata, fields });
        handle
    }
}

#[async_trait::async_trait]
impl VaultBackend for InMemoryVaultBackend {
    async fn list_handles(
        &self,
        query: Option<&str>,
        domain: Option<&str>,
    ) -> Result<Vec<SecretMetadata>, HandleError> {
        let q = query.map(|s| s.trim().to_ascii_lowercase());
        let d = domain.map(|s| s.trim().to_ascii_lowercase());

        let guard = self.lock();
        let mut results = Vec::new();
        for entry in guard.values() {
            let meta = &entry.metadata;
            if let Some(ref q_val) = q
                && !q_val.is_empty()
            {
                let in_label = meta.label.to_ascii_lowercase().contains(q_val);
                let in_tags = meta
                    .tags
                    .iter()
                    .any(|t| t.to_ascii_lowercase().contains(q_val));
                let in_domains = meta
                    .allowed_domains
                    .iter()
                    .any(|dom| dom.to_ascii_lowercase().contains(q_val));
                if !in_label && !in_tags && !in_domains {
                    continue;
                }
            }
            if let Some(ref d_val) = d
                && !d_val.is_empty()
                && !meta
                    .allowed_domains
                    .iter()
                    .any(|dom| domain_matches(dom, d_val))
            {
                continue;
            }
            results.push(meta.clone());
        }
        Ok(results)
    }

    async fn get_metadata(&self, handle: &PkRef) -> Result<SecretMetadata, HandleError> {
        self.lock()
            .get(handle)
            .map(|entry| entry.metadata.clone())
            .ok_or(HandleError::NotFound)
    }

    async fn resolve_field(
        &self,
        handle: &PkRef,
        field: &str,
    ) -> Result<Zeroizing<String>, HandleError> {
        let guard = self.lock();
        let entry = guard.get(handle).ok_or(HandleError::NotFound)?;
        entry
            .fields
            .get(field)
            .cloned()
            .ok_or(HandleError::InvalidFieldReference)
    }

    async fn generate_and_store(
        &self,
        request: &BlindGenerateRequest,
    ) -> Result<BlindGenerateResult, HandleError> {
        let label = request.label.trim().to_owned();
        if label.is_empty() || label.len() > 128 {
            return Err(HandleError::InvalidPolicy(
                "label must be 1..=128 characters".to_owned(),
            ));
        }

        let handle = PkRef::new_random();
        let allowed_domains: Vec<String> = request
            .allowed_domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();

        let mut fields = BTreeMap::new();
        let mut ssh_public_key = None;
        let mut ssh_fingerprint_sha256 = None;

        match request.policy {
            GenerationSpec::Password { length, symbols } => {
                if !(12..=128).contains(&length) {
                    return Err(HandleError::InvalidPolicy(
                        "password length must be 12..=128".to_owned(),
                    ));
                }
                let pw = generate_random_password(length, symbols)?;
                fields.insert("password".to_owned(), pw);
            }
            GenerationSpec::Passphrase { words } => {
                if !(4..=12).contains(&words) {
                    return Err(HandleError::InvalidPolicy(
                        "passphrase words must be 4..=12".to_owned(),
                    ));
                }
                let phrase = generate_random_passphrase(words)?;
                fields.insert("password".to_owned(), phrase);
            }
            GenerationSpec::ApiToken { bytes } => {
                if !(16..=64).contains(&bytes) {
                    return Err(HandleError::InvalidPolicy(
                        "API token entropy must be 16..=64 bytes".to_owned(),
                    ));
                }
                let mut raw = Zeroizing::new(vec![0u8; bytes]);
                getrandom::fill(&mut raw)
                    .map_err(|e| HandleError::Backend(format!("CSPRNG failed: {e}")))?;
                fields.insert("token".to_owned(), Zeroizing::new(hex::encode(&*raw)));
            }
            GenerationSpec::SshEd25519 => {
                let mut seed = Zeroizing::new([0u8; 32]);
                getrandom::fill(&mut *seed)
                    .map_err(|e| HandleError::Backend(format!("CSPRNG failed: {e}")))?;
                let sk = SigningKey::from_bytes(&seed);
                let vk = sk.verifying_key();
                let (openssh_pub, fp) = format_openssh_ed25519_public_key(vk.as_bytes(), &label);
                fields.insert("private_key".to_owned(), Zeroizing::new(hex::encode(*seed)));
                ssh_public_key = Some(openssh_pub);
                ssh_fingerprint_sha256 = Some(fp);
            }
        }

        let field_names: Vec<String> = fields.keys().cloned().collect();
        let metadata = SecretMetadata {
            handle: handle.clone(),
            label: label.clone(),
            kind: request.kind,
            fields: field_names.clone(),
            allowed_domains: allowed_domains.clone(),
            tags: request.tags.clone(),
            reprompt_master_password: false,
            ssh_public_key: ssh_public_key.clone(),
            ssh_fingerprint_sha256: ssh_fingerprint_sha256.clone(),
        };

        self.lock()
            .insert(handle.clone(), StoredVaultEntry { metadata, fields });

        Ok(BlindGenerateResult {
            handle,
            label,
            kind: request.kind,
            fields: field_names,
            allowed_domains,
            ssh_public_key,
            ssh_fingerprint_sha256,
        })
    }
}

/// Match an allowed domain pattern (`example.com` or `*.example.com`) against a lowercase host.
pub fn domain_matches(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat.is_empty() || h.is_empty() {
        return false;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        // `*.example.com` matches `sub.example.com` (strict subdomain, never bare `evil-example.com`).
        if suffix.is_empty() || !suffix.contains('.') {
            return false;
        }
        h.ends_with(&format!(".{suffix}")) && h.len() > suffix.len() + 1
    } else {
        pat == h
    }
}

fn generate_random_password(
    length: usize,
    symbols: bool,
) -> Result<Zeroizing<String>, HandleError> {
    const ALNUM: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}";
    let mut alphabet = ALNUM.to_vec();
    if symbols {
        alphabet.extend_from_slice(SYMBOLS);
    }
    let limit = (256 / alphabet.len()) * alphabet.len();
    let mut out = Zeroizing::new(String::with_capacity(length));
    let mut buf = Zeroizing::new([0u8; 64]);
    while out.len() < length {
        getrandom::fill(&mut *buf)
            .map_err(|e| HandleError::Backend(format!("CSPRNG failed: {e}")))?;
        for &b in buf.iter() {
            if usize::from(b) < limit {
                out.push(alphabet[usize::from(b) % alphabet.len()] as char);
                if out.len() == length {
                    break;
                }
            }
        }
    }
    Ok(out)
}

fn generate_random_passphrase(words: usize) -> Result<Zeroizing<String>, HandleError> {
    const WORDS: &[&str] = &[
        "anchor", "beacon", "cedar", "delta", "ember", "falcon", "glacier", "harbor", "indigo",
        "jasper", "kestrel", "lantern", "marble", "nebula", "obsidian", "prism", "quartz",
        "redwood", "solstice", "timber", "umbra", "velvet", "willow", "xenon", "yarrow", "zephyr",
        "acorn", "basalt", "cobalt", "drift", "flint", "garnet",
    ];
    let mut out = Zeroizing::new(String::new());
    let mut buf = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *buf).map_err(|e| HandleError::Backend(format!("CSPRNG failed: {e}")))?;
    for idx in 0..words {
        if idx > 0 {
            out.push('-');
        }
        let w = WORDS[usize::from(buf[idx % buf.len()]) % WORDS.len()];
        out.push_str(w);
    }
    Ok(out)
}

/// Format an Ed25519 verifying key in standard OpenSSH wire format (`ssh-ed25519 AAAA...`)
/// and compute its `SHA256:<base64>` fingerprint (identical to `ssh-keygen -lf`).
pub fn format_openssh_ed25519_public_key(pk_bytes: &[u8; 32], comment: &str) -> (String, String) {
    let key_type = b"ssh-ed25519";
    let mut blob = Vec::with_capacity(4 + key_type.len() + 4 + 32);
    blob.extend_from_slice(&(key_type.len() as u32).to_be_bytes());
    blob.extend_from_slice(key_type);
    blob.extend_from_slice(&(pk_bytes.len() as u32).to_be_bytes());
    blob.extend_from_slice(pk_bytes);

    let b64 = STANDARD.encode(&blob);
    let safe_comment: String = comment
        .chars()
        .filter(|c| !c.is_control() && !c.is_whitespace())
        .take(48)
        .collect();
    let pub_line = if safe_comment.is_empty() {
        format!("ssh-ed25519 {b64}")
    } else {
        format!("ssh-ed25519 {b64} {safe_comment}")
    };

    let digest = Sha256::digest(&blob);
    let fp = format!(
        "SHA256:{}",
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
    );
    (pub_line, fp)
}
