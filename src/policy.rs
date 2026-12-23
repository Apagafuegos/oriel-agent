//! Scoped `AgentGrant` capability policy engine, fail-closed GRL revocation,
//! HITL approval broker, and tamper-evident SHA-512 metadata-only audit log
//! (Tasks 1.2 & 4.3 `[MASTER-ONLY]`).

use std::{
    collections::{BTreeSet, HashMap},
    sync::{Arc, Mutex, MutexGuard},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use thiserror::Error;
use uuid::Uuid;

use crate::handles::{PkRef, SecretMetadata, domain_matches};

/// Domain prefix matching `oriel-server` `/api/v1/agents/audit` hash-chain convention.
pub const AUDIT_HASH_DOMAIN: &[u8] = b"pk-agent-audit-v1";

/// Genesis previous hash for a user's audit chain.
pub const GENESIS_AUDIT_HASH: [u8; 64] = [0u8; 64];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantOperation {
    List,
    Generate,
    Http,
    Exec,
    BrowserFill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalMode {
    Always,
    FirstUse,
    AutoWithinPolicy,
}

/// Scoped capability grant authorizing an agent principal for specific handles,
/// domains, binaries, operations, TTL, and usage budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentGrant {
    pub grant_id: Uuid,
    pub principal_id: Uuid,
    pub allowed_handles: Vec<PkRef>,
    pub allowed_domains: Vec<String>,
    pub allowed_binaries: Vec<String>,
    pub operations: Vec<GrantOperation>,
    pub approval_mode: ApprovalMode,
    pub expires_at_ms: i64,
    pub max_uses: Option<u32>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("agent principal has been revoked")]
    PrincipalRevoked,

    #[error("agent grant has been revoked")]
    GrantRevoked,

    #[error("revocation lease expired (fail-closed)")]
    RevocationLeaseExpired,

    #[error("grant expired")]
    GrantExpired,

    #[error("grant usage budget exhausted")]
    GrantBudgetExhausted,

    #[error("operation not authorized by active grant")]
    OperationNotPermitted,

    #[error("secret handle not authorized by active grant")]
    HandleNotPermitted,

    #[error("target host '{host}' violates allowed_domains binding")]
    DomainBindingViolation { host: String },

    #[error("binary '{binary}' is not allowlisted for blind_exec")]
    BinaryNotAllowlisted { binary: String },

    #[error("user denied HITL approval request")]
    UserDenied,
}

/// Local Grant Revocation List (GRL) cache enforcing instant revocation and
/// fail-closed behavior once `lease_expires_at_ms` passes without server refresh.
#[derive(Clone, Default)]
pub struct RevocationCache {
    inner: Arc<Mutex<RevocationState>>,
}

#[derive(Default)]
struct RevocationState {
    revoked_principals: BTreeSet<Uuid>,
    revoked_grants: BTreeSet<Uuid>,
    lease_expires_at_ms: i64,
}

impl RevocationCache {
    pub fn with_lease(lease_expires_at_ms: i64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RevocationState {
                revoked_principals: BTreeSet::new(),
                revoked_grants: BTreeSet::new(),
                lease_expires_at_ms,
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, RevocationState> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn refresh_lease(&self, new_lease_expires_at_ms: i64) {
        self.lock().lease_expires_at_ms = new_lease_expires_at_ms;
    }

    pub fn revoke_principal(&self, principal_id: Uuid) {
        self.lock().revoked_principals.insert(principal_id);
    }

    pub fn revoke_grant(&self, grant_id: Uuid) {
        self.lock().revoked_grants.insert(grant_id);
    }

    pub fn check(
        &self,
        principal_id: Uuid,
        grant_id: Uuid,
        now_ms: i64,
    ) -> Result<(), PolicyError> {
        let state = self.lock();
        if state.revoked_principals.contains(&principal_id) {
            return Err(PolicyError::PrincipalRevoked);
        }
        if state.revoked_grants.contains(&grant_id) {
            return Err(PolicyError::GrantRevoked);
        }
        if now_ms >= state.lease_expires_at_ms {
            return Err(PolicyError::RevocationLeaseExpired);
        }
        Ok(())
    }
}

/// Desktop Human-in-the-Loop (HITL) approval prompt context (metadata only, zero secrets!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub principal_id: Uuid,
    pub grant_id: Uuid,
    pub handle: Option<PkRef>,
    pub label: Option<String>,
    pub operation: GrantOperation,
    pub target: String,
}

/// Pluggable HITL approval broker (implemented by `oriel-desktop` IPC in production).
#[async_trait::async_trait]
pub trait ApprovalBroker: Send + Sync {
    async fn request_approval(&self, req: &ApprovalRequest) -> bool;
}

/// Test/headless broker that always approves.
#[derive(Debug, Clone, Copy, Default)]
pub struct AlwaysApproveBroker;

#[async_trait::async_trait]
impl ApprovalBroker for AlwaysApproveBroker {
    async fn request_approval(&self, _req: &ApprovalRequest) -> bool {
        true
    }
}

/// Test broker that always denies (simulating user rejection / timeout).
#[derive(Debug, Clone, Copy, Default)]
pub struct AlwaysDenyBroker;

#[async_trait::async_trait]
impl ApprovalBroker for AlwaysDenyBroker {
    async fn request_approval(&self, _req: &ApprovalRequest) -> bool {
        false
    }
}

/// Tamper-evident metadata-only audit event matching `oriel-server`'s `/api/v1/agents/audit` schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub seq: i64,
    pub principal_id: String,
    pub pk_ref: Option<String>,
    pub operation: String,
    pub target_host: Option<String>,
    pub decision: String,
    pub redaction_count: u32,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
    pub timestamp_ms: i64,
}

/// Append-only SHA-512 hash-chained metadata audit log.
#[derive(Clone, Default)]
pub struct AuditLog {
    entries: Arc<Mutex<Vec<AuditEntry>>>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Vec<AuditEntry>> {
        match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        principal_id: Uuid,
        pk_ref: Option<&PkRef>,
        operation: &str,
        target_host: Option<&str>,
        decision: &str,
        redaction_count: u32,
        timestamp_ms: i64,
    ) -> AuditEntry {
        let mut guard = self.lock();
        let seq = (guard.len() as i64) + 1;
        let prev_bytes = guard
            .last()
            .and_then(|e| hex::decode(&e.entry_hash_hex).ok())
            .unwrap_or_else(|| GENESIS_AUDIT_HASH.to_vec());

        let principal_str = principal_id.to_string();
        let pk_ref_str = pk_ref.map(|r| r.as_str().to_owned());
        let target_str = target_host.map(ToOwned::to_owned);

        let entry_hash = compute_entry_hash(
            &prev_bytes,
            &principal_str,
            pk_ref_str.as_deref(),
            operation,
            target_str.as_deref(),
            decision,
            redaction_count,
            timestamp_ms,
        );

        let entry = AuditEntry {
            seq,
            principal_id: principal_str,
            pk_ref: pk_ref_str,
            operation: operation.to_owned(),
            target_host: target_str,
            decision: decision.to_owned(),
            redaction_count,
            prev_hash_hex: hex::encode(&prev_bytes),
            entry_hash_hex: hex::encode(entry_hash),
            timestamp_ms,
        };
        guard.push(entry.clone());
        entry
    }

    pub fn entries(&self) -> Vec<AuditEntry> {
        self.lock().clone()
    }

    /// Independently verify the entire SHA-512 hash chain from genesis.
    pub fn verify_chain(&self) -> bool {
        let guard = self.lock();
        let mut expected_prev = hex::encode(GENESIS_AUDIT_HASH);
        for entry in guard.iter() {
            if entry.prev_hash_hex != expected_prev {
                return false;
            }
            let Ok(prev_bytes) = hex::decode(&entry.prev_hash_hex) else {
                return false;
            };
            let recomputed = compute_entry_hash(
                &prev_bytes,
                &entry.principal_id,
                entry.pk_ref.as_deref(),
                &entry.operation,
                entry.target_host.as_deref(),
                &entry.decision,
                entry.redaction_count,
                entry.timestamp_ms,
            );
            if entry.entry_hash_hex != hex::encode(recomputed) {
                return false;
            }
            expected_prev = entry.entry_hash_hex.clone();
        }
        true
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_entry_hash(
    prev_hash: &[u8],
    principal_id: &str,
    pk_ref: Option<&str>,
    operation: &str,
    target_host: Option<&str>,
    decision: &str,
    redaction_count: u32,
    timestamp_ms: i64,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(AUDIT_HASH_DOMAIN);
    hasher.update(prev_hash);
    for field in [
        principal_id,
        pk_ref.unwrap_or(""),
        operation,
        target_host.unwrap_or(""),
        decision,
    ] {
        hasher.update((field.len() as u32).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update(redaction_count.to_be_bytes());
    hasher.update(timestamp_ms.to_be_bytes());
    hasher.finalize().into()
}

/// Stateful policy evaluator tracking grant usage counts, first-use HITL approvals,
/// and revocation checks.
#[derive(Clone)]
pub struct PolicyEngine {
    grant: AgentGrant,
    revocations: RevocationCache,
    approvals: Arc<dyn ApprovalBroker>,
    audit: AuditLog,
    usage_state: Arc<Mutex<PolicyUsageState>>,
}

#[derive(Default)]
struct PolicyUsageState {
    uses: u32,
    approved_first_uses: HashMap<(Uuid, String), bool>,
}

impl PolicyEngine {
    pub fn new(
        grant: AgentGrant,
        revocations: RevocationCache,
        approvals: Arc<dyn ApprovalBroker>,
        audit: AuditLog,
    ) -> Self {
        Self {
            grant,
            revocations,
            approvals,
            audit,
            usage_state: Arc::new(Mutex::new(PolicyUsageState::default())),
        }
    }

    pub fn grant(&self) -> &AgentGrant {
        &self.grant
    }

    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    fn lock_usage(&self) -> MutexGuard<'_, PolicyUsageState> {
        match self.usage_state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Enforce GRL revocation, expiry, operation scope, handle scope, domain binding
    /// (against BOTH item AND grant), usage budget, and HITL approval BEFORE resolving secrets!
    pub async fn authorize_domain_bound_access(
        &self,
        operation: GrantOperation,
        item: &SecretMetadata,
        target_host: &str,
        now_ms: i64,
    ) -> Result<(), PolicyError> {
        self.check_base_grant(operation, now_ms)?;

        if !self.grant.allowed_handles.is_empty()
            && !self.grant.allowed_handles.contains(&item.handle)
        {
            return Err(PolicyError::HandleNotPermitted);
        }

        // Target host MUST match BOTH the vault item's allowed_domains AND the grant's allowed_domains.
        let item_allows = item
            .allowed_domains
            .iter()
            .any(|pat| domain_matches(pat, target_host));
        let grant_allows = self
            .grant
            .allowed_domains
            .iter()
            .any(|pat| domain_matches(pat, target_host));
        if !item_allows || !grant_allows {
            self.audit.record(
                self.grant.principal_id,
                Some(&item.handle),
                op_str(operation),
                Some(target_host),
                "deny",
                0,
                now_ms,
            );
            return Err(PolicyError::DomainBindingViolation {
                host: target_host.to_owned(),
            });
        }

        self.enforce_approval_and_budget(operation, Some(item), target_host, now_ms)
            .await
    }

    /// Enforce grant checks + HITL approval for non-domain operations (e.g., `blind_exec`, `generate`).
    pub async fn authorize_operation(
        &self,
        operation: GrantOperation,
        item: Option<&SecretMetadata>,
        target: &str,
        now_ms: i64,
    ) -> Result<(), PolicyError> {
        self.check_base_grant(operation, now_ms)?;
        if let Some(meta) = item
            && !self.grant.allowed_handles.is_empty()
            && !self.grant.allowed_handles.contains(&meta.handle)
        {
            return Err(PolicyError::HandleNotPermitted);
        }
        self.enforce_approval_and_budget(operation, item, target, now_ms)
            .await
    }

    fn check_base_grant(&self, operation: GrantOperation, now_ms: i64) -> Result<(), PolicyError> {
        self.revocations
            .check(self.grant.principal_id, self.grant.grant_id, now_ms)?;
        if now_ms >= self.grant.expires_at_ms {
            return Err(PolicyError::GrantExpired);
        }
        if !self.grant.operations.contains(&operation) {
            return Err(PolicyError::OperationNotPermitted);
        }
        Ok(())
    }

    async fn enforce_approval_and_budget(
        &self,
        operation: GrantOperation,
        item: Option<&SecretMetadata>,
        target: &str,
        now_ms: i64,
    ) -> Result<(), PolicyError> {
        let reprompt = item.is_some_and(|m| m.reprompt_master_password);
        let approval_key = (
            self.grant.grant_id,
            format!(
                "{}:{}:{}",
                op_str(operation),
                item.map(|m| m.handle.as_str()).unwrap_or("*"),
                target
            ),
        );

        let needs_prompt = if reprompt || self.grant.approval_mode == ApprovalMode::Always {
            true
        } else if self.grant.approval_mode == ApprovalMode::FirstUse {
            !self
                .lock_usage()
                .approved_first_uses
                .contains_key(&approval_key)
        } else {
            false
        };

        if needs_prompt {
            let req = ApprovalRequest {
                principal_id: self.grant.principal_id,
                grant_id: self.grant.grant_id,
                handle: item.map(|m| m.handle.clone()),
                label: item.map(|m| m.label.clone()),
                operation,
                target: target.to_owned(),
            };
            if !self.approvals.request_approval(&req).await {
                self.audit.record(
                    self.grant.principal_id,
                    item.map(|m| &m.handle),
                    op_str(operation),
                    Some(target),
                    "prompt_denied",
                    0,
                    now_ms,
                );
                return Err(PolicyError::UserDenied);
            }
            if self.grant.approval_mode == ApprovalMode::FirstUse {
                self.lock_usage()
                    .approved_first_uses
                    .insert(approval_key, true);
            }
        }

        let mut usage = self.lock_usage();
        if let Some(max) = self.grant.max_uses
            && usage.uses >= max
        {
            return Err(PolicyError::GrantBudgetExhausted);
        }
        usage.uses = usage.uses.saturating_add(1);
        Ok(())
    }
}

pub const fn op_str(op: GrantOperation) -> &'static str {
    match op {
        GrantOperation::List => "list_secret_handles",
        GrantOperation::Generate => "generate_and_store_secret",
        GrantOperation::Http => "blind_http_request",
        GrantOperation::Exec => "blind_exec",
        GrantOperation::BrowserFill => "browser_fill_credential",
    }
}
