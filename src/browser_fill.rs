//! Blind Browser Fill Bridge (`browser_fill_credential`, Task 4.2 `[MASTER-ONLY]`).
//!
//! Enforces strict origin matching against both the vault item and the active
//! `AgentGrant`, defaults to `policy: "fill-and-submit"`, and returns metadata
//! strictly adhering to CR-5 (`filled_field_kinds`, `exposure`) with ZERO secret bytes.

use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;

use crate::{
    handles::{HandleError, PkRef, VaultBackend},
    policy::{GrantOperation, PolicyEngine, PolicyError},
};

#[derive(Debug, Error)]
pub enum BrowserFillError {
    #[error("origin mismatch: target '{origin}' is not authorized for handle {handle}")]
    OriginMismatch { origin: String, handle: PkRef },

    #[error("invalid browser target origin: {0}")]
    InvalidOrigin(String),

    #[error("invalid fill fields: {0}")]
    InvalidFields(String),

    #[error(transparent)]
    Policy(#[from] PolicyError),

    #[error(transparent)]
    Handle(#[from] HandleError),

    #[error("browser fill bridge error: {0}")]
    Bridge(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum FillPolicy {
    #[default]
    FillAndSubmit,
    FillOnly,
}

/// Input arguments for MCP `browser_fill_credential`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BrowserFillRequest {
    pub handle: PkRef,
    pub target_origin: String,
    #[serde(default = "default_fill_fields")]
    pub fields: Vec<String>,
    #[serde(default)]
    pub policy: FillPolicy,
}

fn default_fill_fields() -> Vec<String> {
    vec!["username".to_owned(), "password".to_owned()]
}

/// Strictly metadata-only response matching Cross-Repo Contract CR-5.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BrowserFillResponse {
    pub ok: bool,
    pub origin: String,
    pub title: String,
    pub filled_field_kinds: Vec<String>,
    pub submitted: bool,
    pub exposure: String,
}

/// Pluggable dispatcher to `oriel-desktop` -> `oriel-nm-host` -> `oriel-extension` (`agent/fill`).
#[async_trait::async_trait]
pub trait BrowserFillDispatcher: Send + Sync {
    async fn dispatch_fill(
        &self,
        req: &BrowserFillRequest,
    ) -> Result<BrowserFillResponse, BrowserFillError>;
}

/// Fail-closed default dispatcher when no browser bridge is attached.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnconnectedBrowserBridge;

#[async_trait::async_trait]
impl BrowserFillDispatcher for UnconnectedBrowserBridge {
    async fn dispatch_fill(
        &self,
        _req: &BrowserFillRequest,
    ) -> Result<BrowserFillResponse, BrowserFillError> {
        Err(BrowserFillError::Bridge(
            "oriel-desktop browser bridge is not connected".to_owned(),
        ))
    }
}

/// Authorized Blind Browser Fill service enforcing origin & grant invariants
/// before dispatching to `oriel-desktop` -> `oriel-extension`.
#[derive(Clone)]
pub struct BrowserFillService {
    vault: Arc<dyn VaultBackend>,
    policy: PolicyEngine,
    dispatcher: Arc<dyn BrowserFillDispatcher>,
}

impl BrowserFillService {
    pub fn new(
        vault: Arc<dyn VaultBackend>,
        policy: PolicyEngine,
        dispatcher: Arc<dyn BrowserFillDispatcher>,
    ) -> Self {
        Self {
            vault,
            policy,
            dispatcher,
        }
    }

    pub async fn execute(
        &self,
        req: &BrowserFillRequest,
    ) -> Result<BrowserFillResponse, BrowserFillError> {
        let now_ms = chrono::Utc::now().timestamp_millis();

        if req.fields.is_empty() {
            return Err(BrowserFillError::InvalidFields(
                "at least one field kind must be requested".to_owned(),
            ));
        }
        for field in &req.fields {
            if !matches!(field.as_str(), "username" | "password" | "totp" | "email") {
                return Err(BrowserFillError::InvalidFields(format!(
                    "unsupported browser fill field '{field}'"
                )));
            }
        }

        let parsed = Url::parse(req.target_origin.trim())
            .map_err(|e| BrowserFillError::InvalidOrigin(e.to_string()))?;
        if parsed.scheme() != "https" {
            return Err(BrowserFillError::InvalidOrigin(
                "browser fill requires https:// origin".to_owned(),
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| BrowserFillError::InvalidOrigin("missing host".to_owned()))?
            .trim_end_matches('.')
            .to_ascii_lowercase();

        let meta = self.vault.get_metadata(&req.handle).await?;
        self.policy
            .authorize_domain_bound_access(GrantOperation::BrowserFill, &meta, &host, now_ms)
            .await
            .map_err(|err| match err {
                PolicyError::DomainBindingViolation { .. } => BrowserFillError::OriginMismatch {
                    origin: req.target_origin.clone(),
                    handle: req.handle.clone(),
                },
                other => BrowserFillError::Policy(other),
            })?;

        let response = self.dispatcher.dispatch_fill(req).await?;

        self.policy.audit().record(
            self.policy.grant().principal_id,
            Some(&req.handle),
            "browser_fill_credential",
            Some(&host),
            "allow",
            0,
            chrono::Utc::now().timestamp_millis(),
        );

        Ok(response)
    }
}
