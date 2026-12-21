//! Domain-Bound Blind HTTP Proxy (`blind_http_request`, Task 3.2 `[MASTER-ONLY]`).
//!
//! Security invariants:
//! 1. Validates `https://` transport, BOTH item AND grant `allowed_domains`, and
//!    DNS-pinned SSRF public-IP checks **BEFORE** resolving any secret bytes.
//! 2. Supports `{{pk_ref:<id>:<field>}}` placeholders in headers/body and typed
//!    `AuthBinding::Bearer` / `AuthBinding::Basic` auth bindings.
//! 3. Disables automatic redirects (`redirect::Policy::none()`) and explicitly
//!    blocks any cross-host redirect with [`BlindHttpError::RedirectDomainViolation`],
//!    NEVER forwarding injected credentials to another host.
//! 4. Streams response body (after bounded `gzip`/`deflate`/`br` decompression),
//!    response headers, and transport errors through [`MultiEncodingRedactor`],
//!    blocking opaque binary content types by default.
//! 5. Zeroizes every resolved secret buffer immediately after the request completes.

use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use reqwest::redirect;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    handles::{HandleError, PkRef, SecretMetadata, VaultBackend, domain_matches},
    policy::{GrantOperation, PolicyEngine, PolicyError},
    redactor::{
        MAX_DECOMPRESSED_BYTES, MultiEncodingRedactor, RedactorError, decompress_with_limit,
        ensure_scannable_content_type,
    },
    ssrf::{SsrfError, resolve_and_pin_public},
};

/// Maximum redirect hops allowed strictly within the SAME validated host.
const MAX_SAME_HOST_REDIRECTS: usize = 3;

/// Maximum raw response body size read from upstream (16 MiB).
const MAX_RAW_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum BlindHttpError {
    #[error("invalid HTTP method or URL: {0}")]
    InvalidRequest(String),

    #[error("invalid placeholder syntax: {0}")]
    InvalidPlaceholder(String),

    #[error("domain binding violation: {0}")]
    DomainBindingViolation(String),

    #[error("redirect target '{target_host}' violates allowed_domains / credential isolation")]
    RedirectDomainViolation { target_host: String },

    #[error("too many redirects")]
    TooManyRedirects,

    #[error(transparent)]
    Ssrf(#[from] SsrfError),

    #[error(transparent)]
    Policy(#[from] PolicyError),

    #[error(transparent)]
    Handle(#[from] HandleError),

    #[error(transparent)]
    Redactor(#[from] RedactorError),

    #[error("upstream HTTP transport failed: {0}")]
    Transport(String),
}

/// First-class typed auth binding (avoids manual Base64 construction by the agent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthBinding {
    Bearer {
        handle: PkRef,
        #[serde(default = "default_token_field")]
        field: String,
    },
    Basic {
        username_handle: PkRef,
        #[serde(default = "default_username_field")]
        username_field: String,
        password_handle: PkRef,
        #[serde(default = "default_password_field")]
        password_field: String,
    },
}

fn default_token_field() -> String {
    "token".to_owned()
}

fn default_username_field() -> String {
    "username".to_owned()
}

fn default_password_field() -> String {
    "password".to_owned()
}

/// Input arguments for MCP `blind_http_request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlindHttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub auth_binding: Option<AuthBinding>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
}

/// Redacted HTTP response returned to the AI agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BlindHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: String,
    pub redaction_count: usize,
}

/// Parsed `{{pk_ref:<id>:<field>}}` placeholder reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaceholderRef {
    pub handle: PkRef,
    pub field: String,
}

/// Parse all `{{pk_ref:<id>:<field>}}` placeholders in `template`.
pub fn parse_placeholders(template: &str) -> Result<Vec<PlaceholderRef>, BlindHttpError> {
    let mut refs = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(BlindHttpError::InvalidPlaceholder(
                "unclosed '{{' placeholder".to_owned(),
            ));
        };
        let token = after[..end].trim();
        if let Some(after_prefix) = token.strip_prefix("pk_ref:") {
            let Some((id, field)) = after_prefix.split_once(':') else {
                return Err(BlindHttpError::InvalidPlaceholder(
                    "placeholder must have format {{pk_ref:<id>:<field>}}".to_owned(),
                ));
            };
            let handle = PkRef::parse(&format!("pk_ref:{id}"))?;
            if field.is_empty()
                || !field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(BlindHttpError::Handle(HandleError::InvalidFieldReference));
            }
            refs.push(PlaceholderRef {
                handle,
                field: field.to_owned(),
            });
        }
        rest = &after[end + 2..];
    }
    Ok(refs)
}

/// Optional deterministic DNS/TLS override strictly for local integration & red-team tests
/// (never constructible from MCP tool inputs!).
#[derive(Clone, Default)]
pub struct TestTransportOverride {
    /// Map hostnames (e.g. `api.github.com`) to local mock HTTPS server `SocketAddr`s.
    pub host_overrides: BTreeMap<String, SocketAddr>,
    /// Optional custom root CA PEM for local `rcgen` TLS test servers.
    pub custom_ca_pem: Option<Vec<u8>>,
}

/// Domain-bound Blind HTTP Proxy executor.
#[derive(Clone)]
pub struct BlindHttpProxy {
    vault: Arc<dyn VaultBackend>,
    policy: PolicyEngine,
    test_override: Option<TestTransportOverride>,
}

impl BlindHttpProxy {
    pub fn new(vault: Arc<dyn VaultBackend>, policy: PolicyEngine) -> Self {
        Self {
            vault,
            policy,
            test_override: None,
        }
    }

    /// Attach a local mock-host override for integration/red-team tests.
    pub fn with_test_override(mut self, overrides: TestTransportOverride) -> Self {
        self.test_override = Some(overrides);
        self
    }

    /// Execute `blind_http_request` with strict pre-resolution domain binding,
    /// DNS-pinned SSRF enforcement, redirect host re-validation, and streaming
    /// multi-encoding response redaction.
    pub async fn execute(
        &self,
        req: &BlindHttpRequest,
    ) -> Result<BlindHttpResponse, BlindHttpError> {
        let now_ms = chrono::Utc::now().timestamp_millis();
        let method = Method::from_bytes(req.method.trim().to_ascii_uppercase().as_bytes())
            .map_err(|_| BlindHttpError::InvalidRequest("unsupported HTTP method".to_owned()))?;
        let parsed_url = Url::parse(req.url.trim())
            .map_err(|e| BlindHttpError::InvalidRequest(format!("invalid URL: {e}")))?;

        if parsed_url.scheme() != "https" {
            return Err(BlindHttpError::Ssrf(SsrfError::InsecureScheme));
        }
        let target_host = parsed_url
            .host_str()
            .ok_or(BlindHttpError::Ssrf(SsrfError::MissingHost))?
            .trim_end_matches('.')
            .to_ascii_lowercase();

        // 1. Collect EVERY referenced secret handle from headers, body, and auth_binding.
        let mut all_refs = Vec::new();
        for val in req.headers.values() {
            all_refs.extend(parse_placeholders(val)?);
        }
        if let Some(body) = &req.body {
            all_refs.extend(parse_placeholders(body)?);
        }
        match &req.auth_binding {
            Some(AuthBinding::Bearer { handle, field }) => {
                all_refs.push(PlaceholderRef {
                    handle: handle.clone(),
                    field: field.clone(),
                });
            }
            Some(AuthBinding::Basic {
                username_handle,
                username_field,
                password_handle,
                password_field,
            }) => {
                all_refs.push(PlaceholderRef {
                    handle: username_handle.clone(),
                    field: username_field.clone(),
                });
                all_refs.push(PlaceholderRef {
                    handle: password_handle.clone(),
                    field: password_field.clone(),
                });
            }
            None => {}
        }

        // 2. BEFORE resolving ANY secret or touching the network: authorize EVERY handle
        //    against BOTH the vault item's allowed_domains AND the active AgentGrant!
        let mut authorized_items: BTreeMap<PkRef, SecretMetadata> = BTreeMap::new();
        for r in &all_refs {
            if authorized_items.contains_key(&r.handle) {
                continue;
            }
            let meta = self.vault.get_metadata(&r.handle).await?;
            self.policy
                .authorize_domain_bound_access(GrantOperation::Http, &meta, &target_host, now_ms)
                .await
                .map_err(|err| match err {
                    PolicyError::DomainBindingViolation { host } => {
                        BlindHttpError::DomainBindingViolation(format!(
                            "host '{host}' is not allowed for handle {}",
                            meta.handle
                        ))
                    }
                    other => BlindHttpError::Policy(other),
                })?;
            authorized_items.insert(r.handle.clone(), meta);
        }

        // 3. Resolve & pin DNS + validate against SSRF private-IP blocklist BEFORE resolving secrets.
        let pinned_addrs = self
            .resolve_host_or_override(&parsed_url, &target_host)
            .await?;

        // 4. Resolve secrets strictly into zeroizing buffers and build the redactor pattern set.
        let mut resolved_map: BTreeMap<(PkRef, String), Zeroizing<String>> = BTreeMap::new();
        let mut redactor_secrets: Vec<Zeroizing<String>> = Vec::new();

        for r in &all_refs {
            let key = (r.handle.clone(), r.field.clone());
            if let std::collections::btree_map::Entry::Vacant(e) = resolved_map.entry(key) {
                let secret = self.vault.resolve_field(&r.handle, &r.field).await?;
                redactor_secrets.push(secret.clone());
                e.insert(secret);
            }
        }

        // Build injected headers & body (inside Zeroizing buffers).
        let mut req_headers = HeaderMap::new();
        for (name, raw_val) in &req.headers {
            let header_name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|_| {
                BlindHttpError::InvalidRequest(format!("invalid header name '{name}'"))
            })?;
            let substituted = substitute_placeholders(raw_val, &resolved_map)?;
            let header_val = HeaderValue::from_str(&substituted).map_err(|_| {
                BlindHttpError::InvalidRequest(format!("invalid header value for '{name}'"))
            })?;
            req_headers.insert(header_name, header_val);
        }

        if let Some(binding) = &req.auth_binding {
            match binding {
                AuthBinding::Bearer { handle, field } => {
                    let tok = resolved_map
                        .get(&(handle.clone(), field.clone()))
                        .ok_or(BlindHttpError::Handle(HandleError::InvalidFieldReference))?;
                    let val = Zeroizing::new(format!("Bearer {}", tok.as_str()));
                    let hv = HeaderValue::from_str(&val).map_err(|_| {
                        BlindHttpError::InvalidRequest("invalid bearer header value".to_owned())
                    })?;
                    req_headers.insert(http::header::AUTHORIZATION, hv);
                }
                AuthBinding::Basic {
                    username_handle,
                    username_field,
                    password_handle,
                    password_field,
                } => {
                    let user = resolved_map
                        .get(&(username_handle.clone(), username_field.clone()))
                        .ok_or(BlindHttpError::Handle(HandleError::InvalidFieldReference))?;
                    let pass = resolved_map
                        .get(&(password_handle.clone(), password_field.clone()))
                        .ok_or(BlindHttpError::Handle(HandleError::InvalidFieldReference))?;
                    let combined = Zeroizing::new(format!("{}:{}", user.as_str(), pass.as_str()));
                    let b64 = Zeroizing::new(STANDARD.encode(combined.as_bytes()));
                    // Also add the full Basic-Auth base64 token to the redactor!
                    redactor_secrets.push(b64.clone());
                    let val = Zeroizing::new(format!("Basic {}", b64.as_str()));
                    let hv = HeaderValue::from_str(&val).map_err(|_| {
                        BlindHttpError::InvalidRequest("invalid basic auth header".to_owned())
                    })?;
                    req_headers.insert(http::header::AUTHORIZATION, hv);
                }
            }
        }

        let req_body = match &req.body {
            Some(tpl) => Some(substitute_placeholders(tpl, &resolved_map)?),
            None => None,
        };

        // Compile the per-call multi-encoding DFA redactor, then drop resolved_map.
        let redactor = MultiEncodingRedactor::from_secrets(&redactor_secrets)?;
        drop(resolved_map);
        drop(redactor_secrets);

        // 5. Execute request with manual redirect re-validation (NEVER auto-follow redirects!).
        let timeout = Duration::from_millis(req.timeout_ms.unwrap_or(15_000).clamp(500, 60_000));
        let mut current_url = parsed_url;
        let mut current_host = target_host.clone();
        let mut current_addrs = pinned_addrs;
        let mut current_method = method;
        let mut current_headers = req_headers;
        let mut current_body = req_body;

        let mut response = None;
        for _hop in 0..=MAX_SAME_HOST_REDIRECTS {
            let client = self.build_pinned_client(&current_host, &current_addrs, timeout)?;
            let mut builder = client
                .request(current_method.clone(), current_url.clone())
                .headers(current_headers.clone());
            if let Some(body) = &current_body {
                builder = builder.body(body.as_bytes().to_vec());
            }

            let resp = builder.send().await.map_err(|err| {
                let (scrubbed, _) = redactor.redact_str(&err.to_string());
                BlindHttpError::Transport(scrubbed)
            })?;

            if resp.status().is_redirection() {
                let Some(loc_hdr) = resp.headers().get(http::header::LOCATION) else {
                    response = Some(resp);
                    break;
                };
                let loc_str = loc_hdr.to_str().map_err(|_| {
                    BlindHttpError::InvalidRequest("non-UTF8 Location header".into())
                })?;
                let next_url = current_url.join(loc_str).map_err(|_| {
                    BlindHttpError::InvalidRequest("invalid redirect Location URL".into())
                })?;

                if next_url.scheme() != "https" {
                    return Err(BlindHttpError::Ssrf(SsrfError::InsecureScheme));
                }
                let next_host = next_url
                    .host_str()
                    .ok_or(BlindHttpError::Ssrf(SsrfError::MissingHost))?
                    .trim_end_matches('.')
                    .to_ascii_lowercase();

                // Block ANY cross-host redirect immediately (prevents open-redirect credential exfiltration!).
                let allowed_for_all = authorized_items.values().all(|meta| {
                    meta.allowed_domains
                        .iter()
                        .any(|pat| domain_matches(pat, &next_host))
                }) && self
                    .policy
                    .grant()
                    .allowed_domains
                    .iter()
                    .any(|pat| domain_matches(pat, &next_host));

                if next_host != current_host || !allowed_for_all {
                    self.policy.audit().record(
                        self.policy.grant().principal_id,
                        authorized_items.keys().next(),
                        "blind_http_request",
                        Some(&next_host),
                        "deny",
                        0,
                        chrono::Utc::now().timestamp_millis(),
                    );
                    return Err(BlindHttpError::RedirectDomainViolation {
                        target_host: next_host,
                    });
                }

                // Re-resolve & pin target host on same-host redirect; downgrade POST -> GET on 303.
                current_addrs = self.resolve_host_or_override(&next_url, &next_host).await?;
                if resp.status() == reqwest::StatusCode::SEE_OTHER {
                    current_method = Method::GET;
                    current_body = None;
                }
                // Strip Authorization on any host change (defense in depth).
                if next_host != current_host {
                    current_headers.remove(http::header::AUTHORIZATION);
                }
                current_url = next_url;
                current_host = next_host;
                continue;
            }

            response = Some(resp);
            break;
        }

        let Some(mut resp) = response else {
            return Err(BlindHttpError::TooManyRedirects);
        };

        // 6. Validate Content-Type (block opaque binary responses by default).
        let content_type = resp
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);
        ensure_scannable_content_type(content_type.as_deref())?;

        let content_encoding = resp
            .headers()
            .get(http::header::CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned);

        let status = resp.status().as_u16();
        let mut total_redactions = 0usize;

        // Scrub every response header through the multi-encoding redactor.
        let mut redacted_headers = BTreeMap::new();
        for (name, val) in resp.headers() {
            let raw_val = String::from_utf8_lossy(val.as_bytes());
            let (scrubbed, count) = redactor.redact_str(&raw_val);
            total_redactions = total_redactions.saturating_add(count);
            redacted_headers.insert(name.as_str().to_owned(), scrubbed);
        }

        // Stream response chunks incrementally. If uncompressed, stream directly through
        // `StreamingRedactor` with rolling overlap; if compressed (`gzip`/`deflate`/`br`),
        // collect up to `MAX_RAW_RESPONSE_BYTES`, decompress with `MAX_DECOMPRESSED_BYTES`
        // cap, and stream through `StreamingRedactor`.
        let redacted_body_bytes = if content_encoding
            .as_deref()
            .is_some_and(|e| !e.trim().is_empty() && !e.eq_ignore_ascii_case("identity"))
        {
            let mut raw = Vec::new();
            while let Some(chunk) = resp.chunk().await.map_err(|err| {
                let (scrubbed, _) = redactor.redact_str(&err.to_string());
                BlindHttpError::Transport(scrubbed)
            })? {
                if raw.len().saturating_add(chunk.len()) > MAX_RAW_RESPONSE_BYTES {
                    return Err(BlindHttpError::Redactor(
                        RedactorError::DecompressionLimitExceeded {
                            limit: MAX_RAW_RESPONSE_BYTES,
                        },
                    ));
                }
                raw.extend_from_slice(&chunk);
            }
            let decompressed =
                decompress_with_limit(content_encoding.as_deref(), &raw, MAX_DECOMPRESSED_BYTES)?;
            let mut stream_redactor =
                redactor.stream_writer(Vec::with_capacity(decompressed.len()));
            for slice in decompressed.chunks(4096) {
                stream_redactor
                    .write_chunk(slice)
                    .map_err(|e| BlindHttpError::Transport(e.to_string()))?;
            }
            let (out, count) = stream_redactor
                .finish()
                .map_err(|e| BlindHttpError::Transport(e.to_string()))?;
            total_redactions = total_redactions.saturating_add(count);
            out
        } else {
            let mut stream_redactor = redactor.stream_writer(Vec::new());
            let mut read_bytes = 0usize;
            while let Some(chunk) = resp.chunk().await.map_err(|err| {
                let (scrubbed, _) = redactor.redact_str(&err.to_string());
                BlindHttpError::Transport(scrubbed)
            })? {
                read_bytes = read_bytes.saturating_add(chunk.len());
                if read_bytes > MAX_DECOMPRESSED_BYTES {
                    return Err(BlindHttpError::Redactor(
                        RedactorError::DecompressionLimitExceeded {
                            limit: MAX_DECOMPRESSED_BYTES,
                        },
                    ));
                }
                stream_redactor
                    .write_chunk(&chunk)
                    .map_err(|e| BlindHttpError::Transport(e.to_string()))?;
            }
            let (out, count) = stream_redactor
                .finish()
                .map_err(|e| BlindHttpError::Transport(e.to_string()))?;
            total_redactions = total_redactions.saturating_add(count);
            out
        };

        let decision = if total_redactions > 0 {
            "redacted"
        } else {
            "allow"
        };
        self.policy.audit().record(
            self.policy.grant().principal_id,
            authorized_items.keys().next(),
            "blind_http_request",
            Some(&target_host),
            decision,
            u32::try_from(total_redactions).unwrap_or(u32::MAX),
            chrono::Utc::now().timestamp_millis(),
        );

        Ok(BlindHttpResponse {
            status,
            headers: redacted_headers,
            body: String::from_utf8_lossy(&redacted_body_bytes).into_owned(),
            redaction_count: total_redactions,
        })
    }

    async fn resolve_host_or_override(
        &self,
        url: &Url,
        host: &str,
    ) -> Result<Vec<SocketAddr>, BlindHttpError> {
        if let Some(overrides) = &self.test_override
            && let Some(&addr) = overrides.host_overrides.get(host)
        {
            return Ok(vec![addr]);
        }
        let (_, addrs) = resolve_and_pin_public(url).await?;
        Ok(addrs)
    }

    fn build_pinned_client(
        &self,
        host: &str,
        addrs: &[SocketAddr],
        timeout: Duration,
    ) -> Result<reqwest::Client, BlindHttpError> {
        let mut builder = reqwest::Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(timeout)
            .https_only(true)
            .resolve_to_addrs(host, addrs);

        if let Some(overrides) = &self.test_override
            && let Some(ca_pem) = &overrides.custom_ca_pem
        {
            let cert = reqwest::Certificate::from_pem(ca_pem)
                .map_err(|e| BlindHttpError::Transport(format!("invalid test CA: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }

        builder
            .build()
            .map_err(|e| BlindHttpError::Transport(format!("client build failed: {e}")))
    }
}

fn substitute_placeholders(
    template: &str,
    resolved: &BTreeMap<(PkRef, String), Zeroizing<String>>,
) -> Result<Zeroizing<String>, BlindHttpError> {
    let mut out = Zeroizing::new(String::with_capacity(template.len()));
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find("}}") else {
            return Err(BlindHttpError::InvalidPlaceholder(
                "unclosed '{{' placeholder".to_owned(),
            ));
        };
        let token = after[..end].trim();
        if let Some(after_prefix) = token.strip_prefix("pk_ref:") {
            let Some((id, field)) = after_prefix.split_once(':') else {
                return Err(BlindHttpError::InvalidPlaceholder(
                    "placeholder must have format {{pk_ref:<id>:<field>}}".to_owned(),
                ));
            };
            let handle = PkRef::parse(&format!("pk_ref:{id}"))?;
            let val = resolved
                .get(&(handle, field.to_owned()))
                .ok_or(BlindHttpError::Handle(HandleError::InvalidFieldReference))?;
            out.push_str(val.as_str());
        } else {
            out.push_str("{{");
            out.push_str(&after[..end]);
            out.push_str("}}");
        }
        rest = &after[end + 2..];
    }
    out.push_str(rest);
    Ok(out)
}
