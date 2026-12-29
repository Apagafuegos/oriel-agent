#![allow(clippy::unwrap_used, clippy::expect_used)]

//! End-to-end tests for Task 2.4 (Multi-Holder Failover: Local Broker -> Desktop -> Phone)
//! and real-world `RunProxy` compatibility (`git` unauthenticated 401 Basic retry,
//! `Expect: 100-continue`, plain HTTP unapproved pass-through, and `NO_PROXY`).

use std::{net::SocketAddr, sync::Arc, time::Instant};

use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    routing::any,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use oriel_agent::{
    proxy::{HolderClient, RunProxy, merge_no_proxy},
    relay_client::{AgentPairingState, connect_holder_with_failover},
};
use oriel_agent_proto::{
    AGENT_PROTO_VERSION, GrantInfo, LoginName, MAX_DATA_CHUNK_BYTES, RequestHead, RunId, ToAgent,
    ToHolder, decode_to_holder, encode_to_agent,
};
use oriel_domain::agent::{AccessLevel, SecretHandle, SecretPlace};
use oriel_holder::{
    BoundSecret, HolderEngine, HolderError, PlaceholderRegistry, REDACTION_PLACEHOLDER,
    UpstreamTlsPolicy,
};
use oriel_ipc_proto::{BridgeIdentity, PeerIdentityPublic, responder_finish, responder_step};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{accept_async, tungstenite::Message};
use zeroize::Zeroizing;

async fn spawn_basic_auth_git_https_server(host: &str) -> (SocketAddr, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let cert_pem = cert.cert.pem().into_bytes();
    let cert_der = cert.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());

    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let app = Router::new().fallback(any(|headers: HeaderMap, body: String| async move {
        let Some(auth) = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
        else {
            let mut h = HeaderMap::new();
            h.insert(
                "www-authenticate",
                "Basic realm=\"GitHub\"".parse().unwrap(),
            );
            return (StatusCode::UNAUTHORIZED, h, "auth required".to_owned());
        };
        let mut h = HeaderMap::new();
        h.insert("x-echo-auth", auth.parse().unwrap());
        (
            StatusCode::OK,
            h,
            format!("ok auth={auth} body_len={}", body.len()),
        )
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await {
                    let io = hyper_util::rt::TokioIo::new(tls);
                    let service = hyper::service::service_fn(move |req| {
                        let app = app.clone();
                        async move {
                            use tower::ServiceExt;
                            app.oneshot(req).await
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                }
            });
        }
    });

    (addr, cert_pem)
}

#[cfg(unix)]
async fn read_unix_frame(stream: &mut tokio::net::UnixStream) -> Vec<u8> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await.unwrap();
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await.unwrap();
    buf
}

#[cfg(unix)]
async fn write_unix_frame(stream: &mut tokio::net::UnixStream, frame: &[u8]) {
    let len = u32::try_from(frame.len()).unwrap();
    stream.write_all(&len.to_be_bytes()).await.unwrap();
    stream.write_all(frame).await.unwrap();
    stream.flush().await.unwrap();
}

#[cfg(unix)]
async fn spawn_unix_broker(
    sock_path: std::path::PathBuf,
    broker_id: Arc<BridgeIdentity>,
    agent_pub: PeerIdentityPublic,
    login_name: &'static str,
) {
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let msg1 = read_unix_frame(&mut stream).await;
            let (r_state, msg2) = responder_step(&broker_id, &msg1).unwrap();
            write_unix_frame(&mut stream, &msg2).await;
            let msg3 = read_unix_frame(&mut stream).await;
            let mut transport =
                responder_finish(r_state, &broker_id, &msg3, Some(&agent_pub)).unwrap();

            let hello_ct = read_unix_frame(&mut stream).await;
            let hello_pt = transport.open(&hello_ct).unwrap();
            assert!(matches!(
                decode_to_holder(&hello_pt).unwrap(),
                ToHolder::Hello { .. }
            ));
            let reply = encode_to_agent(&ToAgent::Hello {
                version: AGENT_PROTO_VERSION,
            })
            .unwrap();
            write_unix_frame(&mut stream, &transport.seal(&reply).unwrap()).await;

            // Answer one Find request to prove live local broker traffic works.
            let req_ct = read_unix_frame(&mut stream).await;
            let req_pt = transport.open(&req_ct).unwrap();
            if let ToHolder::Find { id, .. } = decode_to_holder(&req_pt).unwrap() {
                let handle = SecretHandle::generate(1_800_000_000_000).unwrap();
                let resp = encode_to_agent(&ToAgent::Found {
                    id,
                    logins: vec![LoginName {
                        handle,
                        name: login_name.to_owned(),
                        hosts: vec!["api.github.com".to_owned()],
                        service_id: Some("github".to_owned()),
                        username: None,
                    }],
                })
                .unwrap();
                write_unix_frame(&mut stream, &transport.seal(&resp).unwrap()).await;
            }
        }
    });
}

#[cfg(unix)]
#[tokio::test]
async fn multi_holder_failover_prefers_local_broker_then_falls_back_to_phone_under_5s() {
    let tmp = tempfile::tempdir().unwrap();
    let broker_sock = tmp.path().join("broker.sock");

    let broker_id = Arc::new(BridgeIdentity::generate().unwrap());
    let desktop_id = Arc::new(BridgeIdentity::generate().unwrap());
    let phone_id = Arc::new(BridgeIdentity::generate().unwrap());

    let mut state = AgentPairingState::generate(None).unwrap();
    let agent_id = state.identity().unwrap();
    state.broker_socket = Some(broker_sock.to_string_lossy().into_owned());
    state
        .add_holder("Local Broker".to_owned(), &broker_id.public())
        .unwrap();
    state
        .add_holder("Work Laptop".to_owned(), &desktop_id.public())
        .unwrap();
    state
        .add_holder("Pixel 9".to_owned(), &phone_id.public())
        .unwrap();

    // 1. Priority 1: When local isolated broker is running, it answers immediately (<1s).
    spawn_unix_broker(
        broker_sock.clone(),
        Arc::clone(&broker_id),
        agent_id.public(),
        "BrokerGitHub",
    )
    .await;

    let started = Instant::now();
    let broker_client = connect_holder_with_failover(&state, None).await.unwrap();
    assert_eq!(broker_client.holder_label(), Some("Local Broker"));
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    let found = broker_client.find(String::new()).await.unwrap();
    assert_eq!(found[0].name, "BrokerGitHub");

    // 2. Priority 1 offline + Desktop asleep -> Relay probes & fails over to Android Phone (<5s)!
    let _ = std::fs::remove_file(&broker_sock);

    let real_secret = "ghp_PHONE_FALLBACK_SECRET_0123456789abcd";
    let (target_addr, target_ca_pem) = spawn_basic_auth_git_https_server("api.github.com").await;

    // Minimal relay endpoint simulating sleeping desktop eviction (~150ms) -> Phone holder.
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let phone_id_clone = Arc::clone(&phone_id);
    let agent_pub = agent_id.public();
    let now_unix = 1_800_000_000u64;

    tokio::spawn(async move {
        let (tcp, _) = relay_listener.accept().await.unwrap();
        let mut ws = accept_async(tcp).await.unwrap();
        // Simulate 150ms Ping/Pong eviction of sleeping desktop before bridging Phone.
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;

        let msg1 = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b.to_vec(),
            _ => panic!("expected msg1"),
        };
        let (r_state, msg2) = responder_step(&phone_id_clone, &msg1).unwrap();
        ws.send(Message::Binary(msg2.into())).await.unwrap();
        let msg3 = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b.to_vec(),
            _ => panic!("expected msg3"),
        };
        let mut transport =
            responder_finish(r_state, &phone_id_clone, &msg3, Some(&agent_pub)).unwrap();

        let engine = HolderEngine::new()
            .with_tls_policy(UpstreamTlsPolicy::CustomRootPem(target_ca_pem))
            .with_test_dns_override("api.github.com".to_owned(), target_addr);
        let mut registry = PlaceholderRegistry::new();
        let handle = SecretHandle::generate(now_unix * 1000).unwrap();

        while let Some(Ok(Message::Binary(ct))) = ws.next().await {
            let pt = transport.open(&ct).unwrap();
            match decode_to_holder(&pt).unwrap() {
                ToHolder::Hello { .. } => {
                    let out = encode_to_agent(&ToAgent::Hello {
                        version: AGENT_PROTO_VERSION,
                    })
                    .unwrap();
                    ws.send(Message::Binary(transport.seal(&out).unwrap().into()))
                        .await
                        .unwrap();
                }
                ToHolder::Begin { id, run, .. } => {
                    let ph = registry
                        .issue(
                            "agent-vps".to_owned(),
                            run,
                            BoundSecret {
                                handle: handle.clone(),
                                login_name: "GitHub".to_owned(),
                                service_id: Some("github".to_owned()),
                                hosts: vec!["api.github.com".to_owned()],
                                allowed_port: 443,
                                place: SecretPlace::Bearer,
                                access_level: AccessLevel::Read,
                                graphql_path: Some("/graphql".to_owned()),
                                allow_private_addrs: true,
                                username: None,
                                secret: Zeroizing::new(real_secret.to_owned()),
                                expires_at_unix: now_unix + 3600,
                            },
                        )
                        .unwrap();
                    let out = encode_to_agent(&ToAgent::Answered {
                        id,
                        granted: vec![GrantInfo {
                            handle: handle.clone(),
                            placeholder: ph,
                            hosts: vec!["api.github.com".to_owned()],
                            place: SecretPlace::Bearer,
                            access: AccessLevel::Read,
                            expires_at_unix: now_unix + 3600,
                            env_vars: vec!["GH_TOKEN".to_owned()],
                            base_url_env_vars: vec![],
                        }],
                    })
                    .unwrap();
                    ws.send(Message::Binary(transport.seal(&out).unwrap().into()))
                        .await
                        .unwrap();
                }
                ToHolder::Request { stream, run, head } => {
                    let exec = engine
                        .execute_http(&registry, "agent-vps", run, &head, &[], now_unix)
                        .await
                        .unwrap();
                    let h = encode_to_agent(&ToAgent::Response {
                        stream,
                        head: exec.head,
                    })
                    .unwrap();
                    ws.send(Message::Binary(transport.seal(&h).unwrap().into()))
                        .await
                        .unwrap();
                    if !exec.body.is_empty() {
                        for chunk in exec.body.chunks(MAX_DATA_CHUNK_BYTES) {
                            let d = encode_to_agent(&ToAgent::Data {
                                stream,
                                bytes: chunk.to_vec(),
                                last: true,
                            })
                            .unwrap();
                            ws.send(Message::Binary(transport.seal(&d).unwrap().into()))
                                .await
                                .unwrap();
                        }
                    }
                }
                ToHolder::End { run, .. } => {
                    registry.end_run("agent-vps", run);
                    break;
                }
                _ => {}
            }
        }
    });

    let failover_start = Instant::now();
    let phone_client = Arc::new(
        connect_holder_with_failover(&state, Some(&format!("ws://{relay_addr}")))
            .await
            .unwrap(),
    );
    assert!(
        failover_start.elapsed() < std::time::Duration::from_secs(5),
        "failover must finish within 5s"
    );
    assert_eq!(phone_client.holder_label(), Some("Pixel 9"));

    let run_id: RunId = [0x77; 16];
    let grants = phone_client
        .begin(run_id, "failover test".to_owned())
        .await
        .unwrap();
    let ph = grants[0].placeholder.clone();
    assert_ne!(ph, real_secret);

    let (resp_head, resp_body) = phone_client
        .execute_request(
            run_id,
            RequestHead {
                method: "GET".to_owned(),
                host: "api.github.com".to_owned(),
                port: 443,
                path: "/user".to_owned(),
                headers: vec![("Authorization".to_owned(), format!("Bearer {ph}"))],
                has_body: false,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    assert_eq!(resp_head.status, 200);
    let body_text = String::from_utf8(resp_body).unwrap();
    assert!(!body_text.contains(real_secret));
    assert!(body_text.contains(REDACTION_PLACEHOLDER));

    phone_client.end_run(run_id).await.unwrap();
}

struct InProcessHolder {
    engine: HolderEngine,
    registry: PlaceholderRegistry,
}

#[async_trait::async_trait]
impl HolderClient for InProcessHolder {
    async fn execute_request(
        &self,
        run: RunId,
        head: RequestHead,
        body: Vec<u8>,
    ) -> Result<(oriel_agent_proto::ResponseHead, Vec<u8>), oriel_agent_proto::Refusal> {
        match self
            .engine
            .execute_http(&self.registry, "m1", run, &head, &body, 1_800_000_000)
            .await
        {
            Ok(exec) => Ok((exec.head, exec.body)),
            Err(HolderError::Refused { refusal, .. }) => Err(refusal),
        }
    }
}

#[tokio::test]
async fn run_proxy_handles_git_unauthenticated_401_retry_expect_100_continue_and_plain_http() {
    assert_eq!(
        merge_no_proxy(Some("internal.corp,localhost")),
        "internal.corp,localhost,127.0.0.1,::1"
    );

    let real_secret = "ghp_REAL_BASIC_GIT_TOKEN_112233445566";
    let (target_addr, target_ca_pem) = spawn_basic_auth_git_https_server("github.com").await;

    // Plain HTTP unapproved server on loopback.
    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = plain_listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nplain-pong",
                )
                .await;
        }
    });

    let run_id: RunId = [0x33; 16];
    let mut registry = PlaceholderRegistry::new();
    let placeholder = registry
        .issue(
            "m1".to_owned(),
            run_id,
            BoundSecret {
                handle: SecretHandle::generate(1_800_000_000_000).unwrap(),
                login_name: "GitHub".to_owned(),
                service_id: Some("github".to_owned()),
                hosts: vec!["github.com".to_owned()],
                allowed_port: target_addr.port(),
                place: SecretPlace::Basic,
                access_level: AccessLevel::ReadWrite,
                graphql_path: None,
                allow_private_addrs: true,
                username: Some(Zeroizing::new("x-access-token".to_owned())),
                secret: Zeroizing::new(real_secret.to_owned()),
                expires_at_unix: 1_900_000_000,
            },
        )
        .unwrap();

    let holder = Arc::new(InProcessHolder {
        engine: HolderEngine::new()
            .with_tls_policy(UpstreamTlsPolicy::CustomRootPem(target_ca_pem.clone()))
            .with_test_dns_override("github.com".to_owned(), target_addr),
        registry,
    });

    // Direct client for unauthenticated pass-through pointing github.com -> local test server.
    let direct_client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .tls_built_in_root_certs(false)
        .add_root_certificate(reqwest::Certificate::from_pem(&target_ca_pem).unwrap())
        .resolve("github.com", target_addr)
        .build()
        .unwrap();

    let proxy = RunProxy::start_with_options(
        run_id,
        vec!["github.com".to_owned()],
        vec![placeholder.clone()],
        Some(direct_client),
        holder,
    )
    .await
    .unwrap();

    let ca_cert = reqwest::Certificate::from_pem(proxy.ca_pem().as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy.proxy_url()).unwrap())
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    // 1. Unauthenticated request to approved host passes directly (Git's initial 401 negotiation!).
    let unauth = client
        .get(format!(
            "https://github.com:{}/org/repo/info/refs?service=git-upload-pack",
            target_addr.port()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);
    assert!(unauth.headers().contains_key("www-authenticate"));

    // 2. Retry with Basic-encoded placeholder routes to holder -> swaps real secret -> scrubs echo!
    let basic_ph = format!("Basic {}", STANDARD.encode(format!("git:{placeholder}")));
    let authed = client
        .post(format!(
            "https://github.com:{}/org/repo/git-upload-pack",
            target_addr.port()
        ))
        .header("Authorization", &basic_ph)
        .header("Expect", "100-continue")
        .body("x".repeat(2048))
        .send()
        .await
        .unwrap();
    assert_eq!(authed.status(), StatusCode::OK);
    let body = authed.text().await.unwrap();
    assert!(body.contains("body_len=2048"));
    assert!(!body.contains(real_secret));
    assert!(body.contains(REDACTION_PLACEHOLDER));

    // 3. Plain HTTP to unapproved host works through HTTP_PROXY!
    let plain_resp = client
        .get(format!("http://{plain_addr}/ping"))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_resp.status(), StatusCode::OK);
    assert_eq!(plain_resp.text().await.unwrap(), "plain-pong");

    // 4. Plain HTTP to an approved login host is strictly refused (403 Forbidden)!
    let plain_approved = client
        .get("http://github.com/org/repo")
        .send()
        .await
        .unwrap();
    assert_eq!(plain_approved.status(), StatusCode::FORBIDDEN);

    proxy.shutdown();
}
