#![allow(clippy::unwrap_used, clippy::expect_used)]

//! Live end-to-end relay + Noise-XX + RunProxy + HolderEngine integration test.
//!
//! Spawns:
//! 1. A real loopback HTTPS target server (which deliberately echoes the
//!    `Authorization` header back in both response headers and body).
//! 2. A real WebSocket relay server mirroring `oriel-server`'s `/api/v1/relay/ws`.
//! 3. A real Noise-XX responder backed by `oriel_holder::HolderEngine`.
//! 4. `RelayHolderClient` + `RunProxy` on the agent side.
//!
//! Proves that a real TLS client (`reqwest` using `RunProxy` + `RunCa` + placeholder)
//! authenticates to the upstream HTTPS server with the real secret while NEVER
//! receiving a single byte of the real secret in the agent's process or response.

use std::{net::SocketAddr, sync::Arc};

use axum::{Router, http::HeaderMap, routing::any};
use futures_util::{SinkExt, StreamExt};
use oriel_agent::{
    proxy::{HolderClient, RunProxy},
    relay_client::{RelayHolderClient, pair_over_ws},
};
use oriel_agent_proto::{
    AGENT_PROTO_VERSION, GrantInfo, MAX_DATA_CHUNK_BYTES, Refusal, RequestHead, RunId, ToAgent,
    ToHolder, decode_to_holder, encode_to_agent,
};
use oriel_domain::{
    agent::{AccessLevel, SecretHandle, SecretPlace},
    services::find_service_by_id,
};
use oriel_holder::{
    BoundSecret, HolderEngine, HolderError, PlaceholderRegistry, UpstreamTlsPolicy,
};
use oriel_ipc_proto::{BridgeIdentity, responder_finish, responder_step};
use tokio::{net::TcpListener, sync::Mutex};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{accept_async, tungstenite::Message};
use zeroize::Zeroizing;

async fn spawn_echo_https_server(host: &str) -> (SocketAddr, Vec<u8>) {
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

    let app = Router::new().fallback(any(|headers: HeaderMap| async move {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("x-echo-auth", auth.parse().unwrap());
        (resp_headers, format!("{{\"seen_auth\":\"{auth}\"}}"))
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

#[tokio::test]
async fn live_ws_relay_noise_proxy_and_holder_roundtrip() {
    let real_secret = "ghp_SUPER_SECRET_REAL_TOKEN_9876543210abcdef";
    let target_host = "api.github.com";
    let (target_addr, target_ca_pem) = spawn_echo_https_server(target_host).await;

    let holder_id = Arc::new(BridgeIdentity::generate().unwrap());
    let agent_id = BridgeIdentity::generate().unwrap();

    // 1. Test pairing rendezvous over WS.
    let pair_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pair_addr = pair_listener.local_addr().unwrap();
    let pair_holder_id = Arc::clone(&holder_id);
    let holder_words = Arc::new(Mutex::new(None::<[&'static str; 5]>));
    let hw_clone = Arc::clone(&holder_words);

    tokio::spawn(async move {
        let (tcp, _) = pair_listener.accept().await.unwrap();
        let mut ws = accept_async(tcp).await.unwrap();
        let msg1 = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b.to_vec(),
            _ => panic!("expected binary msg1"),
        };
        let (r_state, msg2) = responder_step(&pair_holder_id, &msg1).unwrap();
        ws.send(Message::Binary(msg2.into())).await.unwrap();
        let msg3 = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b.to_vec(),
            _ => panic!("expected binary msg3"),
        };
        let mut transport = responder_finish(r_state, &pair_holder_id, &msg3, None).unwrap();
        *hw_clone.lock().await = Some(transport.fingerprint());
        let ct = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b.to_vec(),
            _ => panic!("expected hello"),
        };
        let pt = transport.open(&ct).unwrap();
        assert!(matches!(
            decode_to_holder(&pt).unwrap(),
            ToHolder::Hello { .. }
        ));
        let reply = encode_to_agent(&ToAgent::Hello {
            version: AGENT_PROTO_VERSION,
        })
        .unwrap();
        ws.send(Message::Binary(transport.seal(&reply).unwrap().into()))
            .await
            .unwrap();
    });

    let mut agent_words = None;
    let paired_peer = pair_over_ws(&format!("ws://{pair_addr}"), &agent_id, |w| {
        agent_words = Some(w);
    })
    .await
    .unwrap();
    assert_eq!(agent_words, *holder_words.lock().await);
    assert_eq!(paired_peer, holder_id.public());

    // 2. Spawn live holder session over WS relay backed by `HolderEngine`.
    let relay_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_holder_id = Arc::clone(&holder_id);
    let agent_pub_pinned = agent_id.public();
    let now_unix = 1_800_000_000u64;

    tokio::spawn(async move {
        let (tcp, _) = relay_listener.accept().await.unwrap();
        let mut ws = accept_async(tcp).await.unwrap();
        let msg1 = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b.to_vec(),
            _ => panic!("expected msg1"),
        };
        let (r_state, msg2) = responder_step(&relay_holder_id, &msg1).unwrap();
        ws.send(Message::Binary(msg2.into())).await.unwrap();
        let msg3 = match ws.next().await.unwrap().unwrap() {
            Message::Binary(b) => b.to_vec(),
            _ => panic!("expected msg3"),
        };
        let mut transport =
            responder_finish(r_state, &relay_holder_id, &msg3, Some(&agent_pub_pinned)).unwrap();

        let engine = HolderEngine::new()
            .with_tls_policy(UpstreamTlsPolicy::CustomRootPem(target_ca_pem))
            .with_test_dns_override(target_host.to_owned(), target_addr);
        let mut registry = PlaceholderRegistry::new();
        let handle = SecretHandle::generate(now_unix * 1000).unwrap();
        let mut inflight: std::collections::HashMap<u32, (RunId, RequestHead, Vec<u8>)> =
            std::collections::HashMap::new();

        while let Some(Ok(Message::Binary(ct))) = ws.next().await {
            let pt = transport.open(&ct).unwrap();
            let msg = decode_to_holder(&pt).unwrap();
            match msg {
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
                    let gh = find_service_by_id("github").unwrap();
                    let ph = registry
                        .issue(
                            "agent-1".to_owned(),
                            run,
                            BoundSecret {
                                handle: handle.clone(),
                                login_name: "GitHub".to_owned(),
                                service_id: Some("github".to_owned()),
                                hosts: vec![target_host.to_owned()],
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
                            hosts: vec![target_host.to_owned()],
                            place: SecretPlace::Bearer,
                            access: AccessLevel::Read,
                            expires_at_unix: now_unix + 3600,
                            env_vars: gh.env_vars.iter().map(|s| (*s).to_owned()).collect(),
                            base_url_env_vars: Vec::new(),
                        }],
                    })
                    .unwrap();
                    ws.send(Message::Binary(transport.seal(&out).unwrap().into()))
                        .await
                        .unwrap();
                }
                ToHolder::Request { stream, run, head } => {
                    let has_body = head.has_body;
                    if has_body {
                        inflight.insert(stream, (run, head, Vec::new()));
                    } else {
                        match engine
                            .execute_http(&registry, "agent-1", run, &head, &[], now_unix)
                            .await
                        {
                            Ok(exec) => {
                                let h = encode_to_agent(&ToAgent::Response {
                                    stream,
                                    head: exec.head,
                                })
                                .unwrap();
                                ws.send(Message::Binary(transport.seal(&h).unwrap().into()))
                                    .await
                                    .unwrap();
                                if !exec.body.is_empty() {
                                    let chunks: Vec<&[u8]> =
                                        exec.body.chunks(MAX_DATA_CHUNK_BYTES).collect();
                                    let last_idx = chunks.len().saturating_sub(1);
                                    for (idx, chunk) in chunks.into_iter().enumerate() {
                                        let d = encode_to_agent(&ToAgent::Data {
                                            stream,
                                            bytes: chunk.to_vec(),
                                            last: idx == last_idx,
                                        })
                                        .unwrap();
                                        ws.send(Message::Binary(
                                            transport.seal(&d).unwrap().into(),
                                        ))
                                        .await
                                        .unwrap();
                                    }
                                }
                            }
                            Err(HolderError::Refused { refusal, .. }) => {
                                let r = encode_to_agent(&ToAgent::Reset {
                                    stream,
                                    why: refusal,
                                })
                                .unwrap();
                                ws.send(Message::Binary(transport.seal(&r).unwrap().into()))
                                    .await
                                    .unwrap();
                            }
                        }
                    }
                }
                ToHolder::Data {
                    stream,
                    bytes,
                    last,
                } => {
                    if let Some((_, _, body)) = inflight.get_mut(&stream) {
                        body.extend_from_slice(&bytes);
                    }
                    if last && let Some((run, head, body)) = inflight.remove(&stream) {
                        match engine
                            .execute_http(&registry, "agent-1", run, &head, &body, now_unix)
                            .await
                        {
                            Ok(exec) => {
                                let h = encode_to_agent(&ToAgent::Response {
                                    stream,
                                    head: exec.head,
                                })
                                .unwrap();
                                ws.send(Message::Binary(transport.seal(&h).unwrap().into()))
                                    .await
                                    .unwrap();
                                if !exec.body.is_empty() {
                                    let chunks: Vec<&[u8]> =
                                        exec.body.chunks(MAX_DATA_CHUNK_BYTES).collect();
                                    let last_idx = chunks.len().saturating_sub(1);
                                    for (idx, chunk) in chunks.into_iter().enumerate() {
                                        let d = encode_to_agent(&ToAgent::Data {
                                            stream,
                                            bytes: chunk.to_vec(),
                                            last: idx == last_idx,
                                        })
                                        .unwrap();
                                        ws.send(Message::Binary(
                                            transport.seal(&d).unwrap().into(),
                                        ))
                                        .await
                                        .unwrap();
                                    }
                                }
                            }
                            Err(HolderError::Refused { refusal, .. }) => {
                                let r = encode_to_agent(&ToAgent::Reset {
                                    stream,
                                    why: refusal,
                                })
                                .unwrap();
                                ws.send(Message::Binary(transport.seal(&r).unwrap().into()))
                                    .await
                                    .unwrap();
                            }
                        }
                    }
                }
                ToHolder::End { run, .. } => {
                    registry.end_run("agent-1", run);
                }
                _ => {}
            }
        }
    });

    // 3. Connect `RelayHolderClient` + start `RunProxy` + run real HTTPS client with placeholder!
    let client = Arc::new(
        RelayHolderClient::connect_ws(&format!("ws://{relay_addr}"), &agent_id, &[paired_peer])
            .await
            .unwrap(),
    );
    let run_id: RunId = [0x55; 16];
    let grants = client.begin(run_id, "test".to_owned()).await.unwrap();
    assert_eq!(grants.len(), 1);
    let placeholder = grants[0].placeholder.clone();
    assert!(placeholder.starts_with("ghp_"));
    assert_ne!(placeholder, real_secret);

    let proxy = RunProxy::start(
        run_id,
        vec![target_host.to_owned()],
        Arc::clone(&client) as Arc<dyn HolderClient>,
    )
    .await
    .unwrap();

    let ca_cert = reqwest::Certificate::from_pem(proxy.ca_pem().as_bytes()).unwrap();
    let http_client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy.proxy_url()).unwrap())
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    // GET succeeds, real secret was substituted upstream, AND response echo is 100% redacted!
    let resp = http_client
        .get("https://api.github.com/user")
        .header("Authorization", format!("Bearer {placeholder}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let echoed_hdr = resp
        .headers()
        .get("x-echo-auth")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let body = resp.text().await.unwrap();
    assert!(!echoed_hdr.contains(real_secret));
    assert!(echoed_hdr.contains(oriel_holder::REDACTION_PLACEHOLDER));
    assert!(!body.contains(real_secret));
    assert!(body.contains(oriel_holder::REDACTION_PLACEHOLDER));

    // Read-only grant blocks DELETE.
    let del_resp = http_client
        .delete("https://api.github.com/repos/org/repo")
        .header("Authorization", format!("Bearer {placeholder}"))
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 403);

    // Ending the run invalidates the placeholder immediately.
    client.end_run(run_id).await.unwrap();
    let after_end = client
        .execute_request(
            run_id,
            RequestHead {
                method: "GET".to_owned(),
                host: target_host.to_owned(),
                port: 443,
                path: "/user".to_owned(),
                headers: vec![("Authorization".to_owned(), format!("Bearer {placeholder}"))],
                has_body: false,
            },
            Vec::new(),
        )
        .await;
    assert_eq!(after_end, Err(Refusal::InvalidPlaceholder));

    proxy.shutdown();
}
