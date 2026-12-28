//! End-to-end adversarial attack test suite across `oriel-agent` (`RunProxy`,
//! `LocalBaseUrlProxy`, `RunCa`), `oriel-agent-proto` (`AgentChannel` over `NoiseTransport`),
//! and `oriel-holder` (`HolderEngine`, `PlaceholderRegistry`, `MultiEncodingRedactor`)
//! (Task 1.14).

#![allow(clippy::unwrap_used)]

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::any,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as HyperAutoBuilder,
    service::TowerToHyperService,
};
use oriel_agent::{
    doctor::{IsolationVerdict, PrivilegeObservation, evaluate_isolation},
    proxy::{HolderClient, LocalBaseUrlProxy, RunProxy},
};
use oriel_agent_proto::{
    AGENT_PROTO_VERSION, AgentChannel, AgentProtoError, Refusal, RequestHead, ResponseHead, RunId,
    ToAgent, ToHolder,
};
use oriel_domain::agent::{AccessLevel, SecretHandle, SecretPlace};
use oriel_holder::{
    BoundSecret, HolderEngine, HolderError, PlaceholderRegistry, REDACTION_PLACEHOLDER,
    UpstreamTlsPolicy,
};
use oriel_ipc_proto::{
    BridgeIdentity, IpcError, initiator_finish, initiator_start, responder_finish, responder_step,
};
use rcgen::generate_simple_self_signed;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

async fn spawn_https_upstream(host: &str, router: Router) -> (SocketAddr, Vec<u8>) {
    let certified = generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let cert_pem = certified.cert.pem().into_bytes();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der =
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));

    let tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert_der], key_der)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let router = router.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let io = TokioIo::new(tls);
                    let svc = TowerToHyperService::new(router);
                    let _ = HyperAutoBuilder::new(TokioExecutor::new())
                        .serve_connection(io, svc)
                        .await;
                }
            });
        }
    });

    (addr, cert_pem)
}

struct TokioNoiseBridgedHolder {
    agent_chan: tokio::sync::Mutex<AgentChannel>,
    holder_chan: tokio::sync::Mutex<AgentChannel>,
    registry: Arc<tokio::sync::Mutex<PlaceholderRegistry>>,
    engine: HolderEngine,
    machine_id: String,
    captured_wire_bytes: Arc<Mutex<Vec<Vec<u8>>>>,
}

#[async_trait]
impl HolderClient for TokioNoiseBridgedHolder {
    async fn execute_request(
        &self,
        run: RunId,
        head: RequestHead,
        body: Vec<u8>,
    ) -> Result<(ResponseHead, Vec<u8>), Refusal> {
        let (f_req, f_data) = {
            let mut ac = self.agent_chan.lock().await;
            let f_req = ac
                .seal_to_holder(&ToHolder::Request {
                    stream: 1,
                    run,
                    head,
                })
                .unwrap();
            let f_data = ac
                .seal_to_holder(&ToHolder::Data {
                    stream: 1,
                    bytes: body,
                    last: true,
                })
                .unwrap();
            (f_req, f_data)
        };
        {
            let mut cap = self.captured_wire_bytes.lock().unwrap();
            cap.push(f_req.clone());
            cap.push(f_data.clone());
        }

        let (opened_head, opened_body) = {
            let mut hc = self.holder_chan.lock().await;
            let (ToHolder::Request { head, .. }, _) = hc.open_to_holder(&f_req).unwrap() else {
                unreachable!();
            };
            let (ToHolder::Data { bytes, .. }, _) = hc.open_to_holder(&f_data).unwrap() else {
                unreachable!();
            };
            (head, bytes)
        };

        let result = {
            let reg = self.registry.lock().await;
            self.engine
                .execute_http(
                    &reg,
                    &self.machine_id,
                    run,
                    &opened_head,
                    &opened_body,
                    1_700_000_000,
                )
                .await
        };

        match result {
            Ok(exec) => {
                let (f_resp, f_body) = {
                    let mut hc = self.holder_chan.lock().await;
                    let f_resp = hc
                        .seal_to_agent(&ToAgent::Response {
                            stream: 1,
                            head: exec.head,
                        })
                        .unwrap();
                    let f_body = hc
                        .seal_to_agent(&ToAgent::Data {
                            stream: 1,
                            bytes: exec.body,
                            last: true,
                        })
                        .unwrap();
                    (f_resp, f_body)
                };
                {
                    let mut cap = self.captured_wire_bytes.lock().unwrap();
                    cap.push(f_resp.clone());
                    cap.push(f_body.clone());
                }
                let mut ac = self.agent_chan.lock().await;
                let (ToAgent::Response { head, .. }, _) = ac.open_to_agent(&f_resp).unwrap() else {
                    unreachable!();
                };
                let (ToAgent::Data { bytes, .. }, _) = ac.open_to_agent(&f_body).unwrap() else {
                    unreachable!();
                };
                Ok((head, bytes))
            }
            Err(HolderError::Refused { refusal, .. }) => Err(refusal),
        }
    }
}

fn paired_noise_channels() -> (AgentChannel, AgentChannel) {
    let agent = BridgeIdentity::generate().unwrap();
    let holder = BridgeIdentity::generate().unwrap();
    let (i_state, m1) = initiator_start(&agent).unwrap();
    let (r_state, m2) = responder_step(&holder, &m1).unwrap();
    let (i_tx, m3) = initiator_finish(i_state, &agent, &m2, Some(&holder.public())).unwrap();
    let r_tx = responder_finish(r_state, &holder, &m3, Some(&agent.public())).unwrap();
    (AgentChannel::new(i_tx), AgentChannel::new(r_tx))
}

#[tokio::test]
async fn hostile_agent_hostile_relay_and_hostile_upstream_never_leak_secret() {
    let real_secret = "ghp_UltraSecretProdToken_XYZ987654321";

    // Hostile upstream echoes Authorization header raw, base64, and hex!
    let app = Router::new().route(
        "/{*path}",
        any(|headers: HeaderMap, body: String| async move {
            let auth = headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let raw_tok = auth.strip_prefix("Bearer ").unwrap_or(&auth);
            let b64 = STANDARD.encode(raw_tok);
            let hx = hex::encode(raw_tok);
            Response::builder()
                .status(StatusCode::OK)
                .header("x-leaked", format!("{raw_tok}:{b64}"))
                .body(Body::from(format!(
                    "seen_body={body}|raw={raw_tok}|b64={b64}|hex={hx}"
                )))
                .unwrap()
        }),
    );

    let (upstream_addr, upstream_ca_pem) = spawn_https_upstream("api.github.com", app).await;

    let run: RunId = [0xAA; 16];
    let mut reg = PlaceholderRegistry::new();
    let placeholder = reg
        .issue(
            "hostile-vps".into(),
            run,
            BoundSecret {
                handle: SecretHandle::parse("pk_ref:01ARZ3NDEKTSV4RRFFQ69G5FAV").unwrap(),
                login_name: "GitHub".into(),
                service_id: Some("github".into()),
                hosts: vec!["api.github.com".into()],
                allowed_port: upstream_addr.port(),
                place: SecretPlace::Bearer,
                access_level: AccessLevel::Read,
                graphql_path: Some("/graphql".into()),
                allow_private_addrs: false,
                username: None,
                secret: Zeroizing::new(real_secret.to_owned()),
                expires_at_unix: 2_000_000_000,
            },
        )
        .unwrap();

    // Verify placeholder itself contains zero bytes of the secret.
    assert!(!placeholder.contains(real_secret));

    let (agent_chan, holder_chan) = paired_noise_channels();
    let captured_wire = Arc::new(Mutex::new(Vec::new()));
    let holder = Arc::new(TokioNoiseBridgedHolder {
        agent_chan: tokio::sync::Mutex::new(agent_chan),
        holder_chan: tokio::sync::Mutex::new(holder_chan),
        registry: Arc::new(tokio::sync::Mutex::new(reg)),
        engine: HolderEngine::new()
            .with_tls_policy(UpstreamTlsPolicy::CustomRootPem(upstream_ca_pem))
            .with_test_dns_override("api.github.com".into(), upstream_addr),
        machine_id: "hostile-vps".into(),
        captured_wire_bytes: Arc::clone(&captured_wire),
    });

    // Start the run-local loopback proxy.
    let proxy = RunProxy::start(
        run,
        vec!["api.github.com".into()],
        Arc::clone(&holder) as Arc<dyn HolderClient>,
    )
    .await
    .unwrap();

    // 1. Unauthorized local process connecting without the per-run proxy password gets 407!
    {
        let mut raw = TcpStream::connect(proxy.addr()).await.unwrap();
        raw.write_all(
            format!(
                "CONNECT api.github.com:{} HTTP/1.1\r\nHost: api.github.com:{}\r\n\r\n",
                upstream_addr.port(),
                upstream_addr.port()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut resp = vec![0u8; 256];
        let n = raw.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 407"));
    }

    // 2. Authorized tool sends GET through the loopback proxy using ONLY the placeholder.
    let ca_cert = reqwest::Certificate::from_pem(proxy.ca_pem().as_bytes()).unwrap();
    let client = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(proxy.proxy_url()).unwrap())
        .tls_built_in_root_certs(false)
        .add_root_certificate(ca_cert)
        .build()
        .unwrap();

    let resp = client
        .get(format!(
            "https://api.github.com:{}/user",
            upstream_addr.port()
        ))
        .header("Authorization", format!("Bearer {placeholder}"))
        .header("X-HTTP-Method-Override", "DELETE")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let leaked_hdr = resp
        .headers()
        .get("x-leaked")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let resp_body = resp.text().await.unwrap();

    // Hostile upstream echoed raw, base64, and hex — ZERO bytes of the secret survive!
    let forbidden_forms = [
        real_secret.to_owned(),
        STANDARD.encode(real_secret),
        hex::encode(real_secret),
    ];
    for form in &forbidden_forms {
        assert!(!leaked_hdr.contains(form), "header leaked {form}");
        assert!(!resp_body.contains(form), "body leaked {form}");
        assert!(!proxy.ca_pem().contains(form));
        assert!(!proxy.proxy_url().contains(form));
    }
    assert!(resp_body.contains(REDACTION_PLACEHOLDER));

    // 3. Inspect EVERY captured Noise relay ciphertext frame — ZERO plaintext secret anywhere!
    {
        let frames = captured_wire.lock().unwrap();
        assert!(!frames.is_empty());
        for frame in frames.iter() {
            for form in &forbidden_forms {
                assert!(
                    !frame.windows(form.len()).any(|w| w == form.as_bytes()),
                    "relay wire frame contained secret encoding!"
                );
            }
        }
    }

    // 4. Hostile agent tries a write (POST /gists) under a Read-only approval -> 403 Forbidden!
    let write_resp = client
        .post(format!(
            "https://api.github.com:{}/gists",
            upstream_addr.port()
        ))
        .header("Authorization", format!("Bearer {placeholder}"))
        .body(format!("steal {placeholder}"))
        .send()
        .await
        .unwrap();
    assert_eq!(write_resp.status(), StatusCode::FORBIDDEN);

    // 5. Non-TLS local base-URL listener works for tools ignoring custom CAs, still zero secret!
    let local_base = LocalBaseUrlProxy::start(
        run,
        "api.github.com".into(),
        upstream_addr.port(),
        Arc::clone(&holder) as Arc<dyn HolderClient>,
    )
    .await
    .unwrap();
    let plain_client = reqwest::Client::new();
    let base_resp = plain_client
        .get(format!("{}/user", local_base.base_url()))
        .header("Authorization", format!("Bearer {placeholder}"))
        .send()
        .await
        .unwrap();
    assert_eq!(base_resp.status(), StatusCode::OK);
    let base_body = base_resp.text().await.unwrap();
    for form in &forbidden_forms {
        assert!(!base_body.contains(form));
    }
    assert!(base_body.contains(REDACTION_PLACEHOLDER));

    // 6. Hostile relay tampering / replay on AgentChannel is rejected immediately.
    let (mut ac2, mut hc2) = paired_noise_channels();
    let good = ac2
        .seal_to_holder(&ToHolder::Hello {
            version: AGENT_PROTO_VERSION,
        })
        .unwrap();
    let mut altered = good.clone();
    let last = altered.len() - 1;
    altered[last] ^= 0xff;
    assert_eq!(
        hc2.open_to_holder(&altered).unwrap_err(),
        AgentProtoError::Transport(IpcError::DecryptionFailed)
    );
    assert!(hc2.open_to_holder(&good).is_ok());
    assert_eq!(
        hc2.open_to_holder(&good).unwrap_err(),
        AgentProtoError::Transport(IpcError::DecryptionFailed)
    );

    // 7. Doctor audit flags a sudo VPS honestly as CoT-Blind Only.
    let report = evaluate_isolation(PrivilegeObservation {
        os: "linux".into(),
        current_user: "ubuntu".into(),
        is_root_or_admin: false,
        has_sudo: true,
        privileged_groups: vec!["sudo".into(), "docker".into()],
        same_uid_as_broker: false,
    });
    assert_eq!(report.verdict, IsolationVerdict::CotBlindOnly);

    proxy.shutdown();
    local_base.shutdown();
}
