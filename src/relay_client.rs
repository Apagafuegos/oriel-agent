//! Live Noise-XX hybrid client connecting `oriel-agent` to a paired Oriel holder
//! over `oriel-server`'s blind WebSocket relay (`/api/v1/relay/ws`, `/api/v1/relay/pair/ws`).
//!
//! Zero vault secrets ever cross this module: only opaque handles, 128-bit
//! placeholders, structured HTTP requests/responses, and Noise ciphertext frames.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{SinkExt, StreamExt};
use oriel_agent_proto::{
    AGENT_PROTO_VERSION, GrantInfo, LoginName, MAX_DATA_CHUNK_BYTES, Refusal, RequestHead,
    ResponseHead, RunId, ToAgent, ToHolder, Want, decode_to_agent, encode_to_holder,
};
use oriel_ipc_proto::{
    BridgeIdentity, NoiseTransport, PeerIdentityPublic, initiator_finish, initiator_start,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Mutex, oneshot};
use tokio_tungstenite::{connect_async, tungstenite::Message};

use crate::proxy::HolderClient;

/// Maximum time to reach and complete Noise+Hello handshake with a holder over the relay (spec: 5 s).
pub const HOLDER_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum time to reach a local isolated broker over kernel IPC before failing over to relay.
pub const BROKER_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);

/// Maximum length-prefixed binary frame on a local broker Unix socket (matches relay 128 KiB cap).
#[cfg(unix)]
const MAX_UNIX_FRAME_BYTES: usize = 128 * 1024;

#[derive(Debug, Error)]
pub enum RelayClientError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("crypto/handshake error: {0}")]
    Ipc(#[from] oriel_ipc_proto::IpcError),

    #[error("agent protocol error: {0}")]
    Proto(#[from] oriel_agent_proto::AgentProtoError),

    #[error("websocket error: {0}")]
    Ws(String),

    #[error("timed out waiting for a reachable holder (5s)")]
    Timeout,

    #[error("holder rejected handshake or closed connection")]
    Closed,

    #[error("no paired holder configured — run `oriel link` first")]
    NotPaired,

    #[error("holder refused: {0:?}")]
    Refused(Refusal),
}

/// Pinned public identity of a paired holder (desktop, phone, or local broker).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedHolder {
    pub label: String,
    pub public_bytes_b64: String,
    /// Optional domain-separated relay-only token (`v4.pkrelay`) minted during
    /// `oriel link` so `oriel run` can obtain `role=agent` relay tickets with
    /// zero env vars and zero access to vault/sync/account endpoints.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_token: Option<String>,
}

impl PairedHolder {
    pub fn public_identity(&self) -> Result<PeerIdentityPublic, RelayClientError> {
        let raw = STANDARD
            .decode(&self.public_bytes_b64)
            .map_err(|_| RelayClientError::Ipc(oriel_ipc_proto::IpcError::Codec))?;
        Ok(PeerIdentityPublic::from_bytes(&raw)?)
    }
}

/// Persisted local agent pairing config (`~/.config/oriel/agent.json`, 0600).
/// Contains ONLY this agent's Noise identity seed and pinned holder public keys —
/// NEVER any vault secret.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPairingState {
    pub identity_seed_b64: String,
    pub server_url: Option<String>,
    pub broker_socket: Option<String>,
    pub paired_holders: Vec<PairedHolder>,
}

impl AgentPairingState {
    /// Default config path (`$XDG_CONFIG_HOME/oriel/agent.json` or `~/.config/oriel/agent.json`).
    #[must_use]
    pub fn default_path() -> PathBuf {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.is_empty()
        {
            return PathBuf::from(xdg).join("oriel").join("agent.json");
        }
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".to_owned());
        PathBuf::from(home)
            .join(".config")
            .join("oriel")
            .join("agent.json")
    }

    /// Generate a fresh unpaired identity state.
    pub fn generate(server_url: Option<String>) -> Result<Self, RelayClientError> {
        let id = BridgeIdentity::generate()?;
        let seed_b64 = STANDARD.encode(id.to_seed_bytes().expose());
        Ok(Self {
            identity_seed_b64: seed_b64,
            server_url,
            broker_socket: None,
            paired_holders: Vec::new(),
        })
    }

    pub fn load(path: &Path) -> Result<Option<Self>, RelayClientError> {
        if !path.exists() {
            return Ok(None);
        }
        let raw = std::fs::read_to_string(path)?;
        Ok(Some(serde_json::from_str(&raw)?))
    }

    pub fn save(&self, path: &Path) -> Result<(), RelayClientError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }

    pub fn identity(&self) -> Result<BridgeIdentity, RelayClientError> {
        let raw = STANDARD
            .decode(&self.identity_seed_b64)
            .map_err(|_| RelayClientError::Ipc(oriel_ipc_proto::IpcError::Codec))?;
        Ok(BridgeIdentity::from_seed_bytes(&raw)?)
    }

    pub fn add_holder(
        &mut self,
        label: String,
        peer: &PeerIdentityPublic,
    ) -> Result<(), RelayClientError> {
        self.add_holder_with_token(label, peer, None)
    }

    pub fn add_holder_with_token(
        &mut self,
        label: String,
        peer: &PeerIdentityPublic,
        relay_token: Option<String>,
    ) -> Result<(), RelayClientError> {
        let b64 = STANDARD.encode(peer.to_bytes()?);
        if let Some(existing) = self
            .paired_holders
            .iter_mut()
            .find(|h| h.public_bytes_b64 == b64)
        {
            existing.label = label;
            if relay_token.is_some() {
                existing.relay_token = relay_token;
            }
        } else {
            self.paired_holders.push(PairedHolder {
                label,
                public_bytes_b64: b64,
                relay_token,
            });
        }
        Ok(())
    }

    /// Return all stored relay-only agent tokens across paired holders (newest first).
    #[must_use]
    pub fn relay_tokens(&self) -> Vec<&str> {
        self.paired_holders
            .iter()
            .rev()
            .filter_map(|h| h.relay_token.as_deref())
            .collect()
    }
}

/// Convert an `https://` or `http://` server origin into its `wss://` or `ws://` origin.
#[must_use]
pub fn http_to_ws_origin(server: &str) -> String {
    let trimmed = server.trim().trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        trimmed.to_owned()
    }
}

/// Result of exchanging a short-lived pairing ticket via `POST /api/v1/relay/pair-bootstrap`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairBootstrapResult {
    pub ws_ticket: String,
    pub relay_token: Option<String>,
}

/// Exchange a short-lived pairing ticket from `oriel link` for a fresh single-use
/// pairing WebSocket ticket plus an optional domain-separated relay-only agent token
/// (`v4.pkrelay`).
///
/// Gracefully falls back to using `ticket` directly when talking to an older
/// `oriel-server` that returns `404 Not Found` for `/api/v1/relay/pair-bootstrap`.
pub async fn bootstrap_pairing_ticket(
    server_url: &str,
    ticket: &str,
) -> Result<PairBootstrapResult, RelayClientError> {
    #[derive(Serialize)]
    struct BootReq<'a> {
        ticket: &'a str,
    }
    #[derive(Deserialize)]
    struct BootResp {
        ws_ticket: String,
        relay_token: Option<String>,
    }

    let url = format!(
        "{}/api/v1/relay/pair-bootstrap",
        server_url.trim().trim_end_matches('/')
    );
    let body = serde_json::to_vec(&BootReq { ticket })?;
    let resp = reqwest::Client::new()
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|e| RelayClientError::Ws(e.to_string()))?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(PairBootstrapResult {
            ws_ticket: ticket.to_owned(),
            relay_token: None,
        });
    }
    if !resp.status().is_success() {
        return Err(RelayClientError::Ws(format!(
            "relay pair-bootstrap returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let raw = resp
        .bytes()
        .await
        .map_err(|e| RelayClientError::Ws(e.to_string()))?;
    let parsed: BootResp = serde_json::from_slice(&raw)?;
    Ok(PairBootstrapResult {
        ws_ticket: parsed.ws_ticket,
        relay_token: parsed.relay_token,
    })
}

/// Request a fresh single-use relay ticket from `POST <server_url>/api/v1/relay/ticket`
/// using either an account access token or a relay-only agent token (`v4.pkrelay`).
pub async fn fetch_relay_ticket(
    server_url: &str,
    bearer_token: &str,
) -> Result<String, RelayClientError> {
    #[derive(Deserialize)]
    struct TicketResp {
        ticket: String,
    }
    let url = format!(
        "{}/api/v1/relay/ticket",
        server_url.trim().trim_end_matches('/')
    );
    let resp = reqwest::Client::new()
        .post(&url)
        .bearer_auth(bearer_token)
        .send()
        .await
        .map_err(|e| RelayClientError::Ws(e.to_string()))?;
    if !resp.status().is_success() {
        return Err(RelayClientError::Ws(format!(
            "relay ticket endpoint returned HTTP {}",
            resp.status().as_u16()
        )));
    }
    let raw = resp
        .bytes()
        .await
        .map_err(|e| RelayClientError::Ws(e.to_string()))?;
    let body: TicketResp = serde_json::from_slice(&raw)?;
    Ok(body.ticket)
}

/// Obtain a single-use `role=agent` relay ticket using the first working relay token
/// stored in `state` (trying newest paired holders first).
pub async fn fetch_relay_ticket_from_state(state: &AgentPairingState) -> Option<String> {
    let srv_url = state.server_url.as_deref()?;
    for tok in state.relay_tokens() {
        if let Ok(ticket) = fetch_relay_ticket(srv_url, tok).await {
            return Some(ticket);
        }
    }
    None
}

/// Pair this agent with a holder over a WebSocket rendezvous URL
/// (`ws(s)://.../api/v1/relay/pair/ws?ticket=...&code=...&role=agent`).
///
/// Calls `on_words` with the 5-word SAS fingerprint before waiting for the
/// holder's `ToAgent::Hello` confirmation.
pub async fn pair_over_ws<F>(
    ws_url: &str,
    identity: &BridgeIdentity,
    on_words: F,
) -> Result<PeerIdentityPublic, RelayClientError>
where
    F: FnOnce([&'static str; 5]),
{
    let (mut ws, _) = connect_async(ws_url)
        .await
        .map_err(|e| RelayClientError::Ws(e.to_string()))?;

    let (init_state, msg1) = initiator_start(identity)?;
    ws.send(Message::Binary(msg1.into()))
        .await
        .map_err(|e| RelayClientError::Ws(e.to_string()))?;

    let msg2 = read_binary_frame(&mut ws).await?;
    let (mut transport, msg3) = initiator_finish(init_state, identity, &msg2, None)?;
    ws.send(Message::Binary(msg3.into()))
        .await
        .map_err(|e| RelayClientError::Ws(e.to_string()))?;

    on_words(transport.fingerprint());

    let hello = encode_to_holder(&ToHolder::Hello {
        version: AGENT_PROTO_VERSION,
    })?;
    let sealed_hello = transport.seal(&hello)?;
    ws.send(Message::Binary(sealed_hello.into()))
        .await
        .map_err(|e| RelayClientError::Ws(e.to_string()))?;

    let reply_ct = read_binary_frame(&mut ws).await?;
    let reply_pt = transport.open(&reply_ct)?;
    match decode_to_agent(&reply_pt)? {
        ToAgent::Hello { .. } => Ok(transport.peer_id().clone()),
        _ => Err(RelayClientError::Closed),
    }
}

async fn read_binary_frame<S>(ws: &mut S) -> Result<Vec<u8>, RelayClientError>
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    while let Some(item) = ws.next().await {
        match item.map_err(|e| RelayClientError::Ws(e.to_string()))? {
            Message::Binary(data) => return Ok(data.to_vec()),
            Message::Ping(_) | Message::Pong(_) => continue,
            Message::Close(_) => return Err(RelayClientError::Closed),
            _ => return Err(RelayClientError::Closed),
        }
    }
    Err(RelayClientError::Closed)
}

type HttpDoneTx = oneshot::Sender<Result<(ResponseHead, Vec<u8>), Refusal>>;
type ControlWaiters = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<ToAgent, Refusal>>>>>;

struct PendingHttpStream {
    head: Option<ResponseHead>,
    body: Vec<u8>,
    done: Option<HttpDoneTx>,
}

type OutboundFrame = (Vec<u8>, Option<oneshot::Sender<()>>);

struct ActiveSession {
    send_tx: tokio::sync::mpsc::Sender<OutboundFrame>,
    pending_control: ControlWaiters,
    pending_streams: Arc<Mutex<HashMap<u32, PendingHttpStream>>>,
    next_id: AtomicU64,
    next_stream: AtomicU32,
}

/// Live encrypted session to a paired holder (local isolated broker or `/api/v1/relay/ws`).
pub struct RelayHolderClient {
    session: Arc<ActiveSession>,
    peer_id: PeerIdentityPublic,
    holder_label: Option<String>,
}

impl RelayHolderClient {
    /// Human label of the paired holder that answered this session, if known.
    #[must_use]
    pub fn holder_label(&self) -> Option<&str> {
        self.holder_label.as_deref()
    }

    /// Pinned public identity of the holder that answered this session.
    #[must_use]
    pub fn peer_identity(&self) -> &PeerIdentityPublic {
        &self.peer_id
    }

    fn with_label(mut self, label: Option<String>) -> Self {
        self.holder_label = label;
        self
    }

    /// Connect to `ws_url`, perform Noise-XX handshake verifying the responder's
    /// static public key strictly against `pinned_holders`, and exchange `Hello`,
    /// bounded by [`HOLDER_CONNECT_TIMEOUT`] (5 seconds).
    pub async fn connect_ws(
        ws_url: &str,
        identity: &BridgeIdentity,
        pinned_holders: &[PeerIdentityPublic],
    ) -> Result<Self, RelayClientError> {
        if pinned_holders.is_empty() {
            return Err(RelayClientError::NotPaired);
        }

        tokio::time::timeout(
            HOLDER_CONNECT_TIMEOUT,
            Self::connect_ws_inner(ws_url, identity, pinned_holders),
        )
        .await
        .map_err(|_| RelayClientError::Timeout)?
    }

    async fn connect_ws_inner(
        ws_url: &str,
        identity: &BridgeIdentity,
        pinned_holders: &[PeerIdentityPublic],
    ) -> Result<Self, RelayClientError> {
        let (mut ws, _) = connect_async(ws_url)
            .await
            .map_err(|e| RelayClientError::Ws(e.to_string()))?;

        let (init_state, msg1) = initiator_start(identity)?;
        ws.send(Message::Binary(msg1.into()))
            .await
            .map_err(|e| RelayClientError::Ws(e.to_string()))?;

        let msg2 = read_binary_frame(&mut ws).await?;
        let (mut transport, msg3) = initiator_finish(init_state, identity, &msg2, None)?;
        if !pinned_holders.iter().any(|p| p == transport.peer_id()) {
            return Err(RelayClientError::Ipc(
                oriel_ipc_proto::IpcError::UntrustedPeer,
            ));
        }

        ws.send(Message::Binary(msg3.into()))
            .await
            .map_err(|e| RelayClientError::Ws(e.to_string()))?;

        let hello = encode_to_holder(&ToHolder::Hello {
            version: AGENT_PROTO_VERSION,
        })?;
        ws.send(Message::Binary(transport.seal(&hello)?.into()))
            .await
            .map_err(|e| RelayClientError::Ws(e.to_string()))?;

        let reply_ct = read_binary_frame(&mut ws).await?;
        let reply_pt = transport.open(&reply_ct)?;
        match decode_to_agent(&reply_pt)? {
            ToAgent::Hello { .. } => {}
            _ => return Err(RelayClientError::Closed),
        }

        Ok(Self::spawn_io(ws, transport))
    }

    /// Connect to a local isolated broker (`oriel-broker`) over a Unix domain socket
    /// using 4-byte length-prefixed Noise-XX frames, bounded by [`BROKER_CONNECT_TIMEOUT`].
    #[cfg(unix)]
    pub async fn connect_unix(
        socket_path: &Path,
        identity: &BridgeIdentity,
        pinned_holders: &[PeerIdentityPublic],
    ) -> Result<Self, RelayClientError> {
        if pinned_holders.is_empty() {
            return Err(RelayClientError::NotPaired);
        }

        tokio::time::timeout(
            BROKER_CONNECT_TIMEOUT,
            Self::connect_unix_inner(socket_path, identity, pinned_holders),
        )
        .await
        .map_err(|_| RelayClientError::Timeout)?
    }

    #[cfg(unix)]
    async fn connect_unix_inner(
        socket_path: &Path,
        identity: &BridgeIdentity,
        pinned_holders: &[PeerIdentityPublic],
    ) -> Result<Self, RelayClientError> {
        let mut stream = tokio::net::UnixStream::connect(socket_path).await?;

        let (init_state, msg1) = initiator_start(identity)?;
        write_len_frame(&mut stream, &msg1).await?;

        let msg2 = read_len_frame(&mut stream).await?;
        let (mut transport, msg3) = initiator_finish(init_state, identity, &msg2, None)?;
        if !pinned_holders.iter().any(|p| p == transport.peer_id()) {
            return Err(RelayClientError::Ipc(
                oriel_ipc_proto::IpcError::UntrustedPeer,
            ));
        }

        write_len_frame(&mut stream, &msg3).await?;

        let hello = encode_to_holder(&ToHolder::Hello {
            version: AGENT_PROTO_VERSION,
        })?;
        write_len_frame(&mut stream, &transport.seal(&hello)?).await?;

        let reply_ct = read_len_frame(&mut stream).await?;
        let reply_pt = transport.open(&reply_ct)?;
        match decode_to_agent(&reply_pt)? {
            ToAgent::Hello { .. } => {}
            _ => return Err(RelayClientError::Closed),
        }

        Ok(Self::spawn_unix_io(stream, transport))
    }

    fn spawn_io(
        ws: tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        transport: NoiseTransport,
    ) -> Self {
        let peer_id = transport.peer_id().clone();
        let (mut ws_sink, mut ws_stream) = ws.split();
        let transport = Arc::new(Mutex::new(transport));
        let (send_tx, mut send_rx) = tokio::sync::mpsc::channel::<OutboundFrame>(64);
        let pending_control: ControlWaiters = Arc::new(Mutex::new(HashMap::new()));
        let pending_streams: Arc<Mutex<HashMap<u32, PendingHttpStream>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let write_transport = Arc::clone(&transport);
        tokio::spawn(async move {
            while let Some((plaintext, flushed)) = send_rx.recv().await {
                let sealed = {
                    let mut guard = write_transport.lock().await;
                    guard.seal(&plaintext)
                };
                let Ok(ct) = sealed else {
                    break;
                };
                if ws_sink.send(Message::Binary(ct.into())).await.is_err() {
                    break;
                }
                if let Some(ack) = flushed {
                    let _ = ws_sink.flush().await;
                    let _ = ack.send(());
                }
            }
        });

        let read_transport = Arc::clone(&transport);
        let read_control = Arc::clone(&pending_control);
        let read_streams = Arc::clone(&pending_streams);
        tokio::spawn(async move {
            while let Some(Ok(frame)) = ws_stream.next().await {
                let ct = match frame {
                    Message::Binary(b) => b.to_vec(),
                    Message::Ping(_) | Message::Pong(_) => continue,
                    _ => break,
                };
                if !dispatch_incoming_frame(&read_transport, &read_control, &read_streams, &ct)
                    .await
                {
                    break;
                }
            }
            fail_all_waiters(&read_control, &read_streams).await;
        });

        Self {
            session: Arc::new(ActiveSession {
                send_tx,
                pending_control,
                pending_streams,
                next_id: AtomicU64::new(1),
                next_stream: AtomicU32::new(1),
            }),
            peer_id,
            holder_label: None,
        }
    }

    #[cfg(unix)]
    fn spawn_unix_io(stream: tokio::net::UnixStream, transport: NoiseTransport) -> Self {
        let peer_id = transport.peer_id().clone();
        let (mut rd, mut wr) = stream.into_split();
        let transport = Arc::new(Mutex::new(transport));
        let (send_tx, mut send_rx) = tokio::sync::mpsc::channel::<OutboundFrame>(64);
        let pending_control: ControlWaiters = Arc::new(Mutex::new(HashMap::new()));
        let pending_streams: Arc<Mutex<HashMap<u32, PendingHttpStream>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let write_transport = Arc::clone(&transport);
        tokio::spawn(async move {
            while let Some((plaintext, flushed)) = send_rx.recv().await {
                let sealed = {
                    let mut guard = write_transport.lock().await;
                    guard.seal(&plaintext)
                };
                let Ok(ct) = sealed else {
                    break;
                };
                if write_len_frame(&mut wr, &ct).await.is_err() {
                    break;
                }
                if let Some(ack) = flushed {
                    let _ = wr.flush().await;
                    let _ = ack.send(());
                }
            }
        });

        let read_transport = Arc::clone(&transport);
        let read_control = Arc::clone(&pending_control);
        let read_streams = Arc::clone(&pending_streams);
        tokio::spawn(async move {
            while let Ok(ct) = read_len_frame(&mut rd).await {
                if !dispatch_incoming_frame(&read_transport, &read_control, &read_streams, &ct)
                    .await
                {
                    break;
                }
            }
            fail_all_waiters(&read_control, &read_streams).await;
        });

        Self {
            session: Arc::new(ActiveSession {
                send_tx,
                pending_control,
                pending_streams,
                next_id: AtomicU64::new(1),
                next_stream: AtomicU32::new(1),
            }),
            peer_id,
            holder_label: None,
        }
    }

    async fn call_control(&self, id: u64, msg: &ToHolder) -> Result<ToAgent, RelayClientError> {
        let encoded = encode_to_holder(msg)?;
        let (tx, rx) = oneshot::channel();
        self.session.pending_control.lock().await.insert(id, tx);
        if self.session.send_tx.send((encoded, None)).await.is_err() {
            self.session.pending_control.lock().await.remove(&id);
            return Err(RelayClientError::Closed);
        }
        match rx.await {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(refusal)) => Err(RelayClientError::Refused(refusal)),
            Err(_) => Err(RelayClientError::Closed),
        }
    }

    pub async fn find(&self, query: String) -> Result<Vec<LoginName>, RelayClientError> {
        let id = self.session.next_id.fetch_add(1, Ordering::Relaxed);
        match self.call_control(id, &ToHolder::Find { id, query }).await? {
            ToAgent::Found { logins, .. } => Ok(logins),
            _ => Err(RelayClientError::Closed),
        }
    }

    pub async fn begin(
        &self,
        run: RunId,
        label: String,
    ) -> Result<Vec<GrantInfo>, RelayClientError> {
        let id = self.session.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call_control(id, &ToHolder::Begin { id, run, label })
            .await?
        {
            ToAgent::Answered { granted, .. } => Ok(granted),
            _ => Err(RelayClientError::Closed),
        }
    }

    pub async fn ask(
        &self,
        run: Option<RunId>,
        wants: Vec<Want>,
        reason: String,
    ) -> Result<Vec<GrantInfo>, RelayClientError> {
        let id = self.session.next_id.fetch_add(1, Ordering::Relaxed);
        match self
            .call_control(
                id,
                &ToHolder::Ask {
                    id,
                    run,
                    wants,
                    reason,
                },
            )
            .await?
        {
            ToAgent::Answered { granted, .. } => Ok(granted),
            _ => Err(RelayClientError::Closed),
        }
    }

    pub async fn end_run(&self, run: RunId) -> Result<(), RelayClientError> {
        let id = self.session.next_id.fetch_add(1, Ordering::Relaxed);
        let encoded = encode_to_holder(&ToHolder::End { id, run })?;
        let (ack_tx, ack_rx) = oneshot::channel();
        self.session
            .send_tx
            .send((encoded, Some(ack_tx)))
            .await
            .map_err(|_| RelayClientError::Closed)?;
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), ack_rx).await;
        Ok(())
    }
}

#[async_trait]
impl HolderClient for RelayHolderClient {
    async fn execute_request(
        &self,
        run: RunId,
        head: RequestHead,
        body: Vec<u8>,
    ) -> Result<(ResponseHead, Vec<u8>), Refusal> {
        let stream = self.session.next_stream.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.session.pending_streams.lock().await.insert(
            stream,
            PendingHttpStream {
                head: None,
                body: Vec::new(),
                done: Some(tx),
            },
        );

        let has_body = !body.is_empty();
        let mut head = head;
        head.has_body = has_body;

        let head_bytes =
            encode_to_holder(&ToHolder::Request { stream, run, head }).map_err(|_| {
                Refusal::ProtocolViolation {
                    detail: "failed to encode request head".to_owned(),
                }
            })?;
        if self.session.send_tx.send((head_bytes, None)).await.is_err() {
            self.session.pending_streams.lock().await.remove(&stream);
            return Err(Refusal::HolderStopped);
        }

        if has_body {
            let chunks: Vec<&[u8]> = body.chunks(MAX_DATA_CHUNK_BYTES).collect();
            let last_idx = chunks.len().saturating_sub(1);
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let chunk_bytes = encode_to_holder(&ToHolder::Data {
                    stream,
                    bytes: chunk.to_vec(),
                    last: idx == last_idx,
                })
                .map_err(|_| Refusal::ProtocolViolation {
                    detail: "failed to encode request body".to_owned(),
                })?;
                if self
                    .session
                    .send_tx
                    .send((chunk_bytes, None))
                    .await
                    .is_err()
                {
                    self.session.pending_streams.lock().await.remove(&stream);
                    return Err(Refusal::HolderStopped);
                }
            }
        }

        rx.await.unwrap_or(Err(Refusal::HolderStopped))
    }
}

async fn dispatch_incoming_frame(
    read_transport: &Arc<Mutex<NoiseTransport>>,
    read_control: &ControlWaiters,
    read_streams: &Arc<Mutex<HashMap<u32, PendingHttpStream>>>,
    ct: &[u8],
) -> bool {
    let pt = {
        let mut guard = read_transport.lock().await;
        guard.open(ct)
    };
    let Ok(pt) = pt else {
        return false;
    };
    let Ok(msg) = decode_to_agent(&pt) else {
        return false;
    };

    match msg {
        ToAgent::Found { id, .. }
        | ToAgent::Answered { id, .. }
        | ToAgent::Signed { id, .. }
        | ToAgent::Minted { id, .. }
        | ToAgent::BrowserFilled { id, .. } => {
            if let Some(tx) = read_control.lock().await.remove(&id) {
                let _ = tx.send(Ok(msg));
            }
        }
        ToAgent::Reset { stream, why } => {
            if let Some(mut entry) = read_streams.lock().await.remove(&stream)
                && let Some(tx) = entry.done.take()
            {
                let _ = tx.send(Err(why));
            } else if let Some(tx) = read_control.lock().await.remove(&u64::from(stream)) {
                let _ = tx.send(Err(why));
            }
        }
        ToAgent::Response { stream, head } => {
            let has_body = head.has_body;
            let mut streams = read_streams.lock().await;
            if let Some(entry) = streams.get_mut(&stream) {
                entry.head = Some(head);
                if !has_body
                    && let Some(mut finished) = streams.remove(&stream)
                    && let (Some(h), Some(tx)) = (finished.head.take(), finished.done.take())
                {
                    let _ = tx.send(Ok((h, finished.body)));
                }
            }
        }
        ToAgent::Data {
            stream,
            bytes,
            last,
        } => {
            let mut streams = read_streams.lock().await;
            if let Some(entry) = streams.get_mut(&stream) {
                entry.body.extend_from_slice(&bytes);
                if last
                    && let Some(mut finished) = streams.remove(&stream)
                    && let (Some(h), Some(tx)) = (finished.head.take(), finished.done.take())
                {
                    let _ = tx.send(Ok((h, finished.body)));
                }
            }
        }
        ToAgent::Stopped => {
            fail_all_waiters(read_control, read_streams).await;
            return false;
        }
        ToAgent::Hello { .. } | ToAgent::Credit { .. } => {}
    }
    true
}

async fn fail_all_waiters(
    read_control: &ControlWaiters,
    read_streams: &Arc<Mutex<HashMap<u32, PendingHttpStream>>>,
) {
    let mut controls = read_control.lock().await;
    for (_, tx) in controls.drain() {
        let _ = tx.send(Err(Refusal::HolderStopped));
    }
    let mut streams = read_streams.lock().await;
    for (_, mut p) in streams.drain() {
        if let Some(tx) = p.done.take() {
            let _ = tx.send(Err(Refusal::HolderStopped));
        }
    }
}

#[cfg(unix)]
async fn write_len_frame<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
) -> Result<(), RelayClientError> {
    if frame.len() > MAX_UNIX_FRAME_BYTES {
        return Err(RelayClientError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "frame exceeds 128 KiB limit",
        )));
    }
    let len = u32::try_from(frame.len()).map_err(|_| RelayClientError::Closed)?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(frame).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(unix)]
async fn read_len_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Vec<u8>, RelayClientError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_UNIX_FRAME_BYTES {
        return Err(RelayClientError::Closed);
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

/// Resolve the relay WebSocket URL from explicit CLI override, `ORIEL_RELAY_WS`,
/// or `state.server_url` + ticket (`ORIEL_RELAY_TICKET` / `ORIEL_ACCESS_TOKEN` / stored `v4.pkrelay`).
pub async fn resolve_relay_ws_url(
    state: &AgentPairingState,
    relay_ws_override: Option<&str>,
) -> Option<String> {
    if let Some(url) = relay_ws_override.filter(|u| !u.trim().is_empty()) {
        return Some(url.to_owned());
    }
    if let Ok(url) = std::env::var("ORIEL_RELAY_WS")
        && !url.trim().is_empty()
    {
        return Some(url);
    }
    let srv_url = state.server_url.as_deref()?;
    let ticket = match std::env::var("ORIEL_RELAY_TICKET").ok() {
        Some(t) if !t.trim().is_empty() => Some(t),
        _ => match std::env::var("ORIEL_ACCESS_TOKEN").ok() {
            Some(tok) if !tok.trim().is_empty() => fetch_relay_ticket(srv_url, &tok).await.ok(),
            _ => fetch_relay_ticket_from_state(state).await,
        },
    }?;
    Some(format!(
        "{}/api/v1/relay/ws?ticket={ticket}&role=agent",
        http_to_ws_origin(srv_url)
    ))
}

/// Connect to the highest-priority reachable paired holder (Task 2.4):
/// 1. Local Isolated Broker (`ORIEL_BROKER_SOCKET` or `state.broker_socket`) on kernel IPC (`<1 ms`).
/// 2. `oriel-server` relay (`Desktop` -> `Phone Fallback` -> `Headless Holder`, bounded by 5 s).
pub async fn connect_holder_with_failover(
    state: &AgentPairingState,
    relay_ws_override: Option<&str>,
) -> Result<RelayHolderClient, RelayClientError> {
    let identity = state.identity()?;
    let pinned_pairs: Vec<(String, PeerIdentityPublic)> = state
        .paired_holders
        .iter()
        .filter_map(|h| Some((h.label.clone(), h.public_identity().ok()?)))
        .collect();
    if pinned_pairs.is_empty() {
        return Err(RelayClientError::NotPaired);
    }
    let pinned: Vec<PeerIdentityPublic> = pinned_pairs.iter().map(|(_, p)| p.clone()).collect();
    let label_for = |peer: &PeerIdentityPublic| -> Option<String> {
        pinned_pairs
            .iter()
            .find(|(_, p)| p == peer)
            .map(|(label, _)| label.clone())
    };

    // Priority 1: Local Isolated Broker (`oriel-broker`) over Unix domain socket.
    #[cfg(unix)]
    {
        let broker_sock = std::env::var("ORIEL_BROKER_SOCKET")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| state.broker_socket.clone());
        if let Some(sock_path) = broker_sock {
            let path = PathBuf::from(&sock_path);
            if path.exists()
                && let Ok(client) = RelayHolderClient::connect_unix(&path, &identity, &pinned).await
            {
                let label =
                    label_for(client.peer_identity()).or_else(|| Some("Local Broker".to_owned()));
                return Ok(client.with_label(label));
            }
        }
    }

    // Priority 2-4: `oriel-server` blind relay (Desktop -> Phone Fallback -> Headless).
    let Some(ws_url) = resolve_relay_ws_url(state, relay_ws_override).await else {
        return Err(RelayClientError::Closed);
    };
    let client = RelayHolderClient::connect_ws(&ws_url, &identity, &pinned).await?;
    let label = label_for(client.peer_identity());
    Ok(client.with_label(label))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_http_once(response: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn bootstrap_pairing_ticket_parses_relay_token_and_falls_back_on_404() {
        let ok_resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 62\r\nConnection: close\r\n\r\n{\"ws_ticket\":\"fresh-ws\",\"relay_token\":\"v4.pkrelay.abc.def\"}   ";
        let ok_base = spawn_http_once(ok_resp).await;
        let boot = bootstrap_pairing_ticket(&ok_base, "orig-ticket")
            .await
            .unwrap();
        assert_eq!(boot.ws_ticket, "fresh-ws");
        assert_eq!(boot.relay_token.as_deref(), Some("v4.pkrelay.abc.def"));

        let not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        let old_base = spawn_http_once(not_found).await;
        let fallback = bootstrap_pairing_ticket(&old_base, "orig-ticket")
            .await
            .unwrap();
        assert_eq!(fallback.ws_ticket, "orig-ticket");
        assert_eq!(fallback.relay_token, None);
    }

    #[tokio::test]
    async fn fetch_relay_ticket_from_state_falls_back_to_second_holder_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.contains("Bearer v4.pkrelay.good") {
                    let body = r#"{"ticket":"agent-ws-ticket","expires_in_secs":30}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                }
            }
        });

        let mut state = AgentPairingState::generate(Some(format!("http://{addr}"))).unwrap();
        let phone = BridgeIdentity::generate().unwrap();
        let desktop = BridgeIdentity::generate().unwrap();
        state
            .add_holder_with_token(
                "Phone".to_owned(),
                &phone.public(),
                Some("v4.pkrelay.good".to_owned()),
            )
            .unwrap();
        state
            .add_holder_with_token(
                "Desktop".to_owned(),
                &desktop.public(),
                Some("v4.pkrelay.revoked".to_owned()),
            )
            .unwrap();

        let ticket = fetch_relay_ticket_from_state(&state).await;
        assert_eq!(ticket.as_deref(), Some("agent-ws-ticket"));
    }
}
