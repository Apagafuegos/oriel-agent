//! Loopback private HTTPS proxy + non-TLS local base-URL listener for `oriel run`.
//!
//! Security properties:
//! - Holds ZERO real secrets (only placeholders and the run's approved host list).
//! - Listens strictly on `127.0.0.1` and requires a random per-run proxy password
//!   (`Proxy-Authorization: Basic ...`). Any process without it gets `407`.
//! - Intercepts TLS ONLY for approved login hosts using the ephemeral [`RunCa`],
//!   forwarding structured [`RequestHead`] + body to the remote/local holder.
//! - Passes all other hosts through directly via raw TCP tunnel without MITM.
//! - Provides a non-TLS local base-URL listener (`OPENAI_BASE_URL`, etc.) for
//!   tools that ignore custom CA bundles.

use std::{collections::BTreeSet, net::SocketAddr, sync::Arc};

use async_trait::async_trait;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use oriel_agent_proto::{Refusal, RequestHead, ResponseHead, RunId};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;

use crate::ca::RunCa;

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;

/// Merge loopback bypass entries (`127.0.0.1`, `localhost`, `::1`) into an existing
/// `NO_PROXY` / `no_proxy` string without duplicating entries.
#[must_use]
pub fn merge_no_proxy(existing: Option<&str>) -> String {
    let mut entries: Vec<String> = existing
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    for required in ["127.0.0.1", "localhost", "::1"] {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(required)) {
            entries.push(required.to_owned());
        }
    }
    entries.join(",")
}

#[derive(Debug, Error)]
pub enum ProxyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("CA error: {0}")]
    Ca(#[from] crate::ca::CaError),

    #[error("random number generation failed")]
    Rng,
}

/// Abstract holder transport called by the local blind proxy (backed by Noise relay,
/// local `oriel-broker`, or an in-process test holder).
#[async_trait]
pub trait HolderClient: Send + Sync {
    async fn execute_request(
        &self,
        run: RunId,
        head: RequestHead,
        body: Vec<u8>,
    ) -> Result<(ResponseHead, Vec<u8>), Refusal>;
}

/// Running loopback HTTPS proxy for a single `oriel run` invocation.
pub struct RunProxy {
    addr: SocketAddr,
    proxy_password: String,
    ca: Arc<RunCa>,
    task: tokio::task::JoinHandle<()>,
}

impl RunProxy {
    /// Start a loopback proxy authenticating callers with a fresh 128-bit password.
    ///
    /// All requests to `approved_hosts` are forwarded to `holder`.
    pub async fn start(
        run_id: RunId,
        approved_hosts: Vec<String>,
        holder: Arc<dyn HolderClient>,
    ) -> Result<Self, ProxyError> {
        Self::start_with_options(run_id, approved_hosts, Vec::new(), None, holder).await
    }

    /// Start a loopback proxy with the active run's placeholder list.
    ///
    /// Requests to `approved_hosts` carrying any run placeholder in their headers
    /// (including Base64-encoded `Basic` auth) route strictly through `holder`.
    /// Unauthenticated requests to an approved host (e.g. Git's initial `401`
    /// negotiation or public API calls carrying zero placeholders) pass directly
    /// over TLS from this machine with zero secrets involved.
    pub async fn start_with_placeholders(
        run_id: RunId,
        approved_hosts: Vec<String>,
        run_placeholders: Vec<String>,
        holder: Arc<dyn HolderClient>,
    ) -> Result<Self, ProxyError> {
        Self::start_with_options(run_id, approved_hosts, run_placeholders, None, holder).await
    }

    /// Start a loopback proxy with explicit run placeholders and an optional custom
    /// `reqwest::Client` for direct unauthenticated pass-through (used in tests).
    pub async fn start_with_options(
        run_id: RunId,
        approved_hosts: Vec<String>,
        run_placeholders: Vec<String>,
        direct_client: Option<reqwest::Client>,
        holder: Arc<dyn HolderClient>,
    ) -> Result<Self, ProxyError> {
        let mut pw_bytes = [0u8; 16];
        getrandom::fill(&mut pw_bytes).map_err(|_| ProxyError::Rng)?;
        let proxy_password = hex::encode(pw_bytes);
        let expected_auth = format!(
            "Basic {}",
            STANDARD.encode(format!("oriel:{proxy_password}"))
        );

        let ca = Arc::new(RunCa::generate()?);
        let hosts: Arc<BTreeSet<String>> = Arc::new(
            approved_hosts
                .into_iter()
                .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
                .collect(),
        );
        let placeholders = Arc::new(run_placeholders);
        let direct = direct_client.unwrap_or_else(|| {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default()
        });

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let ca_clone = Arc::clone(&ca);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let expected = expected_auth.clone();
                let hosts = Arc::clone(&hosts);
                let placeholders = Arc::clone(&placeholders);
                let ca = Arc::clone(&ca_clone);
                let direct = direct.clone();
                let holder = Arc::clone(&holder);
                tokio::spawn(async move {
                    let _ = handle_proxy_conn(
                        stream,
                        run_id,
                        &expected,
                        &hosts,
                        &placeholders,
                        &ca,
                        &direct,
                        holder,
                    )
                    .await;
                });
            }
        });

        Ok(Self {
            addr,
            proxy_password,
            ca,
            task,
        })
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Full authenticated proxy URL (`http://oriel:<pass>@127.0.0.1:<port>`).
    #[must_use]
    pub fn proxy_url(&self) -> String {
        format!("http://oriel:{}@{}", self.proxy_password, self.addr)
    }

    /// PEM-encoded ephemeral root CA for this run.
    #[must_use]
    pub fn ca_pem(&self) -> &str {
        self.ca.pem()
    }

    /// Stop the loopback proxy listener.
    pub fn shutdown(self) {
        self.task.abort();
    }
}

/// Non-TLS local base-URL listener (`http://127.0.0.1:<port>`) for programs that
/// ignore custom CA certificates but accept `OPENAI_BASE_URL` / `ANTHROPIC_BASE_URL` etc.
pub struct LocalBaseUrlProxy {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl LocalBaseUrlProxy {
    /// Bind a loopback HTTP listener forwarding requests to `target_host:target_port` via `holder`.
    pub async fn start(
        run_id: RunId,
        target_host: String,
        target_port: u16,
        holder: Arc<dyn HolderClient>,
    ) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let host = target_host
            .trim()
            .trim_end_matches('.')
            .to_ascii_lowercase();

        let task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let host = host.clone();
                let holder = Arc::clone(&holder);
                tokio::spawn(async move {
                    let _ = serve_http1_via_holder(&mut stream, run_id, &host, target_port, holder)
                        .await;
                });
            }
        });

        Ok(Self { addr, task })
    }

    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_proxy_conn(
    mut client: TcpStream,
    run_id: RunId,
    expected_proxy_auth: &str,
    approved_hosts: &BTreeSet<String>,
    run_placeholders: &[String],
    ca: &RunCa,
    direct: &reqwest::Client,
    holder: Arc<dyn HolderClient>,
) -> std::io::Result<()> {
    let raw_head = read_http_head(&mut client).await?;
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_buf);
    let header_end = match req.parse(&raw_head) {
        Ok(httparse::Status::Complete(n)) => n,
        _ => {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        }
    };

    // Verify per-run proxy password in constant time.
    let provided_auth = req
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("proxy-authorization"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .map(str::trim)
        .unwrap_or("");

    let auth_ok = provided_auth.len() == expected_proxy_auth.len()
        && bool::from(
            provided_auth
                .as_bytes()
                .ct_eq(expected_proxy_auth.as_bytes()),
        );

    if !auth_ok {
        client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"oriel\"\r\nContent-Length: 0\r\n\r\n",
            )
            .await?;
        return Ok(());
    }

    let method = req.method.unwrap_or("").to_owned();
    let target = req.path.unwrap_or("").to_owned();

    if !method.eq_ignore_ascii_case("CONNECT") {
        // Plain HTTP proxy request (`GET http://example.com/... HTTP/1.1`).
        let Ok(url) = url::Url::parse(&target) else {
            client
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        };
        if url.scheme() != "http" {
            client
                .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        }
        let Some(raw_host) = url.host_str() else {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        };
        let host = raw_host
            .trim_matches(|c| c == '[' || c == ']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if is_approved_host(&host, approved_hosts) {
            let msg = "Oriel refused plaintext HTTP to an approved login host; use HTTPS.\n";
            let raw = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            client.write_all(raw.as_bytes()).await?;
            client.flush().await?;
            return Ok(());
        }

        // Read optional body and forward plain HTTP directly to unapproved host.
        let mut headers = Vec::new();
        let mut content_length: usize = 0;
        let mut chunked = false;
        let mut expect_continue = false;
        for h in req.headers.iter() {
            let val = String::from_utf8_lossy(h.value).into_owned();
            if h.name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().unwrap_or(0);
            }
            if h.name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
            if h.name.eq_ignore_ascii_case("expect")
                && val.to_ascii_lowercase().contains("100-continue")
            {
                expect_continue = true;
                continue;
            }
            if h.name.to_ascii_lowercase().starts_with("proxy-") {
                continue;
            }
            headers.push((h.name.to_owned(), val));
        }
        if expect_continue {
            client.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
            client.flush().await?;
        }
        let mut body = raw_head[header_end..].to_vec();
        let mut tmp = [0u8; 4096];
        if chunked {
            body = read_chunked_body(&mut client, body).await?;
        } else if content_length > 0 {
            if content_length > MAX_BODY_BYTES {
                return Ok(());
            }
            while body.len() < content_length {
                let n = client.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(content_length);
        }
        let head = RequestHead {
            method,
            host,
            port: url.port_or_known_default().unwrap_or(80),
            path: url[url::Position::BeforePath..].to_owned(),
            headers,
            has_body: !body.is_empty(),
        };
        return forward_direct_http1(&mut client, direct, "http", &head, body).await;
    }

    let Some((raw_host, port_str)) = target.rsplit_once(':') else {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    };
    let host = raw_host
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let Ok(port) = port_str.parse::<u16>() else {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
    };

    // Unapproved hosts pass directly from this machine without TLS interception!
    if !is_approved_host(&host, approved_hosts) {
        let Ok(mut upstream) = TcpStream::connect((host.as_str(), port)).await else {
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Approved host: complete CONNECT and terminate TLS with ephemeral run CA.
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    let Ok(tls_cfg) = ca.server_config_for_host(&host) else {
        return Ok(());
    };
    let acceptor = TlsAcceptor::from(tls_cfg);
    let Ok(mut tls_stream) = acceptor.accept(client).await else {
        return Ok(());
    };

    serve_http1_with_passthrough(
        &mut tls_stream,
        run_id,
        &host,
        port,
        run_placeholders,
        direct,
        holder,
    )
    .await
}

fn is_approved_host(host: &str, approved: &BTreeSet<String>) -> bool {
    approved.iter().any(|pattern| {
        if let Some(suffix) = pattern.strip_prefix("*.") {
            host.len() > suffix.len()
                && host.ends_with(suffix)
                && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        } else {
            host == pattern
        }
    })
}

fn request_has_run_placeholder(head: &RequestHead, placeholders: &[String]) -> bool {
    if placeholders.is_empty() {
        return true;
    }
    head.headers.iter().any(|(name, value)| {
        if placeholders.iter().any(|p| value.contains(p)) {
            return true;
        }
        if name.eq_ignore_ascii_case("authorization")
            && let Some(b64) = value
                .trim()
                .strip_prefix("Basic ")
                .or_else(|| value.trim().strip_prefix("basic "))
            && let Ok(decoded) = STANDARD.decode(b64.trim())
            && let Ok(text) = std::str::from_utf8(&decoded)
        {
            return placeholders.iter().any(|p| text.contains(p));
        }
        false
    })
}

async fn serve_http1_with_passthrough<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    run_id: RunId,
    host: &str,
    port: u16,
    run_placeholders: &[String],
    direct: &reqwest::Client,
    holder: Arc<dyn HolderClient>,
) -> std::io::Result<()> {
    let Some((head, body)) = read_structured_http1_request(stream, host, port).await? else {
        return Ok(());
    };

    if !request_has_run_placeholder(&head, run_placeholders) {
        return forward_direct_http1(stream, direct, "https", &head, body).await;
    }

    dispatch_via_holder(stream, run_id, head, body, holder).await
}

async fn serve_http1_via_holder<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    run_id: RunId,
    host: &str,
    port: u16,
    holder: Arc<dyn HolderClient>,
) -> std::io::Result<()> {
    let Some((head, body)) = read_structured_http1_request(stream, host, port).await? else {
        return Ok(());
    };

    dispatch_via_holder(stream, run_id, head, body, holder).await
}

async fn dispatch_via_holder<S: AsyncWrite + Unpin>(
    stream: &mut S,
    run_id: RunId,
    head: RequestHead,
    body: Vec<u8>,
    holder: Arc<dyn HolderClient>,
) -> std::io::Result<()> {
    match holder.execute_request(run_id, head, body).await {
        Ok((resp_head, resp_body)) => {
            write_http1_response(stream, &resp_head, &resp_body).await?;
        }
        Err(refusal) => {
            let msg = format!("Oriel holder refused request: {refusal:?}\n");
            let status_line = match refusal {
                Refusal::AccessLevelInsufficient { .. }
                | Refusal::HostNotAllowed { .. }
                | Refusal::PortNotAllowed { .. }
                | Refusal::DeniedByUser
                | Refusal::Unapproved => "403 Forbidden",
                Refusal::RateLimited => "429 Too Many Requests",
                Refusal::HolderLocked | Refusal::HolderStopped => "503 Service Unavailable",
                _ => "502 Bad Gateway",
            };
            let raw = format!(
                "HTTP/1.1 {status_line}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            stream.write_all(raw.as_bytes()).await?;
            stream.flush().await?;
        }
    }
    Ok(())
}

async fn forward_direct_http1<S: AsyncWrite + Unpin>(
    stream: &mut S,
    direct: &reqwest::Client,
    scheme: &str,
    head: &RequestHead,
    body: Vec<u8>,
) -> std::io::Result<()> {
    let default_port = if scheme == "https" { 443 } else { 80 };
    let url = if head.port == default_port {
        format!("{scheme}://{}{}", head.host, head.path)
    } else {
        format!("{scheme}://{}:{}{}", head.host, head.port, head.path)
    };
    let Ok(method) = Method::from_bytes(head.method.as_bytes()) else {
        stream
            .write_all(
                b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await?;
        return Ok(());
    };
    let mut req_headers = HeaderMap::new();
    for (k, v) in &head.headers {
        let lower = k.to_ascii_lowercase();
        if lower == "host"
            || lower == "connection"
            || lower == "keep-alive"
            || lower == "transfer-encoding"
            || lower == "content-length"
            || lower.starts_with("proxy-")
        {
            continue;
        }
        if let (Ok(hk), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            req_headers.append(hk, hv);
        }
    }
    let resp = match direct
        .request(method, &url)
        .headers(req_headers)
        .body(body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            let msg = format!("Oriel direct upstream request failed: {err}\n");
            let raw = format!(
                "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                msg.len()
            );
            stream.write_all(raw.as_bytes()).await?;
            stream.flush().await?;
            return Ok(());
        }
    };
    let status = resp.status().as_u16();
    let resp_headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .filter_map(|(k, v)| Some((k.as_str().to_owned(), v.to_str().ok()?.to_owned())))
        .collect();
    let resp_body = resp.bytes().await.unwrap_or_default();
    let resp_head = ResponseHead {
        status,
        headers: resp_headers,
        has_body: !resp_body.is_empty(),
    };
    write_http1_response(stream, &resp_head, &resp_body).await
}

async fn read_http_head<S: AsyncRead + Unpin>(stream: &mut S) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF before HTTP header end",
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(buf);
        }
    }
}

async fn read_structured_http1_request<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
) -> std::io::Result<Option<(RequestHead, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP header too large",
            ));
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };

    let mut parsed_headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut parsed_headers);
    let method;
    let path;
    let mut headers = Vec::new();
    let mut content_length: usize = 0;
    let mut chunked = false;
    let mut expect_continue = false;

    match req.parse(&buf[..header_end]) {
        Ok(httparse::Status::Complete(_)) => {
            method = req.method.unwrap_or("GET").to_owned();
            path = req.path.unwrap_or("/").to_owned();
            for h in req.headers.iter() {
                let val = String::from_utf8_lossy(h.value).into_owned();
                if h.name.eq_ignore_ascii_case("content-length") {
                    content_length = val.trim().parse::<usize>().unwrap_or(0);
                }
                if h.name.eq_ignore_ascii_case("transfer-encoding")
                    && val.to_ascii_lowercase().contains("chunked")
                {
                    chunked = true;
                }
                if h.name.eq_ignore_ascii_case("expect")
                    && val.to_ascii_lowercase().contains("100-continue")
                {
                    expect_continue = true;
                    continue;
                }
                headers.push((h.name.to_owned(), val));
            }
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid HTTP/1.1 request",
            ));
        }
    }

    if expect_continue {
        stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        stream.flush().await?;
    }

    let mut body = buf[header_end..].to_vec();
    if chunked {
        body = read_chunked_body(stream, body).await?;
    } else if content_length > 0 {
        if content_length > MAX_BODY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request body too large",
            ));
        }
        while body.len() < content_length {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_length);
    }

    let head = RequestHead {
        method,
        host: host.to_owned(),
        port,
        path,
        headers,
        has_body: !body.is_empty(),
    };
    Ok(Some((head, body)))
}

async fn read_chunked_body<S: AsyncRead + Unpin>(
    stream: &mut S,
    mut raw: Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut pos = 0usize;

    loop {
        while raw[pos..].windows(2).position(|w| w == b"\r\n").is_none() {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(out);
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        let Some(rel_end) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + rel_end]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid chunk size")
        })?;
        pos += rel_end + 2;
        if chunk_size == 0 {
            break;
        }
        if out.len().saturating_add(chunk_size) > MAX_BODY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "chunked body too large",
            ));
        }
        while raw.len() < pos + chunk_size + 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated chunk",
                ));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        out.extend_from_slice(&raw[pos..pos + chunk_size]);
        pos += chunk_size + 2;
    }

    Ok(out)
}

async fn write_http1_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    head: &ResponseHead,
    body: &[u8],
) -> std::io::Result<()> {
    let reason = http::StatusCode::from_u16(head.status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("OK");
    let mut out = format!("HTTP/1.1 {} {reason}\r\n", head.status);
    for (k, v) in &head.headers {
        if k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
            || k.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}
