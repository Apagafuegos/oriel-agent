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
    pub async fn start(
        run_id: RunId,
        approved_hosts: Vec<String>,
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

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;

        let ca_clone = Arc::clone(&ca);
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let expected = expected_auth.clone();
                let hosts = Arc::clone(&hosts);
                let ca = Arc::clone(&ca_clone);
                let holder = Arc::clone(&holder);
                tokio::spawn(async move {
                    let _ = handle_proxy_conn(stream, run_id, &expected, &hosts, &ca, holder).await;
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

async fn handle_proxy_conn(
    mut client: TcpStream,
    run_id: RunId,
    expected_proxy_auth: &str,
    approved_hosts: &BTreeSet<String>,
    ca: &RunCa,
    holder: Arc<dyn HolderClient>,
) -> std::io::Result<()> {
    let raw_head = read_http_head(&mut client).await?;
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers_buf);
    match req.parse(&raw_head) {
        Ok(httparse::Status::Complete(_)) => {}
        _ => {
            client
                .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                .await?;
            return Ok(());
        }
    }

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

    let method = req.method.unwrap_or("");
    let target = req.path.unwrap_or("");

    if !method.eq_ignore_ascii_case("CONNECT") {
        client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        return Ok(());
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

    serve_http1_via_holder(&mut tls_stream, run_id, &host, port, holder).await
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

async fn read_structured_http1_request<S: AsyncRead + Unpin>(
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
