//! Hardened local-only browser relay server supporting per-user `0o600` local IPC
//! (`oms-platform-ipc`) and loopback `127.0.0.1` HTTP/`WebSocket` endpoints protected by a
//! constant-time per-session bearer nonce (`B5`, `R16`, `CS-37`, `CS-54`).

pub mod auth;

use std::{
    collections::BTreeMap,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use futures_util::{SinkExt as _, StreamExt as _};
use oms_platform_ipc::{LocalListener, LocalStream};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Mutex, Semaphore, oneshot},
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};
use tokio_tungstenite::{
    accept_async_with_config,
    tungstenite::{Message as WsMessage, protocol::WebSocketConfig},
};

pub use self::auth::{MIN_BEARER_TOKEN_LEN, SESSION_NONCE_BYTES, SessionBearerToken};
use crate::{
    bridge::RelayBridge,
    error::RelayError,
    native_host::{read_native_frame, write_native_frame},
    protocol::{MAX_NATIVE_MESSAGE_BYTES, RelayProtocolMessage, is_valid_extension_id},
};

/// Maximum HTTP request header block size accepted on the loopback server (`CS-37`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum `WebSocket` message payload accepted on the loopback server (`CS-37`).
pub const MAX_WS_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

/// Maximum concurrent client connections permitted per relay server instance (`CS-37`).
pub const MAX_CONCURRENT_CONNECTIONS: usize = 32;

/// Default maximum total time allowed for an HTTP header or initial IPC auth frame (`CS-37`).
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound accepted for custom handshake timeout configuration (`CS-37`).
const MAX_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Transport binding configuration for [`RelayServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayTransportConfig {
    /// Per-user `0o600` Unix domain socket (Linux/macOS) or current-user-only named pipe
    /// (Windows) via [`oms_platform_ipc::LocalListener`].
    LocalIpc { socket_path: PathBuf },
    /// Strict `127.0.0.1:<port>` loopback TCP HTTP/`WebSocket` listener protected by a
    /// constant-time per-session bearer nonce.
    LoopbackTcp { port: u16 },
}

/// Active bound endpoint reported by a running [`RelayServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayBoundEndpoint {
    LocalIpc(PathBuf),
    LoopbackTcp(SocketAddr),
}

impl RelayBoundEndpoint {
    /// Render a human-readable endpoint label (loopback HTTP URL or IPC path).
    pub fn display_endpoint(&self) -> String {
        match self {
            Self::LocalIpc(path) => path.display().to_string(),
            Self::LoopbackTcp(addr) => format!("http://{addr}"),
        }
    }
}

/// Initial authentication frame required on [`RelayTransportConfig::LocalIpc`] connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIpcAuthFrame {
    pub bearer: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extension_id: Option<String>,
}

/// Response to [`LocalIpcAuthFrame`] sent over local IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalIpcAuthReply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Running local-only browser relay server backed by an instance-scoped [`RelayBridge`].
#[derive(Debug)]
pub struct RelayServer {
    endpoint: RelayBoundEndpoint,
    bearer_token: SessionBearerToken,
    bridge: Arc<Mutex<RelayBridge>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl RelayServer {
    /// Start a relay server bound to `transport` with a freshly generated 256-bit constant-time
    /// session bearer nonce (`CS-54`).
    pub async fn start(
        transport: RelayTransportConfig,
        bridge: Arc<Mutex<RelayBridge>>,
    ) -> Result<Self, RelayError> {
        let bearer_token = SessionBearerToken::generate()?;
        Self::start_with_token(transport, bridge, bearer_token).await
    }

    /// Start a relay server bound to `transport` using an explicit [`SessionBearerToken`].
    pub async fn start_with_token(
        transport: RelayTransportConfig,
        bridge: Arc<Mutex<RelayBridge>>,
        bearer_token: SessionBearerToken,
    ) -> Result<Self, RelayError> {
        Self::start_with_handshake_timeout(transport, bridge, bearer_token, HANDSHAKE_TIMEOUT).await
    }

    /// Start a relay server bound to `transport` using an explicit [`SessionBearerToken`] and
    /// bounded absolute handshake deadline (`1ms..=30s`, `CS-37`).
    pub async fn start_with_handshake_timeout(
        transport: RelayTransportConfig,
        bridge: Arc<Mutex<RelayBridge>>,
        bearer_token: SessionBearerToken,
        handshake_timeout: Duration,
    ) -> Result<Self, RelayError> {
        if handshake_timeout.is_zero() || handshake_timeout > MAX_HANDSHAKE_TIMEOUT {
            return Err(RelayError::InvalidArgument(format!(
                "handshake timeout must be > 0 and <= {}s",
                MAX_HANDSHAKE_TIMEOUT.as_secs()
            )));
        }
        match transport {
            RelayTransportConfig::LocalIpc { socket_path } => {
                Self::start_local_ipc(socket_path, bridge, bearer_token, handshake_timeout)
            }
            RelayTransportConfig::LoopbackTcp { port } => {
                Self::start_loopback_tcp(port, bridge, bearer_token, handshake_timeout).await
            }
        }
    }

    fn start_local_ipc(
        socket_path: PathBuf,
        bridge: Arc<Mutex<RelayBridge>>,
        bearer_token: SessionBearerToken,
        handshake_timeout: Duration,
    ) -> Result<Self, RelayError> {
        let mut listener = LocalListener::bind(&socket_path).map_err(|error| {
            RelayError::Transport(format!(
                "failed binding per-user local IPC socket `{}`: {error}",
                socket_path.display()
            ))
        })?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let task_bridge = Arc::clone(&bridge);
        let task_token = bearer_token.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            continue;
                        };
                        let conn_bridge = Arc::clone(&task_bridge);
                        let conn_token = task_token.clone();
                        tokio::spawn(async move {
                            let _guard = permit;
                            if handle_local_ipc_connection(
                                stream,
                                conn_bridge,
                                conn_token,
                                handshake_timeout,
                            )
                            .await
                            .is_err()
                            {}
                        });
                    }
                }
            }
        });

        Ok(Self {
            endpoint: RelayBoundEndpoint::LocalIpc(socket_path),
            bearer_token,
            bridge,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    async fn start_loopback_tcp(
        port: u16,
        bridge: Arc<Mutex<RelayBridge>>,
        bearer_token: SessionBearerToken,
        handshake_timeout: Duration,
    ) -> Result<Self, RelayError> {
        // Bind strictly to 127.0.0.1 (never 0.0.0.0 or external interfaces, B5).
        let bind_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let listener = TcpListener::bind(bind_addr).await.map_err(|error| {
            RelayError::Transport(format!(
                "failed binding loopback relay listener `{bind_addr}`: {error}"
            ))
        })?;
        let local_addr = listener.local_addr().map_err(|error| {
            RelayError::Transport(format!("failed reading local relay address: {error}"))
        })?;

        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let task_bridge = Arc::clone(&bridge);
        let task_token = bearer_token.clone();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            continue;
                        };
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            continue;
                        };
                        let conn_bridge = Arc::clone(&task_bridge);
                        let conn_token = task_token.clone();
                        tokio::spawn(async move {
                            let _guard = permit;
                            if handle_loopback_tcp_connection(
                                stream,
                                conn_bridge,
                                conn_token,
                                handshake_timeout,
                            )
                            .await
                            .is_err()
                            {}
                        });
                    }
                }
            }
        });

        Ok(Self {
            endpoint: RelayBoundEndpoint::LoopbackTcp(local_addr),
            bearer_token,
            bridge,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    /// Bound local endpoint (`LocalIpc` path or `127.0.0.1:<port>`).
    pub const fn endpoint(&self) -> &RelayBoundEndpoint {
        &self.endpoint
    }

    /// Borrow the per-session constant-time bearer nonce protecting this server.
    pub const fn bearer_token(&self) -> &SessionBearerToken {
        &self.bearer_token
    }

    /// Borrow the shared [`RelayBridge`].
    pub const fn bridge(&self) -> &Arc<Mutex<RelayBridge>> {
        &self.bridge
    }

    /// Gracefully stop the relay server and wait for its accept loop to finish.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            if tx.send(()).is_err() {}
        }
        if let Some(task) = self.task.take() {
            if task.await.is_err() {}
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            if tx.send(()).is_err() {}
        }
    }
}

async fn handle_local_ipc_connection(
    mut stream: LocalStream,
    bridge: Arc<Mutex<RelayBridge>>,
    bearer_token: SessionBearerToken,
    handshake_timeout: Duration,
) -> Result<(), RelayError> {
    let auth_bytes = timeout(
        handshake_timeout,
        read_native_frame(&mut stream, MAX_NATIVE_MESSAGE_BYTES),
    )
    .await
    .map_err(|_| RelayError::UnauthorizedSession("local IPC auth timed out".to_owned()))??
    .ok_or_else(|| RelayError::UnauthorizedSession("local IPC closed before auth".to_owned()))?;

    let auth_frame: LocalIpcAuthFrame = serde_json::from_slice(&auth_bytes).map_err(|error| {
        RelayError::UnauthorizedSession(format!("malformed local IPC auth frame: {error}"))
    })?;

    if !bearer_token.verify(&auth_frame.bearer) {
        let reply = LocalIpcAuthReply {
            ok: false,
            error: Some("invalid session bearer nonce".to_owned()),
        };
        if let Ok(encoded) = serde_json::to_vec(&reply) {
            if write_native_frame(&mut stream, &encoded).await.is_err() {}
        }
        return Err(RelayError::UnauthorizedSession(
            "invalid session bearer nonce on local IPC".to_owned(),
        ));
    }

    if let Some(ext_id) = auth_frame.extension_id.as_deref() {
        if !is_valid_extension_id(ext_id) {
            let reply = LocalIpcAuthReply {
                ok: false,
                error: Some("invalid Chrome extension identifier".to_owned()),
            };
            if let Ok(encoded) = serde_json::to_vec(&reply) {
                if write_native_frame(&mut stream, &encoded).await.is_err() {}
            }
            return Err(RelayError::UnauthorizedSession(
                "invalid Chrome extension identifier".to_owned(),
            ));
        }
    }

    let ok_reply = serde_json::to_vec(&LocalIpcAuthReply {
        ok: true,
        error: None,
    })
    .map_err(|error| RelayError::Protocol(format!("failed serializing IPC auth reply: {error}")))?;
    write_native_frame(&mut stream, &ok_reply).await?;

    while let Some(frame) = read_native_frame(&mut stream, MAX_NATIVE_MESSAGE_BYTES).await? {
        let message: RelayProtocolMessage = serde_json::from_slice(&frame).map_err(|error| {
            RelayError::Protocol(format!("malformed relay protocol JSON: {error}"))
        })?;
        let (reply, outbound) = {
            let mut guard = bridge.lock().await;
            let reply = guard.handle_extension_message(message)?;
            let outbound = guard.drain_outbound();
            (reply, outbound)
        };
        if let Some(response) = reply {
            let encoded = serde_json::to_vec(&response).map_err(|error| {
                RelayError::Protocol(format!("failed serializing reply: {error}"))
            })?;
            write_native_frame(&mut stream, &encoded).await?;
        }
        for out_msg in outbound {
            let encoded = serde_json::to_vec(&out_msg).map_err(|error| {
                RelayError::Protocol(format!("failed serializing outbound RPC: {error}"))
            })?;
            write_native_frame(&mut stream, &encoded).await?;
        }
    }

    Ok(())
}

struct ParsedHttpHead {
    method: String,
    path: String,
    headers: BTreeMap<String, String>,
    raw_bytes: Vec<u8>,
}

async fn read_http_head(
    stream: &mut TcpStream,
    handshake_timeout: Duration,
) -> Result<ParsedHttpHead, RelayError> {
    let deadline = Instant::now()
        .checked_add(handshake_timeout)
        .ok_or_else(|| RelayError::InvalidArgument("handshake timeout overflow".to_owned()))?;
    let mut raw_bytes = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 1024];
    let header_end = loop {
        if Instant::now() >= deadline {
            return Err(RelayError::Transport(
                "HTTP header read timed out".to_owned(),
            ));
        }
        let read_count = timeout_at(deadline, stream.read(&mut chunk))
            .await
            .map_err(|_| RelayError::Transport("HTTP header read timed out".to_owned()))?
            .map_err(|error| RelayError::Transport(format!("HTTP read failed: {error}")))?;
        if read_count == 0 {
            return Err(RelayError::Transport(
                "connection closed before HTTP headers completed".to_owned(),
            ));
        }
        let slice = chunk.get(..read_count).unwrap_or_default();
        if raw_bytes.len().saturating_add(slice.len()) > MAX_HTTP_HEADER_BYTES {
            return Err(RelayError::FrameTooLarge {
                actual: raw_bytes.len().saturating_add(slice.len()),
                max: MAX_HTTP_HEADER_BYTES,
            });
        }
        raw_bytes.extend_from_slice(slice);
        if let Some(pos) = find_header_end(&raw_bytes) {
            break pos;
        }
    };

    let head_slice = raw_bytes.get(..header_end).unwrap_or_default();
    let head_str = std::str::from_utf8(head_slice)
        .map_err(|_| RelayError::Protocol("HTTP request headers are not valid UTF-8".to_owned()))?;
    let mut lines = head_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| RelayError::Protocol("missing HTTP request line".to_owned()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| RelayError::Protocol("missing HTTP method".to_owned()))?
        .to_owned();
    let raw_target = parts
        .next()
        .ok_or_else(|| RelayError::Protocol("missing HTTP path".to_owned()))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .trim_end_matches('/')
        .to_owned();
    let normalized_path = if path.is_empty() {
        "/".to_owned()
    } else {
        path
    };

    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_owned());
        }
    }

    Ok(ParsedHttpHead {
        method,
        path: normalized_path,
        headers,
        raw_bytes,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|win| win == b"\r\n\r\n")
        .map(|pos| pos.saturating_add(4))
}

async fn handle_loopback_tcp_connection(
    mut stream: TcpStream,
    bridge: Arc<Mutex<RelayBridge>>,
    bearer_token: SessionBearerToken,
    handshake_timeout: Duration,
) -> Result<(), RelayError> {
    let head = match read_http_head(&mut stream, handshake_timeout).await {
        Ok(parsed) => parsed,
        Err(RelayError::FrameTooLarge { .. }) => {
            write_http_response(&mut stream, 431, "Request Header Fields Too Large", "{}").await?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };

    let auth_header = head.headers.get("authorization").map(String::as_str);
    if !auth_header.is_some_and(|hdr| bearer_token.verify_authorization_header(hdr)) {
        write_http_response(
            &mut stream,
            401,
            "Unauthorized",
            r#"{"error":"missing or invalid bearer token"}"#,
        )
        .await?;
        return Ok(());
    }

    let origin = head.headers.get("origin").map(String::as_str);
    let is_ws_upgrade = head
        .headers
        .get("upgrade")
        .is_some_and(|val| val.eq_ignore_ascii_case("websocket"));

    if is_ws_upgrade && head.path == "/ext" {
        if let Some(orig) = origin {
            let valid_ext = orig
                .strip_prefix("chrome-extension://")
                .is_some_and(is_valid_extension_id);
            if !valid_ext {
                write_http_response(
                    &mut stream,
                    403,
                    "Forbidden",
                    r#"{"error":"forbidden extension origin"}"#,
                )
                .await?;
                return Ok(());
            }
        }
        return handle_extension_websocket(stream, head.raw_bytes, bridge).await;
    }

    // Non-`/ext` endpoints strictly reject any browser `Origin` header to block CSRF/CSWSH (`B5`).
    if origin.is_some() {
        write_http_response(
            &mut stream,
            403,
            "Forbidden",
            r#"{"error":"browser Origin header forbidden on relay control endpoints"}"#,
        )
        .await?;
        return Ok(());
    }

    if head.method != "GET" {
        write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            r#"{"error":"method not allowed"}"#,
        )
        .await?;
        return Ok(());
    }

    match head.path.as_str() {
        "/json/version" => {
            let (ready, body) = {
                let guard = bridge.lock().await;
                (guard.is_ready(), guard.version_info().to_string())
            };
            if ready {
                write_http_response(&mut stream, 200, "OK", &body).await?;
            } else {
                write_http_response(&mut stream, 503, "Service Unavailable", &body).await?;
            }
        }
        "/json" | "/json/list" => {
            let body = {
                let guard = bridge.lock().await;
                let ready = guard.is_ready();
                let attached = guard.ownership().attached_tab_ids();
                serde_json::json!({
                    "ready": ready,
                    "attached_tab_ids": attached,
                })
                .to_string()
            };
            write_http_response(&mut stream, 200, "OK", &body).await?;
        }
        _ => {
            write_http_response(&mut stream, 404, "Not Found", r#"{"error":"not found"}"#).await?;
        }
    }

    Ok(())
}

async fn handle_extension_websocket(
    stream: TcpStream,
    raw_head: Vec<u8>,
    bridge: Arc<Mutex<RelayBridge>>,
) -> Result<(), RelayError> {
    let prefixed = PrefixedStream::new(raw_head, stream);
    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(MAX_WS_PAYLOAD_BYTES);
    ws_config.max_frame_size = Some(MAX_WS_PAYLOAD_BYTES);

    let mut ws_stream = accept_async_with_config(prefixed, Some(ws_config))
        .await
        .map_err(|error| {
            RelayError::Transport(format!("WebSocket upgrade failed on /ext: {error}"))
        })?;

    while let Some(frame_res) = ws_stream.next().await {
        let frame = frame_res
            .map_err(|error| RelayError::Transport(format!("WebSocket read error: {error}")))?;
        let text = match frame {
            WsMessage::Text(text) => text.to_string(),
            WsMessage::Binary(bytes) => String::from_utf8(bytes.to_vec()).map_err(|_| {
                RelayError::Protocol("binary WebSocket frame is not valid UTF-8".to_owned())
            })?,
            WsMessage::Ping(payload) => {
                ws_stream
                    .send(WsMessage::Pong(payload))
                    .await
                    .map_err(|error| {
                        RelayError::Transport(format!("WebSocket pong failed: {error}"))
                    })?;
                continue;
            }
            WsMessage::Close(_) => break,
            WsMessage::Pong(_) | WsMessage::Frame(_) => continue,
        };

        let message: RelayProtocolMessage = serde_json::from_str(&text).map_err(|error| {
            RelayError::Protocol(format!("malformed WebSocket relay JSON: {error}"))
        })?;
        let (reply, outbound) = {
            let mut guard = bridge.lock().await;
            let reply = guard.handle_extension_message(message)?;
            let outbound = guard.drain_outbound();
            (reply, outbound)
        };
        if let Some(response) = reply {
            let json_text = serde_json::to_string(&response).map_err(|error| {
                RelayError::Protocol(format!("failed serializing WebSocket reply: {error}"))
            })?;
            ws_stream
                .send(WsMessage::Text(json_text.into()))
                .await
                .map_err(|error| {
                    RelayError::Transport(format!("WebSocket send failed: {error}"))
                })?;
        }
        for out_msg in outbound {
            let json_text = serde_json::to_string(&out_msg).map_err(|error| {
                RelayError::Protocol(format!("failed serializing outbound message: {error}"))
            })?;
            ws_stream
                .send(WsMessage::Text(json_text.into()))
                .await
                .map_err(|error| {
                    RelayError::Transport(format!("WebSocket send failed: {error}"))
                })?;
        }
    }

    Ok(())
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &str,
) -> Result<(), RelayError> {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(response.as_bytes())
        .await
        .map_err(|error| RelayError::Transport(format!("HTTP write failed: {error}")))?;
    stream
        .flush()
        .await
        .map_err(|error| RelayError::Transport(format!("HTTP flush failed: {error}")))?;
    Ok(())
}

/// Replays already-read HTTP upgrade bytes ahead of a live [`TcpStream`] for `tokio-tungstenite`.
struct PrefixedStream {
    prefix: Vec<u8>,
    offset: usize,
    inner: TcpStream,
}

impl PrefixedStream {
    const fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let remaining = self.prefix.get(self.offset..).unwrap_or_default();
            let to_copy = remaining.len().min(buf.remaining());
            if let Some(chunk) = remaining.get(..to_copy) {
                buf.put_slice(chunk);
                self.offset = self.offset.saturating_add(to_copy);
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
