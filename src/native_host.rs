//! Chrome Native Messaging Host implementing Chrome's 4-byte little-endian length-prefixed
//! UTF-8 JSON stdio loop with a hard 1 MiB pre-allocation frame cap, chunked outbound delivery,
//! and `R16` side-panel approval isolation (`CS-37`, `R16`).

use std::{path::Path, sync::Arc};

use serde_json::Value;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::Mutex,
};

use crate::{
    bridge::RelayBridge,
    error::RelayError,
    policy::{enforce_r16_panel_isolation, redact_freeform_text},
    protocol::{
        MAX_NATIVE_MESSAGE_BYTES, NATIVE_OUTBOUND_CHUNK_LIMIT, NativeHostInbound,
        NativeHostOutbound, RelayProtocolMessage, is_valid_extension_id,
    },
};

/// Chunk size step used when splitting large outbound lines under Chrome's 1 MiB cap.
const OUTBOUND_CHUNK_STEP_BYTES: usize = 256 * 1024;

/// Configuration for [`NativeMessagingHost`].
#[derive(Debug, Clone)]
pub struct NativeHostConfig {
    /// Hard maximum inbound frame size in bytes (clamped to [`MAX_NATIVE_MESSAGE_BYTES`] = 1 MiB).
    pub max_frame_bytes: usize,
    /// Optional explicit allowlist of Chrome extension ids (`[a-p]{32}`). When non-empty, only
    /// listed extension ids may connect.
    pub allowed_extension_ids: Vec<String>,
}

impl Default for NativeHostConfig {
    fn default() -> Self {
        Self {
            max_frame_bytes: MAX_NATIVE_MESSAGE_BYTES,
            allowed_extension_ids: Vec::new(),
        }
    }
}

impl NativeHostConfig {
    /// Construct a default configuration enforcing the 1 MiB pre-allocation cap.
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the maximum frame size (always clamped to [`MAX_NATIVE_MESSAGE_BYTES`]).
    pub fn with_max_frame_bytes(mut self, max_frame_bytes: usize) -> Self {
        self.max_frame_bytes = max_frame_bytes.clamp(64, MAX_NATIVE_MESSAGE_BYTES);
        self
    }

    /// Restrict native messaging connections to an explicit set of extension identifiers.
    pub fn with_allowed_extension_ids(mut self, extension_ids: Vec<String>) -> Self {
        self.allowed_extension_ids = extension_ids;
        self
    }
}

/// Read one Chrome native messaging frame (`[u32 LE length][UTF-8 JSON payload]`).
///
/// **Pre-allocation security bound (`CS-37`)**: The 4-byte little-endian length prefix is
/// validated against `max_bytes.min(MAX_NATIVE_MESSAGE_BYTES)` BEFORE allocating any payload
/// buffer. Returns `Ok(None)` cleanly on EOF before the first header byte.
pub async fn read_native_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, RelayError> {
    let effective_max = max_bytes.min(MAX_NATIVE_MESSAGE_BYTES);
    let mut header = [0_u8; 4];
    let first_read = reader
        .read(&mut header)
        .await
        .map_err(|error| RelayError::Io(format!("failed reading native frame length: {error}")))?;
    if first_read == 0 {
        return Ok(None);
    }

    let mut filled = first_read;
    while filled < 4 {
        let rest = header.get_mut(filled..).ok_or_else(|| {
            RelayError::Protocol("internal native frame header bounds error".to_owned())
        })?;
        let count = reader.read(rest).await.map_err(|error| {
            RelayError::Io(format!("failed reading native frame header tail: {error}"))
        })?;
        if count == 0 {
            return Err(RelayError::Protocol(
                "truncated 4-byte native messaging length prefix at EOF".to_owned(),
            ));
        }
        filled = filled.saturating_add(count);
    }

    let declared_u32 = u32::from_le_bytes(header);
    let declared_len = usize::try_from(declared_u32).map_err(|_| RelayError::FrameTooLarge {
        actual: usize::MAX,
        max: effective_max,
    })?;

    if declared_len == 0 {
        return Err(RelayError::Protocol(
            "native messaging frame length must be > 0".to_owned(),
        ));
    }

    // Hard pre-allocation cap check (CS-37): reject oversized frames before allocating `Vec`.
    if declared_len > effective_max {
        return Err(RelayError::FrameTooLarge {
            actual: declared_len,
            max: effective_max,
        });
    }

    let mut payload = vec![0_u8; declared_len];
    reader.read_exact(&mut payload).await.map_err(|error| {
        RelayError::Protocol(format!(
            "truncated native messaging payload (expected {declared_len} bytes): {error}"
        ))
    })?;
    Ok(Some(payload))
}

/// Encode a raw JSON byte slice into Chrome's 4-byte LE length-prefixed native messaging wire
/// format, enforcing the hard 1 MiB ceiling (`CS-37`).
pub fn encode_native_frame(payload: &[u8]) -> Result<Vec<u8>, RelayError> {
    if payload.is_empty() {
        return Err(RelayError::Protocol(
            "cannot encode empty native messaging frame".to_owned(),
        ));
    }
    if payload.len() > MAX_NATIVE_MESSAGE_BYTES {
        return Err(RelayError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_NATIVE_MESSAGE_BYTES,
        });
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| RelayError::FrameTooLarge {
        actual: payload.len(),
        max: MAX_NATIVE_MESSAGE_BYTES,
    })?;
    let mut frame = Vec::with_capacity(payload.len().saturating_add(4));
    frame.extend_from_slice(&len_u32.to_le_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Write one Chrome native messaging frame (`[u32 LE length][payload]`) and flush `writer`.
pub async fn write_native_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), RelayError> {
    let encoded = encode_native_frame(payload)?;
    writer.write_all(&encoded).await.map_err(|error| {
        RelayError::Io(format!("failed writing native messaging frame: {error}"))
    })?;
    writer
        .flush()
        .await
        .map_err(|error| RelayError::Io(format!("failed flushing native messaging frame: {error}")))
}

/// Split a single outbound `relay` or `rpc` JSON line into one or more [`NativeHostOutbound`]
/// frames guaranteed to serialize beneath [`NATIVE_OUTBOUND_CHUNK_LIMIT`] (900 KiB).
pub fn split_outbound_line(
    is_relay: bool,
    line: &str,
    chunk_id: u64,
) -> Result<Vec<NativeHostOutbound>, RelayError> {
    let single = if is_relay {
        NativeHostOutbound::Relay {
            line: line.to_owned(),
        }
    } else {
        NativeHostOutbound::Rpc {
            line: line.to_owned(),
        }
    };
    let single_json = serde_json::to_vec(&single).map_err(|error| {
        RelayError::Protocol(format!(
            "failed serializing outbound native message: {error}"
        ))
    })?;
    if single_json.len() <= NATIVE_OUTBOUND_CHUNK_LIMIT {
        return Ok(vec![single]);
    }

    let mut frames = Vec::new();
    let mut start = 0;
    while start < line.len() {
        let target_end = start
            .saturating_add(OUTBOUND_CHUNK_STEP_BYTES)
            .min(line.len());
        let mut end = line.floor_char_boundary(target_end);
        if end <= start {
            end = line.ceil_char_boundary(start.saturating_add(1).min(line.len()));
        }
        loop {
            let slice = line.get(start..end).unwrap_or_default();
            let candidate = NativeHostOutbound::Chunk {
                relay: is_relay,
                id: chunk_id,
                index: frames.len(),
                last: end == line.len(),
                data: slice.to_owned(),
            };
            let encoded = serde_json::to_vec(&candidate).map_err(|error| {
                RelayError::Protocol(format!("failed serializing outbound chunk: {error}"))
            })?;
            if encoded.len() <= NATIVE_OUTBOUND_CHUNK_LIMIT {
                frames.push(candidate);
                break;
            }
            let half = end.saturating_sub(start) / 2;
            if half == 0 {
                return Err(RelayError::FrameTooLarge {
                    actual: encoded.len(),
                    max: NATIVE_OUTBOUND_CHUNK_LIMIT,
                });
            }
            end = line.floor_char_boundary(start.saturating_add(half));
            if end <= start {
                return Err(RelayError::FrameTooLarge {
                    actual: encoded.len(),
                    max: NATIVE_OUTBOUND_CHUNK_LIMIT,
                });
            }
        }
        start = end;
    }

    Ok(frames)
}

/// Stateful Chrome Native Messaging Host driving an instance-scoped [`RelayBridge`] over stdio
/// or any [`AsyncRead`] / [`AsyncWrite`] pair.
#[derive(Debug)]
pub struct NativeMessagingHost {
    config: NativeHostConfig,
    bridge: Arc<Mutex<RelayBridge>>,
}

impl NativeMessagingHost {
    /// Construct a [`NativeMessagingHost`] backed by `bridge`.
    pub fn new(config: NativeHostConfig, bridge: Arc<Mutex<RelayBridge>>) -> Self {
        Self { config, bridge }
    }

    /// Borrow the underlying [`RelayBridge`].
    pub const fn bridge(&self) -> &Arc<Mutex<RelayBridge>> {
        &self.bridge
    }

    /// Run the Chrome native messaging stdio loop directly over process `stdin` and `stdout`.
    pub async fn run_stdio(&self) -> Result<(), RelayError> {
        let mut stdin = tokio::io::stdin();
        let mut stdout = tokio::io::stdout();
        self.run_loop(&mut stdin, &mut stdout).await
    }

    /// Run the Chrome native messaging loop over arbitrary async streams (enabling deterministic
    /// in-memory testing without spawning subprocesses).
    pub async fn run_loop<R, W>(&self, reader: &mut R, writer: &mut W) -> Result<(), RelayError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut chunk_seq: u64 = 0;

        let Some(first_raw) = read_native_frame(reader, self.config.max_frame_bytes).await? else {
            return Ok(());
        };
        let first_msg: NativeHostInbound = serde_json::from_slice(&first_raw).map_err(|error| {
            RelayError::Protocol(format!("malformed initial native host JSON: {error}"))
        })?;

        match first_msg {
            NativeHostInbound::Link { extension_id } => {
                if let Err(error) = self.verify_extension_id(&extension_id) {
                    send_outbound(
                        writer,
                        &NativeHostOutbound::Unlinked {
                            reason: redact_freeform_text(&error.to_string()),
                        },
                    )
                    .await?;
                    return Err(error);
                }
                send_outbound(writer, &NativeHostOutbound::Linked).await?;
                self.serve_link_loop(reader, writer, &mut chunk_seq).await
            }
            NativeHostInbound::Open {
                cwd,
                extension_id,
                resume: _,
            } => {
                if let Err(error) = self.verify_extension_id(&extension_id) {
                    send_outbound(
                        writer,
                        &NativeHostOutbound::Exit {
                            code: None,
                            stderr: redact_freeform_text(&error.to_string()),
                        },
                    )
                    .await?;
                    return Err(error);
                }
                if let Err(error) = verify_open_cwd(Path::new(&cwd)) {
                    send_outbound(
                        writer,
                        &NativeHostOutbound::Exit {
                            code: None,
                            stderr: redact_freeform_text(&error.to_string()),
                        },
                    )
                    .await?;
                    return Err(error);
                }
                send_outbound(
                    writer,
                    &NativeHostOutbound::Ready {
                        pid: std::process::id(),
                    },
                )
                .await?;
                self.serve_panel_open_loop(reader, writer, &mut chunk_seq)
                    .await
            }
            NativeHostInbound::Rpc { .. }
            | NativeHostInbound::Relay { .. }
            | NativeHostInbound::Ping => {
                let err_msg = "first native messaging frame must be `link` or `open`";
                send_outbound(
                    writer,
                    &NativeHostOutbound::Exit {
                        code: None,
                        stderr: err_msg.to_owned(),
                    },
                )
                .await?;
                Err(RelayError::Protocol(err_msg.to_owned()))
            }
        }
    }

    fn verify_extension_id(&self, extension_id: &str) -> Result<(), RelayError> {
        if !is_valid_extension_id(extension_id) {
            return Err(RelayError::UnauthorizedSession(format!(
                "invalid Chrome extension id `{extension_id}`"
            )));
        }
        if !self.config.allowed_extension_ids.is_empty()
            && !self
                .config
                .allowed_extension_ids
                .iter()
                .any(|allowed| allowed == extension_id)
        {
            return Err(RelayError::UnauthorizedSession(format!(
                "Chrome extension id `{extension_id}` is not in allowed_extension_ids"
            )));
        }
        Ok(())
    }

    async fn serve_link_loop<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
        chunk_seq: &mut u64,
    ) -> Result<(), RelayError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        while let Some(raw) = read_native_frame(reader, self.config.max_frame_bytes).await? {
            let inbound: NativeHostInbound = serde_json::from_slice(&raw).map_err(|error| {
                RelayError::Protocol(format!("malformed native messaging frame: {error}"))
            })?;
            match inbound {
                NativeHostInbound::Ping => {}
                NativeHostInbound::Relay { line } => {
                    let message: RelayProtocolMessage =
                        serde_json::from_str(&line).map_err(|error| {
                            RelayError::Protocol(format!("malformed relay line JSON: {error}"))
                        })?;
                    let (reply, outbound) = {
                        let mut guard = self.bridge.lock().await;
                        let reply = guard.handle_extension_message(message)?;
                        let outbound = guard.drain_outbound();
                        (reply, outbound)
                    };
                    if let Some(resp) = reply {
                        let json_line = serde_json::to_string(&resp).map_err(|error| {
                            RelayError::Protocol(format!("failed serializing relay reply: {error}"))
                        })?;
                        send_chunked_line(writer, true, &json_line, chunk_seq).await?;
                    }
                    for out_msg in outbound {
                        let json_line = serde_json::to_string(&out_msg).map_err(|error| {
                            RelayError::Protocol(format!(
                                "failed serializing outbound RPC: {error}"
                            ))
                        })?;
                        send_chunked_line(writer, true, &json_line, chunk_seq).await?;
                    }
                }
                NativeHostInbound::Open { .. }
                | NativeHostInbound::Link { .. }
                | NativeHostInbound::Rpc { .. } => {
                    return Err(RelayError::Protocol(
                        "link port only accepts `relay` and `ping` messages".to_owned(),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn serve_panel_open_loop<R, W>(
        &self,
        reader: &mut R,
        writer: &mut W,
        chunk_seq: &mut u64,
    ) -> Result<(), RelayError>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        while let Some(raw) = read_native_frame(reader, self.config.max_frame_bytes).await? {
            let inbound: NativeHostInbound = serde_json::from_slice(&raw).map_err(|error| {
                RelayError::Protocol(format!("malformed native messaging frame: {error}"))
            })?;
            match inbound {
                NativeHostInbound::Ping => {}
                NativeHostInbound::Relay { line } => {
                    let message: RelayProtocolMessage =
                        serde_json::from_str(&line).map_err(|error| {
                            RelayError::Protocol(format!("malformed relay line JSON: {error}"))
                        })?;
                    let (reply, outbound) = {
                        let mut guard = self.bridge.lock().await;
                        let reply = guard.handle_extension_message(message)?;
                        let outbound = guard.drain_outbound();
                        (reply, outbound)
                    };
                    if let Some(resp) = reply {
                        let json_line = serde_json::to_string(&resp).map_err(|error| {
                            RelayError::Protocol(format!("failed serializing relay reply: {error}"))
                        })?;
                        send_chunked_line(writer, true, &json_line, chunk_seq).await?;
                    }
                    for out_msg in outbound {
                        let json_line = serde_json::to_string(&out_msg).map_err(|error| {
                            RelayError::Protocol(format!(
                                "failed serializing outbound RPC: {error}"
                            ))
                        })?;
                        send_chunked_line(writer, true, &json_line, chunk_seq).await?;
                    }
                }
                NativeHostInbound::Rpc { line } => {
                    // Enforce RFC-0001 R16: Chrome side panel is strictly untrusted UI and MUST
                    // NEVER submit approval decisions or capability grants over RPC!
                    let parsed: Value = serde_json::from_str(&line).map_err(|error| {
                        RelayError::Protocol(format!("malformed side-panel RPC JSON: {error}"))
                    })?;
                    let op_name = parsed
                        .get("type")
                        .or_else(|| parsed.get("op"))
                        .or_else(|| parsed.get("method"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    enforce_r16_panel_isolation(op_name, Some(&parsed))?;
                    let ack = serde_json::json!({
                        "type": "panel_ack",
                        "approval_authority": "none",
                        "accepted": true,
                    })
                    .to_string();
                    send_chunked_line(writer, false, &ack, chunk_seq).await?;
                }
                NativeHostInbound::Open { .. } | NativeHostInbound::Link { .. } => {
                    return Err(RelayError::Protocol(
                        "open port does not accept nested `open` or `link` frames".to_owned(),
                    ));
                }
            }
        }
        send_outbound(
            writer,
            &NativeHostOutbound::Exit {
                code: Some(0),
                stderr: String::new(),
            },
        )
        .await
    }
}

fn verify_open_cwd(cwd: &Path) -> Result<(), RelayError> {
    if !cwd.is_absolute() {
        return Err(RelayError::InvalidArgument(format!(
            "side-panel session cwd `{}` must be an absolute directory",
            cwd.display()
        )));
    }
    let meta = std::fs::symlink_metadata(cwd).map_err(|error| {
        RelayError::NotFound(format!(
            "side-panel session cwd `{}` is unavailable: {error}",
            cwd.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(RelayError::InvalidArgument(format!(
            "side-panel session cwd `{}` must be a real directory (not a symlink)",
            cwd.display()
        )));
    }
    Ok(())
}

async fn send_outbound<W: AsyncWrite + Unpin>(
    writer: &mut W,
    message: &NativeHostOutbound,
) -> Result<(), RelayError> {
    let payload = serde_json::to_vec(message).map_err(|error| {
        RelayError::Protocol(format!("failed serializing native outbound frame: {error}"))
    })?;
    write_native_frame(writer, &payload).await
}

async fn send_chunked_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    is_relay: bool,
    line: &str,
    chunk_seq: &mut u64,
) -> Result<(), RelayError> {
    *chunk_seq = chunk_seq.saturating_add(1);
    let frames = split_outbound_line(is_relay, line, *chunk_seq)?;
    for frame in frames {
        send_outbound(writer, &frame).await?;
    }
    Ok(())
}
