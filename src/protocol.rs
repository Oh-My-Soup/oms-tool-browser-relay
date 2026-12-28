//! Wire protocol DTOs shared across [`crate::RelayServer`], [`crate::RelayBridge`],
//! [`crate::NativeMessagingHost`], and the MV3 Chrome extension (`CS-37`, `R16`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    error::RelayError,
    policy::{
        enforce_r16_panel_isolation, redact_cookies, redact_freeform_text, redact_headers,
        redact_json_value, redact_sensitive_url, redact_storage_entries,
    },
};

/// Native messaging host identifier registered in Chromium manifests.
pub const NATIVE_HOST_NAME: &str = "sh.oms.browser";

/// Hard Chrome native messaging pre-allocation frame cap (1 MiB, `CS-37`).
pub const MAX_NATIVE_MESSAGE_BYTES: usize = 1024 * 1024;

/// Maximum encoded outbound native messaging frame size before chunking (900 KiB headroom).
pub const NATIVE_OUTBOUND_CHUNK_LIMIT: usize = 900 * 1024;

/// Maximum number of Chrome tabs tracked per bridge instance (`CS-37`).
pub const MAX_TRACKED_TABS: usize = 512;

/// Maximum Teach recording steps retained per session (`CS-37`).
pub const MAX_TEACH_STEPS: usize = 500;

/// Maximum GIF frames captured in a single capture session (`CS-37`).
pub const MAX_GIF_FRAMES: usize = 120;

/// Maximum encoded GIF byte size (`CS-37`).
pub const MAX_GIF_BYTES: usize = 16 * 1024 * 1024;

/// Maximum single GIF frame dimension (width or height in pixels, `CS-37`).
pub const MAX_GIF_DIMENSION: u16 = 1280;

/// Maximum tracked download items retained per bridge (`CS-37`).
pub const MAX_TRACKED_DOWNLOADS: usize = 256;

/// Maximum retained snapshot text payload bytes (`CS-37`).
pub const MAX_SNAPSHOT_TEXT_BYTES: usize = 256 * 1024;

/// Maximum retained entries per snapshot metadata map (`headers`, `storage`, `cookies`, `CS-37`).
pub const MAX_SNAPSHOT_MAP_ENTRIES: usize = 256;

/// Maximum key length in bytes retained in snapshot metadata maps (`CS-37`).
pub const MAX_SNAPSHOT_KEY_BYTES: usize = 256;

/// Maximum value length in bytes retained in snapshot metadata maps (`CS-37`).
pub const MAX_SNAPSHOT_VALUE_BYTES: usize = 4 * 1024;

/// Minimal view of a Chrome tab exchanged between the MV3 extension and the relay bridge.
///
/// Pinned tabs cannot be grouped in Chrome (grouping would unpin them), so pinned tabs are never
/// considered part of the user-owned `oms` tab group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabSnapshot {
    /// Chrome numeric tab identifier.
    pub tab_id: u64,
    /// Current tab document URL.
    pub url: String,
    /// Current tab document title.
    pub title: String,
    /// Whether this tab is active in its window.
    #[serde(default)]
    pub active: bool,
    /// Whether Chrome discarded this tab to save memory.
    #[serde(default)]
    pub discarded: bool,
    /// Chrome numeric window identifier.
    pub window_id: u64,
    /// Whether this tab is pinned (pinned tabs cannot belong to a tab group).
    #[serde(default)]
    pub pinned: bool,
    /// Chrome tab group id (`None` or `-1` when ungrouped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<i64>,
    /// Title of the tab's Chrome tab group when known (e.g. `"oms"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_title: Option<String>,
    /// Opener tab id for popups and `target=_blank` navigations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opener_tab_id: Option<u64>,
    /// Chrome load state (`loading`, `complete`, `unloaded`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

impl TabSnapshot {
    /// Return a detached copy with sensitive URL parameters, userinfo, fragments, and inline
    /// credential strings redacted (`CS-55`).
    pub fn redacted(&self) -> Self {
        Self {
            url: redact_sensitive_url(&self.url),
            title: redact_freeform_text(&self.title),
            ..self.clone()
        }
    }
}

/// Captured snapshot content for an attached, `oms`-grouped, origin-authorized tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabContentSnapshot {
    /// Redacted tab metadata at snapshot time.
    pub tab: TabSnapshot,
    /// Authorized canonical origin verified at snapshot time.
    pub authorized_origin: String,
    /// Redacted ARIA/accessibility tree or document text excerpt.
    pub aria_tree: String,
    /// Redacted summary of visible headers (cookies and `Authorization` replaced by `[REDACTED]`).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Redacted summary of storage keys/values (tokens replaced by `[REDACTED]`).
    #[serde(default)]
    pub storage: BTreeMap<String, String>,
    /// Redacted summary of cookies (all values replaced by `[REDACTED]`).
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    /// Snapshot timestamp (Unix milliseconds).
    pub captured_at_unix_ms: u64,
}

impl TabContentSnapshot {
    /// Return a redacted, bounded copy ensuring cookies, headers, storage tokens, URLs, and text
    /// contain zero raw secrets or terminal escape sequences (`CS-37`, `CS-55`).
    pub fn redacted(&self) -> Self {
        Self {
            tab: self.tab.redacted(),
            authorized_origin: self.authorized_origin.clone(),
            aria_tree: truncate_utf8(
                &redact_freeform_text(&self.aria_tree),
                MAX_SNAPSHOT_TEXT_BYTES,
            ),
            headers: bound_snapshot_map(&redact_headers(&self.headers)),
            storage: bound_snapshot_map(&redact_storage_entries(&self.storage)),
            cookies: bound_snapshot_map(&redact_cookies(&self.cookies)),
            captured_at_unix_ms: self.captured_at_unix_ms,
        }
    }
}

/// Another extension's frame hidden in an `oms`-driven tab so `chrome.debugger` can attach.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenFrame {
    pub extension_id: String,
    /// Frame URL path without query or fragment.
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// Download lifecycle state forwarded from `chrome.downloads`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayDownloadState {
    InProgress,
    Interrupted,
    Complete,
}

/// Download item forwarded from Chrome and attributed to a driven tab inside a confined root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayDownloadItem {
    pub id: u64,
    pub url: String,
    #[serde(default)]
    pub final_url: String,
    #[serde(default)]
    pub referrer: String,
    #[serde(default)]
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confined_path: Option<String>,
    #[serde(default)]
    pub mime: String,
    #[serde(default)]
    pub total_bytes: Option<u64>,
    #[serde(default)]
    pub bytes_received: u64,
    pub state: RelayDownloadState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attributed_tab_id: Option<u64>,
}

impl RelayDownloadItem {
    /// Return a detached copy with sensitive URL credentials/query tokens redacted (`CS-55`).
    pub fn redacted(&self) -> Self {
        Self {
            url: redact_sensitive_url(&self.url),
            final_url: redact_sensitive_url(&self.final_url),
            referrer: redact_sensitive_url(&self.referrer),
            ..self.clone()
        }
    }
}

/// Kind of recorded user demonstration step during `teach_record`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TeachStepKind {
    Navigate,
    Click,
    Input,
    KeyPress,
    Select,
    Scroll,
}

/// Single step captured during a `teach_record` session on an authorized `oms`-grouped tab.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeachStep {
    pub seq: u64,
    pub kind: TeachStepKind,
    pub tab_id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub timestamp_unix_ms: u64,
}

impl TeachStep {
    /// Return a detached copy with sensitive URLs, input tokens, and terminal control sequences
    /// redacted (`CS-55`).
    pub fn redacted(&self) -> Self {
        Self {
            url: self.url.as_deref().map(redact_sensitive_url),
            selector: self
                .selector
                .as_deref()
                .map(oms_sdk::sanitize_terminal_text),
            label: self.label.as_deref().map(redact_freeform_text),
            value: self.value.as_deref().map(redact_freeform_text),
            ..self.clone()
        }
    }
}

/// Uncompressed indexed or RGB pixel frame queued for bounded GIF capture (`CS-37`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GifFrameInput {
    pub width: u16,
    pub height: u16,
    /// Frame delay in centiseconds (10ms units; defaults to 10 = 100ms).
    #[serde(default = "default_gif_delay_cs")]
    pub delay_cs: u16,
    /// Optional caption or label (redacted before storage).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caption: Option<String>,
    /// Flat RGB pixel buffer (`width * height * 3` bytes) encoded as base64 on the wire.
    #[serde(default)]
    pub rgb_base64: String,
}

const fn default_gif_delay_cs() -> u16 {
    10
}

/// Navigation sub-action for `navigate_tab` RPCs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabNavigationAction {
    Goto,
    Back,
    Forward,
    Reload,
}

/// Overlay lifecycle command sent to the extension for a claimed tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverlayAction {
    Mount,
    Unmount,
    Hide,
    Show,
}

/// RPC operations sent from the relay server/bridge to the MV3 extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RelayRpcOp {
    Attach {
        tab_id: u64,
        #[serde(default)]
        clear_foreign_frames: bool,
    },
    Detach {
        tab_id: u64,
    },
    SendCdp {
        tab_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        method: String,
        #[serde(default)]
        params: Value,
    },
    CreateTab {
        url: String,
        #[serde(default)]
        active: bool,
    },
    RemoveTab {
        tab_id: u64,
    },
    ActivateTab {
        tab_id: u64,
    },
    NavigateTab {
        tab_id: u64,
        action: TabNavigationAction,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
        timeout_ms: u64,
    },
    Group {
        tab_ids: Vec<u64>,
        title: String,
        color: String,
    },
    Ungroup {
        tab_ids: Vec<u64>,
    },
    Snapshot {
        tab_id: u64,
    },
    AllowDownloads {
        url: String,
    },
    NameDownloads {
        active: bool,
    },
    NameDownload {
        download_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filename: Option<String>,
    },
    Overlay {
        tab_id: u64,
        action: OverlayAction,
    },
    TeachStart {
        tab_id: u64,
    },
    TeachStop {
        tab_id: u64,
    },
    GifCaptureFrame {
        tab_id: u64,
    },
}

/// Read-only / untrusted UI requests the Chrome side panel may send to the relay (`R16`).
///
/// The side panel is strictly untrusted UI and MUST NEVER carry approval decisions or capability
/// grants (`R16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PanelCallOp {
    CollabHosts,
    CollabLink {
        instance_id: String,
    },
    Installs,
    PastSessions {
        cwds: Vec<String>,
    },
    /// Catch-all for unknown or unapproved panel requests, validated fail-closed for `R16`.
    Custom {
        name: String,
        payload: Value,
    },
}

/// Full bidirectional wire protocol message exchanged between the MV3 extension and the relay.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum RelayProtocolMessage {
    /// Extension handshake announcing browser metadata, tab list, and attached tabs.
    Hello {
        user_agent: String,
        browser_version: String,
        tabs: Vec<TabSnapshot>,
        #[serde(default)]
        attached_tab_ids: Vec<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instance_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        browser_session: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        omp_version: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oms_build: Option<String>,
    },
    /// Extension notifies relay of a newly created tab.
    TabCreated { tab: TabSnapshot },
    /// Extension notifies relay of updated tab metadata (URL, title, group membership, pinned).
    TabUpdated { tab: TabSnapshot },
    /// Extension notifies relay that a tab closed.
    TabRemoved { tab_id: u64 },
    /// Extension notifies relay that `chrome.debugger` detached from a tab.
    Detached {
        tab_id: u64,
        reason: String,
        #[serde(default)]
        relay_initiated: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url: Option<String>,
    },
    /// Extension notifies relay that foreign extension frames were hidden in an `oms`-driven tab.
    FramesHidden {
        tab_id: u64,
        frames: Vec<HiddenFrame>,
    },
    /// Extension forwards a Chrome download event.
    Download {
        download: RelayDownloadItem,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<u64>,
    },
    /// Extension forwards a `chrome.debugger` CDP event.
    CdpEvent {
        tab_id: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        method: String,
        #[serde(default)]
        params: Value,
    },
    /// Extension reports a snapshot payload for an attached tab.
    TabSnapshotData {
        tab_id: u64,
        aria_tree: String,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        storage: BTreeMap<String, String>,
        #[serde(default)]
        cookies: BTreeMap<String, String>,
    },
    /// Extension emits a captured Teach step.
    TeachStepEvent { step: TeachStep },
    /// Extension emits a captured GIF frame.
    GifFrameEvent { tab_id: u64, frame: GifFrameInput },
    /// Extension toggles busy state so self-update reloads wait for active tasks.
    Busy { busy: bool },
    /// Extension submits an untrusted side-panel request (`R16`-isolated).
    PanelCall { id: u64, call: PanelCallOp },
    /// Extension answers a numbered relay RPC request.
    RpcResult {
        id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Relay issues a numbered RPC to the extension.
    RpcRequest { id: u64, request: RelayRpcOp },
    /// Relay answers an untrusted side-panel call.
    CallResult {
        id: u64,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    /// Relay asks the extension to reload after synced asset files changed.
    Reload,
}

impl RelayProtocolMessage {
    /// Enforce the `R16` approval authority boundary on inbound protocol messages.
    ///
    /// Rejects any side-panel request attempting to approve host tool grants or forge
    /// `TrustedApprovalChannel` decisions.
    pub fn validate_r16_boundary(&self) -> Result<(), RelayError> {
        if let Self::PanelCall { call, .. } = self {
            match call {
                PanelCallOp::Custom { name, payload } => {
                    enforce_r16_panel_isolation(name, Some(payload))?;
                    return Err(RelayError::ApprovalAuthorityViolation(format!(
                        "unsupported side-panel operation `{name}` denied fail-closed (RFC-0001 R16)"
                    )));
                }
                PanelCallOp::CollabLink { instance_id } => {
                    enforce_r16_panel_isolation(instance_id, None)?;
                }
                PanelCallOp::CollabHosts
                | PanelCallOp::Installs
                | PanelCallOp::PastSessions { .. } => {}
            }
        }
        Ok(())
    }

    /// Return a sanitized diagnostic JSON representation with cookies, headers, tokens, and
    /// secret URL parameters redacted (`CS-55`).
    pub fn redacted_diagnostic_json(&self) -> Value {
        serde_json::to_value(self).map_or(Value::Null, |val| redact_json_value(&val))
    }
}

/// Extension -> native host JSON envelope carried over Chrome's 4-byte LE stdio framing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum NativeHostInbound {
    /// Open an untrusted side-panel chat bridge session (never carries host approval authority).
    Open {
        cwd: String,
        extension_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resume: Option<String>,
    },
    /// Link the extension's browser relay service worker to this native messaging host.
    Link { extension_id: String },
    /// Forward one RPC JSON line from the side panel (validated against `R16`).
    Rpc { line: String },
    /// Forward one serialized [`RelayProtocolMessage`] line.
    Relay { line: String },
    /// Keepalive heartbeat consumed by the native host.
    Ping,
}

/// Native host -> extension JSON envelope carried over Chrome's 4-byte LE stdio framing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum NativeHostOutbound {
    /// Confirms chat session readiness (never grants approvals).
    Ready { pid: u32 },
    /// Carries one RPC line to the side panel.
    Rpc { line: String },
    /// Confirms the browser relay link is active.
    Linked,
    /// Reports that the relay link closed.
    Unlinked { reason: String },
    /// Carries one serialized [`RelayProtocolMessage`] line to the extension.
    Relay { line: String },
    /// Chunks lines exceeding [`NATIVE_OUTBOUND_CHUNK_LIMIT`] under Chrome's 1 MiB host cap.
    Chunk {
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        relay: bool,
        id: u64,
        index: usize,
        last: bool,
        data: String,
    },
    /// Reports host exit status and redacted diagnostics.
    Exit { code: Option<i32>, stderr: String },
}

/// Validate a Chromium unpacked extension identifier (`[a-p]{32}`).
pub fn is_valid_extension_id(extension_id: &str) -> bool {
    extension_id.len() == 32
        && extension_id
            .bytes()
            .all(|byte| (b'a'..=b'p').contains(&byte))
}

/// Truncate UTF-8 text cleanly at a character boundary within `max_bytes`.
pub(crate) fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let kept = input.floor_char_boundary(max_bytes);
    let mut out = input.get(..kept).unwrap_or_default().to_owned();
    out.push('…');
    out
}

fn bound_snapshot_map(entries: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    entries
        .iter()
        .take(MAX_SNAPSHOT_MAP_ENTRIES)
        .map(|(key, val)| {
            (
                truncate_utf8(key, MAX_SNAPSHOT_KEY_BYTES),
                truncate_utf8(val, MAX_SNAPSHOT_VALUE_BYTES),
            )
        })
        .collect()
}
